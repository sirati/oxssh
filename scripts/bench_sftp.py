#!/usr/bin/env python3
"""Compare real OpenSSH sftp put/get over OxSSH, including ordered fallbacks.

Run unprivileged on Linux with Python 3.11+, ssh-keygen, sftp and sshd.
Build both OxSSH binaries in release mode first. For example, run
  python3 scripts/bench_sftp.py --baseline-dir /path/to/old/bin --probe
  python3 scripts/bench_sftp.py --cases ordered bulk --mux --probe --kib 32768
  python3 scripts/bench_sftp.py --cases bulk --ram-mb 4 --loss .1 --blackout 3 2
  python3 scripts/bench_sftp.py --cases auto bulk --require-overlap --download-first
  python3 scripts/bench_sftp.py --v2-dir /path/to/6642ea0/bin --cases v2 v2-client v2-server bulk

The baseline directory must contain binaries predating bulk support. The
ordered case forces SftpBulk no, bulk enables it, and auto tests the default.
Use auto-v2-server to check the default refuses the old serial path on WAN.
The v2 cases use the previous serial sidecar client, server or both. The
--require-overlap check needs enough data for multiple windows (e.g. 8 MiB)
and uses the server's actual in-flight counts, independent of transfer speed.
Each run uses isolated keys, config and data, no elevated netem privileges.
Measured time includes session setup, upload and download. With --mux a warm
ControlMaster carries SFTP and the optional echo probe. Otherwise the probe
uses a separate SSH connection over the same simulated bottleneck.
JSON output reports both directions combined in UDP payload bytes, including
the echo probe, handshakes and injected drops. The OpenSSH TCP fallback runs
on unshaped loopback. A fixed seed controls file bytes and simulated loss,
while process scheduling and QUIC retransmissions vary between repetitions.
"""

import argparse
import asyncio
import json
import os
from pathlib import Path
import re
import sys
import tempfile

from bench_transfer import bench


def pipeline_peak(events, direction):
    """Count active requests from server-side v3 scheduling diagnostics."""
    peak = 0
    for line in events.splitlines():
        if b"SFTP range pipeline" not in line:
            continue
        if not re.search(rb'\bdirection="?' + direction.encode() + rb"\b", line):
            continue
        match = re.search(rb"\bin_flight=(\d+)", line)
        if match:
            peak = max(peak, int(match[1]))
    return peak


async def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--bin-dir", type=Path, default=Path("target/release"))
    parser.add_argument("--v2-dir", type=Path, help="OxSSH bin directory with v2 ranges")
    parser.add_argument(
        "--require-overlap",
        action="store_true",
        help="require simultaneous server-side batches in each direction for auto and bulk",
    )
    parser.add_argument(
        "--download-first", action="store_true", help="reverse command order to test cold reads"
    )
    parser.add_argument("--baseline-dir", type=Path, default=Path("/run/current-system/sw/bin"))
    parser.add_argument(
        "--cases",
        nargs="+",
        choices=[
            "baseline",
            "auto",
            "auto-v2-server",
            "bulk",
            "ordered",
            "old-client",
            "old-server",
            "openssh",
            "v2",
            "v2-client",
            "v2-server",
        ],
        default=["baseline", "bulk", "old-server", "openssh"],
    )
    parser.add_argument("--rtt-ms", type=float, default=350)
    parser.add_argument("--mbps", type=float, default=100)
    parser.add_argument("--loss", type=float, default=0.05)
    parser.add_argument("--kib", type=int, default=4096)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--timeout", type=float, default=180)
    parser.add_argument("--ram-mb", type=int, help="override new client's bulk transport budget")
    parser.add_argument(
        "--buffer-bytes", type=int, help="override OpenSSH sftp request size (-B) in bytes"
    )
    parser.add_argument("--requests", type=int, help="override stock sftp -R pipeline depth")
    parser.add_argument(
        "--blackout",
        type=float,
        nargs=2,
        metavar=("START", "DURATION"),
        help="drop all UDP traffic for DURATION seconds START seconds into the first command",
    )
    parser.add_argument("--probe", action="store_true")
    parser.add_argument("--mux", action="store_true", help="reuse a warm ControlMaster")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()
    if (
        not os.geteuid()
        or args.rtt_ms < 0
        or args.mbps <= 0
        or not 0 <= args.loss <= 1
        or args.kib < 1
    ):
        parser.error("run unprivileged with valid rate, latency, loss and size")
    if (args.requests is not None and args.requests <= 0) or (
        args.blackout and min(args.blackout) < 0
    ):
        parser.error("invalid pipeline depth or blackout interval")
    if args.buffer_bytes is not None and args.buffer_bytes <= 0:
        parser.error("invalid request size")
    if args.ram_mb is not None and not 1 <= args.ram_mb <= 4096:
        parser.error("BulkRamMb must be in 1..=4096")
    if args.require_overlap and not {"auto", "bulk"}.intersection(args.cases):
        parser.error("--require-overlap needs an auto or bulk case")
    if any("v2" in c for c in args.cases):
        if not args.v2_dir:
            parser.error("v2 cases require --v2-dir")
        args.v2_dir = args.v2_dir.resolve()
    args.bin_dir = args.bin_dir.resolve()
    args.baseline_dir = args.baseline_dir.resolve()
    failed = False
    for case in args.cases:
        with (
            tempfile.TemporaryDirectory(prefix=".oxbench-", dir=Path.home()) as tmp,
            tempfile.TemporaryFile() as log,
            tempfile.TemporaryFile() as server_log,
        ):
            show_log = args.verbose
            try:
                result = await asyncio.wait_for(
                    bench(args, case, Path(tmp), log, server_log), args.timeout
                )
                log.seek(0)
                events = log.read()
                if args.mux and b"reusing master" not in events:
                    raise RuntimeError("no ControlMaster reuse confirmed")
                server_log.seek(0)
                daemon_events = server_log.read()
                result["get_batches"] = daemon_events.count(b"SFTP bulk sidecar transfer")
                result["put_batches"] = daemon_events.count(b"SFTP bulk sidecar received")
                # Auto can choose either transport. Require overlap explicitly
                # on WAN runs to catch a silent fallback to ordered transfers.
                expect_bulk = case == "bulk" or case.startswith("v2")
                for direction in ("put", "get"):
                    count = result[f"{direction}_batches"]
                    if expect_bulk and args.kib >= 512 and not count:
                        raise RuntimeError(f"no confirmed SFTP bulk {direction} traffic")
                    if not expect_bulk and case != "auto" and count:
                        raise RuntimeError(f"unexpected sidecar {direction} on fallback")
                    peak = pipeline_peak(daemon_events, direction)
                    result[f"{direction}_peak"] = peak
                    if case not in ("auto", "bulk") and peak:
                        raise RuntimeError(f"unexpected {direction} pipeline on fallback")
                    if case in ("auto", "bulk") and args.require_overlap and peak < 2:
                        raise RuntimeError(f"{direction} did not overlap (peak={peak})")
                print(json.dumps(result), flush=True)
            except Exception as exc:
                print(json.dumps(dict(case=case, error=repr(exc))), flush=True)
                failed = show_log = True
            if show_log:
                for stream in (log, server_log):
                    stream.seek(0)
                    print(
                        stream.read().decode(errors="replace")[-6000:], flush=True, file=sys.stderr
                    )
    raise SystemExit(int(failed))


if __name__ == "__main__":
    asyncio.run(main())
