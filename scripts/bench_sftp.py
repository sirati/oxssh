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
import hashlib
import json
import os
from pathlib import Path
import pwd
import random
import re
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import tempfile
import time

HOST = "127.0.0.1"


def endpoint(kind):
    s = socket.socket(socket.AF_INET, kind)
    if kind == socket.SOCK_DGRAM:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    s.bind((HOST, 0))
    s.setblocking(False)
    return s


class Network:
    """Full duplex, per-direction FIFO bandwidth, independent random packet loss."""

    def __init__(self, args, server):
        self.loop = asyncio.get_running_loop()
        self.rng = random.Random(args.seed)
        self.delay = args.rtt_ms / 2000
        self.rate = args.mbps * 125000
        self.loss = args.loss
        self.server = server
        self.free = [0.0, 0.0]
        self.count = self.drops = self.wire_bytes = 0
        self.blackout = None
        self.blackout_drops = 0
        self.upstream = {}
        self.front = endpoint(socket.SOCK_DGRAM)
        self.loop.add_reader(self.front, self.receive, self.front, None)

    def receive(self, source, client):
        data, peer = source.recvfrom(65536)
        if client is None:
            if peer not in self.upstream:
                back = endpoint(socket.SOCK_DGRAM)
                self.upstream[peer] = back
                self.loop.add_reader(back, self.receive, back, peer)
            dest, addr = self.upstream[peer], self.server
        else:
            if peer != self.server:
                return
            dest, addr = self.front, client
        direction = int(client is None)
        self.count += 1
        self.wire_bytes += len(data)
        finish = max(self.free[direction], self.loop.time()) + len(data) / self.rate
        self.free[direction] = finish
        if self.blackout and self.blackout[0] <= finish < self.blackout[1]:
            self.blackout_drops += 1
            self.drops += 1
        elif self.rng.random() < self.loss:
            self.drops += 1
        else:
            self.loop.call_at(finish + self.delay, self.deliver, dest, data, addr)

    @staticmethod
    def deliver(dest, data, addr):
        if dest.fileno() >= 0:
            dest.sendto(data, addr)

    def close(self):
        for s in [self.front, *self.upstream.values()]:
            self.loop.remove_reader(s)
            s.close()


async def launch(cmd, cwd, env, log):
    return await asyncio.create_subprocess_exec(
        *cmd,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=log,
        cwd=cwd,
        env=env,
        start_new_session=True,
    )


async def stop(proc):
    if proc and proc.returncode is None:
        try:
            os.killpg(proc.pid, signal.SIGTERM)
            await asyncio.wait_for(proc.wait(), 2)
        except TimeoutError:
            os.killpg(proc.pid, signal.SIGKILL)
            await proc.wait()
        except ProcessLookupError:
            pass


async def ping(proc):
    start = time.monotonic()
    proc.stdin.write(b"ping\n")
    await proc.stdin.drain()
    if await proc.stdout.readline() != b"ping\n":
        raise RuntimeError("echo failed")
    return 1000 * (time.monotonic() - start)


async def probe(proc, samples):
    while True:
        since = time.monotonic()
        samples.append((since, await ping(proc)))


def sha(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


async def bench(args, case, work, log, server_log):
    openssh = case == "openssh"
    legacy_client = case in ("baseline", "old-client")
    client = (args.baseline_dir if legacy_client else args.bin_dir) / "oxssh"
    daemon = (args.baseline_dir if case in ("baseline", "old-server") else args.bin_dir) / "oxsshd"
    if case in ("v2", "v2-client"):
        client = args.v2_dir / "oxssh"
    if case in ("v2", "v2-server", "auto-v2-server"):
        daemon = args.v2_dir / "oxsshd"
    env = dict(os.environ, HOME=str(work), HISTFILE="/dev/null", OXSSH_CONFIG_DIR=str(work))
    for k in ("SSH_AUTH_SOCK", "OXSSH_APP_TRANSPORT_SOCK", "OXSSH_RICH_FD"):
        env.pop(k, None)
    env["RUST_LOG"] = "warn,oxssh_session::sftp=debug,oxssh::bulk_session=debug"
    for k in ("id", "host"):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", work / k], check=True)

    user = pwd.getpwuid(os.getuid()).pw_name
    config = work / "sshd_config"
    with endpoint(socket.SOCK_STREAM if openssh else socket.SOCK_DGRAM) as reserved:
        server = reserved.getsockname()
    config.write_text(f"""ListenAddress {HOST}
Port {server[1]}
HostKey {work}/host
AuthorizedKeysFile {work}/id.pub
PasswordAuthentication no
KbdInteractiveAuthentication no
AllowUsers {user}
Subsystem sftp internal-sftp
""")
    if openssh:
        with config.open("a") as out:
            print(f"PidFile {work}/sshd.pid", file=out)
        cmd = [shutil.which("sshd"), "-D", "-e", "-f", config]
    else:
        cmd = [
            daemon,
            "-D",
            "-e",
            "--single-user",
            "--udp-only",
            "-f",
            config,
            "--data-dir",
            work / "state",
            "--sessions-dir",
            work / "sessions",
        ]
    net = None if openssh else Network(args, server)
    port = server[1] if openssh else net.front.getsockname()[1]
    ssh_config = work / "config"
    ssh_config.write_text(f"""Host *
    Port {port}
    QuicPort {port}
    User {user}
    IdentityFile {work}/id
    IdentitiesOnly yes
    StrictHostKeyChecking no
    UserKnownHostsFile {work}/known_hosts
    TransportMode {"auto" if openssh else "quic"}
    Multipath no
    TcpCompanion no
    BatchMode yes
    ConnectTimeout 30
""")
    control_path = work / "ctl.sock"
    if args.mux:
        with ssh_config.open("a") as out:
            print(f"    ControlPath {control_path}", file=out)
    if not legacy_client:
        with ssh_config.open("a") as out:
            print("    IgnoreUnknown SftpBulk", file=out)
            if case not in ("auto", "auto-v2-server"):
                print("    SftpBulk no" if case == "ordered" else "    SftpBulk yes", file=out)
    if not legacy_client and args.ram_mb:
        with ssh_config.open("a") as out:
            print(f"    BulkRamMb {args.ram_mb}", file=out)
    source, remote, result = [work / x for x in ("source", "remote", "result")]
    source.write_bytes(random.Random(args.seed).randbytes(args.kib * 1024))
    # On a download-first run pre-seed a separate remote file. Upload still
    # targets a missing path so skipped writes cannot pass the hash check.
    download = remote
    if args.download_first:
        download = work / "preseeded"
        shutil.copyfile(source, download)
    daemon_proc = transfer = echo = task = master = None
    samples = []
    try:
        daemon_proc = await launch(cmd, work, env, server_log)
        await asyncio.sleep(0.5)
        if daemon_proc.returncode is not None:
            raise RuntimeError("daemon failed to start")
        if args.mux:
            master = await launch(
                [client, "-v", "-M", "-N", "-F", ssh_config, HOST], work, env, log
            )
            while not control_path.is_socket():
                if master.returncode is not None:
                    raise RuntimeError("ControlMaster failed to start")
                await asyncio.sleep(0.05)
        if args.probe and net:
            echo = await launch([client, "-T", "-F", ssh_config, HOST, "cat"], work, env, log)
            await ping(echo)
            task = asyncio.create_task(probe(echo, samples))
        start = time.monotonic()
        opts = ["-R", str(args.requests)] if args.requests else []
        if args.buffer_bytes:
            opts.extend(["-B", str(args.buffer_bytes)])
        transfer = await launch(
            ["sftp", "-v", "-S", client, "-F", ssh_config, *opts, "-b", "-", HOST], work, env, log
        )
        # Mark command boundaries via local sftp shell escapes. No remote
        # command, network round trip, or persistent state is needed.
        commands = {"put": f"put {source} {remote}", "get": f"get {download} {result}"}
        first, second = ("get", "put") if args.download_first else ("put", "get")
        batch = f"!echo START\n{commands[first]}\n!echo NEXT\n{commands[second]}\n!echo END\n"
        transfer.stdin.write(batch.encode())
        transfer.stdin.close()
        times = {}
        async for line in transfer.stdout:
            label = line.strip()
            if label in (b"START", b"NEXT", b"END"):
                times[label] = time.monotonic()
                if label == b"START" and net and args.blackout:
                    at, duration = args.blackout
                    begins = net.loop.time() + at
                    net.blackout = (begins, begins + duration)
        await transfer.wait()
        elapsed = time.monotonic() - start
        if transfer.returncode:
            raise RuntimeError(f"sftp exit {transfer.returncode}")
        if sha(source) != sha(remote) or sha(source) != sha(result):
            raise RuntimeError("SHA-256 mismatch")
        if task and task.done():
            task.result()
        report = dict(
            case=case,
            seconds=round(elapsed, 3),
            kib_each_way=args.kib,
            sha256=sha(result),
            seed=args.seed,
            mux=args.mux,
        )
        if len(times) != 3:
            raise RuntimeError("sftp command timing markers missing")
        report["first"] = first
        report[f"{first}_s"] = round(times[b"NEXT"] - times[b"START"], 3)
        report[f"{second}_s"] = round(times[b"END"] - times[b"NEXT"], 3)
        if net:
            report.update(
                rtt_ms=args.rtt_ms,
                mbps=args.mbps,
                loss=args.loss,
                packets=net.count,
                drops=net.drops,
                udp_bytes=net.wire_bytes,
            )
            if args.blackout:
                report.update(blackout=args.blackout, blackout_drops=net.blackout_drops)
                if not net.blackout_drops:
                    raise RuntimeError("blackout missed the transfer")
        if args.requests:
            report.update(requests=args.requests)
        if args.buffer_bytes:
            report.update(buffer_bytes=args.buffer_bytes)
        if args.ram_mb and not legacy_client:
            report.update(ram_mb=args.ram_mb)
        if samples:
            during = [ms for t, ms in samples if times[b"START"] <= t <= times[b"END"]]
            if during:
                report.update(
                    echo_count=len(during), echo_p50_ms=round(statistics.median(during), 2)
                )
        return report
    finally:
        if task:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        for proc in (transfer, echo, master, daemon_proc):
            await stop(proc)
        if net:
            net.close()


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
