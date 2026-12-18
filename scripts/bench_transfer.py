"""Isolated daemon and transfer lifecycle for the SFTP benchmark."""

import asyncio
import hashlib
import os
import pwd
import random
import shutil
import signal
import socket
import statistics
import subprocess
import time

from bench_network import HOST, Network, endpoint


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
