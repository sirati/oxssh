"""Loopback-only QUIC path failure with live, bidirectional application sockets."""
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import pty
import select
import socket
import signal
import subprocess
import sys
import tempfile
import termios
import threading
import time
from contextlib import ExitStack

from ssh_key_fixtures import HOST, environment, generate, listener, tools


class Router:
    """Drop the original UDP path permanently. New connections get fresh mappings."""
    def __init__(self, server):
        self.server = server
        self.front = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.front.bind((HOST, 0))
        self.port = self.front.getsockname()[1]
        self.blocked = set()
        self.pause_replies = False
        self.routes = {}
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def run(self):
        while not self.stop.is_set():
            ready = select.select([self.front, *self.routes.values()], [], [], .1)[0]
            for sock in ready:
                data, peer = sock.recvfrom(65536)
                if sock == self.front:
                    if peer not in self.routes:
                        self.routes[peer] = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    if peer not in self.blocked:
                        self.routes[peer].sendto(data, (HOST, self.server))
                else:
                    origin = next(key for key, value in self.routes.items() if value == sock)
                    if not self.pause_replies and origin not in self.blocked:
                        self.front.sendto(data, origin)
        for sock in [self.front, *self.routes.values()]:
            sock.close()

    def close(self):
        self.stop.set()
        self.thread.join(2)


def read_exact(sock, data):
    got = bytearray()
    while len(got) < len(data):
        part = sock.recv(min(65536, len(data) - len(got)))
        if not part:
            raise RuntimeError(f"early EOF at byte {len(got)} of {len(data)}")
        got.extend(part)
    assert got == data, "lost, duplicated or reordered data"


def expect(fd, marker, timeout=12):
    until = time.monotonic() + timeout
    data = b""
    while marker not in data:
        if not select.select([fd], [], [], max(0, until - time.monotonic()))[0]:
            raise RuntimeError(f"missing {marker!r} in {data[-1500:]!r}")
        data += os.read(fd, 8192)
    return data


def connect_app(app, addr, remote, dynamic):
    app.connect(addr)
    if dynamic:
        app.sendall(b"\x05\x01\x00")
        read_exact(app, b"\x05\x00")
        app.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(HOST)
                    + remote.getsockname()[1].to_bytes(2, "big"))
        read_exact(app, b"\x05\x00\x00\x01" + bytes(6))


def check_mux(client, ctl, env, marker):
    master, slave = pty.openpty()
    termios.tcsetwinsize(slave, (48, 150))
    try:
        child = subprocess.Popen([client, "-tt", "-S", str(ctl), "-F", "/dev/null",
                                  "-oBatchMode=yes", f"alice@{HOST}",
                                  "env HISTFILE=/dev/null PS1=mux-prompt bash --norc --noprofile -i"],
                                 stdin=slave, stdout=slave, stderr=slave, env=env)
        try:
            expect(master, b"mux-prompt")
            os.write(master, b"\r~?")
            reply = expect(master, marker)
            assert b"master PID" in reply and b"-R reverse" in reply, reply
            os.write(master, b"\r~.")
            child.wait(timeout=6)
        finally:
            child.kill()
            child.wait()
    finally:
        os.close(slave)
        os.close(master)


def main(work, client, daemon, forwarding_only):
    env = dict(environment(work), TERM="xterm-256color")
    stock = tools()
    key = generate(work, "user", "ssh-ed25519", stock, env)
    host = generate(work, "host", "ssh-ed25519", stock, env)
    policy = f"""HostKey {host}
AuthorizedKeysFile {key}.pub
PasswordAuthentication no
AllowUsers alice
AllowTcpForwarding yes
AllowStreamLocalForwarding yes
"""
    with ExitStack() as stack:
        (port, server) = stack.enter_context(listener(work, [daemon, "-D", "-e", "--single-user",
            "--data-dir", work / "data", "--sessions-dir", work / "sessions"], policy, env, with_process=True))
        router = Router(port)
        stack.callback(router.close)
        known = work / "known_hosts"
        known.write_text("".join(f"[{HOST}]:{p} " + host.with_suffix(".pub").read_text()
                                 for p in (port, router.port)))
        ctl = work / "master.sock"
        args = [client, "-tt", "--transport", "quic", "--persist", "--screen-diff=no",
                "-oBatchMode=yes", "-oIdentitiesOnly=yes", "-oIdentityAgent=none",
                "-oExitOnForwardFailure=yes", "-oStrictHostKeyChecking=yes",
                f"-oUserKnownHostsFile={known}", "-oGlobalKnownHostsFile=/dev/null",
                "-F", "/dev/null", "-M", "-S", str(ctl), "-i", str(key),
                "-p", str(port), "--quic-port", str(router.port)]
        cases = []
        flags = ["-R"] if forwarding_only else ["-L", "-R", "-L", "-R", "-D", "-R"]
        for i, flag in enumerate(flags):
            family = socket.AF_UNIX if i in (2, 3) else socket.AF_INET
            remote = stack.enter_context(socket.socket(family))
            remote.settimeout(8)
            remote.bind((HOST, 0) if family == socket.AF_INET else str(work / f"target{i}.sock"))
            remote.listen()
            if family == socket.AF_INET:
                with socket.socket() as reserve:
                    reserve.bind((HOST, 0))
                    addr = reserve.getsockname()
                spec = f"{HOST}:{addr[1]}:{HOST}:{remote.getsockname()[1]}"
            else:
                addr = str(work / f"listen{i}.sock")
                spec = f"{addr}:{remote.getsockname()}"
            if i>=4:
                spec = f"{HOST}:{addr[1]}"
            args += [flag, spec]
            cases.append((family, addr, remote))
        if not forwarding_only:
            udp_target = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            udp_target.bind((HOST, 0))
            udp_target.settimeout(8)
            udp_app = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            udp_app.settimeout(8)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as reserve:
                reserve.bind((HOST, 0))
                udp_bind = reserve.getsockname()
            args += ["-L", f"udp:{HOST}:{udp_bind[1]}:{HOST}:{udp_target.getsockname()[1]}"]

            def check_udp(payload):
                udp_app.sendto(payload, udp_bind)
                data, peer = udp_target.recvfrom(1024)
                assert data == payload
                udp_target.sendto(payload, peer)
                assert udp_app.recv(1024) == payload

        fd, slave = pty.openpty()
        stack.callback(os.close, fd)
        stack.callback(os.close, slave)
        termios.tcsetwinsize(slave, (48, 150))
        if forwarding_only:
            args[1] = "-N"
            args += [f"alice@{HOST}"]
        else:
            args += [f"alice@{HOST}", "env HISTFILE=/dev/null PS1=ready-prompt bash --norc --noprofile -i"]
        proc = subprocess.Popen(args, stdin=slave, stdout=slave, stderr=slave, env=env)
        stack.callback(proc.kill)
        if forwarding_only:
            deadline = time.monotonic() + 10
            while not ctl.exists() and time.monotonic() < deadline:
                time.sleep(.05)
            assert ctl.exists()
        else:
            expect(fd, b"ready-prompt")
            os.write(fd, b"\r~?")
            help_text = expect(fd, b"udp/")
            for token in [b"ControlMaster", b"master.sock", b"-L local", b"-R reverse", b"target2.sock", b"target3.sock", b"-D SOCKS", b"reverse SOCKS"]:
                assert token in help_text, (token, help_text)
            check_udp(b"before")
            print("Help shows master, TCP, Unix, SOCKS and UDP forwards", flush=True)
        pairs = []
        for i, (family, addr, remote) in enumerate(cases):
            app = stack.enter_context(socket.socket(family))
            app.settimeout(65)
            connect_app(app, addr, remote, i >= 4)
            dst = stack.enter_context(remote.accept()[0])
            dst.settimeout(65)
            app.sendall(b"before")
            read_exact(dst, b"before")
            pairs.append((app, dst))
        assert router.routes
        # Freeze each OxSSH endpoint independently while leaving the consumer
        # processes running. This simulates a suspended userspace, not power loss.
        for endpoint in (proc, server):
            endpoint.send_signal(signal.SIGSTOP)
            try:
                os.waitpid(endpoint.pid, os.WUNTRACED)
                for app, dst in pairs:
                    app.sendall(b"paused-up")
                    dst.sendall(b"paused-down")
                assert not select.select([sock for pair in pairs for sock in pair], [], [], .25)[0]
            finally:
                endpoint.send_signal(signal.SIGCONT)
            for app, dst in pairs:
                read_exact(dst, b"paused-up")
                read_exact(app, b"paused-down")
        print("Client and server suspension preserved sockets", flush=True)
        router.blocked = set(router.routes)
        print("Original connection blackholed with open sockets", flush=True)
        for app, dst in pairs:
            app.sendall(b"upload")
            dst.sendall(b"download")
        time.sleep(1)
        assert not select.select([s for p in pairs for s in p], [], [], 0)[0], "expected a pause"
        # No client-side target redial is permitted, even during replay.
        for app, dst in pairs:
            read_exact(dst, b"upload")
            read_exact(app, b"download")
        assert set(router.routes) - router.blocked
        if forwarding_only:
            check_mux(client, ctl, env, str(cases[0][2].getsockname()[1]).encode())
            proc.send_signal(signal.SIGINT)
            proc.wait(timeout=8)
            dst.settimeout(4)
            assert dst.recv(1) == b"", "intentional exit left the destination attached"
            print("Forward-only reverse listener and ControlMaster recovered", flush=True)
            return
        check_mux(client, ctl, env, b"target3.sock")
        print("Resumed original sockets. Interrupting a full-duplex transfer", flush=True)
        app, dst = pairs[0]
        up, down = os.urandom(8 * 1024 * 1024), os.urandom(8 * 1024 * 1024)
        with ThreadPoolExecutor(max_workers=4) as executor:
            uploads = [executor.submit(app.sendall, up), executor.submit(dst.sendall, down)]
            read_exact(dst, up[:4096])
            read_exact(app, down[:4096])
            router.blocked = set(router.routes)
            reads = [executor.submit(read_exact, dst, up[4096:]), executor.submit(read_exact, app, down[4096:])]
            for job in uploads + reads:
                job.result(timeout=65)
        for app, dst in pairs:
            app.sendall(b"after")
            app.shutdown(socket.SHUT_WR)
            read_exact(dst, b"after")
            assert dst.recv(1) == b""
            dst.sendall(b"reply")
            dst.shutdown(socket.SHUT_WR)
            read_exact(app, b"reply")
            assert app.recv(1) == b""
        assert set(router.routes) - router.blocked
        check_udp(b"after")
        print("Same six sockets resumed in both directions, including half-close", flush=True)
        for i, (family, addr, remote) in enumerate(cases):
            with socket.socket(family) as fresh:
                fresh.settimeout(8)
                connect_app(fresh, addr, remote, i >= 4)
                fresh.sendall(b"fresh")
                with remote.accept()[0] as target:
                    target.settimeout(8)
                    read_exact(target, b"fresh")
        print("All listeners accepted fresh connections", flush=True)
        listing = subprocess.check_output([client, "--forwards"], env=env, text=True, timeout=6)
        control_id = next(line.split()[0] for line in listing.splitlines()
                          if f"ControlMaster {ctl}" in line)
        subprocess.run([client, "--forwards", "stop", control_id], env=env, check=True, timeout=6)
        until = time.monotonic() + 4
        while ctl.exists() and time.monotonic() < until:
            time.sleep(.05)
        assert not ctl.exists() and proc.poll() is None
        os.write(fd, b"\r~.")
        proc.wait(timeout=8)
        until = time.monotonic() + 3
        while Path(cases[3][1]).exists() and time.monotonic() < until:
            time.sleep(.05)
        assert not Path(cases[3][1]).exists(), "explicit exit left a reverse listener"



if __name__ == "__main__":
    if not Path("/run/.containerenv").is_file() or os.uname().nodename != "fixture.test":
        sys.exit("Use scripts/test_root_podman.sh")
    for only in (True, False):
        with tempfile.TemporaryDirectory(dir="/home/alice") as directory:
            main(Path(directory), *sys.argv[1:], only)
