#!/usr/bin/env python3
"""Verify interactive SSH2 input under 350 ms response latency against stock sshd."""
import os
from pathlib import Path
import pty
import pwd
import queue
import select
import socket
import subprocess
import sys
import termios
import tempfile
import threading
import time

from ssh_key_fixtures import HOST, environment, generate, listener, tools


def proxy(sock, port):
    # Delay responses independently. Sleeping in recv would serialize the packets
    # and model a bandwidth limit instead of a long propagation delay.
    pending = queue.Queue()

    def receive(source):
        try:
            while data := source.recv(65536):
                pending.put((time.monotonic() + 0.350, data))
        finally:
            pending.put(None)

    def send(target):
        try:
            while item := pending.get():
                deadline, data = item
                time.sleep(max(0, deadline - time.monotonic()))
                target.sendall(data)
        except OSError:
            pass

    with sock.accept()[0] as client, socket.create_connection((HOST, port)) as server:
        threading.Thread(target=receive, args=(server,), daemon=True).start()
        threading.Thread(target=send, args=(client,), daemon=True).start()
        try:
            while data := client.recv(65536):
                server.sendall(data)
        except OSError:
            pass


def exercise(client, env):
    master, slave = pty.openpty()
    termios.tcsetwinsize(slave, (24, 100))

    def expect(marker, timeout):
        start = time.monotonic()
        buf = bytearray()
        while marker not in buf:
            left = timeout - (time.monotonic() - start)
            if left <= 0 or not select.select([master], [], [], left)[0]:
                raise RuntimeError(f"timeout waiting for {marker!r}, received {buf[-200:]!r}")
            buf.extend(os.read(master, 8192))
        return round((time.monotonic() - start) * 1000)

    try:
        with subprocess.Popen(client, env=env, stdin=slave, stdout=slave, stderr=slave) as proc:
            try:
                expect(b"oxprompt", 15)
                # No SSH2 SRTT is available to the predictor. Once the first
                # character is confirmed, the suffix should render before the
                # delayed server echo, without appearing twice.
                os.write(master, b"e")
                expect(b"e", 2)
                os.write(master, b"x")
                print(f"Predicted second character in {expect(b'x', 0.30)} ms")
                os.write(master, b"\x03")
                expect(b"oxprompt", 3)
                os.write(master, b"history -s 'echo AAAA'; history -s 'echo BBBB'\r")
                expect(b"oxprompt", 3)
                for key, result in [(b"\x1b[A", b"BBBB"), (b"\x1b[A", b"AAAA"),
                                    (b"\x1b[B", b"BBBB"), (b"\x15\x12", b"reverse-i-search")]:
                    os.write(master, key)
                    print(f"{key!r} responded in {expect(result, 2)} ms")
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    proc.kill()
    finally:
        os.close(slave)
        os.close(master)


def main(work):
    stock = tools()
    env = dict(environment(work), TERM="xterm-256color")
    user = pwd.getpwuid(os.getuid()).pw_name
    host = generate(work, "host", "ssh-ed25519", stock, env)
    key = generate(work, "user", "ssh-ed25519", stock, env)
    policy = f"""HostKey {host}
AuthorizedKeysFile {key}.pub
PasswordAuthentication no
KbdInteractiveAuthentication no
AllowUsers {user}
PidFile {work}/pid
"""
    with listener(work, [stock["sshd"], "-D", "-e"], policy, env) as port, socket.socket() as sock:
        sock.bind((HOST, 0))
        sock.listen()
        proxy_port = sock.getsockname()[1]
        threading.Thread(target=proxy, args=(sock, port), daemon=True).start()
        known = work / "known_hosts"
        known.write_text(f"[{HOST}]:{proxy_port} " + host.with_suffix(".pub").read_text())
        exercise([sys.argv[1], "--transport", "ssh2", "--predict=auto", "-tt", "-F", "/dev/null",
                  "-oBatchMode=yes", "-oObscureKeystrokeTiming=yes", "-oIdentitiesOnly=yes",
                  "-oIdentityAgent=none", "-oGlobalKnownHostsFile=/dev/null", "-oStrictHostKeyChecking=yes", f"-oUserKnownHostsFile={known}",
                  "-p", str(proxy_port), "-i", key, f"{user}@{HOST}",
                  "env LC_ALL=C INPUTRC=/dev/null HISTFILE=/dev/null PS1=oxprompt bash --norc --noprofile -i"], env)


if __name__ == "__main__":
    if not Path("/run/.containerenv").is_file() or os.uname().nodename != "fixture.test":
        sys.exit("Use scripts/test_root_podman.sh to run the isolated PTY tests")
    with tempfile.TemporaryDirectory(dir="/home/alice") as directory:
        main(Path(directory))
