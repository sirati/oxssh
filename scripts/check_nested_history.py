#!/usr/bin/env python3
"""Exercise nested stock SSH history through a real OxSSH PTY, using disposable keys."""
import os
from pathlib import Path
import pty
import pwd
import select
import shlex
import subprocess
import sys
import termios
import tempfile
import time

from ssh_key_fixtures import HOST, environment, generate, listener, tools


def shell(scope, work):
    history = work / f"{scope}.history"
    history.write_text(f"echo {scope}-only\n")
    return ["env", "LC_ALL=C", "INPUTRC=/dev/null", f"HISTFILE={history}",
            f"PS1=@{scope}:~$ ", "bash", "--noprofile",
            *(["--rcfile", str(work / "bashrc")] if scope == "desktop" else ["--norc"]), "-i"]


def exercise(client, env, nested):
    master, slave = pty.openpty()
    termios.tcsetwinsize(slave, (32, 132))

    def expect(marker, timeout=8):
        end = time.monotonic() + timeout
        buf = bytearray()
        while marker not in buf:
            left = end - time.monotonic()
            if left <= 0 or not select.select([master], [], [], left)[0]:
                raise RuntimeError(f"expected {marker!r}, received {buf[-240:]!r}")
            buf.extend(os.read(master, 8192))

    try:
        with subprocess.Popen(client, env=env, stdin=slave, stdout=slave, stderr=slave) as proc:
            try:
                expect(b"@desktop:~$")
                time.sleep(0.6)
                os.write(master, f"{nested}\r".encode())
                expect(b"@laptop:~$")
                time.sleep(0.6)
                os.write(master, b"\x1b[A")
                expect(b"laptop-only")
                os.write(master, b"\x03")
                expect(b"@laptop:~$")
                os.write(master, b"\x12")
                expect(b"reverse-i-search")
                os.write(master, b"\x07\x03")
                expect(b"@laptop:~$")
                os.write(master, b"ex")
                time.sleep(0.1)
                os.write(master, b"it\r")
                expect(b"@desktop:~$")
                time.sleep(0.3)
                os.write(master, b"\x1b[A")
                expect(b"/jump")
                print("Nested SSH history, reverse search and split exit passed")
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    proc.kill()
    finally:
        os.close(slave)
        os.close(master)


def main(work, client, daemon, mode):
    stock = tools()
    (work / "bashrc").write_bytes(subprocess.check_output([client, "shell-init", "bash"])
                                + b"\nPS1='@desktop:~$ '\n")
    env = dict(environment(work), TERM="xterm-256color", HISTFILE="/dev/null")
    host = generate(work, "host", "ssh-ed25519", stock, env)
    key = generate(work, "user", "ssh-ed25519", stock, env)
    user = pwd.getpwuid(os.getuid()).pw_name
    policy = f"""HostKey {host}
AuthorizedKeysFile {key}.pub
PasswordAuthentication no
KbdInteractiveAuthentication no
AllowUsers {user}
"""
    known = work / "known_hosts"
    args = ["-tt", "-F", "/dev/null", "-oBatchMode=yes", "-oIdentitiesOnly=yes",
            "-oIdentityAgent=none", "-oStrictHostKeyChecking=yes",
            "-oGlobalKnownHostsFile=/dev/null", f"-oUserKnownHostsFile={known}", "-i", str(key)]
    inner = work / "inner"
    inner.mkdir()
    with listener(inner, [stock["sshd"], "-D", "-e"], policy + f"PidFile {inner}/pid\n", env) as ip, \
         listener(work, [daemon, "-D", "-e", "--single-user", "--data-dir", work / "data",
                         "--sessions-dir", work / "sessions"], policy, env) as op:
        known.write_text("".join(f"[{HOST}]:{port} " + host.with_suffix(".pub").read_text()
                                 for port in (ip, op)))
        nested = work / "jump"
        nested.write_text("#!/bin/sh\nexec " + shlex.join([
            str(stock["ssh"]), *args, "-p", str(ip), f"{user}@{HOST}", shlex.join(shell("laptop", work))
        ]) + "\n")
        nested.chmod(0o700)
        print(f"Testing ScreenDiff={mode}", flush=True)
        exercise([client, "--transport", "quic", "--shell-assist", "--predict=auto",
                  f"--screen-diff={mode}", *args, "-p", str(op), f"{user}@{HOST}",
                  shlex.join(shell("desktop", work))], env, nested)


if __name__ == "__main__":
    if not Path("/run/.containerenv").is_file() or os.uname().nodename != "fixture.test":
        sys.exit("Use scripts/test_root_podman.sh to run the isolated PTY tests")
    for mode in ("no", "yes", "auto"):
        with tempfile.TemporaryDirectory(dir="/home/alice") as directory:
            main(Path(directory), *sys.argv[1:], mode)
