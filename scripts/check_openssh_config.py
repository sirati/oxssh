"""Loopback OpenSSH compatibility checks. Run as a non-root user on Linux."""
import os
from pathlib import Path
import pwd
import shutil
import socket
import subprocess
import sys
import tempfile


def run(*args, ok=True, **kwargs):
    r = subprocess.run(args, capture_output=True, timeout=15, **kwargs)
    assert (r.returncode == 0) == ok, (args, r.returncode, r.stderr)
    return r


def check(work, binaries):
    user = pwd.getpwuid(os.getuid()).pw_name
    ssh = Path(shutil.which("ssh-keygen")).resolve().with_name("ssh")
    assert b"OpenSSH" in run(ssh, "-V").stderr
    for name in ("id", "host"):
        run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", work / name)
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]
    config = work / "sshd_config"
    fragment = work / "transport.conf"
    config.write_text(f"""Include {fragment}
ListenAddress 127.0.0.1
Port {port}
HostKey {work}/host
AuthorizedKeysFile {work}/id.pub
PasswordAuthentication no
KbdInteractiveAuthentication no
AllowUsers {user}
Subsystem sftp internal-sftp
""")
    daemon = [binaries / "oxsshd", "-f", config]
    fragment.write_text("Ciphers aes128-ctr,3des-cbc\nMACs hmac-sha2-256\n")
    assert b"3des-cbc" in run(*daemon, "-t").stderr
    assert b"ciphers aes128-ctr\n" in run(*daemon, "-T").stdout
    client = work / "ssh_config"
    client.write_text(f"""Host local
    HostName 127.0.0.1
    User {user}
    Port {port}
    IdentityFile {work}/id
    IdentitiesOnly yes
    BatchMode yes
    UserKnownHostsFile {work}/known_hosts
    StrictHostKeyChecking yes
    Ciphers aes128-ctr
    MACs hmac-sha2-256
""")
    known = f"[127.0.0.1]:{port} " + (work / "host.pub").read_text()
    (work / "known_hosts").write_text(known)
    for tool in (ssh, binaries / "oxssh"):
        dump = run(tool, "-G", "-F", client, "local").stdout.splitlines()
        for row in [b"hostname 127.0.0.1", b"macs hmac-sha2-256", b"ciphers aes128-ctr"]:
            assert row in dump, (row, dump)
    fragment.write_text("Ciphers 3des-cbc\nMACs hmac-sha2-256\n")
    assert b"safe defaults" in run(*daemon, "-t", ok=False).stderr
    assert b"macs hmac-sha2-256\n" in run(*daemon, "-T").stdout
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as notify:
        address = str(work / "notify")
        notify.bind(address)
        notify.settimeout(8)
        env = dict(os.environ, NOTIFY_SOCKET=address, HISTFILE="/dev/null")
        with subprocess.Popen([*daemon, "-D", "--single-user", "--tcp-only",
                               "--data-dir", work / "data", "--sessions-dir", work / "s"],
                              env=env, stderr=subprocess.PIPE) as proc:
            try:
                assert notify.recv(4096).startswith(b"STATUS=Degraded")
                for tool in ([ssh], [binaries / "oxssh", "--transport", "ssh2"]):
                    command = run(*tool, "-F", client, "local", "printf clean")
                    assert command.stdout == b"clean" and b"misconfigured" not in command.stderr
                    run(*tool, "-o", "MACs=hmac-sha2-512", "-F", client, "local", "true", ok=False)
                shell = run(ssh, "-tt", "-F", client, "local", input=b"exit\n")
                assert b"\x1b[31mWARNING:" in shell.stderr and b"misconfigured" in shell.stderr
            finally:
                proc.terminate()
                try:
                    _, log = proc.communicate(timeout=6)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    _, log = proc.communicate()
                assert b"safe defaults" in log, log


if __name__ == "__main__":
    if os.getuid() == 0:
        sys.exit("Run the loopback test as an ordinary account")
    with tempfile.TemporaryDirectory(prefix=".oxcfg-", dir=Path.home()) as directory:
        check(Path(directory), Path(sys.argv[1]).resolve())
    print("OpenSSH config, SSH2 negotiation, status and login warning checks passed")
