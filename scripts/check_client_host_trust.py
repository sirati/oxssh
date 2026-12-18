"""Loopback client host trust checks for SSH2 and QUIC.

Usage: python3 scripts/check_client_host_trust.py target/debug
Requires ssh-keygen, an ordinary Unix user and a writable private home directory.
KnownHostsCommand uses a direct argv helper without an implicit shell. Its
ORDER response informs negotiation only and HOSTNAME supplies trust. The
helper is limited to five seconds and 1 MiB. ADDRESS lookups are unsupported,
so CheckHostIP=yes with an enabled command must fail before execution.
"""
import os
from pathlib import Path
import pwd
import shutil
import socket
import subprocess
import sys
import tempfile
import time


def check(work, client, server):
    user = pwd.getpwuid(os.getuid()).pw_name
    env = dict(os.environ, OXSSH_CONFIG_DIR=str(work), HOME=str(work))
    for name in ("SSH_AUTH_SOCK", "OXSSH_RICH_FD", "OXSSH_APP_TRANSPORT_SOCK"):
        env.pop(name, None)
    for name in ("host", "id"):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", work / name], check=True)
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]
    config = work / "sshd_config"
    config.write_text(f"""ListenAddress 127.0.0.1
Port {port}
HostKey {work}/host
AuthorizedKeysFile {work}/id.pub
PasswordAuthentication no
KbdInteractiveAuthentication no
AllowUsers {user}
""")
    helper = work / "lookup"
    helper.write_text("""#!/bin/sh
echo "$1 $2 $3" >> "$HOME/calls"
[ "$1" = ORDER ] && exit 0
[ "$1" = HOSTNAME ] || exit 1
[ "$3" = ssh-ed25519 ] || exit 1
printf '%s ' "$2"
cat "$HOME/host.pub"
""")
    helper.chmod(0o700)
    deny = work / "deny"
    deny.write_bytes(b"")
    krl = work / "revoked.krl"
    subprocess.run(["ssh-keygen", "-q", "-k", "-f", krl, work / "host.pub"], check=True)
    client_cfg = work / "ssh_config"
    client_cfg.write_text(f"""Host local
    Hostname 127.0.0.1
    User {user}
    Port {port}
    QuicPort {port}
    IdentityFile {work}/id
    IdentitiesOnly yes
    BatchMode yes
    StrictHostKeyChecking yes
    UserKnownHostsFile /dev/null
    GlobalKnownHostsFile /dev/null
    KnownHostsCommand {helper} %I %H %t
    RevokedHostKeys {deny}
""")

    def attempt(mode, *options, succeeds=True):
        result = subprocess.run(
            [client, "-F", client_cfg, "--transport", mode, *options, "local", "printf verified"],
            capture_output=True, timeout=15, env=env,
        )
        assert (result.returncode == 0) == succeeds, (mode, options, result.stderr)
        if "-G" not in options:
            assert result.stdout == (b"verified" if succeeds else b""), result.stdout
        return result

    calls = work / "calls"
    attempt("ssh2", "-G")
    attempt("ssh2", "-G", "-o", "CheckHostIP=yes", succeeds=False)
    attempt("ssh2", "-G", "-o", "CheckHostIP=yes", "-o", "KnownHostsCommand=none")
    assert not calls.exists(), "configuration inspection must not invoke a helper"
    with subprocess.Popen(
        [server, "-f", config, "-D", "--single-user", "--data-dir", work / "data",
         "--sessions-dir", work / "s"], env=env,
    ) as proc:
        try:
            until = time.monotonic() + 8
            while True:
                assert proc.poll() is None, "daemon terminated before accepting clients"
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=1):
                        break
                except OSError:
                    if time.monotonic() >= until:
                        raise
                    time.sleep(0.05)
            # A disallowed signing method must not be sent via a fallback
            # transport. The helper supplies no static pins or credentials.
            attempt("ssh2", "-o", "PubkeyAcceptedAlgorithms=ssh-ed25519")
            attempt("ssh2", "-o", "PubkeyAcceptedKeyTypes=-ssh-ed25519", succeeds=False)
            attempt("ssh2", "-o", "PubkeyAcceptedAlgorithms=ssh-ed25519-cert-v01@openssh.com", succeeds=False)
            attempt("auto", "-o", "PubkeyAcceptedAlgorithms=-*", succeeds=False)
            attempt("quic", "-o", "PubkeyAcceptedAlgorithms=-*", succeeds=False)
            for mode in ("ssh2", "quic"):
                deny.write_bytes(b"")
                attempt(mode, "-o", "PreferredAuthentications=password", succeeds=False)
                attempt(mode, "-o", "PreferredAuthentications=publickey")
                attempt(mode)
                assert f"HOSTNAME [127.0.0.1]:{port} ssh-ed25519" in calls.read_text()
                calls.write_text("")
                failure = attempt(mode, "-o", f"KnownHostsCommand={shutil.which('false')}", succeeds=False)
                assert b"KnownHostsCommand" in failure.stderr, failure.stderr
                deny.write_bytes((work / "host.pub").read_bytes())
                attempt(mode, "-o", "StrictHostKeyChecking=no", succeeds=False)
                attempt(mode, "-o", f"RevokedHostKeys={krl}", succeeds=False)
                attempt(mode, "-o", f"RevokedHostKeys={work}/missing", succeeds=False)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=6)
            except subprocess.TimeoutExpired:
                proc.kill()


if __name__ == "__main__":
    if os.getuid() == 0:
        sys.exit("Run the loopback test as an ordinary account")
    bins = Path(sys.argv[1]).resolve()
    server = Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else bins / "oxsshd"
    with tempfile.TemporaryDirectory(prefix=".oxtrust-", dir=Path.home()) as directory:
        check(Path(directory), bins / "oxssh", server)
    print("SSH2 and QUIC client host trust checks passed")
