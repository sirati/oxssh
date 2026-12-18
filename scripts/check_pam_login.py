"""Linux only. Run inside nix develop, with an ordinary user and loopback only.

Use a private PAM stack and synthetic responses. Never change /etc/pam.d
or submit a credential to the host's authentication services.
"""
import os
from pathlib import Path
import pwd
import shutil
import socket
import subprocess as sp
import sys
import tempfile
import time


def check(work, binaries):
    modules = Path(os.environ["OXSSH_LIBPAM_PATH"]).parent / "security"
    ssh = Path(shutil.which("ssh-keygen")).resolve().with_name("ssh")
    user = pwd.getpwuid(os.getuid()).pw_name
    pam = work / "pam.d"
    pam.mkdir(exist_ok=True)
    events = work / "events"
    config = work / "sshd_config"
    ask = work / "answer"
    ask.write_text("#!/bin/sh\necho isolated-response\n")
    ask.chmod(0o700)
    env = dict(os.environ, SSH_ASKPASS_REQUIRE="force", SSH_ASKPASS=str(ask),
               DISPLAY=":0", OXSSH_CONFIG_DIR=str(work / "client"))
    env.pop("SSH_AUTH_SOCK", None)
    for key in ["id", "host"]:
        sp.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", work / key], check=True)

    (pam / "trace").write_text(f'echo "$PAM_TYPE:$PAM_USER:$PAM_RHOST" >> {events}\n')
    (pam / "env").write_text("LANGUAGE=pam-fixture\n")
    (pam / "limits").write_text(f"{user} soft nofile 194\n")
    grep = shutil.which("grep")
    (pam / "verify").write_text(f'{grep} -aq "^isolated-response"\n')

    def test(name, methods, *, deny=None, prompt=False, command="true", success=True,
             prefer="publickey", native=None, pty=False, sftp=False, refuse=False):
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            port = reserve.getsockname()[1]
        auth = f"{modules}/pam_permit.so"
        if prompt:
            auth = f"{modules}/pam_exec.so expose_authtok quiet /bin/sh /etc/pam.d/verify"
        reject = f"{deny} requisite {modules}/pam_deny.so" if deny else ""
        (pam / "sshd").write_text(f"""{reject}
auth required {auth}
auth required {modules}/pam_permit.so
account required {modules}/pam_permit.so
session required {modules}/pam_env.so conffile=/dev/null envfile=/etc/pam.d/env readenv=1
session required {modules}/pam_limits.so conf=/etc/pam.d/limits
session required {modules}/pam_exec.so quiet /bin/sh /etc/pam.d/trace
""")
        config.write_text(f"""ListenAddress 127.0.0.1
Port {port}
HostKey {work}/host
AuthorizedKeysFile {work}/id.pub
AllowUsers {user}
UsePAM yes
PasswordAuthentication {"yes" if "password" in methods else "no"}
KbdInteractiveAuthentication yes
AuthenticationMethods {methods}
Subsystem sftp internal-sftp
""")
        known = work / "known"
        known.write_text(f"[127.0.0.1]:{port} " + (work / "host.pub").read_text())
        cmd = [binaries / "oxsshd", "-D", "--single-user", "-f", config,
               "--data-dir", work / "d", "--sessions-dir", work / "s"]
        if native == "ssh3":
            cmd += ["-o", "SSH3Enabled=yes"]
        if refuse:
            with config.open("a") as out:
                print(f"Match User {user}\n RefuseConnection yes", file=out)
        client = [binaries / "oxssh", "--transport", native] if native else [ssh]
        if not native:
            client += ["-o", "PreferredAuthentications=" + prefer, "-o", "NumberOfPasswordPrompts=1"]
        if pty:
            client += ["-tt"]
        if sftp:
            client += ["-s"]
        client += ["-F", "/dev/null", "-p", str(port), "-i", work / "id",
                   "-o", "IdentitiesOnly=yes", "-o", f"UserKnownHostsFile={known}",
                   "-o", "StrictHostKeyChecking=yes", f"{user}@127.0.0.1", command]
        events.write_text("")
        with sp.Popen(cmd, stderr=sp.PIPE, env=env) as daemon:
            try:
                for _ in range(150):
                    if daemon.poll() is not None:
                        raise RuntimeError(daemon.stderr.read())
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                            break
                    except OSError:
                        time.sleep(0.02)
                payload = bytes.fromhex("000000050100000003") if sftp else b""
                result = sp.run(client, input=payload, env=env, capture_output=True, timeout=16)
            finally:
                daemon.terminate()
                try:
                    log = daemon.communicate(timeout=5)[1]
                except sp.TimeoutExpired:
                    daemon.kill()
                    log = daemon.communicate()[1]
        assert b"isolated-response" not in log and b"isolated-response" not in result.stderr
        assert (result.returncode == 0) == success, (name,result,log)
        trace = events.read_text()
        if sftp and success:
            assert result.stdout[4:9] == bytes.fromhex("0200000003"), (name,result,log)
        if success:
            assert f"open_session:{user}:127.0.0.1" in trace, (name,trace,log)
            assert f"close_session:{user}:127.0.0.1" in trace, (name,trace,log)
        else:
            assert "open_session:" not in trace, (name,trace,log)
        print(name, "passed", flush=True)

    test("key + account/session", "publickey", deny="auth",
         command='test "$LANGUAGE" = pam-fixture && test "$(ulimit -n)" = 194')
    test("denied account", "publickey", deny="account", success=False)
    test("denied session", "publickey", deny="session", success=False)
    test("password", "password", prefer="password", prompt=True)
    test("password rejection", "password", prefer="password", deny="auth", success=False)
    test("interactive", "keyboard-interactive:pam", prefer="keyboard-interactive", prompt=True)
    test("partial key only", "publickey,keyboard-interactive:pam", success=False)
    test("key plus PAM", "publickey,keyboard-interactive:pam",
         prefer="publickey,keyboard-interactive", prompt=True)
    test("denied PAM after key", "publickey,keyboard-interactive:pam", deny="auth",
         prefer="publickey,keyboard-interactive", success=False)
    test("Match refusal", "publickey", refuse=True, success=False)
    test("PTY limits", "publickey", pty=True, command='test "$(ulimit -n)" = 194')
    test("SFTP session", "publickey", sftp=True, command="sftp")
    test("QUIC key", "publickey", native="quic")
    test("QUIC denied account", "publickey", native="quic", deny="account", success=False)
    test("QUIC cannot skip MFA", "publickey,password", native="quic", success=False)
    test("SSH3 key", "publickey", native="ssh3")
    test("SSH3 denied account", "publickey", native="ssh3", deny="account", success=False)
    test("SSH3 cannot skip MFA", "publickey,password", native="ssh3", success=False)


if __name__ == "__main__":
    if os.getuid() == 0:
        sys.exit("Run this test as an ordinary account")
    if len(sys.argv) == 3:
        work = Path(sys.argv[2])
        assert os.path.samefile(work / "pam.d", "/etc/pam.d")
        check(work, Path(sys.argv[1]).resolve())
    else:
        with tempfile.TemporaryDirectory(prefix=".oxpam-", dir=Path.home()) as tmp:
            pam = Path(tmp) / "pam.d"
            pam.mkdir()
            sp.run([os.environ.get("BWRAP","bwrap"), "--unshare-user", "--unshare-net",
                    "--ro-bind", "/nix", "/nix", "--ro-bind", "/run", "/run",
                    "--ro-bind", "/etc", "/etc", "--ro-bind", "/bin", "/bin",
                    "--ro-bind", "/home", "/home", "--tmpfs", "/tmp", "--bind", tmp, "/case",
                    "--ro-bind", pam, "/etc/pam.d",
                    "--proc", "/proc", "--dev", "/dev", "--", sys.executable, "-B",
                    __file__, sys.argv[1], "/case"], check=True)
