#!/usr/bin/env python3
"""Root-UID Podman integration tests for oxsshd privilege drop & StreamLocal DAC.

Intended to run inside a rootless Podman container as UID 0 (root), invoked by
scripts/test_root_podman.sh. Verifies over both SSHv2 and QUIC (oxssh/1):
  1. Exec privilege drop (alice -> 1000:1000, bob -> 1001:1001)
  2. Direct StreamLocal connect (-L / direct-streamlocal@openssh.com):
     - alice connects to /run/user/1000/echo.sock (0700 dir, 0600 sock) -> succeeds
     - bob attempts to connect to /run/user/1000/echo.sock -> rejected (DAC)
  3. Remote StreamLocal bind (-R / streamlocal-forward@openssh.com):
     - alice binds /run/user/1000/rev.sock -> succeeds, owned by 1000:1000, echoes
     - bob attempts to bind /run/user/1000/evil.sock -> rejected, file not created
"""

import os
from pathlib import Path
import pty
import select
import shutil
import stat
import subprocess
import sys
import tempfile
import time

from root_podman_fixture import (
    ALICE_UID,
    ALICE_GID,
    BOB_UID,
    BOB_GID,
    ECHO_DIR,
    ECHO_SOCK,
    REV_SOCK,
    EVIL_SOCK,
    run_echo_server,
    run_echo_probe,
    setup_users_and_dirs,
    pick_dual_stack_loopback_port,
    wait_for_path,
    wait_for_tcp_port,
    terminate_proc,
)
from root_podman_forwarding import verify_transport


def main() -> int:
    if len(sys.argv) >= 2 and sys.argv[1] == "--echo-server":
        run_echo_server(Path(sys.argv[2]), int(sys.argv[3], 8))
        return 0
    if len(sys.argv) >= 2 and sys.argv[1] == "--echo-probe":
        run_echo_probe(Path(sys.argv[2]), sys.argv[3].encode())
        return 0

    if os.getuid() != 0:
        sys.exit(f"check_root_podman.py must run as UID 0 inside the container (got UID {os.getuid()})")

    oxssh_bin = os.environ.get("OXSSH_BIN", "/opt/oxssh/bin/oxssh")
    oxsshd_bin = os.environ.get("OXSSHD_BIN", "/opt/oxssh/bin/oxsshd")
    ssh_keygen_bin = os.environ.get("SSH_KEYGEN_BIN", "ssh-keygen")

    if not Path("/run/.containerenv").is_file() or os.uname().nodename != "fixture.test":
        sys.exit("Run through scripts/test_root_podman.sh in the disposable container")
    setup_users_and_dirs()
    Path("/bin/bash").symlink_to(os.environ["BASH_BIN"])
    # Both servers listen on container loopback. No host configuration or
    # credentials are available, even to the daemon running as container root.
    for script, args in [
        ("check_interactive_ssh2.py", [oxssh_bin]),
        ("check_nested_history.py", [oxssh_bin, oxsshd_bin]),
        ("check_forward_resume.py", [oxssh_bin, oxsshd_bin]),
        ("check_forward_inventory.py", [oxssh_bin, oxsshd_bin]),
    ]:
        subprocess.run(
            [sys.executable, "-B", Path(__file__).with_name(script), *args],
            user=ALICE_UID, group=ALICE_GID, extra_groups=[], cwd="/home/alice",
            env={"PATH": os.environ["PATH"], "HOME": "/home/alice",
                 "USER": "alice", "LOGNAME": "alice", "SHELL": "/bin/bash"},
            timeout=120, check=True,
        )

    work = Path(tempfile.mkdtemp(prefix="oxssh-root-", dir="/tmp"))
    os.chmod(work, 0o777)
    oxsshd_proc = None
    echo_proc = None
    oxsshd_log = work / "oxsshd.log"

    try:
        # Generate host and user Ed25519 keys
        host_key = work / "host_ed25519"
        alice_key = Path("/home/alice/.ssh/id_ed25519")
        bob_key = Path("/home/bob/.ssh/id_ed25519")

        for ssh_dir, uid, gid in (
            (Path("/home/alice/.ssh"), ALICE_UID, ALICE_GID),
            (Path("/home/bob/.ssh"), BOB_UID, BOB_GID),
        ):
            ssh_dir.mkdir(parents=True, exist_ok=True)
            os.chown(ssh_dir, uid, gid)
            os.chmod(ssh_dir, 0o700)

        for key_path in (host_key, alice_key, bob_key):
            subprocess.run(
                [ssh_keygen_bin, "-q", "-t", "ed25519", "-N", "", "-f", str(key_path)],
                check=True,
                capture_output=True,
                timeout=15,
            )

        os.chmod(host_key, 0o600)
        for key_path, ssh_dir, uid, gid in (
            (alice_key, Path("/home/alice/.ssh"), ALICE_UID, ALICE_GID),
            (bob_key, Path("/home/bob/.ssh"), BOB_UID, BOB_GID),
        ):
            auth_keys = ssh_dir / "authorized_keys"
            shutil.copyfile(f"{key_path}.pub", auth_keys)
            for p in (key_path, Path(f"{key_path}.pub"), auth_keys):
                os.chown(p, uid, gid)
            os.chmod(key_path, 0o600)
            os.chmod(auth_keys, 0o600)

        port = pick_dual_stack_loopback_port()
        known_hosts = work / "known_hosts"
        host_pub = Path(f"{host_key}.pub").read_text().strip()
        known_hosts.write_text(f"[127.0.0.1]:{port} {host_pub}\n")
        os.chmod(known_hosts, 0o644)

        data_dir = work / "data"
        sessions_dir = work / "sessions"
        data_dir.mkdir()
        sessions_dir.mkdir()

        sshd_config = work / "sshd_config"
        sshd_config.write_text(
            f"""ListenAddress 127.0.0.1
Port {port}
HostKey {host_key}
AuthorizedKeysFile .ssh/authorized_keys
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
UsePAM no
AllowUsers alice bob
AllowTcpForwarding yes
AllowStreamLocalForwarding all
"""
        )

        # Start alice's Unix echo server at /run/user/1000/echo.sock (0700 dir, 0600 socket)
        echo_proc = subprocess.Popen(
            [sys.executable, "-B", Path(__file__).with_name("check_root_podman.py"), "--echo-server", str(ECHO_SOCK), "0600"],
            user=ALICE_UID,
            group=ALICE_GID, extra_groups=[],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert wait_for_path(ECHO_SOCK, timeout=5.0, proc=echo_proc), (
            f"echo echo server failed to create {ECHO_SOCK}"
        )
        dir_st = os.lstat(ECHO_DIR)
        sock_st = os.lstat(ECHO_SOCK)
        assert (dir_st.st_uid, dir_st.st_gid, stat.S_IMODE(dir_st.st_mode)) == (
            ALICE_UID,
            ALICE_GID,
            0o700,
        ), f"unexpected {ECHO_DIR} stat: {dir_st}"
        assert stat.S_ISSOCK(sock_st.st_mode)
        assert (sock_st.st_uid, sock_st.st_gid, stat.S_IMODE(sock_st.st_mode)) == (
            ALICE_UID,
            ALICE_GID,
            0o600,
        ), f"unexpected {ECHO_SOCK} stat: {sock_st}"

        # Start root oxsshd (UID 0) serving both TCP (SSHv2) and UDP (QUIC oxssh/1)
        with oxsshd_log.open("wb") as log_fp:
            oxsshd_proc = subprocess.Popen(
                [
                    oxsshd_bin,
                    "-f",
                    str(sshd_config),
                    "-D",
                    "-e",
                    "--data-dir",
                    str(data_dir),
                    "--sessions-dir",
                    str(sessions_dir),
                ],
                stdout=log_fp,
                stderr=log_fp,
            )
            wait_for_tcp_port(port, timeout=10.0, proc=oxsshd_proc)
            # Give UDP/QUIC listener a brief moment to settle alongside TCP
            time.sleep(0.15)
            print(f"Started root oxsshd (UID {os.getuid()}, PID {oxsshd_proc.pid}) on 127.0.0.1:{port}", flush=True)

            for transport in ("ssh2", "quic"):
                verify_transport(
                    transport=transport,
                    oxssh_bin=oxssh_bin,
                    port=port,
                    alice_key=alice_key,
                    bob_key=bob_key,
                    known_hosts=known_hosts,
                    work=work,
                )

            # Verify interactive PTY clients NEVER prompt for a password when
            # PasswordAuthentication=no / KbdInteractiveAuthentication=no in sshd_config.
            for mode in ("auto", "quic", "udpmux", "ssh2"):
                master_fd, slave_fd = pty.openpty()
                try:
                    proc = subprocess.Popen(
                        [
                            oxssh_bin,
                            "--transport",
                            mode,
                            "-p",
                            str(port),
                            "-F",
                            "/dev/null",
                            "-o",
                            f"UserKnownHostsFile={known_hosts}",
                            "-o",
                            "StrictHostKeyChecking=yes",
                            "-o",
                            "IdentityAgent=none",
                            "-o",
                            "IdentitiesOnly=yes",
                            "-i",
                            "/nonexistent-identity",
                            "alice@127.0.0.1",
                        ],
                        stdin=slave_fd,
                        stdout=slave_fd,
                        stderr=slave_fd,
                        user=ALICE_UID,
                        group=ALICE_GID,
                        extra_groups=[],
                        start_new_session=True,
                        env={"PATH": os.environ["PATH"], "HOME": "/home/alice", "USER": "alice"},
                    )
                    os.close(slave_fd)
                    slave_fd = -1
                    captured = bytearray()
                    deadline = time.monotonic() + 8.0
                    eof = False
                    while time.monotonic() < deadline:
                        r, _, _ = select.select([master_fd], [], [], 0.1)
                        if r:
                            try:
                                chunk = os.read(master_fd, 4096)
                            except OSError:
                                eof = True
                                break
                            if not chunk:
                                eof = True
                                break
                            captured.extend(chunk)
                        if proc.poll() is not None:
                            while True:
                                r2, _, _ = select.select([master_fd], [], [], 0.05)
                                if not r2:
                                    break
                                try:
                                    chunk = os.read(master_fd, 4096)
                                except OSError:
                                    break
                                if not chunk:
                                    break
                                captured.extend(chunk)
                            break
                    if eof and proc.poll() is None:
                        try:
                            proc.wait(timeout=max(0.5, deadline - time.monotonic()))
                        except subprocess.TimeoutExpired:
                            pass
                    if proc.poll() is None:
                        proc.kill()
                        proc.wait(timeout=3)
                        raise AssertionError(
                            f"({mode}) interactive oxssh hung (likely prompted for password): {captured.decode(errors='replace')!r}"
                        )
                    text = captured.decode(errors="replace")
                    assert proc.returncode != 0, f"({mode}) unexpectedly succeeded: {text!r}"
                    assert "password:" not in text.lower(), (
                        f"({mode}) prompted for password despite PasswordAuthentication no: {text!r}"
                    )
                    assert "Permission denied (publickey)" in text, (
                        f"({mode}) expected Permission denied (publickey), got: {text!r}"
                    )
                    print(f"  [PASS] ({mode}) interactive PTY never prompts for password when disabled", flush=True)
                finally:
                    if slave_fd >= 0:
                        os.close(slave_fd)
                    os.close(master_fd)

        print("ALL ROOT PODMAN TESTS PASSED (SSHv2 + QUIC + NO-PASSWORD-PROMPT)", flush=True)
        return 0
    except Exception:
        if oxsshd_log.exists():
            print("\n--- oxsshd.log ---", file=sys.stderr)
            print(oxsshd_log.read_text(errors="replace"), file=sys.stderr)
            print("--- end oxsshd.log ---", file=sys.stderr)
        raise
    finally:
        terminate_proc(oxsshd_proc)
        terminate_proc(echo_proc)
        shutil.rmtree(work, ignore_errors=True)
        for p in (ECHO_SOCK, REV_SOCK, EVIL_SOCK):
            p.unlink(missing_ok=True)


if __name__ == "__main__":
    raise SystemExit(main())
