"""Exercise privilege separation and forwarding as two isolated accounts."""
import os
from pathlib import Path
import stat
import subprocess
import sys

from check_forward_inventory import stop as stop_forward
from root_podman_fixture import (
    ALICE_UID,
    ALICE_GID,
    BOB_UID,
    BOB_GID,
    ECHO_SOCK,
    REV_SOCK,
    EVIL_SOCK,
    wait_for_path,
    terminate_proc,
)


def oxssh_base_args(
    oxssh_bin: str,
    port: int,
    key_path: Path,
    known_hosts: Path,
    transport: str,
) -> list[str]:
    args = [
        oxssh_bin,
        "-F",
        "/dev/null",
        "-p",
        str(port),
        "-i",
        str(key_path),
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "BatchMode=yes",
        "-o",
        f"UserKnownHostsFile={known_hosts}",
        "-o",
        "StrictHostKeyChecking=yes",
        "--transport",
        transport,
    ]
    if transport == "quic":
        args.append("--no-tcp-companion")
    return args


def probe_unix_echo(sock_path: Path, payload: bytes, as_uid: int, as_gid: int) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-B", Path(__file__).with_name("check_root_podman.py"), "--echo-probe", str(sock_path), payload.decode()],
        user=as_uid,
        group=as_gid, extra_groups=[],
        capture_output=True,
        timeout=10,
    )


def verify_transport(
    transport: str,
    oxssh_bin: str,
    port: int,
    alice_key: Path,
    bob_key: Path,
    known_hosts: Path,
    work: Path,
) -> None:
    print(f"=== Testing transport: {transport} ===", flush=True)
    alice_env = {
        "HOME": "/home/alice",
        "USER": "alice",
        "LOGNAME": "alice",
        "PATH": "/bin:/usr/bin",
    }
    bob_env = {
        "HOME": "/home/bob",
        "USER": "bob",
        "LOGNAME": "bob",
        "PATH": "/bin:/usr/bin",
    }

    # (a) Exec privilege drop
    alice_cmd = oxssh_base_args(oxssh_bin, port, alice_key, known_hosts, transport) + [
        "alice@127.0.0.1",
        "id -u; id -g",
    ]
    res = subprocess.run(
        alice_cmd, user=ALICE_UID, group=ALICE_GID, extra_groups=[], env=alice_env, capture_output=True, timeout=15
    )
    assert res.returncode == 0, (
        f"[{transport}] alice exec failed: rc={res.returncode} stdout={res.stdout!r} stderr={res.stderr!r}"
    )
    assert res.stdout.decode().strip().splitlines() == [str(ALICE_UID), str(ALICE_GID)], (
        f"[{transport}] unexpected alice id output: {res.stdout!r}"
    )

    bob_cmd = oxssh_base_args(oxssh_bin, port, bob_key, known_hosts, transport) + [
        "bob@127.0.0.1",
        "id -u; id -g",
    ]
    res_bob = subprocess.run(
        bob_cmd, user=BOB_UID, group=BOB_GID, extra_groups=[], env=bob_env, capture_output=True, timeout=15
    )
    assert res_bob.returncode == 0, (
        f"[{transport}] bob exec failed: rc={res_bob.returncode} stderr={res_bob.stderr!r}"
    )
    assert res_bob.stdout.decode().strip().splitlines() == [str(BOB_UID), str(BOB_GID)], (
        f"[{transport}] unexpected bob id output: {res_bob.stdout!r}"
    )
    print(f"  [PASS] ({transport}) exec privilege drop: alice=1000:1000, bob=1001:1001", flush=True)

    # (b) Direct StreamLocal connect (-L / direct-streamlocal@openssh.com)
    alice_local_sock = work / f"alice-local-{transport}.sock"
    alice_local_sock.unlink(missing_ok=True)
    alice_fwd = subprocess.Popen(
        oxssh_base_args(oxssh_bin, port, alice_key, known_hosts, transport)
        + ["-N", "-o", "ExitOnForwardFailure=yes", "-L", f"{alice_local_sock}:{ECHO_SOCK}", "alice@127.0.0.1"],
        user=ALICE_UID,
        group=ALICE_GID, extra_groups=[],
        env=alice_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        assert wait_for_path(alice_local_sock, timeout=10.0, proc=alice_fwd), (
            f"[{transport}] alice -L socket did not appear; rc={alice_fwd.poll()} "
            f"stderr={alice_fwd.stderr.read() if alice_fwd.poll() is not None else b''!r}"
        )
        payload = f"echo-direct-{transport}\n".encode()
        probe = probe_unix_echo(alice_local_sock, payload, ALICE_UID, ALICE_GID)
        assert probe.returncode == 0, (
            f"[{transport}] alice -L echo failed: rc={probe.returncode} stderr={probe.stderr!r}"
        )
        stop_forward(oxssh_bin, ALICE_UID, BOB_UID, alice_local_sock, "outgoing listener")
    finally:
        terminate_proc(alice_fwd)
        alice_local_sock.unlink(missing_ok=True)
    print(f"  [PASS] ({transport}) direct StreamLocal (-L) as alice -> {ECHO_SOCK} echoed cleanly", flush=True)

    # Bob must be rejected when attempting to forward to alice's 0700/0600 socket
    bob_local_sock = work / f"bob-local-{transport}.sock"
    bob_local_sock.unlink(missing_ok=True)
    bob_fwd = subprocess.Popen(
        oxssh_base_args(oxssh_bin, port, bob_key, known_hosts, transport)
        + ["-N", "-o", "ExitOnForwardFailure=yes", "-L", f"{bob_local_sock}:{ECHO_SOCK}", "bob@127.0.0.1"],
        user=BOB_UID,
        group=BOB_GID, extra_groups=[],
        env=bob_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        if wait_for_path(bob_local_sock, timeout=10.0, proc=bob_fwd):
            probe = probe_unix_echo(bob_local_sock, f"bob-must-fail-{transport}\n".encode(), BOB_UID, BOB_GID)
            assert probe.returncode != 0, (
                f"[{transport}] SECURITY REGRESSION: bob succeeded forwarding to alice's {ECHO_SOCK}!"
            )
        else:
            # Also acceptable if oxssh rejected the forward immediately
            assert bob_fwd.poll() not in (None, 0), (
                f"[{transport}] bob -L neither created socket nor exited non-zero"
            )
    finally:
        terminate_proc(bob_fwd)
        bob_local_sock.unlink(missing_ok=True)
    print(f"  [PASS] ({transport}) direct StreamLocal (-L) as bob -> {ECHO_SOCK} rejected (DAC enforced)", flush=True)

    # (c) Remote StreamLocal bind (-R / streamlocal-forward@openssh.com)
    rev_target_sock = work / f"rev-target-{transport}.sock"
    rev_target_sock.unlink(missing_ok=True)
    REV_SOCK.unlink(missing_ok=True)
    EVIL_SOCK.unlink(missing_ok=True)

    rev_echo_srv = subprocess.Popen(
        [sys.executable, "-B", Path(__file__).with_name("check_root_podman.py"), "--echo-server", str(rev_target_sock), "0666"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    try:
        assert wait_for_path(rev_target_sock, timeout=5.0, proc=rev_echo_srv), (
            f"[{transport}] local reverse echo server failed to bind {rev_target_sock}"
        )

        # Alice binds /run/user/1000/rev.sock -> MUST SUCCEED, owned by 1000:1000, echoes cleanly
        alice_rev = subprocess.Popen(
            oxssh_base_args(oxssh_bin, port, alice_key, known_hosts, transport)
            + ["-N", "-o", "ExitOnForwardFailure=yes", "-R", f"{REV_SOCK}:{rev_target_sock}", "alice@127.0.0.1"],
            user=ALICE_UID,
            group=ALICE_GID, extra_groups=[],
            env=alice_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        try:
            assert wait_for_path(REV_SOCK, timeout=10.0, proc=alice_rev), (
                f"[{transport}] alice -R socket {REV_SOCK} did not appear; rc={alice_rev.poll()} "
                f"stderr={alice_rev.stderr.read() if alice_rev.poll() is not None else b''!r}"
            )
            st = os.lstat(REV_SOCK)
            assert stat.S_ISSOCK(st.st_mode), f"[{transport}] {REV_SOCK} is not a Unix socket"
            assert (st.st_uid, st.st_gid) == (ALICE_UID, ALICE_GID), (
                f"[{transport}] {REV_SOCK} owned by {st.st_uid}:{st.st_gid}, expected {ALICE_UID}:{ALICE_GID}"
            )
            payload = f"rev-streamlocal-{transport}\n".encode()
            probe = probe_unix_echo(REV_SOCK, payload, ALICE_UID, ALICE_GID)
            assert probe.returncode == 0, (
                f"[{transport}] alice -R echo failed: rc={probe.returncode} stderr={probe.stderr!r}"
            )
            stop_forward(oxssh_bin, ALICE_UID, BOB_UID, REV_SOCK, "incoming reverse-listener")
        finally:
            terminate_proc(alice_rev)
            REV_SOCK.unlink(missing_ok=True)
        print(
            f"  [PASS] ({transport}) remote StreamLocal (-R) as alice -> {REV_SOCK} owned 1000:1000, echoed cleanly",
            flush=True,
        )

        # Bob attempts to bind /run/user/1000/evil.sock -> MUST BE REJECTED & NOT CREATED
        bob_rev = subprocess.run(
            oxssh_base_args(oxssh_bin, port, bob_key, known_hosts, transport)
            + ["-N", "-o", "ExitOnForwardFailure=yes", "-R", f"{EVIL_SOCK}:{rev_target_sock}", "bob@127.0.0.1"],
            user=BOB_UID,
            group=BOB_GID, extra_groups=[],
            env=bob_env,
            capture_output=True,
            timeout=15,
        )
        assert bob_rev.returncode != 0, (
            f"[{transport}] SECURITY REGRESSION: bob -R {EVIL_SOCK} succeeded! stdout={bob_rev.stdout!r}"
        )
        assert not os.path.lexists(EVIL_SOCK), (
            f"[{transport}] SECURITY REGRESSION: {EVIL_SOCK} was created by bob!"
        )
        print(
            f"  [PASS] ({transport}) remote StreamLocal (-R) as bob -> {EVIL_SOCK} rejected & not created",
            flush=True,
        )
    finally:
        terminate_proc(rev_echo_srv)
        rev_target_sock.unlink(missing_ok=True)
        REV_SOCK.unlink(missing_ok=True)
        EVIL_SOCK.unlink(missing_ok=True)
