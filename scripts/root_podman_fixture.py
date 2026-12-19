"""Container accounts, echo endpoints and process lifecycle."""
import os
from pathlib import Path
import pwd
import signal
import socket
import subprocess
import threading
import time


ALICE_UID = 1000
ALICE_GID = 1000
BOB_UID = 1001
BOB_GID = 1001
SSHD_UID = 74
SSHD_GID = 74

ECHO_DIR = Path("/run/user/1000")
ECHO_SOCK = ECHO_DIR / "echo.sock"
REV_SOCK = ECHO_DIR / "rev.sock"
EVIL_SOCK = ECHO_DIR / "evil.sock"


def run_echo_server(sock_path: Path, mode: int) -> None:
    """Standalone Unix domain socket echo server (invoked as a child process)."""
    if sock_path.exists():
        sock_path.unlink()
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(sock_path))
    os.chmod(sock_path, mode)
    srv.listen(16)

    stop = threading.Event()

    def _handle_signal(_signum, _frame):
        stop.set()
        try:
            srv.close()
        except OSError:
            pass

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    def _serve_client(conn: socket.socket) -> None:
        with conn:
            conn.settimeout(5.0)
            try:
                while True:
                    data = conn.recv(4096)
                    if not data:
                        break
                    conn.sendall(data)
            except OSError:
                pass

    try:
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except OSError:
                break
            t = threading.Thread(target=_serve_client, args=(conn,), daemon=True)
            t.start()
    finally:
        try:
            srv.close()
        except OSError:
            pass
        try:
            sock_path.unlink(missing_ok=True)
        except OSError:
            pass


def run_echo_probe(sock_path: Path, payload: bytes) -> None:
    """Connect to a Unix socket, send payload, and assert exact echo."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as cli:
        cli.settimeout(5.0)
        cli.connect(str(sock_path))
        cli.sendall(payload)
        cli.shutdown(socket.SHUT_WR)
        received = bytearray()
        while len(received) < len(payload):
            chunk = cli.recv(4096)
            if not chunk:
                break
            received.extend(chunk)
        if bytes(received) != payload:
            raise AssertionError(f"expected echo {payload!r}, got {bytes(received)!r}")


def ensure_passwd_group_entry(file_path: Path, name: str, line: str) -> None:
    text = file_path.read_text() if file_path.exists() else ""
    prefix = f"{name}:"
    for existing in text.splitlines():
        if existing.startswith(prefix):
            return
    if text and not text.endswith("\n"):
        text += "\n"
    file_path.write_text(text + line + "\n")


def setup_users_and_dirs() -> None:
    ensure_passwd_group_entry(Path("/etc/group"), "sshd", f"sshd:x:{SSHD_GID}:")
    ensure_passwd_group_entry(
        Path("/etc/passwd"),
        "sshd",
        f"sshd:x:{SSHD_UID}:{SSHD_GID}:Privilege-separated SSH:/var/empty:/bin/false",
    )
    ensure_passwd_group_entry(Path("/etc/group"), "alice", f"alice:x:{ALICE_GID}:")
    ensure_passwd_group_entry(
        Path("/etc/passwd"),
        "alice",
        f"alice:x:{ALICE_UID}:{ALICE_GID}:Alice:/home/alice:/bin/sh",
    )
    ensure_passwd_group_entry(Path("/etc/group"), "bob", f"bob:x:{BOB_GID}:")
    ensure_passwd_group_entry(
        Path("/etc/passwd"),
        "bob",
        f"bob:x:{BOB_UID}:{BOB_GID}:Bob:/home/bob:/bin/sh",
    )

    assert pwd.getpwnam("alice").pw_uid == ALICE_UID
    assert pwd.getpwnam("bob").pw_uid == BOB_UID

    Path("/var/empty").mkdir(parents=True, exist_ok=True)
    os.chmod("/var/empty", 0o755)

    # BusyBox ships /home owned by nobody (65534), which fails StrictModes.
    Path("/home").mkdir(parents=True, exist_ok=True)
    os.chown("/home", 0, 0)
    os.chmod("/home", 0o755)

    for home, uid, gid in (
        (Path("/home/alice"), ALICE_UID, ALICE_GID),
        (Path("/home/bob"), BOB_UID, BOB_GID),
    ):
        home.mkdir(parents=True, exist_ok=True)
        os.chown(home, uid, gid)
        os.chmod(home, 0o700)

    Path("/run/user").mkdir(parents=True, exist_ok=True)
    os.chmod("/run/user", 0o755)
    ECHO_DIR.mkdir(parents=True, exist_ok=True)
    os.chown(ECHO_DIR, ALICE_UID, ALICE_GID)
    os.chmod(ECHO_DIR, 0o700)


def pick_dual_stack_loopback_port() -> int:
    """Pick a loopback port currently free on both TCP and UDP."""
    for _ in range(64):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp:
            tcp.bind(("127.0.0.1", 0))
            port = tcp.getsockname()[1]
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                try:
                    udp.bind(("127.0.0.1", port))
                    return port
                except OSError:
                    continue
    raise RuntimeError("failed to reserve a port free on both TCP and UDP")


def wait_for_path(path: Path, timeout: float = 10.0, proc: subprocess.Popen | None = None) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            return True
        if proc is not None and proc.poll() is not None:
            return False
        time.sleep(0.05)
    return path.exists()


def wait_for_tcp_port(port: int, timeout: float = 10.0, proc: subprocess.Popen | None = None) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            raise RuntimeError(f"oxsshd exited early with code {proc.returncode}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.05)
    raise RuntimeError(f"timed out waiting for oxsshd on 127.0.0.1:{port}")


def terminate_proc(proc: subprocess.Popen | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)
