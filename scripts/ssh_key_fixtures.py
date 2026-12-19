"""Private, temporary OpenSSH key fixtures for the loopback compatibility matrix."""
from contextlib import contextmanager
import os
from pathlib import Path
import shutil
import socket
import subprocess as sp
import time

HOST = "127.0.0.1"
KEY_TYPES = {
    "ssh-ed25519": ("ed25519",),
    "ssh-rsa": ("rsa", "-b", "3072"),
    "ecdsa-sha2-nistp256": ("ecdsa", "-b", "256"),
    "ecdsa-sha2-nistp384": ("ecdsa", "-b", "384"),
    "ecdsa-sha2-nistp521": ("ecdsa", "-b", "521"),
    "ssh-mldsa44-ed25519": ("mldsa44-ed25519",),
}


def tools():
    """Find stock binaries beside ssh-keygen, avoiding an ssh drop-in in PATH."""
    keygen = Path(shutil.which("ssh-keygen")).resolve()
    names = ("ssh", "sshd", "ssh-keygen", "ssh-add", "ssh-agent")
    result = {}
    for name in names:
        candidate = keygen.with_name(name)
        result[name] = candidate if candidate.is_file() else Path(shutil.which(name)).resolve()
    for name in ("ssh", "sshd"):
        version = sp.run([result[name], "-V"], capture_output=True, timeout=5)
        if b"OpenSSH_" not in version.stderr + version.stdout:
            raise RuntimeError(f"expected a stock {name}, found {result[name]}")
    return result


def checked(cmd, env):
    proc = sp.run(cmd, env=env, stdin=sp.DEVNULL, capture_output=True, timeout=25)
    if proc.returncode:
        raise RuntimeError(f"{Path(cmd[0]).name} exited {proc.returncode}: {proc.stderr.decode().strip()}")
    return proc.stdout


def generate(work, name, key_type, stock, env):
    key = work / name
    checked([stock["ssh-keygen"], "-q", "-t", *KEY_TYPES[key_type], "-N", "", "-f", key], env)
    if key.with_suffix(".pub").read_text().split()[0] != key_type:
        raise RuntimeError(f"ssh-keygen produced unexpected key format for {key_type}")
    return key


def reencode(key, fmt, stock, env):
    """Change the temporary private container and confirm the identity is unchanged."""
    if fmt == "OpenSSH":
        return
    checked([stock["ssh-keygen"], "-q", "-p", "-m", fmt, "-P", "", "-N", "", "-f", key], env)
    expected = key.with_suffix(".pub").read_bytes().split()[:2]
    actual = checked([stock["ssh-keygen"], "-y", "-f", key], env).split()[:2]
    if expected != actual:
        raise RuntimeError(f"{fmt} conversion changed the signing identity")
    header = b"PRIVATE KEY" if fmt == "PKCS8" else (
        b"RSA PRIVATE KEY" if expected[0] == b"ssh-rsa" else b"EC PRIVATE KEY"
    )
    with key.open("rb") as stream:
        if stream.readline().strip() != b"-----BEGIN " + header + b"-----":
            raise RuntimeError(f"OpenSSH didn't emit the requested {fmt} private key")


def certify(key, ca, principal, stock, env, host=False, ca_signature=None):
    """Keep certificates separate from automatic sibling discovery."""
    target = key.with_name(key.name + ("-host.pub" if host else "-user.pub"))
    checked([stock["ssh-keygen"], "-q", "-s", ca, "-I", key.name, "-n", principal,
             "-V", "-1m:+10m", *(["-h"] if host else []),
             *(["-t", ca_signature] if ca_signature and ca_signature.startswith("rsa-") else []),
             key.with_suffix(".pub")], env)
    key.with_name(key.name + "-cert.pub").replace(target)
    return target


def environment(work):
    env = dict(os.environ, HOME=str(work), HISTFILE="/dev/null", OXSSH_CONFIG_DIR=str(work))
    for name in ("SSH_AUTH_SOCK", "SSH_AGENT_PID", "SSH_ASKPASS", "OXSSH_RICH_FD",
                 "OXSSH_APP_TRANSPORT_SOCK", "RUST_LOG"):
        env.pop(name, None)
    return env


@contextmanager
def process(cmd, env):
    with sp.Popen(cmd, stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.PIPE, env=env) as proc:
        try:
            yield proc
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=4)
            except sp.TimeoutExpired:
                proc.kill()
                proc.wait()


def ready(proc, probe):
    deadline = time.monotonic() + 6
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"startup failed: {proc.stderr.read().decode().strip()}")
        if probe():
            return
        time.sleep(0.03)
    raise RuntimeError(f"{Path(proc.args[0]).name} did not become ready")


@contextmanager
def temporary_link(source, path):
    path.symlink_to(source)
    try:
        yield
    finally:
        path.unlink()


@contextmanager
def agent(work, key, stock, env, cert=None):
    """Load only this identity and optionally its certificate into an ephemeral agent."""
    sock = work / "agent"
    isolated = {**env, "SSH_AUTH_SOCK": str(sock)}
    with process([stock["ssh-agent"], "-D", "-a", sock], isolated) as proc:
        ready(proc, sock.is_socket)
        # ssh-add discovers certificates only at the conventional sibling path.
        # Link to a throwaway pathname so raw-key tests stay independent.
        to_add = work / "agent-key"
        with temporary_link(key, to_add):
            sibling = work / "agent-key-cert.pub"
            if cert:
                with temporary_link(cert, sibling):
                    checked([stock["ssh-add"], "-q", to_add], isolated)
            else:
                checked([stock["ssh-add"], "-q", to_add], isolated)
        loaded = checked([stock["ssh-add"], "-L"], isolated).decode().splitlines()
        expected = [key.with_suffix(".pub")] + ([cert] if cert else [])
        if sorted(s.split()[:2] for s in loaded) != sorted(f.read_text().split()[:2] for f in expected):
            raise RuntimeError("agent did not load exactly the expected identities")
        yield isolated


@contextmanager
def listener(work, cmd, directives, env, *, with_process=False):
    with socket.socket() as reserve:
        reserve.bind((HOST, 0))
        port = reserve.getsockname()[1]
    config = work / "sshd_config"
    config.write_text(f"ListenAddress {HOST}\nPort {port}\n" + directives)

    def listening():
        try:
            with socket.create_connection((HOST, port), timeout=0.1):
                return True
        except OSError:
            return False

    with process([*cmd, "-f", config], env) as proc:
        ready(proc, listening)
        yield (port, proc) if with_process else port
