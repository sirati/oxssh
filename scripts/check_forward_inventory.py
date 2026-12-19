"""Management commands for disposable accounts inside the rootless Podman suite."""
import os
from pathlib import Path
import subprocess
import time


def query(client, uid, *args, success=True):
    assert Path("/run/.containerenv").is_file() and os.uname().nodename == "fixture.test"
    result = subprocess.run(
        [client, "--forwards", *args], user=uid, group=uid, extra_groups=[],
        env={"PATH": "/bin:/usr/bin"}, capture_output=True, timeout=8, text=True,
    )
    assert (result.returncode == 0) == success, (args, result.stderr, result.stdout)
    return result.stdout


def find(client, uid, path, kind):
    until = time.monotonic() + 5
    while True:
        lines = query(client, uid, "list").splitlines()
        for row in lines:
            if str(path) in row and kind in row:
                return row.split()[0]
        if time.monotonic() > until:
            raise AssertionError((path, kind, lines))
        time.sleep(.05)


def stop(client, uid, other, path, kind):
    identifier = find(client, uid, path, kind)
    assert str(path) not in query(client, other)
    query(client, other, "stop", identifier, success=False)
    assert identifier not in query(client, uid, "prune", "incoming,outgoing")
    assert identifier in query(client, uid)
    assert identifier in query(client, uid, "stop", identifier)
    until = time.monotonic() + 5
    while path.exists() and time.monotonic() < until:
        time.sleep(.05)
    assert not path.exists(), "stopped listener still present"
    query(client, uid, "stop", identifier, success=False)
    print(f"  [PASS] {kind} isolated by UID and stopped by ID", flush=True)


def exercise_prune(work, client, daemon):
    from contextlib import ExitStack
    from check_forward_resume import Router
    from ssh_key_fixtures import HOST, environment, generate, listener, tools
    import socket

    env = environment(work)
    stock = tools()
    key = generate(work, "user", "ssh-ed25519", stock, env)
    host = generate(work, "host", "ssh-ed25519", stock, env)
    policy = f"HostKey {host}\nAuthorizedKeysFile {key}.pub\nAllowUsers alice\nAllowStreamLocalForwarding yes\n"
    path = work / "reverse.sock"
    target = work / "target.sock"
    known = work / "known_hosts"

    def run(*args):
        return subprocess.check_output([client, "--forwards", *args], env=env, text=True, timeout=6)

    def wait_for(predicate, seconds=6):
        end = time.monotonic() + seconds
        while not predicate():
            if time.monotonic() >= end:
                raise RuntimeError(f"inventory transition timed out: {run()}")
            time.sleep(.15)

    with ExitStack() as stack:
        port = stack.enter_context(listener(work, [daemon, "-D", "-e", "--single-user",
            "--data-dir", work / "data", "--sessions-dir", work / "sessions"], policy, env))
        router = Router(port)
        stack.callback(router.close)
        known.write_text("".join(f"[{HOST}]:{p} " + host.with_suffix(".pub").read_text()
                                 for p in (port, router.port)))
        listener_socket = stack.enter_context(socket.socket(socket.AF_UNIX))
        listener_socket.settimeout(6)
        listener_socket.bind(str(target))
        listener_socket.listen()
        cmd = [client, "-N", "-F", "/dev/null", "--transport", "quic", "--no-tcp-companion",
               "-oBatchMode=yes", "-oIdentitiesOnly=yes", "-oIdentityAgent=none",
               "-oExitOnForwardFailure=yes", "-oStrictHostKeyChecking=yes",
               f"-oUserKnownHostsFile={known}", "-oGlobalKnownHostsFile=/dev/null",
               "-p", str(port), "--quic-port", str(router.port), "-i", str(key),
               "-R", f"{path}:{target}", f"alice@{HOST}"]
        proc = subprocess.Popen(cmd, env=env, stdin=subprocess.DEVNULL)
        stack.callback(proc.kill)
        wait_for(path.exists)
        app = stack.enter_context(socket.socket(socket.AF_UNIX))
        app.connect(str(path))
        dest = stack.enter_context(listener_socket.accept()[0])
        dest.settimeout(4)
        app.sendall(b"x")
        assert dest.recv(1) == b"x"
        wait_for(lambda: "active incoming reverse-stream" in run() and "active outgoing reverse-stream" in run())
        assert "No disconnected" in run("prune", "all")
        # Let the client's connection close reach the daemon, but withhold
        # all responses so its fresh account login cannot yet complete.
        router.pause_replies = True
        wait_for(lambda: run().count("disconnected") >= 4, 45)
        def ids(output):
            return {line.split()[0] for line in output.splitlines() if line and not line.startswith("ID ")}

        before = run()
        for selectors in [[], ["incoming", "typo"], ["all", "listener"], ["incoming,"]]:
            bad = subprocess.run([client, "--forwards", "prune", *selectors],
                                 env=env, capture_output=True, timeout=6)
            assert bad.returncode != 0 and b"usage:" in bad.stderr
        assert ids(run()) == ids(before)
        assert "No disconnected" in run("prune", "stream,ControlMaster")
        first = run("prune", "reverse-listener")
        assert first.count("stopping") == 1 and "incoming reverse-listener" in first, first
        assert ids(run()) == ids(before) - ids(first)
        second = run("prune", "listener", "incoming")
        assert second.count("stopping") == 2, second
        assert "outgoing listener" in second and "incoming reverse-stream" in second, second
        remaining = run()
        assert "disconnected outgoing reverse-stream" in remaining, remaining
        assert ids(remaining) == ids(before) - ids(first) - ids(second)
        assert ids(run("prune", "all")) == ids(remaining)
        print("Pruning requires explicit categories and preserves unrelated entries", flush=True)
        wait_for(lambda: not path.exists())
        assert dest.recv(1) == b""
        router.pause_replies = False
        time.sleep(2)
        assert not path.exists() and str(path) not in run()
        print("Disconnected listeners and streams pruned on both sides", flush=True)


if __name__ == "__main__":
    import sys
    import tempfile
    if not Path("/run/.containerenv").is_file() or os.uname().nodename != "fixture.test":
        sys.exit("Use scripts/test_root_podman.sh")
    with tempfile.TemporaryDirectory(dir="/home/alice") as directory:
        exercise_prune(Path(directory), *sys.argv[1:])
