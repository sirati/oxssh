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


def interactive_prune(client, env, categories, answer, before_answer=None):
    import pty
    import select
    master, slave = pty.openpty()
    try:
        proc = subprocess.Popen([client, "--forwards", "prune", *categories], env=env,
                                stdin=slave, stdout=slave, stderr=slave)
        try:
            output = b""
            while b"[y/N]" not in output:
                assert select.select([master], [], [], 6)[0], output
                output += os.read(master, 8192)
            assert b"Would prune" in output and b"disconnected" in output
            if before_answer:
                before_answer()
            os.write(master, answer + b"\n")
            assert proc.wait(timeout=6) == 0
            while select.select([master], [], [], .1)[0]:
                output += os.read(master, 8192)
            return output.decode()
        finally:
            proc.kill()
            proc.wait()
    finally:
        os.close(slave)
        os.close(master)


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
        # Disposable endpoint only. No human agent or credentials are mounted.
        env["SSH_AUTH_SOCK"] = str(work / "fixture-agent.sock")
        agent = stack.enter_context(socket.socket(socket.AF_UNIX))
        agent.bind(env["SSH_AUTH_SOCK"])
        agent.listen()
        ports = []
        for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM, socket.SOCK_STREAM):
            with socket.socket(socket.AF_INET, kind) as reserve:
                reserve.bind((HOST, 0))
                ports.append(reserve.getsockname()[1])
        cmd = [client, "-N", "-A", "-L", f"{HOST}:{ports[0]}:{HOST}:12345",
               "-L", f"udp:{HOST}:{ports[1]}:{HOST}:12346", "-D", f"{HOST}:{ports[2]}", "-F", "/dev/null", "--transport", "quic", "--no-tcp-companion",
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
        wait_for(lambda: run().count("disconnected") >= 8, 45)
        def ids(output, state=None):
            return {line.split()[0] for line in output.splitlines()
                    if len(line.split()) >= 3 and line.split()[2] in
                    ([state] if state else ["active", "disconnected", "stopping"])}

        # A prompt can remain open through an entire reconnect. Even a yes
        # must preserve the recovered stream and disclose that it was kept.
        def recover():
            router.pause_replies = False
            wait_for(lambda: "active outgoing reverse-stream" in run()
                     and "active incoming reverse-stream" in run(), 35)

        recovered = interactive_prune(client, env, ["sockets"], b"yes", recover)
        assert not ids(recovered, "stopping") and "Kept open" in recovered and "(reconnected)" in recovered, recovered
        app.sendall(b"y")
        assert dest.recv(1) == b"y"
        router.pause_replies = True
        wait_for(lambda: run().count("disconnected") >= 8, 45)
        before = run()
        for selectors in [[], ["incoming", "typo"], ["all", "listener"], ["incoming,"], ["--confirmed"]]:
            bad = subprocess.run([client, "--forwards", "prune", *selectors],
                                 env=env, capture_output=True, timeout=6)
            assert bad.returncode != 0 and b"usage:" in bad.stderr
        dry = run("prune", "sockets")
        assert "Dry run" in dry and len(ids(dry)) == 4 and "[tcp]" not in dry, dry
        assert "Cancelled" in interactive_prune(client, env, ["all"], b"")
        assert "Cancelled" in interactive_prune(client, env, ["all"], b"n")
        assert ids(run()) == ids(before)
        first = interactive_prune(client, env, ["tcp", "udp"], b"y")
        assert len(ids(first, "stopping")) == 2, first
        kept = first.split("Kept open", 1)[1]
        assert "[sockets]" in kept and "[ssh-agents]" in kept and "[socks]" in kept
        assert "(outside preview)" in kept
        assert ids(kept) == ids(run()) == ids(before) - ids(first, "stopping")
        second = run("prune", "--confirmed", "ssh-agents,socks")
        assert len(ids(second, "stopping")) == 2 and "Kept open" in second, second
        assert ids(run()) == ids(dry)
        assert "No disconnected" in run("prune", "tcp", "--confirmed")
        final = run("prune", "all", "--confirmed")
        assert ids(final, "stopping") == ids(dry) and "No forwards left open" in final, final
        print("Service categories, TTY confirmation, dry run and kept-open report passed", flush=True)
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
