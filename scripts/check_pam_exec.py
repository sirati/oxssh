"""Test the PAM session boundary in private user, mount and network namespaces.

Run in nix develop as an ordinary Linux user with subordinate UID/GID ranges.
Usage: python3 scripts/check_pam_exec.py target/debug
"""
import json
import os
from pathlib import Path
import pwd
import shutil
import select
import signal
import socket
import struct
import subprocess as sp
import sys
import tempfile


def check(binary, work):
    modules = Path(os.environ["OXSSH_LIBPAM_PATH"]).parent / "security"
    log = work / "sessions"
    record = work / "record"
    record.write_text(f'#!/bin/sh\necho "$PAM_USER:$PAM_TYPE:$PAM_RHOST" >> {log}\n')
    record.chmod(0o700)
    (work / "limits").write_text("nobody soft nofile 194\n")
    stack = f"""auth required {modules}/pam_permit.so
account required {modules}/pam_permit.so
"""
    service = work / "sshd"
    service.write_text(stack + f"""session required {modules}/pam_limits.so conf={work}/limits
session required {modules}/pam_exec.so {record}
""")
    # Bind only in the private mount namespace. Never write into /etc/pam.d.
    sp.run([shutil.which("mount"), "--bind", work, "/etc/pam.d"], check=True)
    assert os.path.samefile(work, "/etc/pam.d")
    user = pwd.getpwnam("nobody")
    assert user.pw_uid != 0 and user.pw_gid != 0
    account = dict(username=user.pw_name, uid=user.pw_uid, gid=user.pw_gid, groups=[],
                   home_dir=user.pw_dir, shell=user.pw_shell,
                   supplementary_gids=os.getgrouplist(user.pw_name, user.pw_gid))
    plan = dict(login=dict(peer="127.0.0.7", account=account), tty=None, cwd="/", env=[],
                command={"Exec": {"program": "/bin/sh",
                                  "args": ["-c", "id -u; id -g; ulimit -n; cat; exit 17"]}})

    def launch(cancel=False, interrupted=False, data=b"ok\n"):
        worker, control = socket.socketpair()
        with worker, control:
            # Standard stream descriptors are occupied. No unrelated fd may
            # travel with the worker into the dedicated login role.
            assert worker.fileno() == 3
            proc = sp.Popen([binary, "--pam-exec"], stdin=sp.PIPE, stdout=sp.PIPE,
                            stderr=sp.PIPE, pass_fds=(3,), process_group=0, env={"PATH": os.environ["PATH"]})
            worker.close()
            try:
                control.settimeout(10)
                frame = json.dumps(plan).encode()
                control.sendall(struct.pack(">I", len(frame)) + frame)
                reply = control.recv(1)
                if reply and not cancel:
                    control.sendall(b"\x01")
                control.close()
                if interrupted:
                    assert select.select([proc.stdout], [], [], 5)[0]
                    assert proc.stdout.readline() == b"ready\n"
                    os.killpg(proc.pid, signal.SIGTERM)
                out, err = proc.communicate(data, timeout=10)
                assert not err, err
                return reply, proc.returncode, out
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()

    expected = f"{user.pw_uid}\n{user.pw_gid}\n194\nok\n".encode()
    assert launch() == (b"\x01", 17, expected)
    assert launch(cancel=True) == (b"\x01", 126, b"")
    plan["command"]["Exec"]["args"] = ["-c", "echo ready; exec sleep 60"]
    assert launch(interrupted=True) == (b"\x01", 143, b"")
    assert log.read_text().splitlines() == [
        "nobody:open_session:127.0.0.7", "nobody:close_session:127.0.0.7",
    ] * 3
    # The unprivileged user must never get a root session by changing a UID.
    account["uid"] = 0
    assert launch() == (b"", 126, b"")
    account["uid"] = user.pw_uid

    # A standalone root --sftp-worker refuses service. The explicitly selected
    # PAM root path runs only after authorizing a matching root identity.
    root = pwd.getpwnam("root")
    plan["login"]["account"] = dict(username="root", uid=0, gid=root.pw_gid, groups=[],
                                    home_dir=root.pw_dir, shell=root.pw_shell,
                                    supplementary_gids=os.getgrouplist("root", root.pw_gid))
    plan["root_sftp"] = True
    policy = json.dumps(dict(cmd="internal-sftp -R", jail=None, username="root",
                             uid=0, gid=root.pw_gid, home_dir="/tmp")).encode()
    init = struct.pack(">IBI", 5, 1, 3)
    reply, status, output = launch(data=struct.pack(">I", len(policy)) + policy + init)
    assert reply == b"\x01" and status == 0 and output[0] == 1
    assert output[5:10] == struct.pack(">BI", 2, 3)
    assert log.read_text().splitlines()[-2:] == [
        "root:open_session:127.0.0.7", "root:close_session:127.0.0.7",
    ]

    plan["root_sftp"] = False
    plan["login"]["account"] = account
    service.write_text(stack + f"session required {modules}/pam_deny.so\n")
    assert launch() == (b"", 126, b"")
    print("PAM session, UID/GID, limits, stdin, exit status, close, cancellation, SFTP and denial passed")


if __name__ == "__main__":
    if len(sys.argv) == 2 and os.getuid() != 0:
        with tempfile.TemporaryDirectory(prefix="oxpam-exec-", dir="/tmp") as work:
            sp.run(["unshare", "--map-auto", "--map-root-user", "--mount", "--net",
                    "--", sys.executable, "-B", __file__, sys.argv[1], work], check=True)
    elif len(sys.argv) == 3 and os.getuid() == 0:
        # Never accept host root or a single-UID mapping.
        mappings = [list(map(int, row.split())) for row in Path("/proc/self/uid_map").read_text().splitlines()]
        if len(mappings) < 2 or mappings[0][0] != 0 or mappings[0][1] == 0:
            sys.exit("Expected namespace root mapped to an ordinary user")
        check(Path(sys.argv[1]).resolve() / "oxsshd", Path(sys.argv[2]))
    else:
        sys.exit("Run as an ordinary Linux user and pass the oxsshd binary directory")
