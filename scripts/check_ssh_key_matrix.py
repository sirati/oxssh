"""Exercise stock and native SSH2 user, agent, certificate and host keys.

Run as an ordinary account with a private home directory:
  nix develop -c python3 scripts/check_ssh_key_matrix.py target/debug
  nix develop -c python3 scripts/check_ssh_key_matrix.py target/debug --direction quic
  nix develop -c python3 scripts/check_ssh_key_matrix.py target/debug --format PEM PKCS8 --mode file host

Client means OxSSH to stock sshd, server means stock ssh to OxSSH.
QUIC uses native endpoints and tests SSH user credentials. SSH host algorithm
selection applies only to SSH2. Native RSA authentication uses SHA-512.

Only temporary credentials, loopback listeners and ephemeral agents are used.
Key types are discovered from the installed OpenSSH, not from the OxSSH build.
Any untested software key type or failed positive case makes the script fail.
Security keys require a separate hardware run. An advertised name alone is
not evidence of an actual hardware-backed signature.
"""
import argparse
from contextlib import nullcontext
import os
from pathlib import Path
import pwd
import secrets
import subprocess as sp
import sys
import tempfile

from ssh_key_fixtures import (HOST, KEY_TYPES, agent, certify, checked, environment,
                              generate, listener, reencode, tools)


def attempt(work, stock, bins, env, user, host, identity, signature, mode, direction, ca, cert):
    """Each run has only one authorized key or CA and one pinned host identity."""
    stock_server = direction == "client"
    quic = direction == "quic"
    host_mode = mode.startswith("host")
    host_cert = mode in ("host-cert", "host-ca")
    user_cert = mode in ("cert", "agent-cert", "external-cert", "ca")
    using_agent = mode in ("agent", "agent-cert", "external-cert")
    ca_algorithm = signature if mode in ("ca", "host-ca") else None
    if ca_algorithm:
        signature = "ssh-ed25519-cert-v01@openssh.com"
    if stock_server:
        daemon = [stock["sshd"], "-D", "-e"]
    else:
        daemon = [bins / "oxsshd", "-D", "-e", "--single-user",
                  "--data-dir", work / "data", "--sessions-dir", work / "sessions"]
        if not quic:
            daemon.append("--tcp-only")
    authorized = work / "authorized_keys"
    authorized.write_bytes(b"" if user_cert else identity.with_suffix(".pub").read_bytes())
    policy = f"""HostKey {host}
AuthorizedKeysFile {authorized}
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AllowUsers {user}
"""
    if stock_server:
        policy += f"PidFile {work}/sshd.pid\n"
    if user_cert:
        policy += f"TrustedUserCAKeys {ca}.pub\n"
    if mode == "ca":
        policy += f"CASignatureAlgorithms {ca_algorithm}\n"
    if host_cert:
        policy += f"HostCertificate {cert}\n"
    # Restrict both ends for RSA so accepting the other hash cannot pass.
    if not host_mode:
        policy += f"PubkeyAcceptedAlgorithms {signature}\n"

    with listener(work, daemon, policy, env) as port:
        known = work / "known_hosts"
        pattern = f"[{HOST}]:{port}"
        if host_cert:
            known.write_text(f"@cert-authority {pattern} " + ca.with_suffix(".pub").read_text())
        else:
            known.write_text(f"{pattern} " + host.with_suffix(".pub").read_text())

        config = work / "ssh_config"
        client_policy = f"""Host local
    HostName {HOST}
    Port {port}
    User {user}
    IdentityFile {identity}{'.pub' if using_agent else ''}
    IdentitiesOnly yes
    IdentityAgent {env.get('SSH_AUTH_SOCK', 'none') if using_agent else 'none'}
    BatchMode yes
    StrictHostKeyChecking yes
    UserKnownHostsFile {known}
    GlobalKnownHostsFile /dev/null
    PasswordAuthentication no
    KbdInteractiveAuthentication no
"""
        if mode == "host-ca":
            client_policy += f"    CASignatureAlgorithms {ca_algorithm}\n"
        if user_cert:
            client_policy += f"    CertificateFile {cert}\n"
        option = "HostKeyAlgorithms" if host_mode else "PubkeyAcceptedAlgorithms"
        # OpenSSH also needs the raw algorithm to locate the signing private
        # key for a CertificateFile. The server authorizes certificates only.
        client_alg = signature
        if user_cert and direction == "server":
            client_alg += "," + signature.split("-cert")[0]
        if not quic:
            client_policy += f"    {option} {client_alg}\n"
        config.write_text(client_policy)
        client = [stock["ssh"]] if direction == "server" else [
            bins / "oxssh", "--transport", "quic" if quic else "ssh2"
        ]
        nonce = secrets.token_hex(8)
        result = sp.run([*client, "-F", config, "local", f"printf '{nonce}:'; id -u"],
                        env=env, stdin=sp.DEVNULL, capture_output=True, timeout=15)
        if result.returncode or result.stdout != f"{nonce}:{os.getuid()}\n".encode():
            raise RuntimeError(f"exit {result.returncode}: {result.stderr.decode(errors='replace').strip()}"
                               f" stdout={result.stdout[:100]!r}")


def run(args, work):
    stock = tools()
    env = environment(work)
    user = pwd.getpwuid(os.getuid()).pw_name
    advertised = checked([stock["ssh"], "-Q", "key"], env).decode().splitlines()
    signatures = checked([stock["ssh"], "-Q", "key-sig"], env).decode().splitlines()
    print("stock", stock["ssh"])
    failed = passed = skipped = 0
    for name in advertised:
        if name.startswith("sk-"):
            print(f"SKIP {name}: requires a hardware-backed signing test")
            skipped += 1
        elif name.startswith("ssh-dss"):
            print(f"SKIP {name}: obsolete DSA")
            skipped += 1
        elif name not in KEY_TYPES and not any(
            name == t + suffix for t in KEY_TYPES for suffix in ("-cert", "-cert-v01@openssh.com")
        ):
            print(f"FAIL {name}: unknown software key type")
            failed += 1
    host = generate(work, "host", "ssh-ed25519", stock, env)
    identity = generate(work, "id", "ssh-ed25519", stock, env)
    ca = generate(work, "ca", "ssh-ed25519", stock, env)
    for fmt in args.format:
        totals = exercise_format(args, work, fmt, stock, env, user, advertised, signatures,
                                 host, identity, ca)
        passed += totals[0]
        failed += totals[1]
        skipped += totals[2]
    print(f"{passed} passed, {failed} failed, {skipped} skipped")
    return int(bool(failed or not passed))


def exercise_format(args, work, fmt, stock, env, user, advertised, signatures, host, identity, ca):
    print("Private key format:", fmt, flush=True)
    passed = failed = skipped = 0
    for name in KEY_TYPES:
        if name not in advertised or args.key and name not in args.key:
            continue
        if fmt != "OpenSSH" and name != "ssh-rsa" and not name.startswith("ecdsa-sha2-"):
            continue  # OpenSSH's -m PEM/PKCS8 exporters support only RSA and ECDSA.
        key = generate(work, fmt + "-" + name, name, stock, env)
        reencode(key, fmt, stock, env)
        raw = ["rsa-sha2-256", "rsa-sha2-512"] if name == "ssh-rsa" else [name]
        for mode in args.mode:
            is_host = mode.startswith("host")
            is_cert = mode.endswith("cert")
            is_ca = mode in ("ca", "host-ca")
            signer = key if is_ca else ca
            server_key = key if is_host and not is_ca else host
            client_key = identity if is_host or is_ca else key
            for alg in raw:
                suffix = "-cert" if alg.startswith("ssh-mldsa") else "-cert-v01@openssh.com"
                signature = alg + suffix if is_cert else alg
                if signature not in signatures:
                    print(f"SKIP {mode} {signature}: not offered by stock ssh")
                    skipped += 1
                    continue
                for direction in args.direction:
                    if direction == "quic" and (is_host or not is_ca and alg == "rsa-sha2-256"):
                        continue
                    label = f"{direction} {mode} {signature}"
                    try:
                        cert = None
                        if is_cert or is_ca:
                            cert = certify(server_key if is_host else client_key, signer,
                                           HOST if is_host else user, stock, env, is_host,
                                           ca_signature=alg if is_ca else None)
                        context = nullcontext(env)
                        if mode in ("agent", "agent-cert", "external-cert"):
                            context = agent(work, key, stock, env, cert if mode == "agent-cert" else None)
                        with context as active:
                            attempt(work, stock, args.binaries, active, user,
                                    server_key, client_key, signature, mode,
                                    direction, signer, cert)
                    except (OSError, RuntimeError, sp.SubprocessError) as err:
                        print("FAIL", label, " ".join(str(err).split())[-450:], flush=True)
                        failed += 1
                    else:
                        print("PASS", label, flush=True)
                        passed += 1
    return passed, failed, skipped


if __name__ == "__main__":
    if os.getuid() == 0:
        sys.exit("Run the key matrix as an ordinary user")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binaries", type=Path)
    parser.add_argument("--key", choices=KEY_TYPES, nargs="+")
    parser.add_argument("--format", choices=["OpenSSH", "PEM", "PKCS8"], nargs="+",
                        default=["OpenSSH"], help="candidate private key containers")
    modes = ["file", "cert", "agent", "agent-cert", "external-cert", "ca", "host", "host-cert", "host-ca"]
    parser.add_argument("--mode", nargs="+", default=modes, choices=modes)
    parser.add_argument("--direction", nargs="+", default=["client", "server"],
                        choices=["client", "server", "quic"], help="OxSSH endpoint or native QUIC")
    args = parser.parse_args()
    args.binaries = args.binaries.resolve()
    with tempfile.TemporaryDirectory(prefix=".oxkeys-", dir=Path.home()) as tmp:
        sys.exit(run(args, Path(tmp)))
