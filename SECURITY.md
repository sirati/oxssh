# OxSSH security model

OxSSH uses conventional SSH, TLS and authenticated encryption primitives.
The extension protocols and their composition need independent review.
The repository's regression tests and dependency checks provide evidence
about specific behavior. They do not establish that the system is secure
against all inputs or that it has passed an independent audit.

## Deployment boundaries

- Pin host keys or trusted certificate authorities before unattended use.
  `StrictHostKeyChecking yes` requires an existing trust decision. First-use
  enrollment depends on the network and how the first fingerprint is checked.
  Avoid `StrictHostKeyChecking no` for sensitive connections.
- Configure `RequirePostQuantum yes` when classical key exchange must be
  excluded. This constrains key exchange. The identity key and signature
  algorithms are separate choices.
- Treat session resume tokens, vault keys and terminal restore records as
  credentials. The local account and its configuration directory are trusted.
  File-backed storage does not protect against a compromised local account,
  system administrator, backups or a debugger. Do not pass credentials in
  command arguments. Terminal restore may persist the original invocation.
- A session resume credential only authorizes its existing session. An active
  reconnect pins the authenticated server identity. Direct holder reconnects
  use a separate TLS certificate pin. Replacing server keys can require a
  fresh login. Legacy records without account information need a full session
  ID and a saved host fingerprint.
- The ordinary dual-stack daemon parses network input in process. The Unix
  network child is a separate, limited UDP-only execution mode. Its parent
  issues process-local grants on successful login, reapplies policy to exec
  requests and limits host signing to the TLS binding domain. The parent
  allocates single-use session reservations valid for 60 seconds and brokers
  holder I/O without giving the child access to the holder directory. A grant
  expires after an hour without exec activity or upon explicit release.
  The parent checks signed early-login timestamps and deduplicates exporter
  proofs. It retains up to 65,536 successful public-key exporter digests per
  child. At that limit new public-key logins require restarting the child.
  The IPC peer
  still handles connection data and the parent relies on it for parts of the
  authentication transcript. A compromised child is outside the assurance
  provided by these checks.
- Where the daemon and login UID differ, the Unix SFTP worker drops privileges
  before opening files and uses ordinary SFTP. Bulk SFTP requires a matching
  UID. In-process Unix socket forwarding across UIDs is refused. The SFTP
  virtual root is a path policy, not an operating-system sandbox. Do not rely
  solely on it when a second process can concurrently replace directory
  components. Leases apply to one session.
- Use an authenticated, encrypted outer tunnel when QMUX link membership or
  traffic metadata must remain confidential. A raw TCP link exposes its
  association token. QUIC authenticates the inner traffic. Redundancy and
  multiplexing headers are routing hints. Only enable trusted relay custody
  for a bastion allowed to observe transfer metadata.
- Local IPC trusts the authenticated local user. Forwarding an agent permits
  the remote end to request signatures. Keep agent, X11, tunnel, local
  command, history synchronization and relay permissions as narrow as possible.
  The interactive terminal still interprets remote control sequences. Configure
  clipboard and other terminal permissions in the terminal emulator.

## Compatibility and operational changes

Unix private keys must be regular files owned by the invoking account with
no group or other permissions. Managed key symlinks are allowed if the
opened key meets these requirements. Generated reset and wrapping keys
reject symlinks. First-time atomic key publication requires hard-link support.
Passwords and host trust prompts require a terminal. Piped stdin is reserved
for the command. Unsafe command token substitutions fail during config
resolution. The new route-specific `%C` changes the derived control socket
name. Existing masters may need to be reopened.

SSH3 uses the literal issuer as username for the standard `ssh3` subject.
Legacy user-bearing subjects must agree with the issuer. A configured
per-account key resolver is authoritative. Unknown users do not fall back
to a shared key list. Restricted static key entries that cannot be exported
losslessly over privilege separation IPC are refused.

Resource limits deliberately trade availability for isolation. Replay caches
reject new entries when full instead of evicting live entries. Terminal grids
are bounded to 4,096 per axis and 1,048,576 cells. The default in-memory bulk
sink holds up to 256 MiB across objects. Use a file sink for larger transfers.
Direct users of the low-level chunk cipher are responsible for unique keys
and nonces across independently constructed cipher instances. Custom sinks
should implement whole-object hash verification.

## Repeatable checks

From the repository root, run the security checks in the development shell.

```sh
nix develop -c scripts/check_security.sh
nix develop -c scripts/check_sftp_worker.sh
nix build --impure --no-link --file nix/tests/services.nix
nix build --impure --no-link --file nix/tests/rich-fd.nix
```

The first command refreshes RustSec advisories, checks the lockfile and
workspace lint policy, then runs tests serially with short temporary paths.
The worker test requires Linux user namespaces, subordinate UID and GID
ranges and an ordinary user. It never needs host root. See [BULK.md](BULK.md)
for WAN tests. Run the Nix copy checks with both `MUX=0` and `MUX=1` using
[nix/tests/rich-copy.sh](nix/tests/rich-copy.sh).

Before a high-assurance deployment, commission an independent protocol and
implementation review. Include concurrent filesystem changes, replay across
process restarts, policy reloads, privileged IPC, Windows pipe access, Darwin
credential handling, resource exhaustion, side channels and key rotation.
