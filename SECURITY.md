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
  The child must use a non-root identity. It receives fresh login proofs
  without session resume secrets. The parent binds grants to the account
  and configuration generation, then rechecks public key authorization at
  exec. A reload requires a new login for subsequent execs. It does not
  terminate running commands. Peer addresses and TLS exporter material
  still come from the network process. A compromised child is outside the assurance
  provided by these checks.
- Where the daemon and login UID differ, the Unix SFTP worker drops privileges
  before opening files and uses ordinary SFTP. Bulk SFTP requires a matching
  UID. In-process Unix socket forwarding across UIDs is refused. The SFTP
  virtual root requires Linux with openat2 and a trusted /proc/self/fd.
  Other platforms refuse jailed service. Use a real directory with trusted
  ancestors, without symlink components. Files and parent directories are
  pinned during operations. Hard links, mounts and directories moved after
  opening can still expose objects across a policy boundary. Use separate
  filesystems or OS isolation when local writers are untrusted. Leases apply
  to one session. Bulk hooks must use the supplied descriptor for I/O.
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

## Replay protection

Legacy early data must be newer than the replay cache and no later than the
server clock. A clock ahead on the client or a recent server restart can
therefore prevent early login. Keep clocks synchronized. This check assumes
server time does not go backwards and does not coordinate separate servers
that share a host key.

The standard daemon keeps single-use forward-secret challenges in memory.
They expire on restart. Library users enabling a persistent server vault
need Unix file locking, atomic rename and working directory sync. A burn
must be durable before acceptance. Protect the vault directory from all
other writers. Restoring an older valid snapshot can restore used challenges.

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
Each bulk cipher has one direction. Use separate directional keys and
unique transfer IDs under each key, including across reconstructed instances.
Direct encryption accepts strictly increasing (object ID, chunk ID) pairs
and reserves the all-ones pair. Cache ciphertext for retransmission. This
constraint does not restrict delivery order. Custom sinks must verify the
whole-object BLAKE3 digest before a successful commit acknowledgment.

On Unix, piped commands and cross-account PTYs receive an explicit session
environment. Configure required variables through trusted server policy.
Windows local named pipes restrict access to the owner and reject remote
clients. Native Windows and Darwin runtime tests remain necessary.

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
