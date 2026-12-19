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

## Live forwarding recovery

The native `forward-lease-v1@oxssh.dev` extension is negotiated on a fully
authenticated daemon connection. Shell-only resume credentials cannot open
or reattach forwards. When needed the client reconnects separately, pinning
the original host fingerprint and using account authentication without
terminal prompts. This can require a key or agent to remain available.

Each flow has an independent random secret kept in memory. Reattachment
requires the same account, endpoint, operation, effective bind address and
secret, a newer generation, and a fresh policy check. A missing flow cannot
silently create another connection to its target. The replay window is
4 MiB per direction. The server caps live and detached entries at 256 per
UID and 2,048 overall, including reverse listeners. If a client disappears
without releasing its entries, detached entries expire after 24 hours.
Closing an application or a server can still end a flow.

### Local forwarding inventory

The Unix CLI and daemon expose a local control socket with a random name
under `/tmp`. The client checks the socket owner and the server's kernel peer
credentials. The root daemon allows local connections from multiple accounts
and checks the caller's effective UID on every connection. Requests carry no
user-supplied UID. Even root's listing is scoped to root-owned entries.

Inventory IDs are independent of authentication and resume secrets. Only
display metadata and management commands go through this interface. Pruning
previews matching IDs before prompting. Only those IDs can be submitted after
confirmation, and each registry checks the disconnected state again. Without
a terminal, cleanup requires an explicit `--confirmed`. Use separate Unix accounts
when processes should not control each other's forwarding sockets.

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

### Isolated interactive tests

On Linux the security suite requires rootless Podman and a locally available
BusyBox image. Prepare it once with `podman pull docker.io/library/busybox:latest`
or set `OXSSH_PODMAN_IMAGE` to a trusted local BusyBox image. Run
`nix develop -c scripts/test_root_podman.sh` separately to test the Nix package.

The container uses loopback only. It mounts the test programs, scripts and
their Nix dependencies read-only. It creates disposable accounts, keys, shell
histories and SSH configurations. The tests cover SSH2 with delayed replies,
an OxSSH session with a nested OpenSSH hop, endpoint suspension, repeated
path loss during bidirectional transfers, and root-to-user socket forwarding
over SSH2 and QUIC. Keep fixtures synthetic. Use reserved example domains and
documentation addresses, and never copy live prompts, account paths, network
identifiers, history or terminal captures into tests or failure reports.

The worker test requires Linux user namespaces, subordinate UID and GID
ranges and an ordinary user. It never needs host root. See [BULK.md](BULK.md)
for WAN tests. Run the Nix copy checks with both `MUX=0` and `MUX=1` using
[nix/tests/rich-copy.sh](nix/tests/rich-copy.sh).

Before a high-assurance deployment, commission an independent protocol and
implementation review. Include concurrent filesystem changes, replay across
process restarts, policy reloads, privileged IPC, Windows pipe access, Darwin
credential handling, resource exhaustion, side channels and key rotation.

## OpenSSH configuration compatibility

Before replacing a listener, keep an existing administrative session open and
check both the effective configuration and a fresh login on a separate port.

```sh
oxsshd -t -f /etc/ssh/sshd_config
oxsshd -T -f /etc/ssh/sshd_config -C user=alice,addr=192.0.2.1
oxssh -G -F ~/.ssh/config example.org
```

Review stderr and the per-user dump before switching listeners. OxSSH accepts
OpenSSH syntax for the directives described below. An accepted file can still
contain ignored settings. For example, OxSSH has its own logging, key exchange
groups, DNS handling and shell initialization. Unsupported Match criteria
including LocalAddress, LocalPort and RDomain are rejected because removing
a criterion could broaden a grant. User, Group and Address rules can apply
RefuseConnection and authentication restrictions.

For SSH2, Ciphers, MACs, KexAlgorithms and HostKeyAlgorithms support replacement,
append (+), prepend (^) and removal (-) lists. Unsupported or unsafe entries
are omitted. If a category becomes empty the daemon reports an error and uses
the safe defaults for that category only. This can broaden an administrator's
allowlist. RequirePostQuantum remains in effect. An unusable host identity or
an unenforceable certificate-only server restriction still fails closed.
The SSH2 lists do not configure TLS on QUIC or SSH3. Restart to change the lists.

The explicit -t check fails on fallback. The -T dump shows the effective lists
and uses generic host key preferences if the keys cannot be read. A running
daemon reports fallback in its logs and via systemd STATUS when available.
New interactive login shells receive a red warning. Commands, subsystems and
forced commands do not. Older clients may ignore notices on persistent QUIC
sessions. The client also reports SSH2 fallback on stderr. A usable local
list cannot guarantee a common algorithm with every peer.

Run `python3 scripts/check_openssh_config.py target/debug` after building both
binaries to check loopback negotiation, diagnostics and login channel isolation.

### Linux PAM

`UsePAM yes` selects Linux-PAM and the local `/etc/pam.d/sshd` service.
The daemon checks for the service and library at startup. Changing UsePAM
requires a restart. Stock Cargo builds load the system libpam.so.0. The Nix
package pins the Linux-PAM library in its closure. On NixOS enable
`services.oxsshd.usePAM` to share the sshd service. This does not enable
password or keyboard-interactive methods. Other platforms reject UsePAM
instead of bypassing account checks.

Password login can answer one hidden prompt. For other conversations use
keyboard-interactive. Denials never fall back to a shadow hash. Public-key
logins also require account approval. Expired credentials requiring a password
change and account remapping are rejected. The verification and session
workers use separate PAM transactions. Modules requiring authentication-only
state in the session transaction, such as a cached login token, need specific
testing. The session supervisor establishes credentials, opens the session,
launches the command with the selected identity, and closes PAM on exit.
The child inherits limits, namespace state and selected PAM environment values.
As with other supervisors, SIGKILL or a crash can prevent cleanup.

With PAM enabled, internal SFTP uses an isolated ordered worker even for a
matching UID. Bulk SFTP acceleration is disabled for these sessions. Embedders
must dispatch the internal worker roles before starting their async runtime,
as the oxsshd executable does.

### Login methods and key restrictions

To require both a public key and a PAM challenge on SSH2, configure the
following and test with a spare administrative connection. The PAM service
must actually require the additional proof.

```text
UsePAM yes
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication yes
AuthenticationMethods publickey,keyboard-interactive:pam
```

Commas require ordered factors. Spaces separate complete alternatives.
Repeated publickey factors need distinct underlying keys. Restrictions from
successful factors are intersected. The daemon checks that at least one
configured sequence has its methods enabled. QUIC and SSH3 accept only a
complete single-method alternative. They refuse a multi-factor-only policy.
Use `oxssh --transport ssh2` for these servers. An existing session secret
still permits only its scoped reattachment. Host-based and GSSAPI login are
not implemented.

User certificate authorization supports AuthorizedPrincipalsFile and
AuthorizedPrincipalsCommand with AuthorizedPrincipalsCommandUser. Principal
commands require an absolute executable and run as the configured user.
The endpoint and routing tokens %C and %D are unavailable. Signature and
key policy supports PubkeyAcceptedAlgorithms, CASignatureAlgorithms,
RequiredRSASize and PubkeyAuthOptions including max-pk-ok. The minimum RSA
floor is 2048 bits. Authentication allowlists do not share the transport
algorithm recovery rule. Security-key logins requiring unavailable user
presence or verification evidence are denied.

The client checks RevokedHostKeys (plain keys or supported OpenSSH KRL
records), CA signatures and RSA sizes. KnownHostsCommand is invoked as argv
without a shell for ORDER and HOSTNAME, with a five-second timeout and 1 MiB
output limit. Combining it with CheckHostIP=yes is rejected. Reconnects
requiring host policy verification go through the daemon. Explicit client
method order, device or signature policies that require SSH2 select it in
automatic mode and produce an error on incompatible forced transports.

### Isolated regression checks

The Linux checks use synthetic credentials, private PAM services and loopback.
Run as an ordinary user with unprivileged user namespaces and subordinate
UID/GID ranges available.

```sh
nix develop -c cargo build --locked -p oxsshd -p oxssh
nix develop -c python3 scripts/check_pam_login.py target/debug
nix develop -c python3 scripts/check_pam_exec.py target/debug
nix develop -c python3 scripts/check_client_host_trust.py target/debug
```
