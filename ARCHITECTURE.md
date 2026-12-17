# OxSSH Architecture

OxSSH (`oxssh` / `oxsshd`) is a cross-platform (Linux, macOS, Windows), lock-free, async Tokio Rust replacement for OpenSSH (`ssh` and `sshd`) with a native QUIC transport protocol (`oxssh/1`), SSH3 (`h3`) interoperability, full standard SSHv2 fallback (`russh` with post-quantum hybrid KEX), flaky-link packet duplication, 0-RTT anti-replay reconnect, persistent restart-surviving sessions, and an in-process 20-link UDP-over-TCP multiplexer for ProxyJump through plain SSH bastions.

## Protocol judgment: why `oxssh/1` over QUIC with ALPN `["oxssh/1", "h3"]` + TCP SSHv2

SSH3 (`draft-michel-remote-terminal-http3`) was evaluated as the primary protocol and rejected for core transport for five concrete reasons:

1. HTTP/3 Extended CONNECT adds QPACK and HTTP framing complexity, extra round trips, and parser attack surface that does not serve interactive SSH.
2. SSH3 ties server trust to X.509 certificates and secret URL paths instead of native SSH host keys, `known_hosts`, and OpenSSH certificates.
3. SSH3 binds session lifetime to the HTTP/3 CONNECT stream; connections cannot cleanly survive server restarts or prolonged outages with exact byte replay.
4. SSH3 has no native protocol support for X11 forwarding, TUN/TAP (`-w`), Unix domain sockets (`streamlocal`), `ObscureKeystrokeTiming`, or adaptive wire-level packet duplication under high loss.
5. The upstream draft and reference repo (`francoismichel/ssh3`) stalled in 2024 and forks have already diverged.

Instead, OxSSH uses **TLS 1.3 ALPN negotiation** on UDP plus **parallel TCP SSHv2**:
- On UDP, the client advertises ALPN `["oxssh/1", "h3"]`.
  - Against `oxsshd`, ALPN selects `"oxssh/1"` in 1 RTT (or 0-RTT on known hosts / reconnect).
  - Against a vanilla SSH3/SSHOQ server, ALPN selects `"h3"` and `oxssh-ssh3` speaks standard SSH3 over HTTP/3 Extended CONNECT.
- In parallel over TCP, the client initiates a standard SSHv2 handshake (`oxssh-ssh2` with `mlkem768x25519-sha256` and `sntrup761x25519-sha512`). Against any vanilla OpenSSH server or when UDP is blocked, TCP SSHv2 completes seamlessly.

## Dual-UDP + TCP raced handshake and secure 0-RTT

When connecting to a host:
1. Client generates a fresh 128-bit `handshake_id` and opens:
   - Two independent UDP sockets (`attempt_idx = 0` and `attempt_idx = 1`) carrying QUIC Initial (and 0-RTT early data when a server host key or resume ticket is known).
   - One TCP socket initiating standard SSHv2 (with an optional fallback correlation tag).
2. The 0-RTT pre-encrypted payload is sealed to the server's known SSH host public key (derived X25519 + HKDF-SHA256 + ChaCha20-Poly1305) or a previously issued session resume secret. Its authenticated plaintext carries:
   - `handshake_id: [u8; 16]`
   - `attempt_idx: u8` (`0` or `1`)
   - `timestamp_ms: u64` (enforced within a strict replay window)
   - `client_nonce: [u8; 16]`
   - `intent`: session resume token (with last acked byte offset) or pre-authenticated fresh session proof.
3. On `oxsshd`, a lock-free **Replay & Dedup Actor** tracks:
   - Legacy early messages must carry a timestamp after cache initialization and no later than server time. This assumes a non-regressing clock. The default forward-secret challenge pool is RAM-only.
   - Single-use `(handshake_id, attempt_idx)` replay set within the time window.
   - Winner deduplication map keyed by `handshake_id`.
   - First valid attempt creates or attaches the session; the second redundant attempt with the same `handshake_id` is gracefully discarded as a benign duplicate (no second session, no DDoS penalty). Any replay of either packet is rejected.

## Adaptive flaky-link redundancy (1x / 2x / 3x)

[quinn-flaky](https://docs.rs/quinn-flaky) implements a lock-free `quinn::AsyncUdpSocket` wrapper (`AdaptiveRedundancySocket`):
- Outer redundancy envelope uses leading byte with RFC 9000 fixed bit `= 0` (`0x20..0x3f`), which never collides with valid QUIC packets (whose fixed bit is `1`). Vanilla QUIC/SSH3 peers bypass the envelope transparently on the same UDP port.
- Receiver runs a 1024-bit sliding deduplication window per peer before passing packets to Quinn, stripping duplicates at O(1) cost while measuring true raw wire packet loss.
- Loss estimator tracks both wire-level drop rate and QUIC path loss stats, adjusting `redundancy_factor` in `{1, 2, 3}` with hysteresis.
- Latency-sensitive / RTT-dependent traffic (handshakes, keystrokes, control frames, small TCP/Unix/Agent forward packets) is transmitted `redundancy_factor` times simultaneously so a single dropped packet does not incur a retransmit RTT.
- Combined with BBR congestion control, stream priorities (`Control > Shell > Forward > Bulk`), and proactive QUIC path migration on IP changes.

## In-process 20-TCP `udpmux` for ProxyJump through plain SSH bastions

When jumping `oxssh -> plain sshd bastion -> oxsshd target`:
- `oxssh-udpmux` opens `N` (default 20) independent in-process Tokio SSHv2 connections (`oxssh-ssh2`, zero subprocesses!) to the bastion, each opening a `direct-tcpip` channel to `target:port` with a `"QMUX"` protocol prefix and 2-byte slot hello.
- `oxsshd`'s TCP listener demultiplexes `"SSH-2.0-"` (standard SSHv2) vs `"QMUX"` (UDP-over-TCP datagram pool feeding `oxsshd`'s QUIC endpoint).
- On the client, `VirtualUdpSocket` implements `quinn::AsyncUdpSocket` over the 20-link actor pool, giving end-to-end QUIC (and native UDP forwarding) across the plain SSH bastion without single-TCP head-of-line collapse.

## Zero-locks concurrency invariant

No `Mutex`, `RwLock`, or `parking_lot` lock is permitted anywhere in the workspace (`scripts/check_no_locks.sh` enforces this). Tokio actors own shared protocol state and communicate through typed channels. Atomic counters enforce local invariants such as monotonically increasing direct-encryption nonces. The optional persistent challenge vault uses an OS file lock for exclusive process ownership.

## Security & privilege separation

- `#![forbid(unsafe_code)]` workspace-wide (only `oxssh-platform` allows explicitly scoped OS syscall wrappers).
- Optional two-process privilege separation on Unix for the UDP-only network child: unprivileged network/QUIC/SSH parser child vs privileged parent holding host keys and performing user drops (`setgroups`/`setgid`/`setuid`), `closefrom`, and `StrictModes` realpath checks.
- Detached session holders retain the daemon identity for private IPC. On Unix they drop privileges for the authenticated account’s command. The parent binds exec grants to a configuration generation and account, and checks authorized keys again before spawning. See [SECURITY.md](SECURITY.md) for deployment assumptions and limitations.
- DDoS protection actor: QUIC Stateless Retry tokens under flood, `MaxStartups`, per-IP connection rate limiting, OpenSSH-style `PerSourcePenalties` with IPv6 `/64` bucketing, and bounded protocol frames.
