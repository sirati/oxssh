//! Hard safety and DoS bounds enforced across every wire parser and queue.

/// ALPN identifier for the native OxSSH QUIC protocol.
pub const ALPN_OXSSH_V1: &[u8] = b"oxssh/1";

/// ALPN identifier for the dedicated OxSSH bulk-transfer QUIC sidecar (`quinn-bulk`).
pub const ALPN_OXSSH_BULK_V1: &[u8] = b"oxssh-bulk/1";

/// ALPN identifier for HTTP/3 / SSH3 interoperability.
pub const ALPN_HTTP3: &[u8] = b"h3";

/// Post-auth extension name for dedicated `oxssh-bulk/1` sidecar transfers.
pub const EXT_BULK_TRANSPORT_V1: &str = "bulk-transport/1";

/// Post-auth extension name for generic `OxAppTransport v1` rich application transport.
pub const EXT_APP_TRANSPORT_V1: &str = "app-transport/1";

/// Post-auth extension name for opt-in hop-by-hop `TrustedProxyJump` custody relay.
pub const EXT_TRUSTED_PROXY_V1: &str = "trusted-proxy/1";

/// Default per-transfer bulk receive RAM budget in MiB.
pub const DEFAULT_BULK_RAM_MB: u32 = 16;

/// Default per-relay hop custody RAM budget in MiB when `PermitBulkRelay` is enabled.
pub const DEFAULT_RELAY_CUSTODY_RAM_MB: u32 = 16;

/// TCP stream magic prefix for in-process 20-link `oxssh-udpmux` tunnels.
pub const TCP_MAGIC_QMUX: &[u8; 4] = b"QMUX";

/// TCP stream magic prefix for standard SSHv2.
pub const TCP_MAGIC_SSH2: &[u8; 4] = b"SSH-";

/// Default OxSSH dual-stack (UDP + TCP) port when running standalone.
pub const DEFAULT_OXSSH_PORT: u16 = 22;

/// Maximum single control/protocol frame size (4 MiB). Prevents peer-controlled OOM.
pub const MAX_FRAME_BYTES: usize = 4 * 1024 * 1024;

/// Maximum SSH string / wire field allocation (1 MiB).
pub const MAX_WIRE_STRING_BYTES: usize = 1024 * 1024;

/// Maximum single UDP datagram payload size.
pub const MAX_UDP_DATAGRAM_BYTES: usize = 65_507;

/// Maximum safe single-segment datagram budget before fragmentation.
pub const DEFAULT_SAFE_DATAGRAM_MTU: usize = 1200;

/// Maximum 0-RTT pre-encrypted handshake envelope size (16 KiB).
pub const MAX_ZERO_RTT_TOKEN_BYTES: usize = 16 * 1024;

/// Allowed clock skew / replay window for 0-RTT tokens in milliseconds (+/- 30s).
pub const ZERO_RTT_REPLAY_WINDOW_MS: u64 = 30_000;

/// Default number of parallel TCP connections for `oxssh-udpmux` ProxyJump emulation.
pub const DEFAULT_UDPMUX_LINKS: usize = 20;

/// Maximum adaptive packet duplication factor on high-loss links.
pub use quinn_flaky::MAX_REDUNDANCY_FACTOR;

/// Default ring buffer capacity per detached session (2 MiB).
pub const DEFAULT_SESSION_RING_BYTES: usize = 2 * 1024 * 1024;

/// Default session idle survival duration after disconnect (`0` = never time out).
///
/// Server operators can set a finite `SessionTimeout` / `session_timeout_secs` in
/// `oxsshd.toml` to reclaim detached sessions after a bounded idle window.
pub const DEFAULT_SESSION_TIMEOUT_SECS: u64 = 0;

/// Maximum unauthenticated concurrent startups (server DDoS cap).
pub const DEFAULT_MAX_STARTUPS: usize = 64;

/// Maximum unauthenticated concurrent startups per single IP (or IPv6 /64).
pub const DEFAULT_MAX_STARTUPS_PER_IP: usize = 8;

/// Maximum open channels per authenticated connection.
pub const DEFAULT_MAX_CHANNELS_PER_CONN: usize = 512;

/// Only advertised for the built-in SFTP subsystem.
pub const EXT_SFTP_BULK_V1: &str = "sftp-bulk/1";
/// The server can process multiple outstanding SFTP range objects.
pub const EXT_SFTP_PIPELINE_V3: &str = "sftp-pipeline/3";
/// Nonpersistent session names used to claim an already authenticated group of
/// sidecars. The group identifier is scoped to the primary connection.
pub const BULK_SESSION_PREFIX: &str = "oxssh-bulk-v1/";

/// Environment variable carrying the per-session `0600` local IPC socket path
/// exposed by an outer `SessionHolder` for nested inner `oxssh` coordination.
pub const OXSSH_NESTED_SOCK_ENV: &str = "OXSSH_NESTED_SOCK";

pub fn bulk_session_name(rich: bool, group: &[u8]) -> String {
    let kind = if rich { "app" } else { "sftp" };
    format!("{BULK_SESSION_PREFIX}{kind}/{}", hex::encode(group))
}
