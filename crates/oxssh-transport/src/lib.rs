//! Unified dual-protocol transport engine, lock-free DDoS defense actor, native
//! `"oxssh/1"` QUIC client/server driver, dual-UDP+TCP handshake racer, 4-topology
//! `ProxyJump` engine (including 20-link in-process `oxssh-udpmux`), and dual UDP+TCP
//! demultiplexing server listener.
//!
//! # Architectural Guarantees
//! - `#![forbid(unsafe_code)]`: zero unsafe code.
//! - Zero locks: never uses `Mutex` or `RwLock` anywhere; all shared mutable state lives
//!   inside single-owner Tokio actor tasks communicating via `mpsc`, `oneshot`, and `watch`.

#![forbid(unsafe_code)]

mod bulk_dcid;
pub mod bulk_sidecar;
pub mod ddos;
pub mod dual_listener;
pub mod oxssh_quic;
pub mod racer;
pub mod replay_stream;
mod trusted_relay;
pub use trusted_relay::{BulkSidecarServerHandle, serve_trusted_relay};

pub use bulk_sidecar::{
    BulkSidecarClientHandle, BulkSidecarRegistry, DEFAULT_BULK_GRANT_TTL,
    ExtensionNegotiateAnswer, NegotiatedExtensions, TrustedRelayTicket, VerifiedBulkSidecarGrant,
    compute_bulk_binding_mac, compute_relay_ticket_mac, peer_leaf_cert_sha256,
    relay_outcome_accepted, run_trusted_relay_bridge, verify_and_decrypt_relayed_chunk,
};

pub use ddos::{DdosActor, DdosConfig, DdosHandle, DdosMetrics, PenaltyKind, PenaltyStatus, StartupPermit};
pub use dual_listener::{
    DEFAULT_TCP_PEEK_TIMEOUT, DualServer, DualServerBackends, DualServerConfig, DualServerSenders,
};
pub use oxssh_quic::{
    AuthMethodsQueryRequest, BondedPathInfo, DEFAULT_AUTH_FAILURE_FLOOR, DEFAULT_HANDSHAKE_TIMEOUT,
    DEFAULT_ZERO_RTT_CHALLENGE_POOL_SIZE,
    GENERIC_AUTH_FAILED_MSG, GENERIC_ZERO_RTT_REJECTED_MSG, MAX_PUBKEY_PROBES_PER_CONN,
    OXSSH_APP_ERR_AUTH_FAILED, OXSSH_APP_ERR_DUPLICATE, OXSSH_APP_ERR_OK, OXSSH_APP_ERR_PROTOCOL,
    OXSSH_APP_ERR_REPLAY, OxAuthConfig, OxAuthorizedKeysResolver, OxByteStream,
    OxChannelResponder, OxConnectionId, OxControlReply, OxHandshakeOptions,
    OxKbdInteractiveFactory, OxLoginMethod, OxLoginVerifier,
    OxKbdInteractiveVerifier, OxKbdStep, OxMultipathHub, OxNologinCheck, OxPasswordVerifier,
    OxProxyJumpUdpRelay, OxPubkeyAuthSource, OxQuicClient, OxQuicServer, OxQuicServerConfig,
    OxResumeVerifier, OxReverseStreamLocalListener, OxReverseTcpListener, OxReverseTcpStream,
    OxServerAuth, OxServerConnectionHandle, OxServerEvent, OxSessionReader, OxSessionStream,
    OxSessionWriter, OxStreamLocalStream, OxTransportKind, OxTunnelChannel, OxUdpChannel,
    OxUdpChannelResponder, OxUdpReceiver, OxUdpSender, OxX11Channel, PUBKEY_PROBE_REJECT_FLOOR,
    SessionHandoffInfo, SessionResumedInfo, ZERO_RTT_CHALLENGE_REJECT_FLOOR, ZeroRttClientIntent,
    ZeroRttClientSpec, ZeroRttFreshInfo, auth_failure_deadline, export_oxssh_auth_secret,
    map_quic_write_error, negotiated_alpn,
    now_unix_ms, peer_host_key_binding, send_raw_multipath_join, serve_direct_tcp_relay,
    serve_udp_relay, unrestricted_permissions,
};
pub use racer::{
    ConnectParams, DEFAULT_TCP_COMPANION_LINKS, DEFAULT_UDP_PREFERENCE_GRACE,
    DirectHolderConnectParams, HandshakeRacer, JumpConnectSpec, MAX_CONCURRENT_DIAL_ENDPOINTS,
    RacedConnection, UnifiedAuthConfig, split_policy_from_multipath_mode,
};

/// Build a Quinn [`quinn::TransportConfig`] tuned for high-BDP interactive streams and
/// latency-sensitive forwarding (e.g. `wprs`/Wayland Unix sockets, `-L`/`-R` tunnels)
/// with 16 MiB per-stream and 32 MiB connection flow-control windows.
#[must_use]
pub fn oxssh_transport_config(
    enable_bbr: bool,
    idle_timeout_secs: u64,
    keepalive_secs: u64,
) -> quinn::TransportConfig {
    let mut cfg = quinn_flaky::flaky_transport_config(enable_bbr, idle_timeout_secs, keepalive_secs);
    cfg.stream_receive_window(quinn::VarInt::from_u32(16 * 1024 * 1024));
    cfg.receive_window(quinn::VarInt::from_u32(32 * 1024 * 1024));
    cfg.send_window(16 * 1024 * 1024);
    cfg
}
