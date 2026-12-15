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

pub mod ddos;
pub mod dual_listener;
pub mod oxssh_quic;
pub mod racer;

pub use ddos::{DdosActor, DdosConfig, DdosHandle, DdosMetrics, PenaltyKind, PenaltyStatus, StartupPermit};
pub use dual_listener::{
    DEFAULT_TCP_PEEK_TIMEOUT, DualServer, DualServerBackends, DualServerConfig, DualServerSenders,
};
pub use oxssh_quic::{
    DEFAULT_HANDSHAKE_TIMEOUT, DEFAULT_ZERO_RTT_CHALLENGE_POOL_SIZE, OXSSH_APP_ERR_AUTH_FAILED,
    OXSSH_APP_ERR_DUPLICATE, OXSSH_APP_ERR_OK, OXSSH_APP_ERR_PROTOCOL, OXSSH_APP_ERR_REPLAY,
    OxAuthConfig, OxAuthorizedKeysResolver, OxByteStream, OxChannelResponder, OxConnectionId,
    OxControlReply, OxHandshakeOptions, OxKbdInteractiveVerifier, OxKbdStep, OxMultipathHub,
    OxPasswordVerifier, OxProxyJumpUdpRelay, OxPubkeyAuthSource, OxQuicClient, OxQuicServer,
    OxQuicServerConfig, OxResumeVerifier, OxReverseStreamLocalListener, OxReverseTcpListener,
    OxReverseTcpStream, OxServerAuth, OxServerConnectionHandle, OxServerEvent, OxSessionReader,
    OxSessionStream, OxSessionWriter, OxStreamLocalStream, OxTransportKind, OxTunnelChannel,
    OxUdpChannel, OxUdpChannelResponder, OxUdpReceiver, OxUdpSender, OxX11Channel,
    SessionHandoffInfo, SessionResumedInfo, ZeroRttClientIntent, ZeroRttClientSpec,
    ZeroRttFreshInfo, export_oxssh_auth_secret, map_quic_write_error, negotiated_alpn,
    now_unix_ms, peer_host_key_binding, send_raw_multipath_join, serve_direct_tcp_relay,
    serve_udp_relay, unrestricted_permissions,
};
pub use racer::{
    ConnectParams, DEFAULT_TCP_COMPANION_LINKS, DEFAULT_UDP_PREFERENCE_GRACE,
    DirectHolderConnectParams, HandshakeRacer, JumpConnectSpec, MAX_CONCURRENT_DIAL_ENDPOINTS,
    RacedConnection, UnifiedAuthConfig, split_policy_from_multipath_mode,
};
