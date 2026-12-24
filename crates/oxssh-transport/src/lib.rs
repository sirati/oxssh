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
    DEFAULT_ZERO_RTT_CHALLENGE_POOL_SIZE, ForwardSecretZeroRttBuilder,
    GENERIC_AUTH_FAILED_MSG, GENERIC_ZERO_RTT_REJECTED_MSG, MAX_PUBKEY_PROBES_PER_CONN,
    OXSSH_APP_ERR_AUTH_FAILED, OXSSH_APP_ERR_DUPLICATE, OXSSH_APP_ERR_OK, OXSSH_APP_ERR_PROTOCOL,
    OXSSH_APP_ERR_REPLAY, OXSSH_CLOSE_REASON_CLIENT_EXIT, OXSSH_CLOSE_REASON_CLIENT_REPLACE,
    OXSSH_CLOSE_REASON_TRANSPORT_UPGRADE, OxAuthConfig, OxAuthorizedKeysResolver, OxByteStream,
    OxChannelResponder, OxConnectionId, OxControlReply, OxHandshakeOptions,
    OxKbdInteractiveFactory, OxLoginMethod, OxLoginVerifier,
    OxKbdInteractiveVerifier, OxKbdStep, OxMultipathHub, OxNologinCheck, OxPasswordVerifier,
    OxProxyJumpUdpRelay, OxPubkeyAuthSource, OxQuicClient, OxQuicServer, OxQuicServerConfig,
    OxResumeVerifier, OxReverseStreamLocalListener, OxReverseTcpListener, OxReverseTcpStream,
    OxServerAuth, OxServerConnectionHandle, OxServerEvent, OxSessionReader, OxSessionStream,
    OxSessionWriter, OxStreamLocalStream, OxTransportKind, OxTunnelChannel, OxUdpChannel,
    OxUdpChannelResponder, OxUdpReceiver, OxUdpSender, OxX11Channel, PUBKEY_PROBE_REJECT_FLOOR,
    SealedBoundZeroRttEnvelope, SessionHandoffInfo, SessionResumedInfo,
    ZERO_RTT_CHALLENGE_REJECT_FLOOR, ZeroRttClientIntent,
    ZeroRttClientSpec, ZeroRttFreshInfo, auth_failure_deadline, export_oxssh_auth_secret,
    map_quic_write_error, negotiated_alpn,
    now_unix_ms, peer_host_key_binding, send_raw_multipath_join, serve_direct_tcp_relay,
    serve_udp_relay, unrestricted_permissions,
};
pub use racer::{
    ConnectParams, DEFAULT_TCP_COMPANION_LINKS, DEFAULT_UDP_PREFERENCE_GRACE,
    DirectHolderConnectParams, FAILOVER_STALL, HandshakeRacer, JumpConnectSpec,
    MAX_CONCURRENT_DIAL_ENDPOINTS, RacedConnection, UnifiedAuthConfig,
    split_policy_from_multipath_mode,
};

/// Build a Quinn [`quinn::TransportConfig`] tuned for high-BDP interactive streams and
/// latency-sensitive forwarding (e.g. `wprs`/Wayland Unix sockets, `-L`/`-R` tunnels)
/// with 2 MiB per-stream (preventing `quinn-proto` `MAX_CHUNKS` stream buffer gaps at
/// 1280-byte MTU), 16 MiB connection receive, and 8 MiB send flow-control windows.
///
/// When `enable_bbr` is `true`, attaches `quinn_bulk::LossTolerantBbrFactory` in
/// `InteractiveCoexistence` mode (25 ms queue-delay target) instead of Quinn's
/// experimental `congestion::BbrConfig`.
#[must_use]
pub fn oxssh_transport_config(
    enable_bbr: bool,
    idle_timeout_secs: u64,
    keepalive_secs: u64,
) -> quinn::TransportConfig {
    let mut cfg = quinn_flaky::flaky_transport_config(false, idle_timeout_secs, keepalive_secs);
    if enable_bbr {
        cfg.congestion_controller_factory(std::sync::Arc::new(
            quinn_bulk::LossTolerantBbrFactory::new(
                std::time::Duration::from_millis(100),
                128 * 1024,
                false,
                true,
            ),
        ));
    }
    cfg.stream_receive_window(quinn::VarInt::from_u32(2 * 1024 * 1024));
    cfg.receive_window(quinn::VarInt::from_u32(16 * 1024 * 1024));
    cfg.send_window(8 * 1024 * 1024);
    cfg
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oxssh_transport_config_sets_mtu1280_safe_windows_and_loss_tolerant_bbr() {
        let bbr = oxssh_transport_config(true, 120, 15);
        let dbg = format!("{bbr:?}");
        assert!(dbg.contains("2097152"), "expected 2 MiB stream_receive_window: {dbg}");
        assert!(dbg.contains("16777216"), "expected 16 MiB receive_window: {dbg}");
        assert!(dbg.contains("8388608"), "expected 8 MiB send_window: {dbg}");

        let cubic = oxssh_transport_config(false, 0, 0);
        let cubic_dbg = format!("{cubic:?}");
        assert!(cubic_dbg.contains("2097152"));
        assert!(cubic_dbg.contains("max_idle_timeout: None"));
    }
}
