//! Native `"oxssh/1"` QUIC client ([`OxQuicClient`]) and server ([`OxQuicServer`]) driver.
//!
//! Architectural guarantees:
//! - `#![forbid(unsafe_code)]`
//! - Zero locks: all shared mutable state lives inside single-owner Tokio actor tasks
//!   communicating over `mpsc`, `oneshot`, and `watch` channels plus lock-free atomics.
//! - Stream prioritization: every QUIC stream explicitly sets `StreamPriority`
//!   (`Control(30) > Shell(20) > Agent(15) > Forward(10) > Tunnel(8) > X11(5) > Bulk(-10)`).
//! - Adaptive flaky-link resilience: spawns [`quinn_flaky::spawn_quinn_loss_feeder`] and
//!   supports proactive connection migration via [`quinn_flaky::migrate_adaptive_endpoint`].
//! - Full authentication: 0-RTT pre-encrypted `ResumeSession` & `FreshConnect`, TLS-exporter-bound
//!   `PublicKey` (with `PublicKeyProbe` first) & OpenSSH user certs, `Password`, and
//!   `KeyboardInteractive`.

use std::any::Any;
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use oxssh_core::{
    ALPN_OXSSH_BULK_V1, ALPN_OXSSH_V1, DEFAULT_MAX_CHANNELS_PER_CONN, EXT_BULK_TRANSPORT_V1, FlakyMetrics,
    HandshakeId, OxError, Result, ResumeSecret, SessionId, StreamPriority, TunnelMode, WindowSize,
    actor::ask,
};
use oxssh_crypto::{
    AuthorizedKeysVerifier, AuthorizedPermissions, ChallengeVerifyOutcome, EmbeddedHostKeyBinding,
    HostKeyPair, OXSSH_TLS_EXPORTER_LABEL, ServerChallengePoolHandle,
    build_pinned_client_tls_config_with_pq, build_tls_binding_sshsig, ct_eq_sha256,
    dummy_ed25519_public_key, dummy_tls_binding_signature, dummy_zero_rtt_fresh_signature,
    extract_and_verify_host_key_binding, format_openssh_pubkey, load_public_key,
    parse_openssh_certificate, parse_openssh_pubkey, sign_tls_binding, sign_zero_rtt_fresh,
    ssh_fingerprint_sha256, tls_binding_signed_data, validate_certificate_keys,
    validate_private_key, validate_public_key, verify_tls_binding, verify_zero_rtt_fresh,
};
use quinn_flaky::{
    AdaptiveRedundancySocket, migrate_adaptive_endpoint, spawn_quinn_loss_feeder,
};
use oxssh_multipath::{
    DeliveredFrame, JoinOutcome, MissingSeqRequest, MultipathBond, MultipathBondConfig,
    MultipathBondHandle, MultipathBondSnapshot, MultipathGroupHandle, MultipathGroupId,
    MultipathGroupRegistry, MultipathJoinPacket, PathId, PathIdentity, PathMetrics, SplitPolicy,
    StripeAck, StripeFrame, TrafficClass, derive_group_secret,
};
use oxssh_proto::{
    AuthMethodPayload, BulkSidecarGrantWire, Capabilities, DedupOutcome, IssuedChallengeWire,
    OXSSH_PROTO_VERSION, OxMessage, SessionSummary, SystemNoticeEvent, SystemNoticeKind,
    ZeroRttEnvelope, ZeroRttIntent, ZeroRttPlaintext, decode_payload, encode_payload,
    open_zero_rtt, read_message, seal_zero_rtt, write_message,
};
use oxssh_ssh2::{
    AgentConnectSpec, InMemoryIdentity, KbdInteractiveCallback, KbdInteractiveChallenge,
    KbdInteractivePrompt, PassphraseCallback, PasswordCallback, connect_agent_client,
    default_authorized_permissions,
};
use rand::RngCore;
use rustls::pki_types::CertificateDer;
use ssh_key::{Certificate, PrivateKey, PublicKey};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tracing::{debug, error};
use zeroize::Zeroizing;

use crate::bulk_sidecar::{
    BulkSidecarClientHandle, BulkSidecarRegistry, ExtensionNegotiateAnswer, NegotiatedExtensions,
    compute_bulk_binding_mac, peer_leaf_cert_sha256,
};
use crate::ddos::{DdosHandle, StartupPermit};

/// QUIC application error code for graceful shutdown.
pub const OXSSH_APP_ERR_OK: u32 = 0;
/// QUIC application error code when a redundant sibling handshake is cleanly deduplicated.
pub const OXSSH_APP_ERR_DUPLICATE: u32 = 1;
/// QUIC application error code for replay or expired 0-RTT rejection.
pub const OXSSH_APP_ERR_REPLAY: u32 = 2;
/// QUIC application error code for authentication rejection.
pub const OXSSH_APP_ERR_AUTH_FAILED: u32 = 3;
/// QUIC application error code for protocol errors.
pub const OXSSH_APP_ERR_PROTOCOL: u32 = 4;

/// Default timeout for control-plane RPCs during handshake and authentication.
pub const DEFAULT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// Default maximum single-use forward-secret 0-RTT challenges issued per `ZeroRttDeviceRegister`.
pub const DEFAULT_ZERO_RTT_CHALLENGE_POOL_SIZE: usize = 16;

/// Default minimum latency floor enforced before writing any rejected `AuthResult` or 0-RTT failure.
pub const DEFAULT_AUTH_FAILURE_FLOOR: Duration = Duration::from_millis(200);

/// Maximum unsigned `PublicKeyProbe` attempts allowed per connection.
pub const MAX_PUBKEY_PROBES_PER_CONN: usize = 64;

/// Uniform minimum pacing floor on rejected unsigned `PublicKeyProbe` requests.
pub const PUBKEY_PROBE_REJECT_FLOOR: Duration = Duration::from_millis(20);

/// Uniform pacing floor across non-accepted forward-secret 0-RTT challenge outcomes.
pub const ZERO_RTT_CHALLENGE_REJECT_FLOOR: Duration = Duration::from_millis(30);

/// Generic pre-auth wire error string for rejected 1-RTT authentication attempts.
pub const GENERIC_AUTH_FAILED_MSG: &str = "authentication failed";

/// Generic pre-auth wire error string for rejected 0-RTT authentication attempts.
pub const GENERIC_ZERO_RTT_REJECTED_MSG: &str = "0-RTT authentication rejected";

/// Compute `started + floor + jitter_0_to_20ms` for uniform auth-failure pacing.
/// Returns `started` without jitter when `floor.is_zero()`.
pub fn auth_failure_deadline(
    started: tokio::time::Instant,
    floor: Duration,
) -> tokio::time::Instant {
    if floor.is_zero() {
        return started;
    }
    let jitter_ms = rand::rng().next_u64() % 21;
    started + floor + Duration::from_millis(jitter_ms)
}

/// Current wall-clock Unix time in milliseconds.
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Extract the negotiated ALPN protocol bytes from a `quinn::Connection`.
pub fn negotiated_alpn(conn: &quinn::Connection) -> Option<Vec<u8>> {
    conn.handshake_data()
        .and_then(|d| d.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .and_then(|h| h.protocol)
}

/// Export the 32-byte RFC 8446 / RFC 5705 TLS 1.3 authentication binding secret from `conn`.
pub fn export_oxssh_auth_secret(conn: &quinn::Connection) -> Result<[u8; 32]> {
    let mut out = [0u8; 32];
    conn.export_keying_material(&mut out, OXSSH_TLS_EXPORTER_LABEL, &[])
        .map_err(|_| OxError::Crypto("TLS 1.3 exporter keying material unavailable".into()))?;
    Ok(out)
}

/// Extract and verify the server's embedded SSH host key binding from a client `quinn::Connection`.
pub fn peer_host_key_binding(conn: &quinn::Connection) -> Result<EmbeddedHostKeyBinding> {
    let certs = conn
        .peer_identity()
        .and_then(|id| id.downcast::<Vec<CertificateDer<'static>>>().ok())
        .ok_or_else(|| OxError::HostKeyMismatch("missing peer TLS certificate chain".into()))?;
    let leaf = certs
        .first()
        .ok_or_else(|| OxError::HostKeyMismatch("empty peer TLS certificate chain".into()))?;
    extract_and_verify_host_key_binding(leaf.as_ref())
}

fn require_primary_alpn(conn: &quinn::Connection) -> Result<()> {
    if negotiated_alpn(conn).as_deref() != Some(ALPN_OXSSH_V1) {
        return Err(OxError::Protocol("expected oxssh/1 ALPN".into()));
    }
    Ok(())
}

fn validate_server_hello(msg: &OxMessage, offered: Capabilities) -> Result<()> {
    if let OxMessage::ServerHello {
        version, accepted, duplicate_winner, capabilities, ..
    } = msg
    {
        if *version != OXSSH_PROTO_VERSION {
            return Err(OxError::Protocol("unsupported ServerHello version".into()));
        }
        if *accepted && (*duplicate_winner || offered.intersect(*capabilities) != *capabilities) {
            return Err(OxError::Protocol("invalid ServerHello negotiation".into()));
        }
    }
    Ok(())
}

#[test]
fn server_hello_must_respect_version_and_client_opt_ins() {
    let offered = Capabilities::client_default();
    let hello = |version, duplicate_winner, capabilities| OxMessage::ServerHello {
        version,
        accepted: true,
        duplicate_winner,
        capabilities,
        server_time_ms: 0,
        banner: None,
        resumed_session: None,
    };
    let v = OXSSH_PROTO_VERSION;
    assert!(validate_server_hello(&hello(v, false, offered), offered).is_ok());
    assert!(validate_server_hello(&hello(v, false, Capabilities::default()), offered).is_ok());
    assert!(validate_server_hello(&hello(v + 1, false, offered), offered).is_err());
    assert!(validate_server_hello(&hello(v, true, offered), offered).is_err());
    assert!(validate_server_hello(&hello(v, false, Capabilities::all()), offered).is_err());
}

fn set_stream_priority(send: &quinn::SendStream, priority: StreamPriority) {
    let _ = send.set_priority(priority.as_i32());
}

fn map_write_err(e: quinn::WriteError) -> OxError {
    OxError::Transport(format!("QUIC stream write failed: {e}"))
}

/// A peer predating the append-only extension tags resets only this bi-stream.
async fn probe_extensions(
    send: &mut (impl AsyncWrite + Unpin),
    recv: &mut (impl AsyncRead + Unpin),
    requested: &[&str],
) -> NegotiatedExtensions {
    use tokio::io::AsyncWriteExt;
    let req = OxMessage::ExtensionNegotiate {
        extensions: requested.iter().map(|s| (*s).to_owned()).collect(),
    };
    if write_message(send, &req).await.is_err() || send.shutdown().await.is_err() {
        return NegotiatedExtensions::default();
    }
    let Ok(OxMessage::ExtensionNegotiateReply { mut supported, bulk_grant }) =
        read_message(recv).await
    else {
        return NegotiatedExtensions::default();
    };
    supported.retain(|ext| requested.contains(&ext.as_str()));
    let bulk_grant = bulk_grant.filter(|_| supported.iter().any(|e| e == EXT_BULK_TRANSPORT_V1));
    NegotiatedExtensions { supported, bulk_grant }
}

#[tokio::test]
async fn bulk_sidecar_legacy_probe_tolerates_reset_and_unrecognized_reply() {
    for reply in [false, true] {
        let (local, mut old) = tokio::io::duplex(128);
        let (mut recv, mut send) = tokio::io::split(local);
        let legacy_peer = async move {
            assert!(matches!(read_message(&mut old).await.unwrap(), OxMessage::ExtensionNegotiate { .. }));
            if reply {
                write_message(&mut old, &OxMessage::ChannelResponse {
                    ok: false, bound_port: None, message: "unsupported".into(),
                }).await.unwrap();
            }
            // Legacy peers can also close the stream without a response.
        };
        let request = probe_extensions(&mut send, &mut recv, &[EXT_BULK_TRANSPORT_V1]);
        let (result, ()) = tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(request, legacy_peer)
        }).await.expect("legacy peer must not wedge extension negotiation");
        assert_eq!(result, NegotiatedExtensions::default());
    }
}

/// Sample live QUIC path RTT, packet loss, and congestion window into [`PathMetrics`].
fn quinn_path_metrics(conn: &quinn::Connection) -> PathMetrics {
    path_sample(conn, (0, 0)).0
}

// Report deltas over a rolling two-second window. Historical outage losses
// should not keep steering traffic away from a recovered path.
fn path_sample(conn: &quinn::Connection, baseline: (u64, u64)) -> (PathMetrics, (u64, u64)) {
    let stats = conn.stats();
    let rtt_us = (stats.path.rtt.as_micros() as u64).max(100);
    let totals = (stats.path.sent_packets, stats.path.lost_packets);
    let sent = totals.0.saturating_sub(baseline.0);
    let lost = totals.1.saturating_sub(baseline.1);
    let loss_ppm = lost
        .saturating_mul(1_000_000)
        .checked_div(sent)
        .unwrap_or(0)
        .min(1_000_000) as u32;
    let cwnd = stats.path.cwnd;
    let goodput_bps = cwnd
        .saturating_mul(1_000_000)
        .checked_div(rtt_us)
        .unwrap_or(1_000_000)
        .max(64_000);
    (PathMetrics {
        rtt_us,
        rtt_var_us: (rtt_us / 10).max(50),
        loss_ppm,
        goodput_bps,
        inflight_bytes: 0,
        cwnd_bytes: cwnd,
        healthy: conn.close_reason().is_none(),
        last_seen_ms: now_unix_ms(),
    }, totals)
}

/// Convert a wire `OxMessage::MultipathStripeAck` into a `MultipathBond` control [`StripeFrame`].
fn stripe_control_frame_from_wire_ack(acked_seq: u64, missing_seqs: Vec<u64>) -> StripeFrame {
    if !missing_seqs.is_empty() {
        MissingSeqRequest {
            stream_id: 0,
            cumulative_ack: acked_seq,
            missing_seqs,
        }
        .into_control_frame()
    } else {
        StripeAck {
            cumulative_seq: acked_seq,
            echoed_seq: None,
            selective_seqs: Vec::new(),
        }
        .into_control_frame()
    }
}

/// Spawn a lightweight lock-free telemetry task feeding Quinn RTT/loss metrics for `path_id`
/// into `bond` until `conn` closes or `shutdown_rx` fires.
fn spawn_multipath_metrics_feeder(
    conn: quinn::Connection,
    bond: MultipathBondHandle,
    path_id: PathId,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut baseline = std::collections::VecDeque::with_capacity(8);
        let mut ticker = tokio::time::interval(Duration::from_millis(250));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = conn.closed() => {
                    break;
                }
                _ = ticker.tick() => {
                    if conn.close_reason().is_some() {
                        break;
                    }
                    let oldest = if baseline.len() == 8 {
                        baseline.pop_front().unwrap_or_default()
                    } else {
                        (0, 0)
                    };
                    let (metrics, sample) = path_sample(&conn, oldest);
                    baseline.push_back(sample);
                    if bond.update_path_metrics(path_id, metrics).await.is_err() {
                        break;
                    }
                }
            }
        }
    })
}

/// Send an arbitrary [`MultipathJoinPacket`] as the first message on a newly connected QUIC
/// connection and return the server's [`OxMessage::MultipathJoinAck`] reply.
///
/// Useful for testing and custom sibling join flows (including deterministic replay verification).
pub async fn send_raw_multipath_join(
    conn: &quinn::Connection,
    packet: &MultipathJoinPacket,
    timeout: Duration,
) -> Result<OxMessage> {
    let (mut send, mut recv) = tokio::time::timeout(timeout, conn.open_bi())
        .await
        .map_err(|_| OxError::Timeout("timed out opening multipath join stream".into()))?
        .map_err(|e| OxError::Transport(format!("failed to open multipath join stream: {e}")))?;
    set_stream_priority(&send, StreamPriority::Control);

    let msg = OxMessage::MultipathJoin {
        handshake_id: packet.handshake_id,
        group_id: packet.group_id.0,
        path_id: packet.path_id.0,
        attempt_idx: packet.attempt_idx,
        timestamp_ms: packet.timestamp_ms,
        join_mac: packet.join_mac,
    };
    tokio::time::timeout(timeout, write_message(&mut send, &msg))
        .await
        .map_err(|_| OxError::Timeout("timed out writing MultipathJoin".into()))??;

    let reply = tokio::time::timeout(timeout, read_message(&mut recv))
        .await
        .map_err(|_| OxError::Timeout("timed out reading MultipathJoinAck".into()))??;
    Ok(reply)
}

// ============================================================================
// Shared Bidirectional Byte Stream (TCP / Stdio / StreamLocal / Agent / X11)
// ============================================================================

/// Lock-free bidirectional `AsyncRead + AsyncWrite + Unpin + Send` stream over a QUIC stream pair.
#[derive(Debug)]
pub struct OxByteStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
}

impl OxByteStream {
    pub fn new(send: quinn::SendStream, recv: quinn::RecvStream) -> Self {
        Self { send, recv }
    }

    /// Update the QUIC stream scheduling priority.
    pub fn set_priority(&self, priority: StreamPriority) {
        set_stream_priority(&self.send, priority);
    }

    /// Underlying QUIC stream ID.
    pub fn stream_id(&self) -> u64 {
        u64::from(self.send.id())
    }

    /// Split into independent `quinn::SendStream` and `quinn::RecvStream` halves.
    pub fn split(self) -> (quinn::SendStream, quinn::RecvStream) {
        (self.send, self.recv)
    }

    /// Finish the outbound half cleanly (send QUIC FIN).
    pub fn finish(&mut self) -> Result<()> {
        self.send
            .finish()
            .map_err(|e| OxError::Transport(format!("QUIC stream finish failed: {e}")))
    }
}

impl AsyncRead for OxByteStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for OxByteStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}

// ============================================================================
// Shared Lock-Free QUIC Datagram Router & UDP Channel (with reliable fallback)
// ============================================================================

enum DgramRouterCmd {
    Register {
        channel_id: u32,
        tx: mpsc::Sender<(String, Vec<u8>)>,
        ack: oneshot::Sender<()>,
    },
    Unregister {
        channel_id: u32,
    },
}

#[derive(Clone)]
struct DatagramDemuxHandle {
    cmd_tx: mpsc::Sender<DgramRouterCmd>,
}

impl DatagramDemuxHandle {
    fn spawn(conn: quinn::Connection, mut shutdown_rx: watch::Receiver<bool>) -> Self {
        let (cmd_tx, mut cmd_rx) = mpsc::channel::<DgramRouterCmd>(128);
        tokio::spawn(async move {
            let mut routes: HashMap<u32, mpsc::Sender<(String, Vec<u8>)>> = HashMap::new();
            loop {
                tokio::select! {
                    biased;
                    res = shutdown_rx.changed() => {
                        if res.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    maybe_cmd = cmd_rx.recv() => {
                        match maybe_cmd {
                            Some(DgramRouterCmd::Register { channel_id, tx, ack }) => {
                                routes.insert(channel_id, tx);
                                let _ = ack.send(());
                            }
                            Some(DgramRouterCmd::Unregister { channel_id }) => {
                                routes.remove(&channel_id);
                            }
                            None => break,
                        }
                    }
                    dgram = conn.read_datagram() => {
                        match dgram {
                            Ok(bytes) => {
                                if let Ok(OxMessage::UdpDatagram { channel_id, peer_addr, payload }) =
                                    decode_payload::<OxMessage>(&bytes)
                                    && let Some(tx) = routes.get(&channel_id)
                                    && tx.try_send((peer_addr, payload)).is_err()
                                    && tx.is_closed()
                                {
                                    // Drop under backpressure (UDP semantics) or closed route.
                                    routes.remove(&channel_id);
                                }
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        });
        Self { cmd_tx }
    }

    async fn register(&self, channel_id: u32, tx: mpsc::Sender<(String, Vec<u8>)>) -> Result<()> {
        let (ack, ack_rx) = oneshot::channel();
        self.cmd_tx
            .send(DgramRouterCmd::Register {
                channel_id,
                tx,
                ack,
            })
            .await
            .map_err(|_| OxError::ActorClosed("datagram demux router closed".into()))?;
        ack_rx
            .await
            .map_err(|_| OxError::ActorClosed("datagram demux router dropped ack".into()))
    }

    fn unregister_nonblocking(&self, channel_id: u32) {
        let _ = self
            .cmd_tx
            .try_send(DgramRouterCmd::Unregister { channel_id });
    }
}

/// Cloneable lock-free sender half of an [`OxUdpChannel`].
///
/// Sends `OxMessage::UdpDatagram` over unreliable QUIC datagrams whenever the encoded frame fits
/// within `conn.max_datagram_size()`, and transparently falls back to the channel's reliable
/// QUIC stream for larger packets (such as 1200+ byte inner QUIC Initial packets during ProxyJump).
#[derive(Clone)]
pub struct OxUdpSender {
    channel_id: u32,
    conn: quinn::Connection,
    fallback_tx: mpsc::Sender<OxMessage>,
    adaptive_socket: Option<watch::Receiver<Option<Arc<AdaptiveRedundancySocket>>>>,
}

impl OxUdpSender {
    pub fn channel_id(&self) -> u32 {
        self.channel_id
    }

    /// Send a UDP datagram payload (optionally tagged with `peer_addr`), choosing QUIC datagram
    /// or reliable stream fallback automatically based on `conn.max_datagram_size()`.
    ///
    /// Unreliable QUIC datagrams explicitly suppress outer redundancy duplication (`1x` only)
    /// so UDP tunnels let the tunneled UDP protocol handle its own drops without wasted duplication.
    pub async fn send(&self, peer_addr: impl Into<String>, payload: Vec<u8>) -> Result<()> {
        let msg = OxMessage::UdpDatagram {
            channel_id: self.channel_id,
            peer_addr: peer_addr.into(),
            payload,
        };
        let encoded = encode_payload(&msg)?;
        if let Some(max_dgram) = self.conn.max_datagram_size()
            && encoded.len() <= max_dgram
        {
            if let Some(ref sock_rx) = self.adaptive_socket
                && let Some(sock) = sock_rx.borrow().as_ref()
            {
                sock.suppress_next_datagram_duplication(encoded.len());
            }
            match self.conn.send_datagram(Bytes::from(encoded)) {
                Ok(()) => return Ok(()),
                Err(quinn::SendDatagramError::TooLarge)
                | Err(quinn::SendDatagramError::UnsupportedByPeer)
                | Err(quinn::SendDatagramError::Disabled) => {
                    // Fall through to reliable stream fallback.
                }
                Err(quinn::SendDatagramError::ConnectionLost(e)) => {
                    return Err(OxError::Transport(format!("QUIC connection lost: {e}")));
                }
            }
        }
        self.fallback_tx
            .send(msg)
            .await
            .map_err(|_| OxError::Transport("UDP fallback stream closed".into()))
    }
}

/// Receiver half of an [`OxUdpChannel`].
pub struct OxUdpReceiver {
    channel_id: u32,
    rx: mpsc::Receiver<(String, Vec<u8>)>,
    demux: DatagramDemuxHandle,
    stop_tx: watch::Sender<bool>,
}

impl OxUdpReceiver {
    pub fn channel_id(&self) -> u32 {
        self.channel_id
    }

    /// Receive the next `(peer_addr, payload)` datagram from either QUIC datagrams or stream fallback.
    pub async fn recv(&mut self) -> Option<(String, Vec<u8>)> {
        self.rx.recv().await
    }

    pub fn close(&self) {
        let _ = self.stop_tx.send(true);
        self.demux.unregister_nonblocking(self.channel_id);
    }
}

impl Drop for OxUdpReceiver {
    fn drop(&mut self) {
        self.close();
    }
}

/// Bidirectional UDP forwarding / ProxyJump channel over QUIC datagrams with reliable stream fallback.
pub struct OxUdpChannel {
    bound_port: Option<u16>,
    sender: OxUdpSender,
    receiver: OxUdpReceiver,
}

impl OxUdpChannel {
    async fn spawn(
        channel_id: u32,
        bound_port: Option<u16>,
        conn: quinn::Connection,
        demux: DatagramDemuxHandle,
        mut send: quinn::SendStream,
        mut recv: quinn::RecvStream,
        adaptive_socket: Option<watch::Receiver<Option<Arc<AdaptiveRedundancySocket>>>>,
    ) -> Result<Self> {
        let (inbound_tx, inbound_rx) = mpsc::channel::<(String, Vec<u8>)>(512);
        demux.register(channel_id, inbound_tx.clone()).await?;

        let (fallback_tx, mut fallback_rx) = mpsc::channel::<OxMessage>(256);
        let (stop_tx, mut stop_rx_w) = watch::channel(false);
        let mut stop_rx_r = stop_tx.subscribe();

        // Reliable stream fallback writer actor.
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    res = stop_rx_w.changed() => {
                        if res.is_err() || *stop_rx_w.borrow() {
                            break;
                        }
                    }
                    maybe_msg = fallback_rx.recv() => {
                        let Some(msg) = maybe_msg else { break; };
                        if write_message(&mut send, &msg).await.is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = send.finish();
        });

        // Reliable stream fallback reader actor.
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    res = stop_rx_r.changed() => {
                        if res.is_err() || *stop_rx_r.borrow() {
                            break;
                        }
                    }
                    res = read_message(&mut recv) => {
                        match res {
                            Ok(OxMessage::UdpDatagram { peer_addr, payload, .. }) => {
                                if inbound_tx.send((peer_addr, payload)).await.is_err() {
                                    break;
                                }
                            }
                            Ok(_) => {}
                            Err(_) => break,
                        }
                    }
                }
            }
        });

        Ok(Self {
            bound_port,
            sender: OxUdpSender {
                channel_id,
                conn,
                fallback_tx,
                adaptive_socket,
            },
            receiver: OxUdpReceiver {
                channel_id,
                rx: inbound_rx,
                demux,
                stop_tx,
            },
        })
    }

    pub fn channel_id(&self) -> u32 {
        self.sender.channel_id
    }

    pub fn bound_port(&self) -> Option<u16> {
        self.bound_port
    }

    pub async fn send(&self, peer_addr: impl Into<String>, payload: Vec<u8>) -> Result<()> {
        self.sender.send(peer_addr, payload).await
    }

    pub async fn recv(&mut self) -> Option<(String, Vec<u8>)> {
        self.receiver.recv().await
    }

    pub fn split(self) -> (OxUdpSender, OxUdpReceiver) {
        (self.sender, self.receiver)
    }
}

// ============================================================================
// Client Auth & 0-RTT Specifications
// ============================================================================

/// 0-RTT pre-encrypted authentication intent attached inside `ClientHello`.
#[derive(Clone)]
#[allow(clippy::large_enum_variant)]
pub enum ZeroRttClientIntent {
    /// Instant 0-RTT reattach to an existing persistent session.
    ResumeSession {
        session_id: SessionId,
        resume_secret: ResumeSecret,
        last_acked_offset: u64,
    },
    /// 0-RTT fresh connect carrying an Ed25519/ECDSA/RSA/ML-DSA signature bound to the server's
    /// static X25519 public key and `(handshake_id, attempt_idx, timestamp_ms, client_nonce)`.
    FreshConnect {
        private_key: PrivateKey,
        initial_command: Option<String>,
        pty: Option<WindowSize>,
    },
}

impl fmt::Debug for ZeroRttClientIntent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ResumeSession {
                session_id,
                last_acked_offset,
                ..
            } => f
                .debug_struct("ZeroRttClientIntent::ResumeSession")
                .field("session_id", session_id)
                .field("last_acked_offset", last_acked_offset)
                .finish(),
            Self::FreshConnect {
                private_key,
                initial_command,
                pty,
            } => f
                .debug_struct("ZeroRttClientIntent::FreshConnect")
                .field("algorithm", &private_key.algorithm())
                .field("initial_command", initial_command)
                .field("pty", pty)
                .finish(),
        }
    }
}

/// Complete client 0-RTT configuration targeting a known server static X25519 public key.
#[derive(Debug, Clone)]
pub struct ZeroRttClientSpec {
    pub server_x25519_pub: [u8; 32],
    pub intent: ZeroRttClientIntent,
}

impl ZeroRttClientSpec {
    /// Build and AEAD-seal a single-use [`ZeroRttEnvelope`] for `(handshake_id, attempt_idx)`.
    pub fn seal_for_attempt(
        &self,
        handshake_id: HandshakeId,
        attempt_idx: u8,
        username: &str,
        timestamp_ms: u64,
    ) -> Result<ZeroRttEnvelope> {
        let mut client_nonce = [0u8; 16];
        rand::rng().fill_bytes(&mut client_nonce);

        let intent = match &self.intent {
            ZeroRttClientIntent::ResumeSession {
                session_id,
                resume_secret,
                last_acked_offset,
            } => ZeroRttIntent::ResumeSession {
                session_id: *session_id,
                resume_secret: resume_secret.clone(),
                last_acked_offset: *last_acked_offset,
            },
            ZeroRttClientIntent::FreshConnect {
                private_key,
                initial_command,
                pty,
            } => {
                let public_key_openssh = format_openssh_pubkey(private_key.public_key())?;
                let signature_blob = sign_zero_rtt_fresh(
                    private_key,
                    handshake_id,
                    attempt_idx,
                    timestamp_ms,
                    &client_nonce,
                    &self.server_x25519_pub,
                    username,
                )?;
                ZeroRttIntent::FreshConnect {
                    public_key_openssh,
                    signature_blob,
                    initial_command: initial_command.clone(),
                    pty: *pty,
                }
            }
        };

        let plaintext = ZeroRttPlaintext {
            handshake_id,
            attempt_idx,
            timestamp_ms,
            client_nonce,
            username: username.to_owned(),
            intent,
        };
        seal_zero_rtt(&plaintext, &self.server_x25519_pub)
    }
}

/// Client authentication configuration for native `oxssh/1` connections.
#[derive(Clone)]
pub struct OxAuthConfig {
    pub username: String,
    pub pubkey_auth: bool,
    pub try_agent: bool,
    pub agent: AgentConnectSpec,
    pub identities_only: bool,
    pub in_memory_keys: Vec<InMemoryIdentity>,
    pub identity_files: Vec<PathBuf>,
    pub certificate_files: Vec<PathBuf>,
    pub passphrase_provider: Option<PassphraseCallback>,
    pub password_auth: bool,
    pub password: Option<Zeroizing<String>>,
    pub password_provider: Option<PasswordCallback>,
    pub kbd_interactive_auth: bool,
    pub kbd_interactive_handler: Option<KbdInteractiveCallback>,
    pub session_resume: Option<(SessionId, ResumeSecret)>,
    /// Additional SSH host identity pin for a live reconnect to the daemon.
    /// A direct holder uses its independently pinned TLS certificate instead.
    pub resume_host_fingerprint: Option<String>,
    pub batch_mode: bool,
}

impl fmt::Debug for OxAuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OxAuthConfig")
            .field("username", &self.username)
            .field("pubkey_auth", &self.pubkey_auth)
            .field("in_memory_keys", &self.in_memory_keys.len())
            .field("identity_files", &self.identity_files.len())
            .field("password_auth", &self.password_auth)
            .field("kbd_interactive_auth", &self.kbd_interactive_auth)
            .field("has_session_resume", &self.session_resume.is_some())
            .finish()
    }
}

impl OxAuthConfig {
    pub fn new(username: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            pubkey_auth: true,
            try_agent: false,
            agent: AgentConnectSpec::Env,
            identities_only: false,
            in_memory_keys: Vec::new(),
            identity_files: Vec::new(),
            certificate_files: Vec::new(),
            passphrase_provider: None,
            password_auth: true,
            password: None,
            password_provider: None,
            kbd_interactive_auth: true,
            kbd_interactive_handler: None,
            session_resume: None,
            resume_host_fingerprint: None,
            batch_mode: false,
        }
    }

    pub fn with_private_key(username: impl Into<String>, private_key: PrivateKey) -> Self {
        let mut cfg = Self::new(username);
        cfg.password_auth = false;
        cfg.kbd_interactive_auth = false;
        cfg.in_memory_keys.push(InMemoryIdentity::key(private_key));
        cfg
    }

    pub fn with_certificate(
        username: impl Into<String>,
        private_key: PrivateKey,
        certificate: Certificate,
    ) -> Self {
        let mut cfg = Self::new(username);
        cfg.password_auth = false;
        cfg.kbd_interactive_auth = false;
        cfg.in_memory_keys
            .push(InMemoryIdentity::with_certificate(private_key, certificate));
        cfg
    }

    pub fn with_password(username: impl Into<String>, password: impl Into<String>) -> Self {
        let mut cfg = Self::new(username);
        cfg.pubkey_auth = false;
        cfg.kbd_interactive_auth = false;
        cfg.password_auth = true;
        cfg.password = Some(Zeroizing::new(password.into()));
        cfg
    }
}

/// Handshake options for [`OxQuicClient::handshake_and_auth`].
#[derive(Clone)]
pub struct OxHandshakeOptions {
    pub handshake_id: HandshakeId,
    pub attempt_idx: u8,
    pub capabilities: Capabilities,
    pub multipath_policy: SplitPolicy,
    pub auth: OxAuthConfig,
    pub zero_rtt: Option<ZeroRttClientSpec>,
    /// Optional pre-sealed 0-RTT envelope (primarily for explicit anti-replay tests).
    pub prebuilt_zero_rtt_envelope: Option<ZeroRttEnvelope>,
    /// Optional pre-sealed forward-secret challenge-pool 0-RTT envelopes (`attempt_idx = 0..K`,
    /// each <= 768 B, all sharing one `handshake_id` from [`oxssh_crypto::ClientChallengeVault`]).
    pub forward_secret_zero_rtt_envelopes: Option<Vec<Vec<u8>>>,
    pub timeout: Duration,
}

impl fmt::Debug for OxHandshakeOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OxHandshakeOptions")
            .field("handshake_id", &self.handshake_id)
            .field("attempt_idx", &self.attempt_idx)
            .field("capabilities", &self.capabilities)
            .field("multipath_policy", &self.multipath_policy)
            .field("has_zero_rtt", &self.zero_rtt.is_some())
            .field(
                "has_prebuilt_zero_rtt",
                &self.prebuilt_zero_rtt_envelope.is_some(),
            )
            .field(
                "forward_secret_zero_rtt_count",
                &self
                    .forward_secret_zero_rtt_envelopes
                    .as_ref()
                    .map_or(0, Vec::len),
            )
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl OxHandshakeOptions {
    pub fn new(auth: OxAuthConfig) -> Self {
        let mut id = [0u8; 16];
        rand::rng().fill_bytes(&mut id);
        Self {
            handshake_id: HandshakeId(id),
            attempt_idx: 0,
            capabilities: Capabilities::client_default(),
            multipath_policy: SplitPolicy::Auto,
            auth,
            zero_rtt: None,
            prebuilt_zero_rtt_envelope: None,
            forward_secret_zero_rtt_envelopes: None,
            timeout: DEFAULT_HANDSHAKE_TIMEOUT,
        }
    }
}

// ============================================================================
// OxQuicClient Session, Forwarding, and Tunnel Handles
// ============================================================================

/// Underlying transport carrying an [`OxQuicClient`] QUIC connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OxTransportKind {
    /// Direct UDP QUIC datagrams.
    #[default]
    DirectUdp,
    /// QUIC tunneled over parallel TCP `"QMUX"` links (`oxssh-udpmux`).
    TcpQmux,
}

/// Live metadata for an active bonded multipath or companion sibling path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BondedPathInfo {
    pub path_id: PathId,
    pub transport_kind: OxTransportKind,
    pub remote_addr: SocketAddr,
    pub is_tcp_companion: bool,
    pub qmux_links: Option<usize>,
    pub rtt_ms: u64,
    pub lost_packets: u64,
    pub tx_datagrams: u64,
    pub rx_datagrams: u64,
}

/// Direct survival endpoint advertised by `oxsshd` for an attached persistent session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionHandoffInfo {
    pub session_id: SessionId,
    pub direct_udp_port: u16,
    pub direct_tcp_port: u16,
    pub holder_cert_sha256: [u8; 32],
}

/// Metadata returned when resuming a persistent server-side session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionResumedInfo {
    pub session_id: SessionId,
    pub replay_from_offset: u64,
    pub truncated: bool,
    pub last_input_seq: u64,
}

/// Write half of a split [`OxSessionStream`].
pub struct OxSessionWriter {
    send: quinn::SendStream,
}

impl OxSessionWriter {
    pub fn set_priority(&self, priority: StreamPriority) {
        set_stream_priority(&self.send, priority);
    }

    pub async fn write_message(&mut self, msg: &OxMessage) -> Result<()> {
        write_message(&mut self.send, msg).await
    }

    pub async fn request_pty(&mut self, term: &str, size: WindowSize, modes: Vec<u8>) -> Result<()> {
        self.write_message(&OxMessage::PtyRequest {
            term: term.to_owned(),
            size,
            modes,
        })
        .await
    }

    pub async fn request_shell(&mut self) -> Result<()> {
        self.write_message(&OxMessage::ShellRequest).await
    }

    pub async fn request_exec(&mut self, command: &str) -> Result<()> {
        self.write_message(&OxMessage::ExecRequest {
            command: command.to_owned(),
        })
        .await
    }

    pub async fn request_subsystem(&mut self, name: &str) -> Result<()> {
        if name.eq_ignore_ascii_case("sftp") {
            self.set_priority(StreamPriority::Bulk);
        }
        self.write_message(&OxMessage::SubsystemRequest {
            name: name.to_owned(),
        })
        .await
    }

    pub async fn set_env(&mut self, key: &str, value: &str) -> Result<()> {
        self.write_message(&OxMessage::EnvRequest {
            key: key.to_owned(),
            value: value.to_owned(),
        })
        .await
    }

    pub async fn window_change(&mut self, size: WindowSize) -> Result<()> {
        self.write_message(&OxMessage::WindowChange { size }).await
    }

    pub async fn send_signal(&mut self, signal: &str) -> Result<()> {
        self.write_message(&OxMessage::SignalRequest {
            signal: signal.to_owned(),
        })
        .await
    }

    pub async fn send_input(&mut self, seq: u64, payload: Vec<u8>) -> Result<()> {
        self.write_message(&OxMessage::SessionInput { seq, payload })
            .await
    }

    pub async fn send_ack(&mut self, acked_offset: u64) -> Result<()> {
        self.write_message(&OxMessage::SessionAck { acked_offset })
            .await
    }

    /// Enable/disable opt-in virtual terminal screen-diff mode or request a full screen resync.
    pub async fn send_screen_diff_control(
        &mut self,
        enabled: bool,
        request_full_resync: bool,
    ) -> Result<()> {
        self.write_message(&OxMessage::ScreenDiffControl {
            enabled,
            request_full_resync,
        })
        .await
    }

    /// Configure opt-in remote shell completion / history assist (and nested passthrough).
    pub async fn send_shell_assist_config(
        &mut self,
        enabled: bool,
        nested_passthrough: bool,
        max_history: u32,
    ) -> Result<()> {
        self.write_message(&OxMessage::ShellAssistConfig {
            enabled,
            nested_passthrough,
            max_history,
        })
        .await
    }

    /// Request bounded on-demand shell/filesystem completion prefetch candidates from the server.
    pub async fn send_shell_assist_prefetch(
        &mut self,
        prefix: String,
        is_filepath: bool,
        max_candidates: u16,
        max_depth: u8,
    ) -> Result<()> {
        self.write_message(&OxMessage::ShellAssistPrefetch {
            prefix,
            is_filepath,
            max_candidates,
            max_depth,
        })
        .await
    }

    pub fn finish(&mut self) -> Result<()> {
        self.send
            .finish()
            .map_err(|e| OxError::Transport(format!("session stream finish failed: {e}")))
    }

    pub fn into_send_stream(self) -> quinn::SendStream {
        self.send
    }
}

/// Read half of a split [`OxSessionStream`].
pub struct OxSessionReader {
    recv: quinn::RecvStream,
}

impl OxSessionReader {
    /// Read the next `OxMessage` on this session stream, returning `Ok(None)` on clean EOF.
    /// Automatically decompresses `SessionData { compressed_zstd: true, .. }` payloads.
    pub async fn recv_message(&mut self) -> Result<Option<OxMessage>> {
        match read_message(&mut self.recv).await {
            Ok(OxMessage::SessionData {
                offset,
                is_stderr,
                compressed_zstd: true,
                payload,
            }) => {
                let raw = zstd::bulk::decompress(&payload, oxssh_core::MAX_FRAME_BYTES)
                    .map_err(|e| OxError::Protocol(format!("zstd decompress failed: {e}")))?;
                Ok(Some(OxMessage::SessionData {
                    offset,
                    is_stderr,
                    compressed_zstd: false,
                    payload: raw,
                }))
            }
            Ok(msg) => Ok(Some(msg)),
            Err(OxError::Io(ref e)) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub fn into_recv_stream(self) -> quinn::RecvStream {
        self.recv
    }
}

/// Full-duplex `oxssh/1` session stream (`StreamPriority::Shell`).
pub struct OxSessionStream {
    writer: OxSessionWriter,
    reader: OxSessionReader,
}

impl OxSessionStream {
    pub fn new(send: quinn::SendStream, recv: quinn::RecvStream) -> Self {
        Self {
            writer: OxSessionWriter { send },
            reader: OxSessionReader { recv },
        }
    }

    pub fn set_priority(&self, priority: StreamPriority) {
        self.writer.set_priority(priority);
    }

    pub async fn write_message(&mut self, msg: &OxMessage) -> Result<()> {
        self.writer.write_message(msg).await
    }

    pub async fn recv_message(&mut self) -> Result<Option<OxMessage>> {
        self.reader.recv_message().await
    }

    pub async fn request_pty(&mut self, term: &str, size: WindowSize, modes: Vec<u8>) -> Result<()> {
        self.writer.request_pty(term, size, modes).await
    }

    pub async fn request_shell(&mut self) -> Result<()> {
        self.writer.request_shell().await
    }

    pub async fn request_exec(&mut self, command: &str) -> Result<()> {
        self.writer.request_exec(command).await
    }

    pub async fn request_subsystem(&mut self, name: &str) -> Result<()> {
        self.writer.request_subsystem(name).await
    }

    pub async fn set_env(&mut self, key: &str, value: &str) -> Result<()> {
        self.writer.set_env(key, value).await
    }

    pub async fn window_change(&mut self, size: WindowSize) -> Result<()> {
        self.writer.window_change(size).await
    }

    pub async fn send_signal(&mut self, signal: &str) -> Result<()> {
        self.writer.send_signal(signal).await
    }

    pub async fn send_input(&mut self, seq: u64, payload: Vec<u8>) -> Result<()> {
        self.writer.send_input(seq, payload).await
    }

    pub async fn send_ack(&mut self, acked_offset: u64) -> Result<()> {
        self.writer.send_ack(acked_offset).await
    }

    /// Enable/disable opt-in virtual terminal screen-diff mode or request a full screen resync.
    pub async fn send_screen_diff_control(
        &mut self,
        enabled: bool,
        request_full_resync: bool,
    ) -> Result<()> {
        self.writer
            .send_screen_diff_control(enabled, request_full_resync)
            .await
    }

    /// Configure opt-in remote shell completion / history assist (and nested passthrough).
    pub async fn send_shell_assist_config(
        &mut self,
        enabled: bool,
        nested_passthrough: bool,
        max_history: u32,
    ) -> Result<()> {
        self.writer
            .send_shell_assist_config(enabled, nested_passthrough, max_history)
            .await
    }

    /// Request bounded on-demand shell/filesystem completion prefetch candidates from the server.
    pub async fn send_shell_assist_prefetch(
        &mut self,
        prefix: String,
        is_filepath: bool,
        max_candidates: u16,
        max_depth: u8,
    ) -> Result<()> {
        self.writer
            .send_shell_assist_prefetch(prefix, is_filepath, max_candidates, max_depth)
            .await
    }

    pub fn finish(&mut self) -> Result<()> {
        self.writer.finish()
    }

    /// Split into independent lock-free writer and reader halves.
    pub fn split(self) -> (OxSessionWriter, OxSessionReader) {
        (self.writer, self.reader)
    }

    /// Unwrap into raw QUIC streams (e.g. for direct SFTP byte-stream subsystems).
    pub fn into_raw_streams(self) -> (quinn::SendStream, quinn::RecvStream) {
        (self.writer.send, self.reader.recv)
    }
}

/// Incoming reverse-forwarded TCP stream accepted from the server (`-R`).
#[derive(Debug)]
pub struct OxReverseTcpStream {
    pub bound_host: String,
    pub bound_port: u16,
    pub peer_host: String,
    pub peer_port: u16,
    pub stream: OxByteStream,
}

/// Active remote TCP forwarding listener registered on an [`OxQuicClient`].
pub struct OxReverseTcpListener {
    client: OxQuicClient,
    bind_host: String,
    bound_port: u16,
    rx: mpsc::Receiver<OxReverseTcpStream>,
}

impl OxReverseTcpListener {
    pub fn bind_host(&self) -> &str {
        &self.bind_host
    }

    pub fn bound_port(&self) -> u16 {
        self.bound_port
    }

    pub async fn accept(&mut self) -> Option<OxReverseTcpStream> {
        self.rx.recv().await
    }

    pub fn into_receiver(self) -> mpsc::Receiver<OxReverseTcpStream> {
        self.rx
    }

    pub async fn cancel(self) -> Result<()> {
        self.client
            .cancel_reverse_tcp(&self.bind_host, self.bound_port)
            .await
    }
}

/// Incoming reverse-forwarded Unix domain socket stream (`-R` streamlocal).
#[derive(Debug)]
pub struct OxStreamLocalStream {
    pub socket_path: String,
    pub stream: OxByteStream,
}

/// Active remote Unix domain socket listener registered on an [`OxQuicClient`].
pub struct OxReverseStreamLocalListener {
    client: OxQuicClient,
    socket_path: String,
    rx: mpsc::Receiver<OxStreamLocalStream>,
}

impl OxReverseStreamLocalListener {
    pub fn socket_path(&self) -> &str {
        &self.socket_path
    }

    pub async fn accept(&mut self) -> Option<OxStreamLocalStream> {
        self.rx.recv().await
    }

    pub fn into_receiver(self) -> mpsc::Receiver<OxStreamLocalStream> {
        self.rx
    }

    pub async fn cancel(self) -> Result<()> {
        self.client.cancel_streamlocal(&self.socket_path).await
    }
}

/// Incoming server-initiated X11 forwarding channel.
#[derive(Debug)]
pub struct OxX11Channel {
    pub origin_addr: String,
    pub origin_port: u16,
    pub stream: OxByteStream,
}

/// Bidirectional TUN/TAP tunnel channel (`StreamPriority::Tunnel`).
pub struct OxTunnelChannel {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
}

impl OxTunnelChannel {
    pub fn new(send: quinn::SendStream, recv: quinn::RecvStream) -> Self {
        Self { send, recv }
    }

    pub async fn send_packet(&mut self, payload: Vec<u8>) -> Result<()> {
        write_message(&mut self.send, &OxMessage::TunnelPacket { payload }).await
    }

    pub async fn recv_packet(&mut self) -> Result<Option<Vec<u8>>> {
        match read_message(&mut self.recv).await {
            Ok(OxMessage::TunnelPacket { payload }) => Ok(Some(payload)),
            Ok(_) => Ok(None),
            Err(OxError::Io(ref e)) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(None),
            Err(e) => Err(e),
        }
    }

    pub fn split(self) -> (quinn::SendStream, quinn::RecvStream) {
        (self.send, self.recv)
    }
}

/// Local loopback UDP relay handle returned by [`OxQuicClient::open_proxy_jump_udp`].
///
/// Downstream QUIC / OxSSH / SSH3 clients dial [`local_addr`](Self::local_addr) directly and
/// their UDP datagrams are tunneled end-to-end through the bastion via QUIC datagrams (with
/// automatic reliable stream fallback for oversized packets such as 1200-byte QUIC Initials).
pub struct OxProxyJumpUdpRelay {
    local_addr: SocketAddr,
    channel_id: u32,
    stop_tx: watch::Sender<bool>,
}

impl fmt::Debug for OxProxyJumpUdpRelay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OxProxyJumpUdpRelay")
            .field("local_addr", &self.local_addr)
            .field("channel_id", &self.channel_id)
            .finish()
    }
}

impl OxProxyJumpUdpRelay {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn channel_id(&self) -> u32 {
        self.channel_id
    }

    pub fn shutdown(self) {
        let _ = self.stop_tx.send(true);
    }
}

impl Drop for OxProxyJumpUdpRelay {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
    }
}

// ============================================================================
// OxQuicClient Control Actor & Inbound Stream Dispatcher
// ============================================================================

type BondInboundTx = mpsc::Sender<(PathId, StripeFrame)>;
type SiblingBondAttachResult = Result<(MultipathBondHandle, BondInboundTx)>;
type ZeroRttChallengeReply = Result<(String, Vec<IssuedChallengeWire>)>;

enum ClientControlCmd {
    Ping {
        reply: oneshot::Sender<Result<Duration>>,
    },
    SendRedundancyFeedback {
        raw_loss_ppm: u32,
        recommended_factor: u8,
    },
    SendKeystrokeChaff {
        padding: Vec<u8>,
    },
    ListSessions {
        reply: oneshot::Sender<Result<Vec<SessionSummary>>>,
    },
    EndSession {
        session_id: SessionId,
        reply: oneshot::Sender<Result<()>>,
    },
    ChannelRpc {
        msg: OxMessage,
        reply: oneshot::Sender<Result<(bool, Option<u16>, String)>>,
    },
    MigrateSocket {
        new_addr: SocketAddr,
        reply: oneshot::Sender<Result<SocketAddr>>,
    },
    RequestMultipathGroup {
        reply: oneshot::Sender<Result<(MultipathGroupId, [u8; 32], PathId)>>,
    },
    RegisterSiblingPath {
        path_id: PathId,
        metrics: PathMetrics,
        out_tx: mpsc::Sender<StripeFrame>,
        keep_alive: Arc<dyn Any + Send + Sync>,
        info: BondedPathInfo,
        endpoint: Option<quinn::Endpoint>,
        socket: Option<Arc<AdaptiveRedundancySocket>>,
        conn: quinn::Connection,
        reply: oneshot::Sender<SiblingBondAttachResult>,
    },
    SiblingClosed {
        path_id: PathId,
    },
    SetMultipathPolicy {
        policy: SplitPolicy,
        reply: oneshot::Sender<Result<()>>,
    },
    GetMultipathBond {
        reply: oneshot::Sender<Option<MultipathBondHandle>>,
    },
    TakeMultipathReceiver {
        reply: oneshot::Sender<Option<mpsc::Receiver<DeliveredFrame>>>,
    },
    RequestZeroRttChallenges {
        client_device_binding: [u8; 32],
        count: u8,
        reply: oneshot::Sender<ZeroRttChallengeReply>,
    },
    AttachKeepAlive {
        guard: Arc<dyn Any + Send + Sync>,
    },
    Shutdown,
}

enum ClientInboundCmd {
    RegisterReverseTcp {
        bind_host: String,
        port: u16,
        tx: mpsc::Sender<OxReverseTcpStream>,
        ack: oneshot::Sender<()>,
    },
    UnregisterReverseTcp {
        bind_host: String,
        port: u16,
    },
    RegisterStreamLocal {
        socket_path: String,
        tx: mpsc::Sender<OxStreamLocalStream>,
        ack: oneshot::Sender<()>,
    },
    UnregisterStreamLocal {
        socket_path: String,
    },
    SetAgentSink {
        tx: mpsc::Sender<OxByteStream>,
        ack: oneshot::Sender<()>,
    },
    SetX11Sink {
        tx: mpsc::Sender<OxX11Channel>,
        ack: oneshot::Sender<()>,
    },
}

enum PendingControlRpc {
    ListSessions(oneshot::Sender<Result<Vec<SessionSummary>>>),
    ChannelResponse(oneshot::Sender<Result<(bool, Option<u16>, String)>>),
    MultipathGroupGrant(oneshot::Sender<Result<(MultipathGroupId, [u8; 32], PathId)>>),
    ZeroRttChallengeReplenish(oneshot::Sender<ZeroRttChallengeReply>),
}

#[derive(Clone)]
struct BondedPathSnapshot {
    socket: Option<Arc<AdaptiveRedundancySocket>>,
    endpoint: Option<quinn::Endpoint>,
    info: BondedPathInfo,
    conn: quinn::Connection,
}

struct ActiveSibling {
    _keep_alive: Arc<dyn Any + Send + Sync>,
    snapshot: BondedPathSnapshot,
}

fn publish_bonded_siblings(
    siblings: &HashMap<PathId, ActiveSibling>,
    tx: &watch::Sender<Vec<BondedPathSnapshot>>,
) {
    let mut snapshots: Vec<BondedPathSnapshot> =
        siblings.values().map(|s| s.snapshot.clone()).collect();
    snapshots.sort_by_key(|s| s.info.path_id.0);
    tx.send_replace(snapshots);
}

struct ClientMultipathState {
    group_id: MultipathGroupId,
    group_secret: [u8; 32],
    primary_path_id: PathId,
    bond: MultipathBondHandle,
    inbound_tx: mpsc::Sender<(PathId, StripeFrame)>,
    delivered_rx: Option<mpsc::Receiver<DeliveredFrame>>,
    primary_out_rx: mpsc::Receiver<StripeFrame>,
    primary_metrics_task: JoinHandle<()>,
    active_siblings: HashMap<PathId, ActiveSibling>,
}

fn normalize_host_key(host: &str) -> String {
    host.trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host.trim())
        .to_ascii_lowercase()
}

fn spawn_client_inbound_dispatcher(
    conn: quinn::Connection,
    mut cmd_rx: mpsc::Receiver<ClientInboundCmd>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        let mut reverse_tcp: HashMap<(String, u16), mpsc::Sender<OxReverseTcpStream>> =
            HashMap::new();
        let mut streamlocal: HashMap<String, mpsc::Sender<OxStreamLocalStream>> = HashMap::new();
        let mut agent_sink: Option<mpsc::Sender<OxByteStream>> = None;
        let mut x11_sink: Option<mpsc::Sender<OxX11Channel>> = None;

        loop {
            tokio::select! {
                biased;
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                maybe_cmd = cmd_rx.recv() => {
                    match maybe_cmd {
                        Some(ClientInboundCmd::RegisterReverseTcp { bind_host, port, tx, ack }) => {
                            reverse_tcp.insert((normalize_host_key(&bind_host), port), tx);
                            let _ = ack.send(());
                        }
                        Some(ClientInboundCmd::UnregisterReverseTcp { bind_host, port }) => {
                            reverse_tcp.remove(&(normalize_host_key(&bind_host), port));
                        }
                        Some(ClientInboundCmd::RegisterStreamLocal { socket_path, tx, ack }) => {
                            streamlocal.insert(socket_path, tx);
                            let _ = ack.send(());
                        }
                        Some(ClientInboundCmd::UnregisterStreamLocal { socket_path }) => {
                            streamlocal.remove(&socket_path);
                        }
                        Some(ClientInboundCmd::SetAgentSink { tx, ack }) => {
                            agent_sink = Some(tx);
                            let _ = ack.send(());
                        }
                        Some(ClientInboundCmd::SetX11Sink { tx, ack }) => {
                            x11_sink = Some(tx);
                            let _ = ack.send(());
                        }
                        None => break,
                    }
                }
                bi = conn.accept_bi() => {
                    let (mut send, mut recv) = match bi {
                        Ok(pair) => pair,
                        Err(_) => break,
                    };
                    let hdr = match read_message(&mut recv).await {
                        Ok(m) => m,
                        Err(_) => {
                            let _ = send.reset(quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL));
                            continue;
                        }
                    };
                    match hdr {
                        OxMessage::ReverseTcpAccepted {
                            bound_host,
                            bound_port,
                            peer_host,
                            peer_port,
                        } => {
                            set_stream_priority(&send, StreamPriority::Forward);
                            let norm = normalize_host_key(&bound_host);
                            let route = reverse_tcp
                                .get(&(norm.clone(), bound_port))
                                .or_else(|| reverse_tcp.get(&("".to_owned(), bound_port)))
                                .or_else(|| reverse_tcp.get(&("0.0.0.0".to_owned(), bound_port)))
                                .or_else(|| reverse_tcp.get(&("::".to_owned(), bound_port)))
                                .or_else(|| {
                                    reverse_tcp
                                        .iter()
                                        .find(|((_, p), _)| *p == bound_port)
                                        .map(|(_, tx)| tx)
                                })
                                .cloned();
                            if let Some(tx) = route {
                                let _ = tx
                                    .send(OxReverseTcpStream {
                                        bound_host,
                                        bound_port,
                                        peer_host,
                                        peer_port,
                                        stream: OxByteStream::new(send, recv),
                                    })
                                    .await;
                            } else {
                                let _ = send.reset(quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL));
                            }
                        }
                        OxMessage::StreamLocalAccepted { socket_path } => {
                            set_stream_priority(&send, StreamPriority::Forward);
                            if let Some(tx) = streamlocal.get(&socket_path).cloned() {
                                let _ = tx
                                    .send(OxStreamLocalStream {
                                        socket_path,
                                        stream: OxByteStream::new(send, recv),
                                    })
                                    .await;
                            } else {
                                let _ = send.reset(quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL));
                            }
                        }
                        OxMessage::AgentChannelOpen => {
                            set_stream_priority(&send, StreamPriority::Agent);
                            if let Some(ref tx) = agent_sink {
                                let _ = tx.send(OxByteStream::new(send, recv)).await;
                            } else {
                                let _ = send.reset(quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL));
                            }
                        }
                        OxMessage::X11ChannelOpen {
                            origin_addr,
                            origin_port,
                        } => {
                            set_stream_priority(&send, StreamPriority::X11);
                            if let Some(ref tx) = x11_sink {
                                let _ = tx
                                    .send(OxX11Channel {
                                        origin_addr,
                                        origin_port,
                                        stream: OxByteStream::new(send, recv),
                                    })
                                    .await;
                            } else {
                                let _ = send.reset(quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL));
                            }
                        }
                        _ => {
                            let _ = send.reset(quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL));
                        }
                    }
                }
            }
        }
    });
}

/// Dedicated non-cancelled reader task for `quinn::RecvStream` so `read_message` is never
/// dropped mid-frame inside a `tokio::select!` loop.
fn spawn_ox_message_reader(
    mut recv: quinn::RecvStream,
) -> (mpsc::Receiver<Result<OxMessage>>, JoinHandle<()>) {
    let (tx, rx) = mpsc::channel(128);
    let task = tokio::spawn(async move {
        loop {
            let res = read_message(&mut recv).await;
            let stop = res.is_err();
            if tx.send(res).await.is_err() || stop {
                break;
            }
        }
    });
    (rx, task)
}

#[allow(clippy::too_many_arguments)]
fn spawn_client_control_actor(
    conn: quinn::Connection,
    handshake_id: HandshakeId,
    mut current_policy: SplitPolicy,
    endpoint: Option<quinn::Endpoint>,
    mut adaptive_socket: Option<Arc<AdaptiveRedundancySocket>>,
    mut loss_feeder: Option<JoinHandle<()>>,
    mut ctrl_send: quinn::SendStream,
    ctrl_recv: quinn::RecvStream,
    mut cmd_rx: mpsc::Receiver<ClientControlCmd>,
    restart_tx: watch::Sender<Option<u32>>,
    system_notice_tx: broadcast::Sender<SystemNoticeEvent>,
    handoff_tx: watch::Sender<Option<SessionHandoffInfo>>,
    handoffs_tx: watch::Sender<Arc<HashMap<SessionId, SessionHandoffInfo>>>,
    metrics_tx: watch::Sender<FlakyMetrics>,
    socket_watch_tx: watch::Sender<Option<Arc<AdaptiveRedundancySocket>>>,
    bonded_paths_tx: watch::Sender<usize>,
    bonded_sibling_paths_tx: watch::Sender<Vec<BondedPathSnapshot>>,
    tcp_companion_tx: watch::Sender<bool>,
    policy_tx: watch::Sender<SplitPolicy>,
    group_id_tx: watch::Sender<Option<MultipathGroupId>>,
    shutdown_tx: watch::Sender<bool>,
) {
    tokio::spawn(async move {
        let mut next_ping_id = 1u64;
        let mut pending_pings: HashMap<u64, (Instant, oneshot::Sender<Result<Duration>>)> =
            HashMap::new();
        let mut pending_rpcs: VecDeque<PendingControlRpc> = VecDeque::new();
        let mut keep_alives: Vec<Arc<dyn Any + Send + Sync>> = Vec::new();
        let mut handoffs_map: HashMap<SessionId, SessionHandoffInfo> = HashMap::new();
        let mut sock_metrics_rx = adaptive_socket.as_ref().map(|s| s.subscribe_metrics());
        let mut multipath: Option<ClientMultipathState> = None;
        let (mut ctrl_in_rx, ctrl_reader_task) = spawn_ox_message_reader(ctrl_recv);

        loop {
            tokio::select! {
                biased;

                maybe_cmd = cmd_rx.recv() => {
                    let Some(cmd) = maybe_cmd else { break; };
                    match cmd {
                        ClientControlCmd::Ping { reply } => {
                            let id = next_ping_id;
                            next_ping_id = next_ping_id.wrapping_add(1);
                            let msg = OxMessage::Ping {
                                id,
                                sent_ms: now_unix_ms(),
                            };
                            if let Err(e) = write_message(&mut ctrl_send, &msg).await {
                                let _ = reply.send(Err(e));
                                break;
                            }
                            pending_pings.insert(id, (Instant::now(), reply));
                        }
                        ClientControlCmd::SendRedundancyFeedback {
                            raw_loss_ppm,
                            recommended_factor,
                        } => {
                            let msg = OxMessage::RedundancyFeedback {
                                raw_loss_ppm,
                                recommended_factor,
                            };
                            if write_message(&mut ctrl_send, &msg).await.is_err() {
                                break;
                            }
                        }
                        ClientControlCmd::SendKeystrokeChaff { padding } => {
                            let msg = OxMessage::KeystrokeChaff { padding };
                            if write_message(&mut ctrl_send, &msg).await.is_err() {
                                break;
                            }
                        }
                        ClientControlCmd::ListSessions { reply } => {
                            if let Err(e) = write_message(&mut ctrl_send, &OxMessage::SessionListRequest).await {
                                let _ = reply.send(Err(e));
                                break;
                            }
                            pending_rpcs.push_back(PendingControlRpc::ListSessions(reply));
                        }
                        ClientControlCmd::EndSession { session_id, reply } => {
                            let res = write_message(&mut ctrl_send, &OxMessage::SessionEnd { session_id }).await;
                            let failed = res.is_err();
                            let _ = reply.send(res);
                            if failed {
                                break;
                            }
                        }
                        ClientControlCmd::ChannelRpc { msg, reply } => {
                            if let Err(e) = write_message(&mut ctrl_send, &msg).await {
                                let _ = reply.send(Err(e));
                                break;
                            }
                            pending_rpcs.push_back(PendingControlRpc::ChannelResponse(reply));
                        }
                        ClientControlCmd::MigrateSocket { new_addr, reply } => {
                            let res = match (&endpoint, &adaptive_socket) {
                                (Some(ep), Some(prev)) => {
                                    match migrate_adaptive_endpoint(ep, new_addr, prev) {
                                        Ok(new_sock) => {
                                            if let Some(old_feeder) = loss_feeder.take() {
                                                old_feeder.abort();
                                            }
                                            loss_feeder = Some(spawn_quinn_loss_feeder(
                                                conn.clone(),
                                                Arc::clone(&new_sock),
                                            ));
                                            sock_metrics_rx = Some(new_sock.subscribe_metrics());
                                            metrics_tx.send_replace(new_sock.metrics());
                                            let bound = new_sock.local_addr().unwrap_or(new_addr);
                                            adaptive_socket = Some(Arc::clone(&new_sock));
                                            socket_watch_tx.send_replace(Some(new_sock));
                                            Ok(bound)
                                        }
                                        Err(e) => Err(OxError::Io(e)),
                                    }
                                }
                                (Some(ep), None) => {
                                    match quinn_flaky::rebind_endpoint_for_migration(ep, new_addr) {
                                        Ok(()) => Ok(ep.local_addr().unwrap_or(new_addr)),
                                        Err(e) => Err(OxError::Io(e)),
                                    }
                                }
                                (None, _) => Err(OxError::Unsupported(
                                    "cannot migrate socket: endpoint is not owned by client".into(),
                                )),
                            };
                            let _ = reply.send(res);
                        }
                        ClientControlCmd::RequestMultipathGroup { reply } => {
                            if let Some(ref mp) = multipath {
                                let _ = reply.send(Ok((
                                    mp.group_id,
                                    mp.group_secret,
                                    mp.primary_path_id,
                                )));
                            } else {
                                if let Err(e) = write_message(
                                    &mut ctrl_send,
                                    &OxMessage::MultipathGroupRequest { handshake_id },
                                )
                                .await
                                {
                                    let _ = reply.send(Err(e));
                                    break;
                                }
                                pending_rpcs
                                    .push_back(PendingControlRpc::MultipathGroupGrant(reply));
                            }
                        }
                        ClientControlCmd::RegisterSiblingPath {
                            path_id,
                            metrics,
                            out_tx,
                            keep_alive,
                            info,
                            socket: sibling_socket,
                            endpoint: sibling_endpoint,
                            conn: sibling_conn,
                            reply,
                        } => {
                            if let Some(ref mut mp) = multipath {
                                match mp.bond.add_path(path_id, metrics, out_tx).await {
                                    Ok(()) => {
                                        mp.active_siblings.insert(
                                            path_id,
                                            ActiveSibling {
                                                _keep_alive: keep_alive,
                                                snapshot: BondedPathSnapshot {
                                                    info,
                                                    socket: sibling_socket,
                                                    endpoint: sibling_endpoint,
                                                    conn: sibling_conn,
                                                },
                                            },
                                        );
                                        bonded_paths_tx.send_replace(1 + mp.active_siblings.len());
                                        publish_bonded_siblings(
                                            &mp.active_siblings,
                                            &bonded_sibling_paths_tx,
                                        );
                                        let has_tcp = mp
                                            .active_siblings
                                            .values()
                                            .any(|sib| sib.snapshot.info.is_tcp_companion);
                                        tcp_companion_tx.send_replace(has_tcp);
                                        let _ = reply.send(Ok((
                                            mp.bond.clone(),
                                            mp.inbound_tx.clone(),
                                        )));
                                    }
                                    Err(e) => {
                                        let _ = reply.send(Err(e));
                                    }
                                }
                            } else {
                                let _ = reply.send(Err(OxError::Protocol(
                                    "multipath group must be requested before attaching sibling paths"
                                        .into(),
                                )));
                            }
                        }
                        ClientControlCmd::SiblingClosed { path_id } => {
                            if let Some(ref mut mp) = multipath {
                                mp.active_siblings.remove(&path_id);
                                bonded_paths_tx.send_replace(1 + mp.active_siblings.len());
                                publish_bonded_siblings(
                                    &mp.active_siblings,
                                    &bonded_sibling_paths_tx,
                                );
                                let has_tcp = mp
                                    .active_siblings
                                    .values()
                                    .any(|sib| sib.snapshot.info.is_tcp_companion);
                                tcp_companion_tx.send_replace(has_tcp);
                                let _ = mp.bond.mark_path_dead(path_id).await;
                            }
                        }
                        ClientControlCmd::SetMultipathPolicy { policy, reply } => {
                            current_policy = policy.clone();
                            policy_tx.send_replace(policy.clone());
                            let res = if let Some(ref mp) = multipath {
                                mp.bond.set_policy(policy).await
                            } else {
                                Ok(())
                            };
                            let _ = reply.send(res);
                        }
                        ClientControlCmd::GetMultipathBond { reply } => {
                            let _ = reply.send(multipath.as_ref().map(|mp| mp.bond.clone()));
                        }
                        ClientControlCmd::TakeMultipathReceiver { reply } => {
                            let _ = reply.send(
                                multipath.as_mut().and_then(|mp| mp.delivered_rx.take()),
                            );
                        }
                        ClientControlCmd::RequestZeroRttChallenges {
                            client_device_binding,
                            count,
                            reply,
                        } => {
                            let msg = OxMessage::ZeroRttDeviceRegister {
                                client_device_binding,
                                requested_count: count,
                            };
                            if let Err(e) = write_message(&mut ctrl_send, &msg).await {
                                let _ = reply.send(Err(e));
                                break;
                            }
                            pending_rpcs
                                .push_back(PendingControlRpc::ZeroRttChallengeReplenish(reply));
                        }
                        ClientControlCmd::AttachKeepAlive { guard } => {
                            keep_alives.push(guard);
                        }
                        ClientControlCmd::Shutdown => {
                            let _ = ctrl_send.finish();
                            break;
                        }
                    }
                }

                // Outbound multipath stripe frames scheduled onto the primary path.
                maybe_stripe = async {
                    match multipath.as_mut() {
                        Some(mp) => mp.primary_out_rx.recv().await,
                        None => std::future::pending().await,
                    }
                } => {
                    if let (Some(frame), Some(mp)) = (maybe_stripe, multipath.as_ref()) {
                        let msg = OxMessage::MultipathStripe {
                            group_id: mp.group_id.0,
                            stripe_seq: frame.stripe_seq,
                            stream_id: frame.stream_id,
                            flags: frame.flags,
                            payload: frame.payload.to_vec(),
                        };
                        if write_message(&mut ctrl_send, &msg).await.is_err() {
                            break;
                        }
                    }
                }

                // Forward live FlakyMetrics updates from the current AdaptiveRedundancySocket.
                res = async {
                    match sock_metrics_rx.as_mut() {
                        Some(rx) => rx.changed().await,
                        None => std::future::pending().await,
                    }
                } => {
                    if res.is_ok()
                        && let Some(ref rx) = sock_metrics_rx
                    {
                        metrics_tx.send_replace(*rx.borrow());
                    } else {
                        sock_metrics_rx = None;
                    }
                }

                // Inbound server control messages (read via dedicated cancel-safe reader task).
                maybe_inbound = ctrl_in_rx.recv() => {
                    let Some(inbound) = maybe_inbound else { break; };
                    match inbound {
                        Ok(OxMessage::Pong { id, .. }) => {
                            if let Some((started, reply)) = pending_pings.remove(&id) {
                                let _ = reply.send(Ok(started.elapsed()));
                            }
                        }
                        Ok(OxMessage::Ping { id, sent_ms }) => {
                            let _ = write_message(&mut ctrl_send, &OxMessage::Pong { id, sent_ms }).await;
                        }
                        Ok(OxMessage::RedundancyFeedback {
                            raw_loss_ppm,
                            recommended_factor,
                        }) => {
                            if let Some(ref sock) = adaptive_socket {
                                let loss = (raw_loss_ppm as f64) / 1_000_000.0;
                                sock.feed_quic_path_sample(Some(conn.remote_address()), loss, 0.0);
                                if recommended_factor >= 1 {
                                    sock.set_redundancy_factor(recommended_factor);
                                }
                            }
                        }
                        Ok(OxMessage::GracefulRestartNotice { retry_after_ms }) => {
                            restart_tx.send_replace(Some(retry_after_ms));
                        }
                        Ok(OxMessage::SystemNotice {
                            kind,
                            message,
                            scheduled_unix_secs,
                        }) => {
                            let _ = system_notice_tx.send(SystemNoticeEvent {
                                kind,
                                message,
                                scheduled_unix_secs,
                            });
                        }
                        Ok(OxMessage::SessionHandoff {
                            session_id,
                            direct_udp_port,
                            direct_tcp_port,
                            holder_cert_sha256,
                        }) => {
                            let info = SessionHandoffInfo {
                                session_id,
                                direct_udp_port,
                                direct_tcp_port,
                                holder_cert_sha256,
                            };
                            handoffs_map.insert(session_id, info);
                            handoffs_tx.send_replace(Arc::new(handoffs_map.clone()));
                            handoff_tx.send_replace(Some(info));
                        }
                        Ok(OxMessage::KeystrokeChaff { .. }) => {}
                        Ok(OxMessage::SessionListResponse { sessions }) => {
                            if let Some(PendingControlRpc::ListSessions(reply)) = pending_rpcs.pop_front() {
                                let _ = reply.send(Ok(sessions));
                            }
                        }
                        Ok(OxMessage::ChannelResponse {
                            ok,
                            bound_port,
                            message,
                        }) => {
                            if let Some(PendingControlRpc::ChannelResponse(reply)) = pending_rpcs.pop_front() {
                                let _ = reply.send(Ok((ok, bound_port, message)));
                            }
                        }
                        Ok(OxMessage::MultipathGroupGrant {
                            group_id,
                            group_secret,
                            primary_path_id,
                        }) => {
                            let gid = MultipathGroupId(group_id);
                            let primary_pid = PathId(primary_path_id);
                            if multipath.is_none() {
                                let bond_cfg = MultipathBondConfig {
                                    policy: current_policy.clone(),
                                    ..MultipathBondConfig::default()
                                };
                                let (bond, delivered_rx) = MultipathBond::spawn(bond_cfg);
                                if let Some(inbound_tx) = bond.inbound_sender() {
                                    let (primary_out_tx, primary_out_rx) =
                                        mpsc::channel::<StripeFrame>(256);
                                    let _ = bond
                                        .add_path(
                                            primary_pid,
                                            quinn_path_metrics(&conn),
                                            primary_out_tx,
                                        )
                                        .await;
                                    let primary_metrics_task = spawn_multipath_metrics_feeder(
                                        conn.clone(),
                                        bond.clone(),
                                        primary_pid,
                                        shutdown_tx.subscribe(),
                                    );
                                    group_id_tx.send_replace(Some(gid));
                                    multipath = Some(ClientMultipathState {
                                        group_id: gid,
                                        group_secret,
                                        primary_path_id: primary_pid,
                                        bond,
                                        inbound_tx,
                                        delivered_rx: Some(delivered_rx),
                                        primary_out_rx,
                                        primary_metrics_task,
                                        active_siblings: HashMap::new(),
                                    });
                                }
                            }
                            if let Some(PendingControlRpc::MultipathGroupGrant(reply)) =
                                pending_rpcs.pop_front()
                            {
                                if let Some(ref mp) = multipath {
                                    let _ = reply.send(Ok((
                                        mp.group_id,
                                        mp.group_secret,
                                        mp.primary_path_id,
                                    )));
                                } else {
                                    let _ = reply.send(Err(OxError::Protocol(
                                        "failed to initialize client multipath bond".into(),
                                    )));
                                }
                            }
                        }
                        Ok(OxMessage::MultipathStripe {
                            group_id,
                            stripe_seq,
                            stream_id,
                            flags,
                            payload,
                        }) => {
                            if let Some(ref mp) = multipath
                                && mp.group_id.0 == group_id
                            {
                                let _ = mp.inbound_tx.try_send((
                                    mp.primary_path_id,
                                    StripeFrame {
                                        stripe_seq,
                                        stream_id,
                                        flags,
                                        payload: Bytes::from(payload),
                                    },
                                ));
                            }
                        }
                        Ok(OxMessage::MultipathStripeAck {
                            group_id,
                            acked_seq,
                            missing_seqs,
                            path_id,
                            ..
                        }) => {
                            if let Some(ref mp) = multipath
                                && mp.group_id.0 == group_id
                            {
                                let frame =
                                    stripe_control_frame_from_wire_ack(acked_seq, missing_seqs);
                                let _ = mp.inbound_tx.try_send((PathId(path_id), frame));
                            }
                        }
                        Ok(OxMessage::ZeroRttChallengeReplenish {
                            host_key_fingerprint,
                            challenges,
                        }) => {
                            if let Some(PendingControlRpc::ZeroRttChallengeReplenish(reply)) =
                                pending_rpcs.pop_front()
                            {
                                let _ = reply.send(Ok((host_key_fingerprint, challenges)));
                            }
                        }
                        Ok(OxMessage::ErrorNotice { code, message }) => {
                            if let Some(pending) = pending_rpcs.pop_front() {
                                debug!(
                                    code,
                                    %message,
                                    "received ErrorNotice for pending oxssh/1 control RPC"
                                );
                                let err = OxError::Protocol(format!("server error {code}: {message}"));
                                match pending {
                                    PendingControlRpc::ListSessions(r) => {
                                        let _ = r.send(Err(err));
                                    }
                                    PendingControlRpc::ChannelResponse(r) => {
                                        let _ = r.send(Err(err));
                                    }
                                    PendingControlRpc::MultipathGroupGrant(r) => {
                                        let _ = r.send(Err(err));
                                    }
                                    PendingControlRpc::ZeroRttChallengeReplenish(r) => {
                                        let _ = r.send(Err(err));
                                    }
                                }
                            } else {
                                error!(
                                    code,
                                    %message,
                                    "received unsolicited ErrorNotice from oxssh/1 server"
                                );
                            }
                        }
                        Ok(_) => {}
                        Err(_) => break,
                    }
                }
            }
        }

        ctrl_reader_task.abort();
        // Fail any pending callers cleanly on control stream teardown.
        for (_, (_, reply)) in pending_pings.drain() {
            let _ = reply.send(Err(OxError::Transport("control stream closed".into())));
        }
        for pending in pending_rpcs.drain(..) {
            let err = OxError::Transport("control stream closed".into());
            match pending {
                PendingControlRpc::ListSessions(r) => {
                    let _ = r.send(Err(err));
                }
                PendingControlRpc::ChannelResponse(r) => {
                    let _ = r.send(Err(err));
                }
                PendingControlRpc::MultipathGroupGrant(r) => {
                    let _ = r.send(Err(err));
                }
                PendingControlRpc::ZeroRttChallengeReplenish(r) => {
                    let _ = r.send(Err(err));
                }
            }
        }
        if let Some(mp) = multipath.take() {
            mp.primary_metrics_task.abort();
            let _ = mp.bond.shutdown().await;
            drop(mp.active_siblings);
        }
        bonded_paths_tx.send_replace(0);
        bonded_sibling_paths_tx.send_replace(Vec::new());
        tcp_companion_tx.send_replace(false);
        if let Some(feeder) = loss_feeder.take() {
            feeder.abort();
        }
        let _ = shutdown_tx.send(true);
        // Keep-alives and endpoint drop here once the control actor exits.
        drop(keep_alives);
        drop(endpoint);
    });
}

// ============================================================================
// OxQuicClient
// ============================================================================

/// Lock-free, cheaply cloneable native `"oxssh/1"` QUIC client handle.
#[derive(Clone)]
pub struct OxQuicClient {
    pub(crate) trusted_route: Option<Arc<crate::trusted_relay::Route>>,
    conn: quinn::Connection,
    pub(crate) endpoint: Option<quinn::Endpoint>,
    transport_kind: OxTransportKind,
    capabilities: Capabilities,
    server_x25519_pub: Option<[u8; 32]>,
    username: String,
    handshake_id: HandshakeId,
    attempt_idx: u8,
    server_banner: Option<String>,
    resumed_session: Option<SessionId>,
    used_zero_rtt: bool,
    auth_method: String,
    auth_key_fingerprint: Option<String>,
    qmux_links: Option<usize>,
    host_key_status: Option<String>,
    ctrl_tx: mpsc::Sender<ClientControlCmd>,
    inbound_tx: mpsc::Sender<ClientInboundCmd>,
    demux: DatagramDemuxHandle,
    next_udp_channel_id: Arc<AtomicU32>,
    next_sibling_path_id: Arc<AtomicU32>,
    restart_rx: watch::Receiver<Option<u32>>,
    system_notice_tx: broadcast::Sender<SystemNoticeEvent>,
    handoff_rx: watch::Receiver<Option<SessionHandoffInfo>>,
    handoffs_rx: watch::Receiver<Arc<HashMap<SessionId, SessionHandoffInfo>>>,
    metrics_rx: watch::Receiver<FlakyMetrics>,
    socket_rx: watch::Receiver<Option<Arc<AdaptiveRedundancySocket>>>,
    bonded_paths_rx: watch::Receiver<usize>,
    bonded_sibling_paths_rx: watch::Receiver<Vec<BondedPathSnapshot>>,
    tcp_companion_rx: watch::Receiver<bool>,
    multipath_policy_rx: watch::Receiver<SplitPolicy>,
    multipath_group_rx: watch::Receiver<Option<MultipathGroupId>>,
    shutdown_tx: watch::Sender<bool>,
}

impl fmt::Debug for OxQuicClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OxQuicClient")
            .field("username", &self.username)
            .field("remote_addr", &self.conn.remote_address())
            .field("handshake_id", &self.handshake_id)
            .field("attempt_idx", &self.attempt_idx)
            .field("capabilities", &self.capabilities)
            .field("resumed_session", &self.resumed_session)
            .finish()
    }
}

impl OxQuicClient {
    /// Run the `oxssh/1` `ClientHello` / 0-RTT / authentication handshake over an established
    /// `quinn::Connection` that negotiated ALPN `"oxssh/1"`.
    pub async fn handshake_and_auth(
        conn: quinn::Connection,
        endpoint: Option<quinn::Endpoint>,
        adaptive_socket: Option<Arc<AdaptiveRedundancySocket>>,
        options: OxHandshakeOptions,
    ) -> Result<Self> {
        require_primary_alpn(&conn)?;
        if let Some(expected) = &options.auth.resume_host_fingerprint
            && peer_host_key_binding(&conn)?.fingerprint_sha256 != *expected
        {
            return Err(OxError::HostKeyMismatch(
                "session reconnect host key differs from the original authenticated key".into(),
            ));
        }
        let timeout = options.timeout;
        let (mut ctrl_send, mut ctrl_recv) = tokio::time::timeout(timeout, conn.open_bi())
            .await
            .map_err(|_| OxError::Timeout("timed out opening oxssh/1 control stream".into()))?
            .map_err(|e| OxError::Transport(format!("failed to open control stream: {e}")))?;
        set_stream_priority(&ctrl_send, StreamPriority::Control);

        let has_fallback_1rtt = ox_auth_has_1rtt_fallback(&options.auth);

        // Determine whether this attempt carries a forward-secret challenge-pool 0-RTT envelope.
        let mut used_forward_secret_0rtt = false;
        let mut negotiated_pair: Option<(Capabilities, Option<String>, Option<SessionId>)> = None;

        if let Some(ref fs_envelopes) = options.forward_secret_zero_rtt_envelopes
            && !fs_envelopes.is_empty()
        {
            let envelope = fs_envelopes
                .get(options.attempt_idx as usize)
                .cloned()
                .ok_or_else(|| {
                    OxError::Protocol(format!(
                        "missing forward-secret 0-RTT envelope for attempt_idx {} (have {})",
                        options.attempt_idx,
                        fs_envelopes.len()
                    ))
                })?;

            let hello = OxMessage::ZeroRttChallengeHello {
                version: OXSSH_PROTO_VERSION,
                capabilities: options.capabilities,
                envelope,
            };
            debug!(
                target: "oxssh_diag::d2",
                "Sending forward-secret 0-RTT challenge hello (attempt_idx={})",
                options.attempt_idx
            );
            tokio::time::timeout(timeout, write_message(&mut ctrl_send, &hello))
                .await
                .map_err(|_| {
                    OxError::Timeout("timed out writing ZeroRttChallengeHello".into())
                })??;

            let server_hello = tokio::time::timeout(timeout, read_message(&mut ctrl_recv))
                .await
                .map_err(|_| {
                    OxError::Timeout(
                        "timed out reading ServerHello after ZeroRttChallengeHello".into(),
                    )
                })??;

            validate_server_hello(&server_hello, options.capabilities)?;
            match server_hello {
                OxMessage::ServerHello {
                    accepted: true,
                    capabilities,
                    banner,
                    resumed_session,
                    ..
                } => {
                    used_forward_secret_0rtt = true;
                    negotiated_pair = Some((capabilities, banner, resumed_session));
                }
                OxMessage::ServerHello {
                    accepted: false,
                    duplicate_winner: true,
                    ..
                } => {
                    conn.close(
                        quinn::VarInt::from_u32(OXSSH_APP_ERR_DUPLICATE),
                        b"benign duplicate",
                    );
                    return Err(OxError::DuplicateHandshake);
                }
                OxMessage::ServerHello {
                    accepted: false,
                    duplicate_winner: false,
                    banner,
                    ..
                } => {
                    let reason =
                        banner.unwrap_or_else(|| "0-RTT challenge rejected by server".into());
                    let lower = reason.to_ascii_lowercase();
                    if lower.contains("replay") || lower.contains("expired") {
                        conn.close(
                            quinn::VarInt::from_u32(OXSSH_APP_ERR_REPLAY),
                            b"0-RTT challenge replay rejected",
                        );
                        return Err(OxError::ReplayRejected(reason));
                    }
                    if !has_fallback_1rtt {
                        conn.close(
                            quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                            b"0-RTT challenge rejected",
                        );
                        return Err(OxError::AuthFailed(reason));
                    }
                    // Try seamless same-connection 1-RTT fallback (`ClientHello` on the same
                    // control stream). If the server stayed open (`UnknownOrBurned`), this avoids
                    // a reconnect; if the server closed (`InvalidEnvelope` after host key
                    // rotation), we propagate `AuthFailed` so `HandshakeRacer` retries in 1-RTT.
                    debug!(%reason, "forward-secret 0-RTT unavailable; attempting 1-RTT ClientHello fallback");
                }
                other => {
                    return Err(OxError::Protocol(format!(
                        "expected ServerHello after ZeroRttChallengeHello, got {other:?}"
                    )));
                }
            }
        }

        let mut sent_zero_rtt = used_forward_secret_0rtt;
        let (negotiated_caps, banner, resumed_session) = if let Some(pair) = negotiated_pair {
            pair
        } else {
            // Standard `ClientHello` (or same-connection 1-RTT fallback after `UnknownOrBurned`).
            let fallback_mode = options
                .forward_secret_zero_rtt_envelopes
                .as_ref()
                .is_some_and(|v| !v.is_empty());
            let zero_rtt_env = if fallback_mode {
                None
            } else if let Some(prebuilt) = options.prebuilt_zero_rtt_envelope {
                Some(prebuilt)
            } else if let Some(ref spec) = options.zero_rtt {
                Some(spec.seal_for_attempt(
                    options.handshake_id,
                    options.attempt_idx,
                    &options.auth.username,
                    now_unix_ms(),
                )?)
            } else {
                None
            };
            sent_zero_rtt = zero_rtt_env.is_some();

            let hello = OxMessage::ClientHello {
                version: OXSSH_PROTO_VERSION,
                handshake_id: options.handshake_id,
                attempt_idx: options.attempt_idx,
                username: options.auth.username.clone(),
                capabilities: options.capabilities,
                zero_rtt: zero_rtt_env,
            };
            tokio::time::timeout(timeout, write_message(&mut ctrl_send, &hello))
                .await
                .map_err(|_| OxError::Timeout("timed out writing ClientHello".into()))??;

            let server_hello = tokio::time::timeout(timeout, read_message(&mut ctrl_recv))
                .await
                .map_err(|_| OxError::Timeout("timed out reading ServerHello".into()))??;

            validate_server_hello(&server_hello, options.capabilities)?;
            match server_hello {
                OxMessage::ServerHello {
                    accepted: false,
                    duplicate_winner: true,
                    ..
                } => {
                    conn.close(
                        quinn::VarInt::from_u32(OXSSH_APP_ERR_DUPLICATE),
                        b"benign duplicate",
                    );
                    return Err(OxError::DuplicateHandshake);
                }
                OxMessage::ServerHello {
                    accepted: false,
                    duplicate_winner: false,
                    banner,
                    ..
                } => {
                    let reason = banner.unwrap_or_else(|| "handshake rejected by server".into());
                    conn.close(
                        quinn::VarInt::from_u32(OXSSH_APP_ERR_REPLAY),
                        b"handshake rejected",
                    );
                    let lower = reason.to_ascii_lowercase();
                    if lower.contains("replay") || lower.contains("expired") {
                        return Err(OxError::ReplayRejected(reason));
                    }
                    return Err(OxError::AuthFailed(reason));
                }
                OxMessage::ServerHello {
                    accepted: true,
                    capabilities,
                    banner,
                    resumed_session,
                    ..
                } => (capabilities, banner, resumed_session),
                other => {
                    return Err(OxError::Protocol(format!(
                        "expected ServerHello, got {other:?}"
                    )));
                }
            }
        };

        // Check immediate 0-RTT AuthResult when a 0-RTT envelope was attached.
        let mut server_x25519_pub = options.zero_rtt.as_ref().map(|z| z.server_x25519_pub);
        let mut authenticated = false;
        let mut used_zero_rtt = false;
        let mut auth_method = String::new();
        let mut auth_key_fingerprint: Option<String> = None;

        if sent_zero_rtt {
            let zero_rtt_res = tokio::time::timeout(timeout, read_message(&mut ctrl_recv))
                .await
                .map_err(|_| OxError::Timeout("timed out reading 0-RTT AuthResult".into()))??;
            match zero_rtt_res {
                OxMessage::AuthResult {
                    ok: true,
                    key_accepted_probe: false,
                    server_x25519_pub: srv_pub,
                    ..
                } => {
                    if srv_pub.is_some() {
                        server_x25519_pub = srv_pub;
                    }
                    authenticated = true;
                    used_zero_rtt = true;
                    auth_method = if used_forward_secret_0rtt {
                        "0-rtt(challenge)".into()
                    } else {
                        "0-rtt(resume)".into()
                    };
                    debug!(
                        target: "oxssh_diag::d1",
                        "0-RTT authentication accepted by server ({})",
                        auth_method
                    );
                }
                OxMessage::AuthResult {
                    ok: false,
                    message,
                    server_x25519_pub: srv_pub,
                    ..
                } => {
                    if srv_pub.is_some() {
                        server_x25519_pub = srv_pub;
                    }
                    // If the caller supplied fallback credentials (keys/password/kbd), continue
                    // into standard 1-RTT authentication; otherwise fail with the server's message.
                    if !has_fallback_1rtt {
                        return Err(OxError::AuthFailed(message));
                    }
                    debug!(
                        target: "oxssh_diag::d2",
                        "0-RTT authentication not accepted ({}); falling back to 1-RTT auth",
                        message
                    );
                }
                other => {
                    return Err(OxError::Protocol(format!(
                        "expected AuthResult after 0-RTT ServerHello, got {other:?}"
                    )));
                }
            }
        }

        if !authenticated {
            let auth_out = tokio::time::timeout(
                timeout,
                run_client_auth_sequence(&conn, &mut ctrl_send, &mut ctrl_recv, &options.auth),
            )
            .await
            .map_err(|_| OxError::Timeout("oxssh/1 authentication timed out".into()))??;
            server_x25519_pub = auth_out.server_x25519_pub.or(server_x25519_pub);
            auth_method = auth_out.method;
            auth_key_fingerprint = auth_out.key_fingerprint;
        }

        // Spawn Quinn path-loss feeder so adaptive redundancy scales 1x -> 2x -> 3x automatically!
        let (loss_feeder, initial_metrics) = match &adaptive_socket {
            Some(sock) => {
                let feeder = spawn_quinn_loss_feeder(conn.clone(), Arc::clone(sock));
                (Some(feeder), sock.metrics())
            }
            None => (None, FlakyMetrics::default()),
        };

        let transport_kind = if adaptive_socket.is_some() {
            OxTransportKind::DirectUdp
        } else {
            OxTransportKind::TcpQmux
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (restart_tx, restart_rx) = watch::channel(None);
        let (system_notice_tx, _initial_notice_rx) = broadcast::channel(64);
        let (handoff_tx, handoff_rx) = watch::channel(None);
        let (handoffs_tx, handoffs_rx) = watch::channel(Arc::new(HashMap::new()));
        let (metrics_tx, metrics_rx) = watch::channel(initial_metrics);
        let (socket_watch_tx, socket_rx) = watch::channel(adaptive_socket.clone());
        let (bonded_paths_tx, bonded_paths_rx) = watch::channel(1usize);
        let (bonded_sibling_paths_tx, bonded_sibling_paths_rx) =
            watch::channel(Vec::<BondedPathSnapshot>::new());
        let (tcp_companion_tx, tcp_companion_rx) = watch::channel(false);
        let (policy_tx, multipath_policy_rx) = watch::channel(options.multipath_policy.clone());
        let (group_id_tx, multipath_group_rx) = watch::channel(None);
        let (ctrl_tx, ctrl_cmd_rx) = mpsc::channel(128);
        let (inbound_tx, inbound_cmd_rx) = mpsc::channel(64);

        let demux = DatagramDemuxHandle::spawn(conn.clone(), shutdown_rx.clone());
        spawn_client_inbound_dispatcher(conn.clone(), inbound_cmd_rx, shutdown_rx);
        let client_endpoint = endpoint.clone();
        spawn_client_control_actor(
            conn.clone(),
            options.handshake_id,
            options.multipath_policy,
            endpoint,
            adaptive_socket,
            loss_feeder,
            ctrl_send,
            ctrl_recv,
            ctrl_cmd_rx,
            restart_tx,
            system_notice_tx.clone(),
            handoff_tx,
            handoffs_tx,
            metrics_tx,
            socket_watch_tx,
            bonded_paths_tx,
            bonded_sibling_paths_tx,
            tcp_companion_tx,
            policy_tx,
            group_id_tx,
            shutdown_tx.clone(),
        );

        Ok(Self {
            conn,
            endpoint: client_endpoint,
            trusted_route: None,
            transport_kind,
            capabilities: negotiated_caps,
            server_x25519_pub,
            username: options.auth.username,
            handshake_id: options.handshake_id,
            attempt_idx: options.attempt_idx,
            server_banner: banner,
            resumed_session,
            used_zero_rtt,
            auth_method,
            auth_key_fingerprint,
            qmux_links: None,
            host_key_status: None,
            ctrl_tx,
            inbound_tx,
            demux,
            next_udp_channel_id: Arc::new(AtomicU32::new(1)),
            next_sibling_path_id: Arc::new(AtomicU32::new(2)),
            restart_rx,
            system_notice_tx,
            handoff_rx,
            handoffs_rx,
            metrics_rx,
            socket_rx,
            bonded_paths_rx,
            bonded_sibling_paths_rx,
            tcp_companion_rx,
            multipath_policy_rx,
            multipath_group_rx,
            shutdown_tx,
        })
    }

    pub fn connection(&self) -> &quinn::Connection {
        &self.conn
    }

    pub fn transport_kind(&self) -> OxTransportKind {
        self.transport_kind
    }

    pub fn is_tcp_qmux(&self) -> bool {
        self.transport_kind == OxTransportKind::TcpQmux
    }

    pub fn with_transport_kind(mut self, kind: OxTransportKind) -> Self {
        self.transport_kind = kind;
        self
    }

    pub fn used_zero_rtt(&self) -> bool {
        self.used_zero_rtt
    }

    pub fn auth_method(&self) -> &str {
        &self.auth_method
    }

    pub fn auth_key_fingerprint(&self) -> Option<&str> {
        self.auth_key_fingerprint.as_deref()
    }

    pub fn qmux_links(&self) -> Option<usize> {
        self.qmux_links
    }

    pub fn with_qmux_links(mut self, links: usize) -> Self {
        self.qmux_links = Some(links);
        self
    }

    pub fn host_key_status(&self) -> Option<&str> {
        self.host_key_status.as_deref()
    }

    pub fn with_host_key_status(mut self, status: impl Into<String>) -> Self {
        self.host_key_status = Some(status.into());
        self
    }

    pub fn capabilities(&self) -> Capabilities {
        self.capabilities
    }

    pub fn server_x25519_pub(&self) -> Option<[u8; 32]> {
        self.server_x25519_pub
    }

    pub fn username(&self) -> &str {
        &self.username
    }

    pub fn handshake_id(&self) -> HandshakeId {
        self.handshake_id
    }

    pub fn winning_attempt_idx(&self) -> u8 {
        self.attempt_idx
    }

    pub fn server_banner(&self) -> Option<&str> {
        self.server_banner.as_deref()
    }

    pub fn resumed_session(&self) -> Option<SessionId> {
        self.resumed_session
    }

    pub fn adaptive_socket(&self) -> Option<Arc<AdaptiveRedundancySocket>> {
        self.socket_rx.borrow().clone()
    }

    /// Subscribe to live network flakiness and adaptive redundancy telemetry.
    pub fn flaky_metrics(&self) -> watch::Receiver<FlakyMetrics> {
        self.metrics_rx.clone()
    }

    /// Subscribe to server `GracefulRestartNotice` notifications (`Some(retry_after_ms)`).
    pub fn graceful_restart_rx(&self) -> watch::Receiver<Option<u32>> {
        self.restart_rx.clone()
    }

    /// Subscribe to server-broadcast `OxMessage::SystemNotice` events arriving on the control stream.
    pub fn system_notice_rx(&self) -> broadcast::Receiver<SystemNoticeEvent> {
        self.system_notice_tx.subscribe()
    }

    /// Latest `SessionHandoffInfo` advertised by `oxsshd` for `session_id`, if any.
    pub fn session_handoff(&self, session_id: SessionId) -> Option<SessionHandoffInfo> {
        self.handoffs_rx.borrow().get(&session_id).copied()
    }

    /// Most recently advertised `SessionHandoffInfo` across any session on this connection.
    pub fn latest_session_handoff(&self) -> Option<SessionHandoffInfo> {
        *self.handoff_rx.borrow()
    }

    /// Watch receiver notified whenever `oxsshd` advertises a `SessionHandoff` survival endpoint.
    pub fn session_handoff_rx(&self) -> watch::Receiver<Option<SessionHandoffInfo>> {
        self.handoff_rx.clone()
    }

    /// `true` when a warm companion TCP `QMUX` path is currently bonded into this connection.
    pub fn has_tcp_companion(&self) -> bool {
        *self.tcp_companion_rx.borrow()
    }

    /// Lock-free watch receiver notified when the warm companion TCP `QMUX` path connects or drops.
    pub fn tcp_companion_rx(&self) -> watch::Receiver<bool> {
        self.tcp_companion_rx.clone()
    }

    /// Allocate a unique non-colliding sibling [`PathId`] for multipath / TCP companion bonding.
    pub fn allocate_sibling_path_id(&self) -> PathId {
        PathId(self.next_sibling_path_id.fetch_add(1, Ordering::Relaxed))
    }

    /// Subscribe to this client's shutdown notification (`true` once closed).
    pub fn shutdown_rx(&self) -> watch::Receiver<bool> {
        self.shutdown_tx.subscribe()
    }

    // ---- Multipath Group Bonding & Adaptive Split-Tunneling ----

    /// Number of currently active physical paths bonded into this connection (`1` = primary only).
    pub fn bonded_path_count(&self) -> usize {
        *self.bonded_paths_rx.borrow()
    }

    /// Watch receiver notified whenever the bonded path count changes (lock-free).
    pub fn bonded_path_count_rx(&self) -> watch::Receiver<usize> {
        self.bonded_paths_rx.clone()
    }

    /// Snapshot of every currently bonded sibling path (multipath UDP or warm TCP `QMUX`
    /// companion) with freshly sampled RTT and packet-loss counters (lock-free).
    pub fn bonded_sibling_paths(&self) -> Vec<BondedPathInfo> {
        self.bonded_sibling_paths_rx
            .borrow()
            .iter()
            .map(|snap| {
                let stats = snap.conn.stats();
                let mut info = snap.info.clone();
                info.rtt_ms = stats.path.rtt.as_millis() as u64;
                info.lost_packets = stats.path.lost_packets;
                info.tx_datagrams = stats.udp_tx.datagrams;
                info.rx_datagrams = stats.udp_rx.datagrams;
                info
            })
            .collect()
    }

    /// Current multipath split-tunneling policy (`Auto`, `FastestOnly`, `EqualSplit`, `Weighted`).
    pub fn multipath_policy(&self) -> SplitPolicy {
        self.multipath_policy_rx.borrow().clone()
    }

    /// Update the active multipath split-tunneling policy dynamically at runtime.
    pub async fn set_multipath_policy(&self, policy: SplitPolicy) -> Result<()> {
        ask(&self.ctrl_tx, |reply| {
            ClientControlCmd::SetMultipathPolicy { policy, reply }
        })
        .await?
    }

    /// Negotiated multipath group ID once [`request_multipath_group`](Self::request_multipath_group)
    /// has succeeded.
    pub fn multipath_group_id(&self) -> Option<MultipathGroupId> {
        *self.multipath_group_rx.borrow()
    }

    /// Request (or retrieve the already-granted) server-authenticated multipath group for this
    /// connection's `handshake_id`.
    ///
    /// Returns `(group_id, group_secret, primary_path_id)` so sibling QUIC connections can sign
    /// [`MultipathJoinPacket`] tokens and bond without repeating SSH authentication prompts.
    pub async fn request_multipath_group(&self) -> Result<(MultipathGroupId, [u8; 32], PathId)> {
        if !self.capabilities.multipath {
            return Err(OxError::Unsupported(
                "multipath capability was not negotiated with server".into(),
            ));
        }
        ask(&self.ctrl_tx, |reply| {
            ClientControlCmd::RequestMultipathGroup { reply }
        })
        .await?
    }

    /// Authenticate and bond an already-established sibling QUIC connection onto this client's
    /// multipath group using a signed `OxMessage::MultipathJoin` packet.
    ///
    /// Returns the server-reported active path count on acceptance.
    #[allow(clippy::too_many_arguments)]
    pub async fn attach_sibling_path(
        &self,
        conn: quinn::Connection,
        endpoint: Option<quinn::Endpoint>,
        adaptive_socket: Option<Arc<AdaptiveRedundancySocket>>,
        path_id: PathId,
        group_id: MultipathGroupId,
        group_secret: [u8; 32],
        attempt_idx: u8,
    ) -> Result<u16> {
        self.attach_sibling_path_with_guard(
            conn,
            endpoint,
            adaptive_socket,
            path_id,
            group_id,
            group_secret,
            attempt_idx,
            None,
            false,
        )
        .await
    }

    /// Authenticate and bond an already-established sibling QUIC connection (UDP or TCP `QMUX`)
    /// onto this client's multipath group, keeping `extra_guard` alive until the sibling closes.
    #[allow(clippy::too_many_arguments)]
    pub async fn attach_sibling_path_with_guard(
        &self,
        conn: quinn::Connection,
        endpoint: Option<quinn::Endpoint>,
        adaptive_socket: Option<Arc<AdaptiveRedundancySocket>>,
        path_id: PathId,
        group_id: MultipathGroupId,
        group_secret: [u8; 32],
        attempt_idx: u8,
        extra_guard: Option<Arc<dyn Any + Send + Sync>>,
        is_tcp_companion: bool,
    ) -> Result<u16> {
        self.attach_sibling_path_with_meta(
            conn,
            endpoint,
            adaptive_socket,
            path_id,
            group_id,
            group_secret,
            attempt_idx,
            extra_guard,
            is_tcp_companion,
            None,
        )
        .await
    }

    /// Authenticate and bond an already-established sibling QUIC connection (UDP or TCP `QMUX`)
    /// onto this client's multipath group with optional `QMUX` TCP link-count metadata.
    #[allow(clippy::too_many_arguments)]
    pub async fn attach_sibling_path_with_meta(
        &self,
        conn: quinn::Connection,
        endpoint: Option<quinn::Endpoint>,
        adaptive_socket: Option<Arc<AdaptiveRedundancySocket>>,
        path_id: PathId,
        group_id: MultipathGroupId,
        group_secret: [u8; 32],
        attempt_idx: u8,
        extra_guard: Option<Arc<dyn Any + Send + Sync>>,
        is_tcp_companion: bool,
        qmux_links: Option<usize>,
    ) -> Result<u16> {
        require_primary_alpn(&conn)?;
        let (mut send, mut recv) =
            tokio::time::timeout(DEFAULT_HANDSHAKE_TIMEOUT, conn.open_bi())
                .await
                .map_err(|_| {
                    OxError::Timeout("timed out opening sibling multipath control stream".into())
                })?
                .map_err(|e| {
                    OxError::Transport(format!(
                        "failed to open sibling multipath control stream: {e}"
                    ))
                })?;
        set_stream_priority(&send, StreamPriority::Control);

        let pkt = MultipathJoinPacket::sign(
            &group_secret,
            self.handshake_id,
            group_id,
            path_id,
            attempt_idx,
            now_unix_ms(),
        );
        let join_msg = OxMessage::MultipathJoin {
            handshake_id: pkt.handshake_id,
            group_id: pkt.group_id.0,
            path_id: pkt.path_id.0,
            attempt_idx: pkt.attempt_idx,
            timestamp_ms: pkt.timestamp_ms,
            join_mac: pkt.join_mac,
        };
        tokio::time::timeout(DEFAULT_HANDSHAKE_TIMEOUT, write_message(&mut send, &join_msg))
            .await
            .map_err(|_| OxError::Timeout("timed out writing MultipathJoin".into()))??;

        let ack = tokio::time::timeout(DEFAULT_HANDSHAKE_TIMEOUT, read_message(&mut recv))
            .await
            .map_err(|_| OxError::Timeout("timed out reading MultipathJoinAck".into()))??;

        let active_paths = match ack {
            OxMessage::MultipathJoinAck {
                accepted: true,
                group_id: ack_gid,
                path_id: ack_pid,
                active_paths,
                ..
            } => {
                if ack_gid != group_id.0 || ack_pid != path_id.0 {
                    conn.close(
                        quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL),
                        b"multipath join ack mismatch",
                    );
                    return Err(OxError::Protocol(
                        "server MultipathJoinAck group_id/path_id mismatch".into(),
                    ));
                }
                active_paths
            }
            OxMessage::MultipathJoinAck {
                accepted: false,
                message,
                ..
            } => {
                conn.close(
                    quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                    b"multipath join rejected",
                );
                let lower = message.to_ascii_lowercase();
                if lower.contains("replay") || lower.contains("expired") {
                    return Err(OxError::ReplayRejected(message));
                }
                return Err(OxError::AuthFailed(message));
            }
            other => {
                conn.close(
                    quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL),
                    b"unexpected multipath join reply",
                );
                return Err(OxError::Protocol(format!(
                    "expected MultipathJoinAck, got {other:?}"
                )));
            }
        };

        let loss_feeder = adaptive_socket
            .as_ref()
            .map(|sock| spawn_quinn_loss_feeder(conn.clone(), Arc::clone(sock)));
        let (path_out_tx, mut path_out_rx) = mpsc::channel::<StripeFrame>(256);
        let keep_alive: Arc<dyn Any + Send + Sync> =
            Arc::new((endpoint.clone(), adaptive_socket.clone(), extra_guard));
        let metrics = quinn_path_metrics(&conn);

        let stats = conn.stats();
        let sibling_info = BondedPathInfo {
            path_id,
            transport_kind: if is_tcp_companion || qmux_links.is_some() {
                OxTransportKind::TcpQmux
            } else {
                OxTransportKind::DirectUdp
            },
            remote_addr: conn.remote_address(),
            is_tcp_companion,
            qmux_links,
            rtt_ms: stats.path.rtt.as_millis() as u64,
            lost_packets: stats.path.lost_packets,
            tx_datagrams: stats.udp_tx.datagrams,
            rx_datagrams: stats.udp_rx.datagrams,
        };
        let sibling_conn_for_snapshot = conn.clone();

        let (bond, inbound_tx) = ask(&self.ctrl_tx, |reply| {
            ClientControlCmd::RegisterSiblingPath {
                path_id,
                metrics,
                out_tx: path_out_tx,
                keep_alive,
                info: sibling_info,
                socket: adaptive_socket,
                endpoint,
                conn: sibling_conn_for_snapshot,
                reply,
            }
        })
        .await??;

        let ctrl_tx = self.ctrl_tx.clone();
        let mut shutdown_rx = self.shutdown_tx.subscribe();
        let metrics_task = spawn_multipath_metrics_feeder(
            conn.clone(),
            bond,
            path_id,
            self.shutdown_tx.subscribe(),
        );

        tokio::spawn(async move {
            let (mut sib_in_rx, sib_reader_task) = spawn_ox_message_reader(recv);
            loop {
                tokio::select! {
                    biased;
                    res = shutdown_rx.changed() => {
                        if res.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    maybe_out = path_out_rx.recv() => {
                        let Some(frame) = maybe_out else { break; };
                        let wire = OxMessage::MultipathStripe {
                            group_id: group_id.0,
                            stripe_seq: frame.stripe_seq,
                            stream_id: frame.stream_id,
                            flags: frame.flags,
                            payload: frame.payload.to_vec(),
                        };
                        if write_message(&mut send, &wire).await.is_err() {
                            break;
                        }
                    }
                    maybe_inbound = sib_in_rx.recv() => {
                        let Some(inbound) = maybe_inbound else { break; };
                        match inbound {
                            Ok(OxMessage::MultipathStripe {
                                group_id: msg_gid,
                                stripe_seq,
                                stream_id,
                                flags,
                                payload,
                            }) if msg_gid == group_id.0 => {
                                let _ = inbound_tx.try_send((
                                    path_id,
                                    StripeFrame {
                                        stripe_seq,
                                        stream_id,
                                        flags,
                                        payload: Bytes::from(payload),
                                    },
                                ));
                            }
                            Ok(OxMessage::MultipathStripeAck {
                                group_id: msg_gid,
                                acked_seq,
                                missing_seqs,
                                path_id: ack_pid,
                                ..
                            }) if msg_gid == group_id.0 => {
                                let frame =
                                    stripe_control_frame_from_wire_ack(acked_seq, missing_seqs);
                                let _ = inbound_tx.try_send((PathId(ack_pid), frame));
                            }
                            Ok(OxMessage::Ping { id, sent_ms }) => {
                                if write_message(&mut send, &OxMessage::Pong { id, sent_ms })
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            Ok(_) => {}
                            Err(_) => break,
                        }
                    }
                }
            }
            sib_reader_task.abort();
            metrics_task.abort();
            if let Some(feeder) = loss_feeder {
                feeder.abort();
            }
            let _ = send.finish();
            conn.close(
                quinn::VarInt::from_u32(OXSSH_APP_ERR_OK),
                b"sibling path closed",
            );
            let _ = ctrl_tx
                .try_send(ClientControlCmd::SiblingClosed { path_id });
        });

        Ok(active_paths)
    }

    /// Return the active client-side [`MultipathBondHandle`] if a multipath group has been granted.
    pub async fn multipath_bond(&self) -> Result<Option<MultipathBondHandle>> {
        ask(&self.ctrl_tx, |reply| ClientControlCmd::GetMultipathBond {
            reply,
        })
        .await
    }

    /// Capture a live telemetry snapshot of the client's bonded multipath scheduler.
    pub async fn multipath_snapshot(&self) -> Result<Option<MultipathBondSnapshot>> {
        match self.multipath_bond().await? {
            Some(bond) => Ok(Some(bond.snapshot().await?)),
            None => Ok(None),
        }
    }

    /// Send an ordered data frame across the bonded multipath paths (adaptive split-tunneling
    /// with 0-RTT failover across primary + siblings).
    pub async fn send_multipath_stripe(
        &self,
        stream_id: u32,
        class: TrafficClass,
        payload: Bytes,
    ) -> Result<u64> {
        let bond = self.multipath_bond().await?.ok_or_else(|| {
            OxError::Protocol("multipath group not established on this client".into())
        })?;
        bond.send(stream_id, class, payload).await
    }

    /// Take the ordered receiver of [`DeliveredFrame`]s reassembled across all bonded paths.
    pub async fn take_multipath_receiver(&self) -> Result<Option<mpsc::Receiver<DeliveredFrame>>> {
        ask(&self.ctrl_tx, |reply| {
            ClientControlCmd::TakeMultipathReceiver { reply }
        })
        .await
    }

    // ---- Single-Use Forward-Secret 0-RTT Challenge Pool Replenishment ----

    /// Register this device's host-scoped binding key and request up to `count` single-use
    /// forward-secret 0-RTT challenges from the server on the authenticated control stream.
    ///
    /// Returns `(host_key_fingerprint, challenges)` suitable for persisting in
    /// [`oxssh_crypto::ClientChallengeVault`].
    pub async fn request_zero_rtt_challenges(
        &self,
        client_device_binding: [u8; 32],
        count: u8,
    ) -> Result<(String, Vec<IssuedChallengeWire>)> {
        ask(&self.ctrl_tx, |reply| {
            ClientControlCmd::RequestZeroRttChallenges {
                client_device_binding,
                count,
                reply,
            }
        })
        .await?
    }

    /// Request fresh in-memory, session-scoped forward-secret 0-RTT reconnect challenges strictly
    /// bound to `(username, session_id)` over a dedicated QUIC bidirectional stream.
    ///
    /// Using a dedicated bi-stream preserves 100% wire backwards compatibility with older servers
    /// (which cleanly reject the unknown stream header without disturbing the control stream).
    pub async fn request_session_zero_rtt_challenges(
        &self,
        session_id: SessionId,
        resume_secret: &ResumeSecret,
        client_device_binding: [u8; 32],
        requested_count: u8,
    ) -> Result<(String, [u8; 32], Vec<IssuedChallengeWire>)> {
        const RPC_TIMEOUT: Duration = Duration::from_secs(5);
        let (mut send, mut recv) = tokio::time::timeout(RPC_TIMEOUT, self.conn.open_bi())
            .await
            .map_err(|_| {
                OxError::Timeout("timed out opening session 0-RTT challenge stream".into())
            })?
            .map_err(|e| {
                OxError::Transport(format!(
                    "failed to open session 0-RTT challenge stream: {e}"
                ))
            })?;
        set_stream_priority(&send, StreamPriority::Control);

        let req = OxMessage::ZeroRttSessionChallengeRequest {
            session_id,
            resume_secret: resume_secret.clone(),
            client_device_binding,
            requested_count,
        };
        tokio::time::timeout(RPC_TIMEOUT, write_message(&mut send, &req))
            .await
            .map_err(|_| {
                OxError::Timeout("timed out writing ZeroRttSessionChallengeRequest".into())
            })??;
        let _ = send.finish();

        let reply = tokio::time::timeout(RPC_TIMEOUT, read_message(&mut recv))
            .await
            .map_err(|_| {
                OxError::Timeout("timed out reading ZeroRttSessionChallengeReplenish".into())
            })??;

        match reply {
            OxMessage::ZeroRttSessionChallengeReplenish {
                session_id: resp_sid,
                host_key_fingerprint,
                server_x25519_pub,
                challenges,
            } => {
                if resp_sid != session_id {
                    return Err(OxError::Protocol(
                        "server ZeroRttSessionChallengeReplenish session_id mismatch".into(),
                    ));
                }
                Ok((host_key_fingerprint, server_x25519_pub, challenges))
            }
            OxMessage::ErrorNotice { message, .. } => Err(OxError::AuthFailed(message)),
            OxMessage::ChannelResponse {
                ok: false, message, ..
            } => Err(OxError::Unsupported(message)),
            other => Err(OxError::Protocol(format!(
                "expected ZeroRttSessionChallengeReplenish, got {other:?}"
            ))),
        }
    }

    /// Attach an arbitrary lifetime guard (such as a `udpmux` supervisor group or upstream
    /// ProxyJump bastion relay) so it stays alive until this client closes.
    pub async fn attach_keep_alive(&self, guard: Arc<dyn Any + Send + Sync>) {
        let _ = self
            .ctrl_tx
            .send(ClientControlCmd::AttachKeepAlive { guard })
            .await;
    }

    /// Proactively migrate the client's local QUIC UDP socket to `new_addr` (e.g. Wi-Fi <-> 5G).
    pub async fn migrate_local_socket(&self, new_addr: SocketAddr) -> Result<SocketAddr> {
        ask(&self.ctrl_tx, |reply| ClientControlCmd::MigrateSocket {
            new_addr,
            reply,
        })
        .await?
    }

    /// Send an application-level Ping on the control stream and measure RTT to Pong.
    pub async fn ping(&self) -> Result<Duration> {
        ask(&self.ctrl_tx, |reply| ClientControlCmd::Ping { reply }).await?
    }

    /// Send explicit wire-loss / redundancy feedback to the server on the control stream.
    pub async fn send_redundancy_feedback(
        &self,
        raw_loss_ppm: u32,
        recommended_factor: u8,
    ) -> Result<()> {
        self.ctrl_tx
            .send(ClientControlCmd::SendRedundancyFeedback {
                raw_loss_ppm,
                recommended_factor,
            })
            .await
            .map_err(|_| OxError::ActorClosed("oxssh/1 control actor closed".into()))
    }

    /// Send dummy keystroke timing chaff padding on the control stream.
    pub async fn send_keystroke_chaff(&self, padding: Vec<u8>) -> Result<()> {
        self.ctrl_tx
            .send(ClientControlCmd::SendKeystrokeChaff { padding })
            .await
            .map_err(|_| OxError::ActorClosed("oxssh/1 control actor closed".into()))
    }

    // ---- Post-Auth Extension Negotiation, Bulk Sidecar (`oxssh-bulk/1`), Rich Transport & Trusted Relay ----

    /// Export a 32-byte E2E bulk encryption secret (`EXPORTER-oxbulk-e2e-v1`) bound to this TLS 1.3 session.
    pub fn export_bulk_e2e_secret(&self) -> Result<[u8; 32]> {
        let mut out = [0u8; 32];
        self.conn
            .export_keying_material(&mut out, quinn_bulk::EXPORTER_E2E_LABEL.as_bytes(), &[])
            .map_err(|_| OxError::Crypto("TLS 1.3 bulk E2E exporter unavailable".into()))?;
        Ok(out)
    }

    /// SHA-256 fingerprint of the authenticated peer's leaf TLS certificate.
    pub fn peer_leaf_cert_sha256(&self) -> Result<[u8; 32]> {
        peer_leaf_cert_sha256(&self.conn)
    }

    /// Negotiate optional post-auth extensions (`"bulk-transport/1"`, `"app-transport/1"`,
    /// `"trusted-proxy/1"`) on a dedicated bi-stream.
    ///
    /// Strictly backwards-compatible: if an older `oxsshd` resets this bi-stream on the
    /// unknown enum tag, this returns an empty [`NegotiatedExtensions`] cleanly without
    /// disturbing the primary `oxssh/1` connection.
    pub async fn negotiate_extensions(&self, requested: &[&str]) -> Result<NegotiatedExtensions> {
        const EXT_TIMEOUT: Duration = Duration::from_secs(5);
        let probe = async {
            let Ok((mut send, mut recv)) = self.conn.open_bi().await else {
                return NegotiatedExtensions::default();
            };
            set_stream_priority(&send, StreamPriority::Control);
            probe_extensions(&mut send, &mut recv, requested).await
        };
        Ok(tokio::time::timeout(EXT_TIMEOUT, probe).await.unwrap_or_default())
    }

    /// Dial and cryptographically bind a dedicated `oxssh-bulk/1` QUIC sidecar connection to
    /// this authenticated primary `oxssh/1` session using a server-issued [`BulkSidecarGrantWire`].
    ///
    /// Uses pinned leaf-certificate SHA-256 verification (zero host-key re-prompt, zero MITM risk),
    /// `quinn_bulk::BulkTransportConfig` (`LossTolerantBbrFactory` + 8 MiB datagram buffers +
    /// ACK coalescing), and `HMAC(exporter_main, exporter_sidecar)` channel binding.
    pub async fn open_bulk_sidecar(
        &self,
        grant: &BulkSidecarGrantWire,
        max_rx_ram_bytes: u64,
        interactive_coexistence: bool,
        require_post_quantum: bool,
    ) -> Result<BulkSidecarClientHandle> {
        self.open_bulk_sidecar_with_companion(
            grant, max_rx_ram_bytes, interactive_coexistence, require_post_quantum, true,
        ).await
    }

    /// Keep a warm TCP backup on the primary session without necessarily
    /// striping this transfer onto the same bottleneck a second time.
    pub async fn open_bulk_sidecar_with_companion(
        &self,
        grant: &BulkSidecarGrantWire,
        max_rx_ram_bytes: u64,
        interactive_coexistence: bool,
        require_post_quantum: bool,
        use_companion: bool,
    ) -> Result<BulkSidecarClientHandle> {
        let mut group_id = [0; 16];
        group_id.copy_from_slice(&grant.grant_token[..16]);
        let negotiated_ram = max_rx_ram_bytes.min(grant.max_rx_ram_bytes);
        if negotiated_ram < 256 * 1024 {
            return Err(OxError::Unsupported("bulk receive budget below 256 KiB".into()));
        }
        let mut primary = self.open_bulk_path(
            grant, group_id, negotiated_ram, interactive_coexistence,
            require_post_quantum, None,
        ).await?;
        if primary.has_relay() {
            return Ok(primary);
        }

        // Authenticate each additional path with a fresh single-use grant. Sequential
        // attachment gives both endpoints the same path indices without a reorder RPC.
        let siblings = self.bonded_sibling_paths_rx.borrow().clone();
        let include_tcp = use_companion || self.is_tcp_qmux()
            || matches!(self.multipath_policy(), SplitPolicy::EqualSplit | SplitPolicy::Weighted(_));
        for path in siblings.iter()
            .filter(|s| (include_tcp || !s.info.is_tcp_companion) && s.conn.close_reason().is_none())
            .take(7)
        {
            let Ok(ext) = self.negotiate_extensions(&[EXT_BULK_TRANSPORT_V1]).await else {
                continue;
            };
            let Some(grant) = ext.bulk_grant.filter(|g| g.max_rx_ram_bytes >= negotiated_ram) else {
                continue;
            };
            match self.open_bulk_path(
                &grant, group_id, negotiated_ram, interactive_coexistence,
                require_post_quantum, Some(path),
            ).await {
                Ok(sidecar) => primary.siblings.push(sidecar),
                Err(e) => debug!(error = %e, "could not attach optional bulk sibling"),
            }
        }
        Ok(primary)
    }

    async fn open_bulk_path(
        &self,
        grant: &BulkSidecarGrantWire,
        group_id: [u8; 16],
        max_rx_ram_bytes: u64,
        interactive_coexistence: bool,
        require_post_quantum: bool,
        sibling: Option<&BondedPathSnapshot>,
    ) -> Result<BulkSidecarClientHandle> {
        const SIDECAR_TIMEOUT: Duration = Duration::from_secs(10);
        if grant.handshake_id != self.handshake_id.0 {
            return Err(OxError::Protocol("bulk grant belongs to another handshake".into()));
        }
        let (path, endpoint, is_qmux) = match sibling {
            None => (&self.conn, &self.endpoint, self.is_tcp_qmux()),
            Some(s) => (&s.conn, &s.endpoint, s.info.transport_kind == OxTransportKind::TcpQmux),
        };
        let cert_sha256 = peer_leaf_cert_sha256(path)?;
        let tls_cfg = build_pinned_client_tls_config_with_pq(
            cert_sha256,
            vec![ALPN_OXSSH_BULK_V1.to_vec()],
            require_post_quantum,
        )?;
        let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls_cfg)
            .map_err(|e| OxError::Crypto(format!("bulk sidecar TLS config failed: {e}")))?;

        let rtt_hint = path.rtt().max(Duration::from_millis(10));
        let path_kind = if is_qmux {
            quinn_bulk::PathKind::ReliableUnderlayMux
        } else {
            quinn_bulk::PathKind::DirectUdp
        };
        let delay_mode = if interactive_coexistence {
            quinn_bulk::DelayTargetMode::InteractiveCoexistence
        } else {
            quinn_bulk::DelayTargetMode::Throughput
        };
        let mut mtu_upper = if is_qmux {
            1350
        } else {
            quinn_bulk::BULK_MTU_UPPER_BOUND
        };
        if grant.max_datagram_bytes > 0 {
            mtu_upper = mtu_upper.min(grant.max_datagram_bytes.max(quinn_bulk::BULK_INITIAL_MTU));
        }

        let ram = max_rx_ram_bytes.min(512 * 1024 * 1024) as usize;
        let budget = quinn_bulk::MemoryBudget::new(ram, ram);
        let (transport_cfg, cc_telemetry) = quinn_bulk::BulkTransportConfig::new(rtt_hint, budget)
            .with_path_kind(path_kind)
            .with_delay_target(delay_mode)
            .with_mtu_upper_bound(mtu_upper)
            .build();
        let registration = crate::bulk_dcid::Registration::new(match sibling {
            None => self.adaptive_socket(),
            Some(path) => path.socket.clone(),
        });
        registration.enable();
        let mut client_cfg = quinn::ClientConfig::new(Arc::new(
            crate::bulk_dcid::Client(Arc::new(quic_crypto), registration),
        ));
        let token = grant.grant_token;
        client_cfg.initial_dst_cid_provider(Arc::new(move || {
            crate::bulk_sidecar::initial_bulk_cid(&token, is_qmux, interactive_coexistence)
        }));
        client_cfg.transport_config(Arc::new(transport_cfg));

        let remote_addr = path.remote_address();
        // Keep the authenticated route, including the NAT binding and ProxyJump.
        // Never dial a direct socket to a logical address behind an intermediary.
        let dial_ep = endpoint.as_ref().ok_or_else(||
            OxError::Unsupported("bulk sidecar requires the authenticated QUIC endpoint".into())
        )?;

        let connecting = dial_ep
            .connect_with(client_cfg, remote_addr, "oxssh-bulk")
            .map_err(|e| OxError::Transport(format!("bulk sidecar dial failed: {e}")))?;
        let sidecar_conn = tokio::time::timeout(SIDECAR_TIMEOUT, connecting)
            .await
            .map_err(|_| OxError::Timeout("timed out connecting oxssh-bulk/1 sidecar".into()))?
            .map_err(|e| OxError::Transport(format!("oxssh-bulk/1 handshake failed: {e}")))?;

        if negotiated_alpn(&sidecar_conn).as_deref() != Some(ALPN_OXSSH_BULK_V1) {
            sidecar_conn.close(
                quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL),
                b"unexpected sidecar ALPN",
            );
            return Err(OxError::Protocol(
                "server did not negotiate oxssh-bulk/1 ALPN on sidecar".into(),
            ));
        }

        let exporter_main = export_oxssh_auth_secret(&self.conn)?;
        let exporter_sidecar = export_oxssh_auth_secret(&sidecar_conn)?;
        let binding_mac = compute_bulk_binding_mac(
            &exporter_main,
            &exporter_sidecar,
            &grant.handshake_id,
            &grant.grant_token,
        );

        let (mut auth_send, mut auth_recv) =
            tokio::time::timeout(SIDECAR_TIMEOUT, sidecar_conn.open_bi())
                .await
                .map_err(|_| OxError::Timeout("timed out opening bulk auth stream".into()))?
                .map_err(|e| OxError::Transport(format!("failed opening bulk auth stream: {e}")))?;
        set_stream_priority(&auth_send, StreamPriority::Control);

        let relay = if sibling.is_none() {
            self.prepare_trusted_relay(require_post_quantum).await
        } else {
            None
        };
        write_message(
            &mut auth_send,
            &OxMessage::BulkSidecarAuth {
                is_qmux,
                group_id,
                max_rx_ram_bytes,
                relay_secret: relay.as_ref().map(|r| r.secret),
                handshake_id: grant.handshake_id,
                grant_token: grant.grant_token,
                binding_mac,
            },
        )
        .await?;
        let _ = auth_send.finish();

        let reply = tokio::time::timeout(SIDECAR_TIMEOUT, read_message(&mut auth_recv))
            .await
            .map_err(|_| OxError::Timeout("timed out reading BulkSidecarAuth reply".into()))??;

        match reply {
            OxMessage::ChannelResponse { ok: true, .. } => Ok(BulkSidecarClientHandle::new(
                sidecar_conn,
                Some(dial_ep.clone()),
                path_kind,
                cc_telemetry,
                max_rx_ram_bytes,
                grant.max_datagram_bytes,
            ).with_relay(relay).await),
            OxMessage::ChannelResponse {
                ok: false, message, ..
            } => {
                sidecar_conn.close(
                    quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                    b"bulk auth rejected",
                );
                Err(OxError::AuthFailed(format!(
                    "oxssh-bulk/1 sidecar auth rejected: {message}"
                )))
            }
            other => {
                sidecar_conn.close(
                    quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL),
                    b"unexpected bulk auth reply",
                );
                Err(OxError::Protocol(format!(
                    "unexpected BulkSidecarAuth reply: {other:?}"
                )))
            }
        }
    }

    /// Open a dedicated `OxAppTransport v1` rich-transport bi-stream (`mode = 1` SPLICE or
    /// `mode = 2` Deliver) and await the server's [`OxMessage::RichTransportAck`].
    pub async fn open_rich_transport(
        &self,
        mode: u8,
        max_rx_ram: u64,
    ) -> Result<(quinn::SendStream, quinn::RecvStream, u64)> {
        const RPC_TIMEOUT: Duration = Duration::from_secs(10);
        let (mut send, mut recv) = tokio::time::timeout(RPC_TIMEOUT, self.conn.open_bi())
            .await
            .map_err(|_| OxError::Timeout("timed out opening RichTransportOpen stream".into()))?
            .map_err(|e| OxError::Transport(format!("failed opening rich transport stream: {e}")))?;
        set_stream_priority(&send, StreamPriority::Shell);

        write_message(&mut send, &OxMessage::RichTransportOpen { mode, max_rx_ram }).await?;
        let reply = tokio::time::timeout(RPC_TIMEOUT, read_message(&mut recv))
            .await
            .map_err(|_| OxError::Timeout("timed out awaiting RichTransportAck".into()))??;
        match reply {
            OxMessage::RichTransportAck {
                accepted: true,
                max_rx_ram: srv_ram,
                ..
            } => Ok((send, recv, srv_ram)),
            OxMessage::RichTransportAck {
                accepted: false,
                message,
                ..
            } => Err(OxError::Unsupported(message)),
            other => Err(OxError::Protocol(format!(
                "expected RichTransportAck, got {other:?}"
            ))),
        }
    }

    /// Open an opt-in `TrustedProxyJump` custody relay control bi-stream toward
    /// `(target_host, target_port)` on a jump host configured with `PermitBulkRelay yes`.
    pub async fn open_trusted_relay(
        &self,
        transfer_id: u32,
        target_host: &str,
        target_port: u16,
        ticket: Vec<u8>,
        custody_ram_bytes: u64,
    ) -> Result<(quinn::SendStream, quinn::RecvStream, u64)> {
        const RPC_TIMEOUT: Duration = Duration::from_secs(10);
        let (mut send, mut recv) = tokio::time::timeout(RPC_TIMEOUT, self.conn.open_bi())
            .await
            .map_err(|_| OxError::Timeout("timed out opening TrustedRelayOpen stream".into()))?
            .map_err(|e| OxError::Transport(format!("failed opening trusted relay stream: {e}")))?;
        set_stream_priority(&send, StreamPriority::Bulk);

        write_message(
            &mut send,
            &OxMessage::TrustedRelayOpen {
                transfer_id,
                target_host: target_host.to_owned(),
                target_port,
                ticket,
                custody_ram_bytes,
            },
        )
        .await?;
        let reply = tokio::time::timeout(RPC_TIMEOUT, read_message(&mut recv))
            .await
            .map_err(|_| OxError::Timeout("timed out awaiting TrustedRelayAck".into()))??;
        match reply {
            OxMessage::TrustedRelayAck {
                accepted: true,
                custody_ram_bytes: granted_ram,
                ..
            } if (256 * 1024..=custody_ram_bytes).contains(&granted_ram) => {
                Ok((send, recv, granted_ram))
            }
            OxMessage::TrustedRelayAck { accepted: true, .. } => {
                Err(OxError::Protocol("invalid relay custody grant".into()))
            }
            OxMessage::TrustedRelayAck {
                accepted: false,
                message,
                ..
            } => Err(OxError::PermissionDenied(message)),
            other => Err(OxError::Protocol(format!(
                "expected TrustedRelayAck, got {other:?}"
            ))),
        }
    }

    // ---- Persistent Sessions ----

    /// Open a new (optionally persistent) remote session stream (`StreamPriority::Shell`).
    pub async fn open_session(
        &self,
        name: Option<String>,
        persist: bool,
    ) -> Result<(SessionId, ResumeSecret, OxSessionStream)> {
        let (mut send, mut recv) = self
            .conn
            .open_bi()
            .await
            .map_err(|e| OxError::Transport(format!("failed to open session stream: {e}")))?;
        set_stream_priority(&send, StreamPriority::Shell);

        write_message(&mut send, &OxMessage::SessionOpen { name, persist }).await?;
        match read_message(&mut recv).await? {
            OxMessage::SessionOpened {
                session_id,
                resume_secret,
            } => Ok((session_id, resume_secret, OxSessionStream::new(send, recv))),
            OxMessage::ChannelResponse { ok: false, message, .. }
            | OxMessage::ErrorNotice { message, .. } => Err(OxError::PermissionDenied(message)),
            other => Err(OxError::Protocol(format!(
                "expected SessionOpened, got {other:?}"
            ))),
        }
    }

    /// Resume a detached persistent session from `last_acked_offset` (`StreamPriority::Shell`).
    pub async fn resume_session(
        &self,
        session_id: SessionId,
        resume_secret: ResumeSecret,
        last_acked_offset: u64,
    ) -> Result<(SessionResumedInfo, OxSessionStream)> {
        let (mut send, mut recv) = self
            .conn
            .open_bi()
            .await
            .map_err(|e| OxError::Transport(format!("failed to open resume stream: {e}")))?;
        set_stream_priority(&send, StreamPriority::Shell);

        write_message(
            &mut send,
            &OxMessage::SessionResume {
                session_id,
                resume_secret,
                last_acked_offset,
            },
        )
        .await?;
        match read_message(&mut recv).await? {
            OxMessage::SessionResumed {
                session_id,
                replay_from_offset,
                truncated,
                last_input_seq,
            } => Ok((
                SessionResumedInfo {
                    session_id,
                    replay_from_offset,
                    truncated,
                    last_input_seq,
                },
                OxSessionStream::new(send, recv),
            )),
            OxMessage::ChannelResponse { ok: false, message, .. }
            | OxMessage::ErrorNotice { message, .. } => Err(OxError::SessionNotFound(message)),
            other => Err(OxError::Protocol(format!(
                "expected SessionResumed, got {other:?}"
            ))),
        }
    }

    /// Query all live/detached sessions owned by this user on the server.
    pub async fn list_sessions(&self) -> Result<Vec<SessionSummary>> {
        ask(&self.ctrl_tx, |reply| ClientControlCmd::ListSessions { reply }).await?
    }

    /// Terminate a persistent session on the server.
    pub async fn end_session(&self, session_id: SessionId) -> Result<()> {
        ask(&self.ctrl_tx, |reply| ClientControlCmd::EndSession {
            session_id,
            reply,
        })
        .await?
    }

    // ---- TCP / Stdio / Unix / UDP / Agent / X11 / TUN / ProxyJump Forwarding ----

    async fn open_stream_with_response(
        &self,
        priority: StreamPriority,
        open_msg: OxMessage,
    ) -> Result<(quinn::SendStream, quinn::RecvStream, Option<u16>)> {
        let (mut send, mut recv) = self
            .conn
            .open_bi()
            .await
            .map_err(|e| OxError::Transport(format!("failed to open QUIC stream: {e}")))?;
        set_stream_priority(&send, priority);
        write_message(&mut send, &open_msg).await?;

        match read_message(&mut recv).await? {
            OxMessage::ChannelResponse {
                ok: true,
                bound_port,
                ..
            } => Ok((send, recv, bound_port)),
            OxMessage::ChannelResponse {
                ok: false, message, ..
            } => Err(OxError::PermissionDenied(message)),
            other => Err(OxError::Protocol(format!(
                "expected ChannelResponse, got {other:?}"
            ))),
        }
    }

    /// Open a direct TCP forwarding stream (`-L` / `-D` / ProxyJump TCP, `StreamPriority::Forward`).
    pub async fn open_direct_tcp(
        &self,
        target_host: &str,
        target_port: u16,
        origin_host: &str,
        origin_port: u16,
    ) -> Result<OxByteStream> {
        let (send, recv, _) = self
            .open_stream_with_response(
                StreamPriority::Forward,
                OxMessage::DirectTcpOpen {
                    target_host: target_host.to_owned(),
                    target_port,
                    origin_host: origin_host.to_owned(),
                    origin_port,
                },
            )
            .await?;
        Ok(OxByteStream::new(send, recv))
    }

    /// Open a stdio forward stream (`-W target_host:target_port`, `StreamPriority::Forward`).
    pub async fn open_stdio(&self, target_host: &str, target_port: u16) -> Result<OxByteStream> {
        let (send, recv, _) = self
            .open_stream_with_response(
                StreamPriority::Forward,
                OxMessage::StdioForwardOpen {
                    target_host: target_host.to_owned(),
                    target_port,
                },
            )
            .await?;
        Ok(OxByteStream::new(send, recv))
    }

    /// Request remote TCP port forwarding (`-R bind_host:bind_port`).
    pub async fn listen_reverse_tcp(
        &self,
        bind_host: &str,
        bind_port: u16,
    ) -> Result<OxReverseTcpListener> {
        let (tx, rx) = mpsc::channel(128);
        if bind_port != 0 {
            let (ack, ack_rx) = oneshot::channel();
            self.inbound_tx
                .send(ClientInboundCmd::RegisterReverseTcp {
                    bind_host: bind_host.to_owned(),
                    port: bind_port,
                    tx: tx.clone(),
                    ack,
                })
                .await
                .map_err(|_| OxError::ActorClosed("inbound stream dispatcher closed".into()))?;
            let _ = ack_rx.await;
        }

        let (ok, bound_port_opt, message) = ask(&self.ctrl_tx, |reply| {
            ClientControlCmd::ChannelRpc {
                msg: OxMessage::ReverseTcpListen {
                    bind_host: bind_host.to_owned(),
                    bind_port,
                },
                reply,
            }
        })
        .await??;

        if !ok {
            if bind_port != 0 {
                let _ = self
                    .inbound_tx
                    .send(ClientInboundCmd::UnregisterReverseTcp {
                        bind_host: bind_host.to_owned(),
                        port: bind_port,
                    })
                    .await;
            }
            return Err(OxError::PermissionDenied(message));
        }

        let effective_port = bound_port_opt.unwrap_or(bind_port);
        if bind_port == 0 {
            let (ack, ack_rx) = oneshot::channel();
            self.inbound_tx
                .send(ClientInboundCmd::RegisterReverseTcp {
                    bind_host: bind_host.to_owned(),
                    port: effective_port,
                    tx,
                    ack,
                })
                .await
                .map_err(|_| OxError::ActorClosed("inbound stream dispatcher closed".into()))?;
            let _ = ack_rx.await;
        }

        Ok(OxReverseTcpListener {
            client: self.clone(),
            bind_host: bind_host.to_owned(),
            bound_port: effective_port,
            rx,
        })
    }

    /// Cancel a previously registered remote TCP listener (`-R`).
    pub async fn cancel_reverse_tcp(&self, bind_host: &str, bind_port: u16) -> Result<()> {
        let _ = self
            .inbound_tx
            .send(ClientInboundCmd::UnregisterReverseTcp {
                bind_host: bind_host.to_owned(),
                port: bind_port,
            })
            .await;
        let (ok, _, message) = ask(&self.ctrl_tx, |reply| ClientControlCmd::ChannelRpc {
            msg: OxMessage::ReverseTcpCancel {
                bind_host: bind_host.to_owned(),
                bind_port,
            },
            reply,
        })
        .await??;
        if ok {
            Ok(())
        } else {
            Err(OxError::Protocol(message))
        }
    }

    /// Open a direct UDP forwarding channel (`-L udp:...`) over QUIC datagrams + stream fallback.
    pub async fn open_direct_udp(
        &self,
        target_host: &str,
        target_port: u16,
    ) -> Result<OxUdpChannel> {
        let channel_id = self.next_udp_channel_id.fetch_add(1, Ordering::Relaxed);
        let (send, recv, bound_port) = self
            .open_stream_with_response(
                StreamPriority::Forward,
                OxMessage::DirectUdpOpen {
                    channel_id,
                    target_host: target_host.to_owned(),
                    target_port,
                },
            )
            .await?;
        OxUdpChannel::spawn(
            channel_id,
            bound_port,
            self.conn.clone(),
            self.demux.clone(),
            send,
            recv,
            Some(self.socket_rx.clone()),
        )
        .await
    }

    /// Request remote UDP port forwarding (`-R udp:...`) over QUIC datagrams + stream fallback.
    pub async fn listen_reverse_udp(
        &self,
        bind_host: &str,
        bind_port: u16,
    ) -> Result<OxUdpChannel> {
        let channel_id = self.next_udp_channel_id.fetch_add(1, Ordering::Relaxed);
        let (send, recv, bound_port) = self
            .open_stream_with_response(
                StreamPriority::Forward,
                OxMessage::ReverseUdpListen {
                    channel_id,
                    bind_host: bind_host.to_owned(),
                    bind_port,
                },
            )
            .await?;
        OxUdpChannel::spawn(
            channel_id,
            bound_port.or(if bind_port != 0 { Some(bind_port) } else { None }),
            self.conn.clone(),
            self.demux.clone(),
            send,
            recv,
            Some(self.socket_rx.clone()),
        )
        .await
    }

    /// Cancel a previously registered remote UDP listener.
    pub async fn cancel_reverse_udp(&self, channel_id: u32) -> Result<()> {
        self.demux.unregister_nonblocking(channel_id);
        let (ok, _, message) = ask(&self.ctrl_tx, |reply| ClientControlCmd::ChannelRpc {
            msg: OxMessage::ReverseUdpCancel { channel_id },
            reply,
        })
        .await??;
        if ok {
            Ok(())
        } else {
            Err(OxError::Protocol(message))
        }
    }

    /// Open a direct Unix domain socket forwarding stream (`StreamLocalOpen`).
    pub async fn open_streamlocal(&self, socket_path: &str) -> Result<OxByteStream> {
        let (send, recv, _) = self
            .open_stream_with_response(
                StreamPriority::Forward,
                OxMessage::StreamLocalOpen {
                    socket_path: socket_path.to_owned(),
                },
            )
            .await?;
        Ok(OxByteStream::new(send, recv))
    }

    /// Request remote Unix domain socket forwarding (`StreamLocalListen`).
    pub async fn listen_streamlocal(
        &self,
        socket_path: &str,
        bind_mask: u32,
        unlink: bool,
    ) -> Result<OxReverseStreamLocalListener> {
        let (tx, rx) = mpsc::channel(128);
        let (ack, ack_rx) = oneshot::channel();
        self.inbound_tx
            .send(ClientInboundCmd::RegisterStreamLocal {
                socket_path: socket_path.to_owned(),
                tx,
                ack,
            })
            .await
            .map_err(|_| OxError::ActorClosed("inbound stream dispatcher closed".into()))?;
        let _ = ack_rx.await;

        let (ok, _, message) = ask(&self.ctrl_tx, |reply| ClientControlCmd::ChannelRpc {
            msg: OxMessage::StreamLocalListen {
                socket_path: socket_path.to_owned(),
                bind_mask,
                unlink,
            },
            reply,
        })
        .await??;
        if !ok {
            let _ = self
                .inbound_tx
                .send(ClientInboundCmd::UnregisterStreamLocal {
                    socket_path: socket_path.to_owned(),
                })
                .await;
            return Err(OxError::PermissionDenied(message));
        }

        Ok(OxReverseStreamLocalListener {
            client: self.clone(),
            socket_path: socket_path.to_owned(),
            rx,
        })
    }

    /// Cancel a previously registered remote Unix domain socket listener.
    pub async fn cancel_streamlocal(&self, socket_path: &str) -> Result<()> {
        let _ = self
            .inbound_tx
            .send(ClientInboundCmd::UnregisterStreamLocal {
                socket_path: socket_path.to_owned(),
            })
            .await;
        let (ok, _, message) = ask(&self.ctrl_tx, |reply| ClientControlCmd::ChannelRpc {
            msg: OxMessage::StreamLocalCancel {
                socket_path: socket_path.to_owned(),
            },
            reply,
        })
        .await??;
        if ok {
            Ok(())
        } else {
            Err(OxError::Protocol(message))
        }
    }

    /// Request SSH agent forwarding (`StreamPriority::Agent`) and return receiver for server-opened
    /// agent channels.
    pub async fn request_agent_forwarding(&self) -> Result<mpsc::Receiver<OxByteStream>> {
        let (tx, rx) = mpsc::channel(64);
        let (ack, ack_rx) = oneshot::channel();
        self.inbound_tx
            .send(ClientInboundCmd::SetAgentSink { tx, ack })
            .await
            .map_err(|_| OxError::ActorClosed("inbound stream dispatcher closed".into()))?;
        let _ = ack_rx.await;

        let (ok, _, message) = ask(&self.ctrl_tx, |reply| ClientControlCmd::ChannelRpc {
            msg: OxMessage::AgentForwardRequest,
            reply,
        })
        .await??;
        if !ok {
            return Err(OxError::PermissionDenied(message));
        }
        Ok(rx)
    }

    /// Request X11 forwarding (`StreamPriority::X11`) and return receiver for server-opened X11
    /// channels.
    pub async fn request_x11_forwarding(
        &self,
        single_connection: bool,
        auth_protocol: &str,
        auth_cookie: &str,
        screen_number: u32,
    ) -> Result<mpsc::Receiver<OxX11Channel>> {
        let (tx, rx) = mpsc::channel(64);
        let (ack, ack_rx) = oneshot::channel();
        self.inbound_tx
            .send(ClientInboundCmd::SetX11Sink { tx, ack })
            .await
            .map_err(|_| OxError::ActorClosed("inbound stream dispatcher closed".into()))?;
        let _ = ack_rx.await;

        let (ok, _, message) = ask(&self.ctrl_tx, |reply| ClientControlCmd::ChannelRpc {
            msg: OxMessage::X11ForwardRequest {
                single_connection,
                auth_protocol: auth_protocol.to_owned(),
                auth_cookie: auth_cookie.to_owned(),
                screen_number,
            },
            reply,
        })
        .await??;
        if !ok {
            return Err(OxError::PermissionDenied(message));
        }
        Ok(rx)
    }

    /// Open a TUN/TAP Layer 3/2 tunnel channel (`-w`, `StreamPriority::Tunnel`).
    pub async fn open_tunnel(
        &self,
        mode: TunnelMode,
        unit: Option<u32>,
    ) -> Result<OxTunnelChannel> {
        let (send, recv, _) = self
            .open_stream_with_response(StreamPriority::Tunnel, OxMessage::TunnelOpen { mode, unit })
            .await?;
        Ok(OxTunnelChannel::new(send, recv))
    }

    /// Open a QUIC-over-QUIC UDP ProxyJump relay through this bastion to `(target_host, target_port)`.
    ///
    /// Creates a local loopback UDP socket that forwards datagrams end-to-end through this
    /// connection's `ProxyJumpUdpOpen` channel using QUIC datagrams (with reliable stream fallback
    /// for packets larger than `max_datagram_size`).
    pub async fn open_proxy_jump_udp(
        &self,
        target_host: &str,
        target_port: u16,
    ) -> Result<OxProxyJumpUdpRelay> {
        let channel_id = self.next_udp_channel_id.fetch_add(1, Ordering::Relaxed);
        let (send, recv, _) = self
            .open_stream_with_response(
                StreamPriority::Forward,
                OxMessage::ProxyJumpUdpOpen {
                    channel_id,
                    target_host: target_host.to_owned(),
                    target_port,
                },
            )
            .await?;

        let udp_channel = OxUdpChannel::spawn(
            channel_id,
            None,
            self.conn.clone(),
            self.demux.clone(),
            send,
            recv,
            Some(self.socket_rx.clone()),
        )
        .await?;

        let local_sock = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).await?;
        let local_addr = local_sock.local_addr()?;

        let (stop_tx, mut stop_rx) = watch::channel(false);
        let (udp_sender, mut udp_receiver) = udp_channel.split();

        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_535];
            let mut active_peer: Option<SocketAddr> = None;

            loop {
                tokio::select! {
                    biased;
                    res = stop_rx.changed() => {
                        if res.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    recv_res = local_sock.recv_from(&mut buf) => {
                        match recv_res {
                            Ok((n, peer)) => {
                                active_peer = Some(peer);
                                if let Err(e) = udp_sender.send("", buf[..n].to_vec()).await {
                                    debug!(channel_id, error = %e, "proxy_jump_udp send failed");
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    maybe_dgram = udp_receiver.recv() => {
                        let Some((_, payload)) = maybe_dgram else { break; };
                        if let Some(peer) = active_peer {
                            let _ = local_sock.send_to(&payload, peer).await;
                        }
                    }
                }
            }
            udp_receiver.close();
        });

        Ok(OxProxyJumpUdpRelay {
            local_addr,
            channel_id,
            stop_tx,
        })
    }

    /// Close the connection and shut down background client actors cleanly.
    pub fn close(&self) {
        let _ = self.shutdown_tx.send(true);
        let _ = self.ctrl_tx.try_send(ClientControlCmd::Shutdown);
        self.conn
            .close(quinn::VarInt::from_u32(OXSSH_APP_ERR_OK), b"client close");
    }
}

// ============================================================================
// Client Authentication Sequence Helper (PublicKeyProbe -> PublicKey, Cert, Password, Kbd)
// ============================================================================

fn ox_auth_has_1rtt_fallback(auth: &OxAuthConfig) -> bool {
    (auth.pubkey_auth
        && (!auth.in_memory_keys.is_empty() || !auth.identity_files.is_empty() || auth.try_agent))
        || (auth.password_auth && (auth.password.is_some() || auth.password_provider.is_some()))
        || (auth.kbd_interactive_auth && auth.kbd_interactive_handler.is_some())
        || auth.session_resume.is_some()
}

struct OxAuthOutcome {
    server_x25519_pub: Option<[u8; 32]>,
    method: String,
    key_fingerprint: Option<String>,
}

fn describe_ox_agent_spec(spec: &AgentConnectSpec) -> String {
    match spec {
        AgentConnectSpec::Env => std::env::var("SSH_AUTH_SOCK")
            .unwrap_or_else(|_| "SSH_AUTH_SOCK (unset)".into()),
        AgentConnectSpec::Path(p) => p.display().to_string(),
        AgentConnectSpec::Custom(_) => "<custom agent>".into(),
    }
}

async fn run_client_auth_sequence(
    conn: &quinn::Connection,
    send: &mut quinn::SendStream,
    recv: &mut quinn::RecvStream,
    auth: &OxAuthConfig,
) -> Result<OxAuthOutcome> {
    let user = &auth.username;

    let mut advertised_methods = Vec::new();
    if auth.session_resume.is_some() {
        advertised_methods.push("session-resume");
    }
    if auth.pubkey_auth {
        advertised_methods.push("publickey");
    }
    if auth.kbd_interactive_auth && !auth.batch_mode {
        advertised_methods.push("keyboard-interactive");
    }
    if auth.password_auth {
        advertised_methods.push("password");
    }
    if !advertised_methods.is_empty() {
        debug!(
            target: "oxssh_diag::d1",
            "Authentications that can continue: {}",
            advertised_methods.join(",")
        );
    }

    // 1. Optional non-0-RTT session resume auth.
    if let Some((session_id, ref resume_secret)) = auth.session_resume {
        debug!(
            target: "oxssh_diag::d1",
            "Authenticating with persistent session resume token ({})",
            session_id
        );
        write_message(
            send,
            &OxMessage::AuthRequest {
                username: user.clone(),
                method: AuthMethodPayload::SessionResume {
                    session_id,
                    resume_secret: resume_secret.clone(),
                },
            },
        )
        .await?;
        if let OxMessage::AuthResult {
            ok: true,
            key_accepted_probe: false,
            server_x25519_pub,
            ..
        } = read_message(recv).await?
        {
            return Ok(OxAuthOutcome {
                server_x25519_pub,
                method: "session-resume".into(),
                key_fingerprint: None,
            });
        }
    }

    // 2. Public-key & OpenSSH user certificate auth (PublicKeyProbe first, then TLS-bound sig!).
    if auth.pubkey_auth {
        let exporter_secret = export_oxssh_auth_secret(conn)?;
        let host_binding = peer_host_key_binding(conn)?;
        let host_fp = &host_binding.fingerprint_sha256;

        // 2a. In-memory identities.
        for ident in &auth.in_memory_keys {
            let fp = ssh_fingerprint_sha256(ident.private_key.public_key());
            if let Some(srv_pub) = try_pubkey_auth_one(
                send,
                recv,
                user,
                "<in-memory>",
                &ident.private_key,
                ident.certificate.as_ref(),
                &exporter_secret,
                host_fp,
            )
            .await?
            {
                return Ok(OxAuthOutcome {
                    server_x25519_pub: srv_pub,
                    method: if ident.certificate.is_some() {
                        "publickey(cert)".into()
                    } else {
                        "publickey".into()
                    },
                    key_fingerprint: Some(fp),
                });
            }
        }

        // 2b. Disk identity files + companion/explicit user certificates.
        let explicit_certs = load_certs(&auth.certificate_files);
        for key_path in &auth.identity_files {
            if !key_path.exists() {
                debug!(
                    target: "oxssh_diag::d2",
                    "Trying private key: {} (no such identity)",
                    key_path.display()
                );
                continue;
            }
            let privkey = match load_key_with_passphrase(
                key_path,
                auth.passphrase_provider.as_ref(),
                auth.batch_mode,
            )
            .await
            {
                Ok(k) => k,
                Err(e) => {
                    debug!(
                        target: "oxssh_diag::d2",
                        "Skipping oxssh/1 identity file {}: {}",
                        key_path.display(),
                        e
                    );
                    continue;
                }
            };
            let label = key_path.display().to_string();
            let fp = ssh_fingerprint_sha256(privkey.public_key());
            let cert = find_matching_user_cert(key_path, privkey.public_key(), &explicit_certs);
            if let Some(ref c) = cert
                && let Some(srv_pub) = try_pubkey_auth_one(
                    send,
                    recv,
                    user,
                    &label,
                    &privkey,
                    Some(c),
                    &exporter_secret,
                    host_fp,
                )
                .await?
            {
                return Ok(OxAuthOutcome {
                    server_x25519_pub: srv_pub,
                    method: "publickey(cert)".into(),
                    key_fingerprint: Some(fp),
                });
            }
            if let Some(srv_pub) = try_pubkey_auth_one(
                send,
                recv,
                user,
                &label,
                &privkey,
                None,
                &exporter_secret,
                host_fp,
            )
            .await?
            {
                return Ok(OxAuthOutcome {
                    server_x25519_pub: srv_pub,
                    method: "publickey".into(),
                    key_fingerprint: Some(fp),
                });
            }
        }

        // 2c. SSH agent authentication (PublicKeyProbe first so multi-key agents like
        // 1Password or hardware tokens ONLY sign keys the server explicitly accepts!).
        if auth.try_agent
            && let Some(agent_out) = try_agent_auth_sequence(
                send,
                recv,
                user,
                &auth.agent,
                auth.identities_only,
                &auth.identity_files,
                &explicit_certs,
                &exporter_secret,
                host_fp,
            )
            .await?
        {
            return Ok(agent_out);
        }
    }

    // 3. Keyboard-interactive authentication.
    if auth.kbd_interactive_auth
        && !auth.batch_mode
        && let Some(ref handler) = auth.kbd_interactive_handler
    {
        debug!(
            target: "oxssh_diag::d1",
            "Next authentication method: keyboard-interactive"
        );
        write_message(
            send,
            &OxMessage::AuthRequest {
                username: user.clone(),
                method: AuthMethodPayload::KeyboardInteractiveResponse {
                    responses: Vec::new(),
                },
            },
        )
        .await?;

        loop {
            match read_message(recv).await? {
                OxMessage::AuthResult {
                    ok: true,
                    key_accepted_probe: false,
                    server_x25519_pub,
                    ..
                } => {
                    return Ok(OxAuthOutcome {
                        server_x25519_pub,
                        method: "keyboard-interactive".into(),
                        key_fingerprint: None,
                    });
                }
                OxMessage::AuthResult { ok: false, .. } => break,
                OxMessage::AuthChallenge {
                    name,
                    instruction,
                    prompts,
                } => {
                    let challenge = KbdInteractiveChallenge {
                        name,
                        instructions: instruction,
                        prompts: prompts
                            .into_iter()
                            .map(|(prompt, echo)| KbdInteractivePrompt { prompt, echo })
                            .collect(),
                    };
                    let Some(responses) = handler(challenge).await else {
                        return Err(OxError::AuthFailed(
                            "keyboard-interactive authentication cancelled".into(),
                        ));
                    };
                    write_message(
                        send,
                        &OxMessage::AuthRequest {
                            username: user.clone(),
                            method: AuthMethodPayload::KeyboardInteractiveResponse { responses },
                        },
                    )
                    .await?;
                }
                other => {
                    return Err(OxError::Protocol(format!(
                        "unexpected message during keyboard-interactive auth: {other:?}"
                    )));
                }
            }
        }
    }

    // 4. Password authentication.
    if auth.password_auth {
        debug!(
            target: "oxssh_diag::d1",
            "Next authentication method: password"
        );
        let password = if let Some(ref pw) = auth.password {
            Some(pw.clone())
        } else if !auth.batch_mode {
            if let Some(ref provider) = auth.password_provider {
                provider(user.clone(), String::new()).await
            } else {
                None
            }
        } else {
            None
        };

        if let Some(pw) = password {
            write_message(
                send,
                &OxMessage::AuthRequest {
                    username: user.clone(),
                    method: AuthMethodPayload::Password {
                        password: (*pw).clone(),
                    },
                },
            )
            .await?;
            match read_message(recv).await? {
                OxMessage::AuthResult {
                    ok: true,
                    key_accepted_probe: false,
                    server_x25519_pub,
                    ..
                } => {
                    return Ok(OxAuthOutcome {
                        server_x25519_pub,
                        method: "password".into(),
                        key_fingerprint: None,
                    });
                }
                OxMessage::AuthResult {
                    ok: false, message, ..
                } => {
                    return Err(OxError::AuthFailed(message));
                }
                other => {
                    return Err(OxError::Protocol(format!(
                        "expected AuthResult after password auth, got {other:?}"
                    )));
                }
            }
        }
    }

    Err(OxError::AuthFailed(format!(
        "all oxssh/1 authentication methods failed for user '{user}'"
    )))
}

// A probe only authorizes the signing step. Authentication requires a separate
// successful response after submission of the TLS exporter signature.
fn probe_accepted(reply: OxMessage) -> Result<bool> {
    match reply {
        OxMessage::AuthResult { ok: false, key_accepted_probe, .. } => Ok(key_accepted_probe),
        _ => Err(OxError::Protocol("invalid PublicKeyProbe response".into())),
    }
}

#[test]
fn public_key_probe_cannot_complete_authentication() {
    let reply = |ok, key_accepted_probe| OxMessage::AuthResult {
        ok,
        key_accepted_probe,
        message: String::new(),
        server_x25519_pub: None,
    };
    assert!(probe_accepted(reply(false, true)).unwrap());
    assert!(!probe_accepted(reply(false, false)).unwrap());
    assert!(probe_accepted(reply(true, false)).is_err());
    assert!(probe_accepted(reply(true, true)).is_err());
}

/// Probe the server with `PublicKeyProbe` first; only sign the TLS-bound transcript if accepted.
/// Returns `Ok(Some(server_x25519_pub))` on auth success, `Ok(None)` if this key was rejected.
#[allow(clippy::too_many_arguments)]
async fn try_pubkey_auth_one(
    send: &mut quinn::SendStream,
    recv: &mut quinn::RecvStream,
    username: &str,
    label: &str,
    private_key: &PrivateKey,
    certificate: Option<&Certificate>,
    exporter_secret: &[u8; 32],
    host_key_fp: &str,
) -> Result<Option<Option<[u8; 32]>>> {
    validate_private_key(private_key)?;
    let alg = private_key.public_key().algorithm().to_string();
    let fp = ssh_fingerprint_sha256(private_key.public_key());
    let cert_tag = if certificate.is_some() { " cert" } else { "" };
    let public_key_openssh = format_openssh_pubkey(private_key.public_key())?;
    let certificate_openssh = match certificate {
        Some(cert) => {
            validate_certificate_keys(cert)?;
            Some(
                cert.to_openssh()
                    .map_err(|e| OxError::Crypto(format!("failed to encode user cert: {e}")))?,
            )
        }
        None => None,
    };

    debug!(
        target: "oxssh_diag::d1",
        "Offering public key: {} {} {}{}",
        label,
        alg,
        fp,
        cert_tag
    );

    // Step 1: PublicKeyProbe (avoids unnecessary FIDO2 touch / signing work for rejected keys).
    write_message(
        send,
        &OxMessage::AuthRequest {
            username: username.to_owned(),
            method: AuthMethodPayload::PublicKeyProbe {
                public_key_openssh: public_key_openssh.clone(),
                certificate_openssh: certificate_openssh.clone(),
            },
        },
    )
    .await?;

    if !probe_accepted(read_message(recv).await?)? {
        debug!(
            target: "oxssh_diag::d2",
            "Server rejected key: {} {} {}{}", label, alg, fp, cert_tag
        );
        return Ok(None);
    }
    debug!(
        target: "oxssh_diag::d1",
        "Server accepts key: {} {} {}{}", label, alg, fp, cert_tag
    );

    // Step 2: Sign TLS-exporter-bound transcript and submit `PublicKey`.
    let signature_blob = sign_tls_binding(private_key, exporter_secret, host_key_fp, username)?;
    write_message(
        send,
        &OxMessage::AuthRequest {
            username: username.to_owned(),
            method: AuthMethodPayload::PublicKey {
                public_key_openssh,
                certificate_openssh,
                signature_blob,
            },
        },
    )
    .await?;

    match read_message(recv).await? {
        OxMessage::AuthResult {
            ok: true,
            key_accepted_probe: false,
            server_x25519_pub,
            ..
        } => Ok(Some(server_x25519_pub)),
        OxMessage::AuthResult { ok: false, .. } => {
            debug!(
                target: "oxssh_diag::d2",
                "Server rejected signature for key: {} {} {}{}",
                label,
                alg,
                fp,
                cert_tag
            );
            Ok(None)
        }
        other => Err(OxError::Protocol(format!(
            "expected AuthResult after PublicKey signature, got {other:?}"
        ))),
    }
}

/// Authenticate over `oxssh/1` using identities exposed by a local SSH agent
/// (OpenSSH `ssh-agent`, 1Password agent, hardware token agents, Windows named pipe).
///
/// Always sends `PublicKeyProbe` first so multi-key agents only sign (or prompt for)
/// the exact key the server authorizes.
#[allow(clippy::too_many_arguments)]
async fn try_agent_auth_sequence(
    send: &mut quinn::SendStream,
    recv: &mut quinn::RecvStream,
    username: &str,
    agent_spec: &AgentConnectSpec,
    identities_only: bool,
    identity_files: &[PathBuf],
    explicit_certs: &[Certificate],
    exporter_secret: &[u8; 32],
    host_key_fp: &str,
) -> Result<Option<OxAuthOutcome>> {
    debug!(
        target: "oxssh_diag::d1",
        "Trying SSH agent ({})",
        describe_ox_agent_spec(agent_spec)
    );
    let mut agent = match connect_agent_client(agent_spec).await {
        Ok(a) => a,
        Err(e) => {
            debug!(
                target: "oxssh_diag::d2",
                "SSH agent unavailable for oxssh/1 auth ({})",
                e
            );
            return Ok(None);
        }
    };

    let identities = match agent.request_identities().await {
        Ok(ids) => ids,
        Err(e) => {
            debug!(
                target: "oxssh_diag::d2",
                "Failed to list SSH agent identities for oxssh/1 auth ({})",
                e
            );
            return Ok(None);
        }
    };
    debug!(
        target: "oxssh_diag::d2",
        "SSH agent returned {} identity(ies)",
        identities.len()
    );

    let allowed_pubkeys: Option<Vec<PublicKey>> = if identities_only && !identity_files.is_empty() {
        let mut allowed = Vec::new();
        for p in identity_files {
            let pub_path = PathBuf::from(format!("{}.pub", p.display()));
            if let Ok(pk) = load_public_key(&pub_path) {
                allowed.push(pk);
            } else if let Ok(pk) = load_public_key(p) {
                allowed.push(pk);
            }
        }
        Some(allowed)
    } else {
        None
    };

    let signed_data = tls_binding_signed_data(exporter_secret, host_key_fp, username)?;

    for (idx, identity) in identities.into_iter().enumerate() {
        let pubkey = identity.public_key();
        let alg = pubkey.algorithm().to_string();
        let fp = ssh_fingerprint_sha256(&pubkey);
        let comment = pubkey.comment();
        let label = if comment.is_empty() {
            "agent".to_owned()
        } else {
            comment.to_string()
        };
        if let Some(ref allowed) = allowed_pubkeys
            && !allowed.iter().any(|a| a.key_data() == pubkey.key_data())
        {
            debug!(
                target: "oxssh_diag::d2",
                "Agent key #{}: {} {} comment=\"{}\" (skipped: IdentitiesOnly=yes)",
                idx + 1,
                alg,
                fp,
                comment
            );
            continue;
        }
        if let Err(e) = validate_public_key(&pubkey) {
            debug!(
                target: "oxssh_diag::d2",
                "Agent key #{}: {} {} comment=\"{}\" (skipped: {})",
                idx + 1,
                alg,
                fp,
                comment,
                e
            );
            continue;
        }
        debug!(
            target: "oxssh_diag::d2",
            "Agent key #{}: {} {} comment=\"{}\" (queued)",
            idx + 1,
            alg,
            fp,
            comment
        );

        // Try matching explicit user certificate first, then raw public key.
        let matching_cert = explicit_certs
            .iter()
            .find(|c| c.public_key() == pubkey.key_data());
        let attempts: [Option<&Certificate>; 2] = [matching_cert, None];

        for cert_opt in attempts {
            if cert_opt.is_none() && matching_cert.is_some() {
                // Fall back to plain key if cert was rejected.
            } else if cert_opt.is_some() && matching_cert.is_none() {
                continue;
            }

            let cert_tag = if cert_opt.is_some() { " cert" } else { "" };
            let public_key_openssh = format_openssh_pubkey(&pubkey)?;
            let certificate_openssh = match cert_opt {
                Some(cert) => {
                    if validate_certificate_keys(cert).is_err() {
                        continue;
                    }
                    Some(
                        cert.to_openssh().map_err(|e| {
                            OxError::Crypto(format!("failed to encode user cert: {e}"))
                        })?,
                    )
                }
                None => None,
            };

            debug!(
                target: "oxssh_diag::d1",
                "Offering public key: {} {} {} agent{}",
                label,
                alg,
                fp,
                cert_tag
            );

            // Step 1: Probe BEFORE asking the agent to sign.
            write_message(
                send,
                &OxMessage::AuthRequest {
                    username: username.to_owned(),
                    method: AuthMethodPayload::PublicKeyProbe {
                        public_key_openssh: public_key_openssh.clone(),
                        certificate_openssh: certificate_openssh.clone(),
                    },
                },
            )
            .await?;

            if !probe_accepted(read_message(recv).await?)? {
                debug!(
                    target: "oxssh_diag::d2",
                    "Server rejected agent key: {} {} {}{}", label, alg, fp, cert_tag
                );
                continue;
            }
            debug!(
                target: "oxssh_diag::d1",
                "Server accepts agent key: {} {} {}{}", label, alg, fp, cert_tag
            );

            // Step 2: Key was accepted by server; request signature from agent.
            let hash_alg = match pubkey.algorithm() {
                ssh_key::Algorithm::Rsa { .. } => Some(ssh_key::HashAlg::Sha512),
                _ => None,
            };
            let sig = match agent
                .sign_request_signature(&pubkey, hash_alg, &signed_data)
                .await
            {
                Ok(s) => s,
                Err(e) => {
                    debug!(
                        target: "oxssh_diag::d2",
                        "SSH agent refused or failed to sign with {} {} ({}): {}",
                        label,
                        alg,
                        fp,
                        e
                    );
                    continue;
                }
            };
            let signature_blob = build_tls_binding_sshsig(&pubkey, sig)?;
            write_message(
                send,
                &OxMessage::AuthRequest {
                    username: username.to_owned(),
                    method: AuthMethodPayload::PublicKey {
                        public_key_openssh,
                        certificate_openssh,
                        signature_blob,
                    },
                },
            )
            .await?;

            match read_message(recv).await? {
                OxMessage::AuthResult {
                    ok: true,
                    key_accepted_probe: false,
                    server_x25519_pub,
                    ..
                } => {
                    return Ok(Some(OxAuthOutcome {
                        server_x25519_pub,
                        method: "publickey(agent)".into(),
                        key_fingerprint: Some(fp),
                    }));
                }
                OxMessage::AuthResult { ok: false, .. } => {
                    debug!(
                        target: "oxssh_diag::d2",
                        "Server rejected agent signature for: {} {} {}",
                        label,
                        alg,
                        fp
                    );
                    continue;
                }
                other => {
                    return Err(OxError::Protocol(format!(
                        "expected AuthResult after agent PublicKey signature, got {other:?}"
                    )));
                }
            }
        }
    }

    Ok(None)
}

async fn load_key_with_passphrase(
    path: &std::path::Path,
    passphrase_provider: Option<&PassphraseCallback>,
    batch_mode: bool,
) -> Result<PrivateKey> {
    let pem = oxssh_crypto::read_private_key_text(path).await?;
    let key = PrivateKey::from_openssh(&*pem)
        .map_err(|e| OxError::Crypto(format!("failed to parse private key: {e}")))?;
    if key.is_encrypted() {
        if batch_mode {
            return Err(OxError::AuthFailed("encrypted key in batch mode".into()));
        }
        let provider = passphrase_provider
            .ok_or_else(|| OxError::AuthFailed("no passphrase provider configured".into()))?;
        let pass = provider(path.to_path_buf())
            .await
            .ok_or_else(|| OxError::AuthFailed("passphrase prompt cancelled".into()))?;
        let dec = key
            .decrypt(&*pass)
            .map_err(|e| OxError::AuthFailed(format!("key decrypt failed: {e}")))?;
        validate_private_key(&dec)?;
        Ok(dec)
    } else {
        validate_private_key(&key)?;
        Ok(key)
    }
}

fn load_certs(paths: &[PathBuf]) -> Vec<Certificate> {
    let mut out = Vec::new();
    for p in paths {
        if let Ok(txt) = std::fs::read_to_string(p)
            && let Ok(c) = parse_openssh_certificate(&txt)
        {
            out.push(c);
        }
    }
    out
}

fn find_matching_user_cert(
    key_path: &std::path::Path,
    pubkey: &PublicKey,
    explicit: &[Certificate],
) -> Option<Certificate> {
    for c in explicit {
        if c.public_key() == pubkey.key_data() && c.cert_type().is_user() {
            return Some(c.clone());
        }
    }
    let mut cert_os = key_path.as_os_str().to_os_string();
    cert_os.push("-cert.pub");
    if let Ok(txt) = std::fs::read_to_string(PathBuf::from(cert_os))
        && let Ok(c) = parse_openssh_certificate(&txt)
        && c.public_key() == pubkey.key_data()
        && c.cert_type().is_user()
    {
        return Some(c);
    }
    None
}

// ============================================================================
// OxQuicServer & Pluggable Lock-Free Event Backend
// ============================================================================

/// Globally unique connection identifier assigned by [`OxQuicServer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OxConnectionId(pub u64);

impl fmt::Display for OxConnectionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "oxquic-{}", self.0)
    }
}

/// Dynamic per-user `authorized_keys` resolver for [`OxQuicServer`].
pub type OxAuthorizedKeysResolver = Arc<
    dyn Fn(String, IpAddr) -> Pin<Box<dyn Future<Output = Result<Arc<AuthorizedKeysVerifier>>> + Send>>
        + Send
        + Sync,
>;

/// Async password verifier callback for [`OxQuicServer`].
pub type OxPasswordVerifier = Arc<
    dyn Fn(
            String,
            Zeroizing<String>,
            IpAddr,
        ) -> Pin<Box<dyn Future<Output = Result<Option<AuthorizedPermissions>>> + Send>>
        + Send
        + Sync,
>;

/// Keyboard-interactive step returned by [`OxKbdInteractiveVerifier`].
#[derive(Debug)]
pub enum OxKbdStep {
    Accept(AuthorizedPermissions),
    Reject,
    Challenge {
        name: String,
        instruction: String,
        prompts: Vec<(String, bool)>,
    },
}

/// Async keyboard-interactive verifier callback for [`OxQuicServer`].
pub type OxKbdInteractiveVerifier = Arc<
    dyn Fn(
            String,
            IpAddr,
            Vec<String>,
        ) -> Pin<Box<dyn Future<Output = Result<OxKbdStep>> + Send>>
        + Send
        + Sync,
>;

/// Async verifier for 0-RTT or 1-RTT `ResumeSession` credentials `(username, session_id, resume_secret, last_acked_offset, peer_ip)`.
/// Returns `Ok(Some(permissions))` if the session secret is valid and belongs to `username`.
pub type OxResumeVerifier = Arc<
    dyn Fn(
            String,
            SessionId,
            ResumeSecret,
            u64,
            IpAddr,
        ) -> Pin<Box<dyn Future<Output = Result<Option<AuthorizedPermissions>>> + Send>>
        + Send
        + Sync,
>;

/// Source of public key authorization for [`OxQuicServer`].
#[derive(Clone)]
pub enum OxPubkeyAuthSource {
    Disabled,
    Static(Arc<AuthorizedKeysVerifier>),
    Dynamic(OxAuthorizedKeysResolver),
}

impl fmt::Debug for OxPubkeyAuthSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disabled => f.write_str("OxPubkeyAuthSource::Disabled"),
            Self::Static(_) => f.write_str("OxPubkeyAuthSource::Static"),
            Self::Dynamic(_) => f.write_str("OxPubkeyAuthSource::Dynamic"),
        }
    }
}

/// Authentication backend configuration for [`OxQuicServer`].
#[derive(Clone)]
pub struct OxServerAuth {
    pub pubkey: OxPubkeyAuthSource,
    pub password: Option<OxPasswordVerifier>,
    pub kbd_interactive: Option<OxKbdInteractiveVerifier>,
    pub resume_verifier: Option<OxResumeVerifier>,
}

impl fmt::Debug for OxServerAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OxServerAuth")
            .field("pubkey", &self.pubkey)
            .field("has_password", &self.password.is_some())
            .field("has_kbd_interactive", &self.kbd_interactive.is_some())
            .field("has_resume_verifier", &self.resume_verifier.is_some())
            .finish()
    }
}

impl OxServerAuth {
    pub fn authorized_keys(verifier: AuthorizedKeysVerifier) -> Self {
        Self {
            pubkey: OxPubkeyAuthSource::Static(Arc::new(verifier)),
            password: None,
            kbd_interactive: None,
            resume_verifier: None,
        }
    }

    pub fn dynamic_authorized_keys(resolver: OxAuthorizedKeysResolver) -> Self {
        Self {
            pubkey: OxPubkeyAuthSource::Dynamic(resolver),
            password: None,
            kbd_interactive: None,
            resume_verifier: None,
        }
    }

    pub fn with_password_verifier(mut self, v: OxPasswordVerifier) -> Self {
        self.password = Some(v);
        self
    }

    pub fn with_kbd_interactive_verifier(mut self, v: OxKbdInteractiveVerifier) -> Self {
        self.kbd_interactive = Some(v);
        self
    }

    pub fn with_resume_verifier(mut self, v: OxResumeVerifier) -> Self {
        self.resume_verifier = Some(v);
        self
    }
}

// ============================================================================
// Server-Side Lock-Free Multipath Group & Bond Hub
// ============================================================================

struct ServerGroupBondEntry {
    group_secret: [u8; 32],
    primary_conn_id: OxConnectionId,
    bond: MultipathBondHandle,
    inbound_tx: mpsc::Sender<(PathId, StripeFrame)>,
    delivered_rx: Option<mpsc::Receiver<DeliveredFrame>>,
    live_paths: usize,
}

type EnsurePrimaryResult = Result<(
    MultipathGroupId,
    [u8; 32],
    PathId,
    MultipathBondHandle,
    mpsc::Sender<(PathId, StripeFrame)>,
    bool,
)>;

enum ServerMultipathCmd {
    EnsurePrimaryGroup {
        handshake_id: HandshakeId,
        primary_conn_id: OxConnectionId,
        peer_addr: SocketAddr,
        attempt_idx: u8,
        exporter_secret: [u8; 32],
        initial_metrics: PathMetrics,
        primary_out_tx: mpsc::Sender<StripeFrame>,
        reply: oneshot::Sender<EnsurePrimaryResult>,
    },
    AttachSiblingBond {
        group_id: MultipathGroupId,
        path_id: PathId,
        metrics: PathMetrics,
        out_tx: mpsc::Sender<StripeFrame>,
        reply: oneshot::Sender<SiblingBondAttachResult>,
    },
    DetachPath {
        group_id: MultipathGroupId,
        path_id: PathId,
        reply: oneshot::Sender<()>,
    },
    GetBond {
        group_id: MultipathGroupId,
        reply: oneshot::Sender<Option<MultipathBondHandle>>,
    },
    TakeDeliveredRx {
        group_id: MultipathGroupId,
        reply: oneshot::Sender<Option<mpsc::Receiver<DeliveredFrame>>>,
    },
    GetGroupForConn {
        conn_id: OxConnectionId,
        reply: oneshot::Sender<Option<MultipathGroupId>>,
    },
}

/// Cloneable, lock-free server-side multipath group registry and stripe bond coordinator.
///
/// Can be shared across multiple [`DualServer`] / [`OxQuicServer`] listeners (for example,
/// simultaneous IPv4 + IPv6 or multi-interface listeners) so primary and sibling connections
/// arriving on different local addresses bond seamlessly into one logical multipath group.
#[derive(Clone)]
pub struct OxMultipathHub {
    bulk_registry: BulkSidecarRegistry,
    relay_registry: crate::trusted_relay::RelayRegistry,
    next_conn_id: Arc<AtomicU64>,
    groups: MultipathGroupHandle,
    cmd_tx: mpsc::Sender<ServerMultipathCmd>,
}

impl fmt::Debug for OxMultipathHub {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OxMultipathHub").finish()
    }
}

impl OxMultipathHub {
    /// Spawn a new hub backed by a fresh [`MultipathGroupRegistry::spawn_default`].
    pub fn spawn_default() -> Self {
        Self::from_groups(MultipathGroupRegistry::spawn_default())
    }

    /// Spawn a new hub backed by a caller-provided [`MultipathGroupHandle`].
    pub fn from_groups(groups: MultipathGroupHandle) -> Self {
        let (cmd_tx, mut cmd_rx) = mpsc::channel::<ServerMultipathCmd>(256);
        let groups_actor = groups.clone();
        tokio::spawn(async move {
            let mut entries: HashMap<MultipathGroupId, ServerGroupBondEntry> = HashMap::new();
            let mut conn_to_group: HashMap<OxConnectionId, MultipathGroupId> = HashMap::new();

            while let Some(cmd) = cmd_rx.recv().await {
                match cmd {
                    ServerMultipathCmd::EnsurePrimaryGroup {
                        handshake_id,
                        primary_conn_id,
                        peer_addr,
                        attempt_idx,
                        exporter_secret,
                        initial_metrics,
                        primary_out_tx,
                        reply,
                    } => {
                        let gid = MultipathGroupId::from_handshake(handshake_id);
                        let primary_pid = PathId(1);
                        if let Some(existing) = entries.get(&gid) {
                            if existing.primary_conn_id == primary_conn_id {
                                let _ = reply.send(Ok((
                                    gid,
                                    existing.group_secret,
                                    primary_pid,
                                    existing.bond.clone(),
                                    existing.inbound_tx.clone(),
                                    false,
                                )));
                            } else {
                                let _ = reply.send(Err(OxError::ReplayRejected(
                                    "multipath group already owned by another connection".into(),
                                )));
                            }
                            continue;
                        }

                        let group_secret = derive_group_secret(handshake_id, &exporter_secret);
                        let now_ms = now_unix_ms();
                        let pkt = MultipathJoinPacket::sign(
                            &group_secret,
                            handshake_id,
                            gid,
                            primary_pid,
                            attempt_idx,
                            now_ms,
                        );
                        let identity = PathIdentity::new(primary_pid, peer_addr, "quic");
                        match groups_actor
                            .admit_path(pkt, group_secret, identity, now_ms)
                            .await
                        {
                            Ok(JoinOutcome::Primary { .. }) => {
                                let (bond, delivered_rx) =
                                    MultipathBond::spawn(MultipathBondConfig::default());
                                let Some(inbound_tx) = bond.inbound_sender() else {
                                    let _ = bond.shutdown().await;
                                    let _ = groups_actor.close_group(gid).await;
                                    let _ = reply.send(Err(OxError::Protocol(
                                        "multipath bond missing inbound sender".into(),
                                    )));
                                    continue;
                                };
                                if let Err(e) = bond
                                    .add_path(primary_pid, initial_metrics, primary_out_tx)
                                    .await
                                {
                                    let _ = bond.shutdown().await;
                                    let _ = groups_actor.close_group(gid).await;
                                    let _ = reply.send(Err(e));
                                    continue;
                                }
                                conn_to_group.insert(primary_conn_id, gid);
                                entries.insert(
                                    gid,
                                    ServerGroupBondEntry {
                                        group_secret,
                                        primary_conn_id,
                                        bond: bond.clone(),
                                        inbound_tx: inbound_tx.clone(),
                                        delivered_rx: Some(delivered_rx),
                                        live_paths: 1,
                                    },
                                );
                                let _ = reply.send(Ok((
                                    gid,
                                    group_secret,
                                    primary_pid,
                                    bond,
                                    inbound_tx,
                                    true,
                                )));
                            }
                            Ok(JoinOutcome::ReplayRejected) => {
                                let _ = reply.send(Err(OxError::ReplayRejected(
                                    "multipath primary group replay rejected".into(),
                                )));
                            }
                            Ok(other) => {
                                let _ = reply.send(Err(OxError::AuthFailed(format!(
                                    "multipath primary admission rejected: {other:?}"
                                ))));
                            }
                            Err(e) => {
                                let _ = reply.send(Err(e));
                            }
                        }
                    }
                    ServerMultipathCmd::AttachSiblingBond {
                        group_id,
                        path_id,
                        metrics,
                        out_tx,
                        reply,
                    } => {
                        let res = if let Some(entry) = entries.get_mut(&group_id) {
                            match entry.bond.add_path(path_id, metrics, out_tx).await {
                                Ok(()) => {
                                    entry.live_paths = entry.live_paths.saturating_add(1);
                                    Ok((entry.bond.clone(), entry.inbound_tx.clone()))
                                }
                                Err(e) => Err(e),
                            }
                        } else {
                            Err(OxError::Protocol(format!(
                                "multipath group {group_id} not found for sibling bond"
                            )))
                        };
                        let _ = reply.send(res);
                    }
                    ServerMultipathCmd::DetachPath {
                        group_id,
                        path_id,
                        reply,
                    } => {
                        let _ = groups_actor.remove_path(group_id, path_id).await;
                        let remove_group = if let Some(entry) = entries.get_mut(&group_id) {
                            let _ = entry.bond.mark_path_dead(path_id).await;
                            entry.live_paths = entry.live_paths.saturating_sub(1);
                            entry.live_paths == 0
                        } else {
                            false
                        };
                        if remove_group
                            && let Some(entry) = entries.remove(&group_id)
                        {
                            conn_to_group.remove(&entry.primary_conn_id);
                            let _ = entry.bond.shutdown().await;
                            let _ = groups_actor.close_group(group_id).await;
                        }
                        let _ = reply.send(());
                    }
                    ServerMultipathCmd::GetBond { group_id, reply } => {
                        let _ = reply.send(entries.get(&group_id).map(|e| e.bond.clone()));
                    }
                    ServerMultipathCmd::TakeDeliveredRx { group_id, reply } => {
                        let _ = reply
                            .send(entries.get_mut(&group_id).and_then(|e| e.delivered_rx.take()));
                    }
                    ServerMultipathCmd::GetGroupForConn { conn_id, reply } => {
                        let _ = reply.send(conn_to_group.get(&conn_id).copied());
                    }
                }
            }
        });
        Self {
            groups, cmd_tx,
            bulk_registry: BulkSidecarRegistry::spawn(),
            relay_registry: crate::trusted_relay::RelayRegistry::spawn(),
            next_conn_id: Arc::new(AtomicU64::new(1)),
        }
    }

    /// Return the underlying lock-free [`MultipathGroupHandle`].
    pub fn groups(&self) -> &MultipathGroupHandle {
        &self.groups
    }

    /// Look up the live [`MultipathBondHandle`] for `group_id`.
    pub async fn get_bond(&self, group_id: MultipathGroupId) -> Option<MultipathBondHandle> {
        ask(&self.cmd_tx, |reply| ServerMultipathCmd::GetBond {
            group_id,
            reply,
        })
        .await
        .ok()
        .flatten()
    }

    /// Take the ordered receiver of [`DeliveredFrame`]s for `group_id`.
    pub async fn take_delivered_rx(
        &self,
        group_id: MultipathGroupId,
    ) -> Option<mpsc::Receiver<DeliveredFrame>> {
        ask(&self.cmd_tx, |reply| ServerMultipathCmd::TakeDeliveredRx {
            group_id,
            reply,
        })
        .await
        .ok()
        .flatten()
    }

    /// Capture a live telemetry snapshot of the server bond for `group_id`.
    pub async fn bond_snapshot(&self, group_id: MultipathGroupId) -> Option<MultipathBondSnapshot> {
        let bond = self.get_bond(group_id).await?;
        bond.snapshot().await.ok()
    }

    /// Look up the [`MultipathGroupId`] associated with a primary connection ID, if any.
    pub async fn group_for_connection(&self, conn_id: OxConnectionId) -> Option<MultipathGroupId> {
        ask(&self.cmd_tx, |reply| ServerMultipathCmd::GetGroupForConn {
            conn_id,
            reply,
        })
        .await
        .ok()
        .flatten()
    }

    #[allow(clippy::too_many_arguments)]
    async fn ensure_primary_group(
        &self,
        handshake_id: HandshakeId,
        primary_conn_id: OxConnectionId,
        peer_addr: SocketAddr,
        attempt_idx: u8,
        exporter_secret: [u8; 32],
        initial_metrics: PathMetrics,
        primary_out_tx: mpsc::Sender<StripeFrame>,
    ) -> EnsurePrimaryResult {
        ask(&self.cmd_tx, |reply| {
            ServerMultipathCmd::EnsurePrimaryGroup {
                handshake_id,
                primary_conn_id,
                peer_addr,
                attempt_idx,
                exporter_secret,
                initial_metrics,
                primary_out_tx,
                reply,
            }
        })
        .await?
    }

    async fn attach_sibling_bond(
        &self,
        group_id: MultipathGroupId,
        path_id: PathId,
        metrics: PathMetrics,
        out_tx: mpsc::Sender<StripeFrame>,
    ) -> Result<(MultipathBondHandle, mpsc::Sender<(PathId, StripeFrame)>)> {
        ask(&self.cmd_tx, |reply| ServerMultipathCmd::AttachSiblingBond {
            group_id,
            path_id,
            metrics,
            out_tx,
            reply,
        })
        .await?
    }

    async fn detach_path(&self, group_id: MultipathGroupId, path_id: PathId) {
        let _ = ask(&self.cmd_tx, |reply| ServerMultipathCmd::DetachPath {
            group_id,
            path_id,
            reply,
        })
        .await;
    }
}

/// Callback checking whether a username should be denied login due to `/run/nologin`
/// (returns `Some(message)` to notify and reject the user, or `None` to allow login).
pub type OxNologinCheck = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

/// Configuration for [`OxQuicServer`].
#[derive(Clone)]
pub struct OxQuicServerConfig {
    pub host_key: Arc<HostKeyPair>,
    pub auth: OxServerAuth,
    pub capabilities: Capabilities,
    pub banner: Option<String>,
    pub max_auth_tries: usize,
    pub login_grace_time: Duration,
    pub max_channels_per_conn: usize,
    /// Optional shared [`OxMultipathHub`] allowing multiple listeners to share one multipath
    /// group registry and bond coordinator. When `None`, [`OxQuicServer::new`] spawns one.
    pub multipath_hub: Option<OxMultipathHub>,
    /// Optional single-use forward-secret 0-RTT challenge pool actor handle.
    pub challenge_pool: Option<ServerChallengePoolHandle>,
    /// Maximum single-use forward-secret 0-RTT challenges issued per `ZeroRttDeviceRegister`.
    pub zero_rtt_challenge_pool_size: usize,
    /// Optional `/run/nologin` check returning a denial notice for non-root users.
    pub nologin_check: Option<OxNologinCheck>,
    /// Minimum response pacing floor before writing any rejected `AuthResult` or 0-RTT failure
    /// (default `200ms` + `0..=20ms` jitter).
    pub auth_failure_floor: Duration,
}

impl fmt::Debug for OxQuicServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OxQuicServerConfig")
            .field("host_key", &self.host_key)
            .field("auth", &self.auth)
            .field("capabilities", &self.capabilities)
            .field("max_auth_tries", &self.max_auth_tries)
            .field("login_grace_time", &self.login_grace_time)
            .field("max_channels_per_conn", &self.max_channels_per_conn)
            .field("has_shared_multipath_hub", &self.multipath_hub.is_some())
            .field("has_challenge_pool", &self.challenge_pool.is_some())
            .field(
                "zero_rtt_challenge_pool_size",
                &self.zero_rtt_challenge_pool_size,
            )
            .field("auth_failure_floor", &self.auth_failure_floor)
            .finish()
    }
}

impl OxQuicServerConfig {
    pub fn new(host_key: Arc<HostKeyPair>, auth: OxServerAuth) -> Self {
        Self {
            host_key,
            auth,
            capabilities: Capabilities::all(),
            banner: None,
            max_auth_tries: 6,
            login_grace_time: Duration::from_secs(120),
            max_channels_per_conn: DEFAULT_MAX_CHANNELS_PER_CONN,
            multipath_hub: None,
            challenge_pool: None,
            zero_rtt_challenge_pool_size: DEFAULT_ZERO_RTT_CHALLENGE_POOL_SIZE,
            nologin_check: None,
            auth_failure_floor: DEFAULT_AUTH_FAILURE_FLOOR,
        }
    }

    /// Attach an optional `/run/nologin` check callback evaluated for connecting users.
    pub fn with_nologin_check(mut self, check: OxNologinCheck) -> Self {
        self.nologin_check = Some(check);
        self
    }

    /// Override the uniform pacing floor enforced before writing any rejected `AuthResult` or
    /// 0-RTT failure.
    pub fn with_auth_failure_floor(mut self, floor: Duration) -> Self {
        self.auth_failure_floor = floor;
        self
    }

    /// Attach a shared [`OxMultipathHub`] so sibling paths arriving on another local listener
    /// bond into the same multipath groups.
    pub fn with_multipath_hub(mut self, hub: OxMultipathHub) -> Self {
        self.multipath_hub = Some(hub);
        self
    }

    /// Attach a lock-free [`ServerChallengePoolHandle`] enabling single-use forward-secret 0-RTT
    /// challenge issuance and verification.
    pub fn with_challenge_pool(mut self, pool: ServerChallengePoolHandle) -> Self {
        self.challenge_pool = Some(pool);
        self
    }

    /// Override the maximum number of challenges issued per `ZeroRttDeviceRegister` request.
    pub fn with_zero_rtt_challenge_pool_size(mut self, pool_size: usize) -> Self {
        self.zero_rtt_challenge_pool_size = pool_size.max(1);
        self
    }
}

/// Metadata delivered when a client authenticated via 0-RTT `FreshConnect`.
#[derive(Debug, Clone)]
pub struct ZeroRttFreshInfo {
    pub public_key: PublicKey,
    pub initial_command: Option<String>,
    pub pty: Option<WindowSize>,
}

/// Server-side responder for sending `OxMessage::ChannelResponse` on a newly opened client stream.
///
/// Dropping without calling [`accept`](Self::accept) or [`reject`](Self::reject) resets the stream
/// cleanly so the peer never hangs.
pub struct OxChannelResponder {
    send: Option<quinn::SendStream>,
}

impl fmt::Debug for OxChannelResponder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OxChannelResponder")
            .field("pending", &self.send.is_some())
            .finish()
    }
}

impl OxChannelResponder {
    fn new(send: quinn::SendStream) -> Self {
        Self { send: Some(send) }
    }

    /// Accept the channel open request and return the `SendStream` ready for data transfer.
    pub async fn accept(
        mut self,
        bound_port: Option<u16>,
        message: impl Into<String>,
    ) -> Result<quinn::SendStream> {
        let mut send = self
            .send
            .take()
            .ok_or_else(|| OxError::Protocol("channel responder already consumed".into()))?;
        write_message(
            &mut send,
            &OxMessage::ChannelResponse {
                ok: true,
                bound_port,
                message: message.into(),
            },
        )
        .await?;
        Ok(send)
    }

    /// Reject the channel open request with an explanatory message and finish the stream.
    pub async fn reject(mut self, message: impl Into<String>) {
        if let Some(mut send) = self.send.take() {
            let _ = write_message(
                &mut send,
                &OxMessage::ChannelResponse {
                    ok: false,
                    bound_port: None,
                    message: message.into(),
                },
            )
            .await;
            let _ = send.finish();
        }
    }
}

impl Drop for OxChannelResponder {
    fn drop(&mut self) {
        if let Some(mut send) = self.send.take() {
            let _ = send.reset(quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL));
        }
    }
}

/// Server-side responder for UDP channel opens (`DirectUdpOpen`, `ReverseUdpListen`, `ProxyJumpUdpOpen`).
///
/// Calling [`accept`](Self::accept) writes `ChannelResponse { ok: true, .. }` and constructs a
/// live bidirectional [`OxUdpChannel`] registered with the connection's QUIC datagram router.
pub struct OxUdpChannelResponder {
    channel_id: u32,
    conn: quinn::Connection,
    demux: DatagramDemuxHandle,
    send: Option<quinn::SendStream>,
    recv: Option<quinn::RecvStream>,
    adaptive_socket: Option<watch::Receiver<Option<Arc<AdaptiveRedundancySocket>>>>,
}

impl fmt::Debug for OxUdpChannelResponder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OxUdpChannelResponder")
            .field("channel_id", &self.channel_id)
            .finish()
    }
}

impl OxUdpChannelResponder {
    pub async fn accept(
        mut self,
        bound_port: Option<u16>,
        message: impl Into<String>,
    ) -> Result<OxUdpChannel> {
        let mut send = self
            .send
            .take()
            .ok_or_else(|| OxError::Protocol("UDP responder already consumed".into()))?;
        let recv = self
            .recv
            .take()
            .ok_or_else(|| OxError::Protocol("UDP responder already consumed".into()))?;
        write_message(
            &mut send,
            &OxMessage::ChannelResponse {
                ok: true,
                bound_port,
                message: message.into(),
            },
        )
        .await?;
        OxUdpChannel::spawn(
            self.channel_id,
            bound_port,
            self.conn.clone(),
            self.demux.clone(),
            send,
            recv,
            self.adaptive_socket.clone(),
        )
        .await
    }

    pub async fn reject(mut self, message: impl Into<String>) {
        if let Some(mut send) = self.send.take() {
            let _ = write_message(
                &mut send,
                &OxMessage::ChannelResponse {
                    ok: false,
                    bound_port: None,
                    message: message.into(),
                },
            )
            .await;
            let _ = send.finish();
        }
    }
}

impl Drop for OxUdpChannelResponder {
    fn drop(&mut self) {
        if let Some(mut send) = self.send.take() {
            let _ = send.reset(quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL));
        }
    }
}

/// Reply payload for control-plane RPCs (`ReverseTcpListen`, `StreamLocalListen`, `Agent`, `X11`).
#[derive(Debug, Clone)]
pub struct OxControlReply {
    pub ok: bool,
    pub bound_port: Option<u16>,
    pub message: String,
}

impl OxControlReply {
    pub fn ok(bound_port: Option<u16>, message: impl Into<String>) -> Self {
        Self {
            ok: true,
            bound_port,
            message: message.into(),
        }
    }

    pub fn reject(message: impl Into<String>) -> Self {
        Self {
            ok: false,
            bound_port: None,
            message: message.into(),
        }
    }
}

/// Cloneable server-side handle for an authenticated `oxssh/1` connection.
#[derive(Clone)]
pub struct OxServerConnectionHandle {
    pub(crate) relay_bytes: Arc<AtomicU64>,
    pub(crate) relay_registry: crate::trusted_relay::RelayRegistry,
    pub conn_id: OxConnectionId,
    pub username: String,
    pub peer_addr: SocketAddr,
    pub capabilities: Capabilities,
    pub permissions: AuthorizedPermissions,
    /// When `Some(sid)`, this connection authenticated using a session-scoped credential
    /// (`SessionReconnect` 0-RTT or `SessionResume` 1-RTT/0-RTT) and is strictly restricted
    /// to resuming/managing ONLY `sid` (never opening new sessions or touching other sessions).
    pub scoped_session_id: Option<SessionId>,
    conn: quinn::Connection,
    ctrl_out_tx: mpsc::Sender<OxMessage>,
    multipath_hub: OxMultipathHub,
}

impl fmt::Debug for OxServerConnectionHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OxServerConnectionHandle")
            .field("conn_id", &self.conn_id)
            .field("username", &self.username)
            .field("peer_addr", &self.peer_addr)
            .field("scoped_session_id", &self.scoped_session_id)
            .finish()
    }
}

impl OxServerConnectionHandle {
    pub fn connection(&self) -> &quinn::Connection {
        &self.conn
    }

    /// Open a server-initiated reverse-TCP forwarded stream to the client (`StreamPriority::Forward`).
    pub async fn open_reverse_tcp_channel(
        &self,
        bound_host: &str,
        bound_port: u16,
        peer_host: &str,
        peer_port: u16,
    ) -> Result<OxByteStream> {
        let (mut send, recv) = self
            .conn
            .open_bi()
            .await
            .map_err(|e| OxError::Transport(format!("failed to open reverse TCP stream: {e}")))?;
        set_stream_priority(&send, StreamPriority::Forward);
        write_message(
            &mut send,
            &OxMessage::ReverseTcpAccepted {
                bound_host: bound_host.to_owned(),
                bound_port,
                peer_host: peer_host.to_owned(),
                peer_port,
            },
        )
        .await?;
        Ok(OxByteStream::new(send, recv))
    }

    /// Open a server-initiated reverse Unix socket stream (`StreamPriority::Forward`).
    pub async fn open_streamlocal_channel(&self, socket_path: &str) -> Result<OxByteStream> {
        let (mut send, recv) = self
            .conn
            .open_bi()
            .await
            .map_err(|e| OxError::Transport(format!("failed to open streamlocal stream: {e}")))?;
        set_stream_priority(&send, StreamPriority::Forward);
        write_message(
            &mut send,
            &OxMessage::StreamLocalAccepted {
                socket_path: socket_path.to_owned(),
            },
        )
        .await?;
        Ok(OxByteStream::new(send, recv))
    }

    /// Open a server-initiated SSH agent forwarding stream (`StreamPriority::Agent`).
    pub async fn open_agent_channel(&self) -> Result<OxByteStream> {
        let (mut send, recv) = self
            .conn
            .open_bi()
            .await
            .map_err(|e| OxError::Transport(format!("failed to open agent stream: {e}")))?;
        set_stream_priority(&send, StreamPriority::Agent);
        write_message(&mut send, &OxMessage::AgentChannelOpen).await?;
        Ok(OxByteStream::new(send, recv))
    }

    /// Open a server-initiated X11 forwarding stream (`StreamPriority::X11`).
    pub async fn open_x11_channel(
        &self,
        origin_addr: &str,
        origin_port: u16,
    ) -> Result<OxByteStream> {
        let (mut send, recv) = self
            .conn
            .open_bi()
            .await
            .map_err(|e| OxError::Transport(format!("failed to open X11 stream: {e}")))?;
        set_stream_priority(&send, StreamPriority::X11);
        write_message(
            &mut send,
            &OxMessage::X11ChannelOpen {
                origin_addr: origin_addr.to_owned(),
                origin_port,
            },
        )
        .await?;
        Ok(OxByteStream::new(send, recv))
    }

    /// Send a `GracefulRestartNotice` on the control stream.
    pub async fn send_graceful_restart(&self, retry_after_ms: u32) -> Result<()> {
        self.ctrl_out_tx
            .send(OxMessage::GracefulRestartNotice { retry_after_ms })
            .await
            .map_err(|_| OxError::ActorClosed("server control writer closed".into()))
    }

    /// Send a `SystemNotice` broadcast message on the control stream.
    pub async fn send_system_notice(
        &self,
        kind: SystemNoticeKind,
        message: impl Into<String>,
        scheduled_unix_secs: Option<u64>,
    ) -> Result<()> {
        self.ctrl_out_tx
            .send(OxMessage::SystemNotice {
                kind,
                message: message.into(),
                scheduled_unix_secs,
            })
            .await
            .map_err(|_| OxError::ActorClosed("server control writer closed".into()))
    }

    /// Advertise a detached `--session-holder`'s direct survival endpoint over the control stream.
    pub async fn send_session_handoff(
        &self,
        session_id: SessionId,
        direct_udp_port: u16,
        direct_tcp_port: u16,
        holder_cert_sha256: [u8; 32],
    ) -> Result<()> {
        self.ctrl_out_tx
            .send(OxMessage::SessionHandoff {
                session_id,
                direct_udp_port,
                direct_tcp_port,
                holder_cert_sha256,
            })
            .await
            .map_err(|_| OxError::ActorClosed("server control writer closed".into()))
    }

    /// Send a `RedundancyFeedback` hint on the control stream.
    pub async fn send_redundancy_feedback(
        &self,
        raw_loss_ppm: u32,
        recommended_factor: u8,
    ) -> Result<()> {
        self.ctrl_out_tx
            .send(OxMessage::RedundancyFeedback {
                raw_loss_ppm,
                recommended_factor,
            })
            .await
            .map_err(|_| OxError::ActorClosed("server control writer closed".into()))
    }

    /// Close this client connection cleanly.
    pub fn close(&self, reason: &[u8]) {
        self.conn
            .close(quinn::VarInt::from_u32(OXSSH_APP_ERR_OK), reason);
    }

    /// Return the multipath group ID created by this connection, if any.
    pub async fn multipath_group_id(&self) -> Option<MultipathGroupId> {
        self.multipath_hub.group_for_connection(self.conn_id).await
    }

    /// Return the live server-side [`MultipathBondHandle`] for this connection's multipath group.
    pub async fn multipath_bond(&self) -> Option<MultipathBondHandle> {
        let gid = self.multipath_group_id().await?;
        self.multipath_hub.get_bond(gid).await
    }

    /// Take the ordered receiver of [`DeliveredFrame`]s arriving across this connection's bonded
    /// multipath paths.
    pub async fn take_multipath_receiver(&self) -> Option<mpsc::Receiver<DeliveredFrame>> {
        let gid = self.multipath_group_id().await?;
        self.multipath_hub.take_delivered_rx(gid).await
    }
}

/// Pluggable lock-free events emitted by [`OxQuicServer`] to its backend actor.
pub enum OxServerEvent {
    /// Pre-auth verification hook for `ZeroRttIntent::ResumeSession` / `AuthMethodPayload::SessionResume`
    /// when no synchronous/callback `OxResumeVerifier` is configured on [`OxServerAuth`].
    ///
    /// Always verifies the 256-bit `resume_secret` non-destructively (read-only) without attaching
    /// or disturbing any live client stream; the actual attachment is created exclusively when the
    /// authenticated client opens its `OxMessage::SessionResume` stream.
    ZeroRttResumeCheck {
        username: String,
        peer_addr: SocketAddr,
        session_id: SessionId,
        resume_secret: ResumeSecret,
        last_acked_offset: Option<u64>,
        reply: oneshot::Sender<Option<AuthorizedPermissions>>,
    },
    /// Client authenticated (via 0-RTT or 1-RTT auth loop).
    Authenticated {
        conn: OxServerConnectionHandle,
        zero_rtt_fresh: Option<ZeroRttFreshInfo>,
        resumed_session: Option<SessionId>,
    },
    /// Client opened a new session stream. Backend should reply with `SessionOpened` on `send`.
    SessionOpen {
        conn: OxServerConnectionHandle,
        name: Option<String>,
        persist: bool,
        send: quinn::SendStream,
        recv: quinn::RecvStream,
    },
    /// Client resumed an existing session stream. Backend should reply with `SessionResumed` on `send`.
    SessionResume {
        conn: OxServerConnectionHandle,
        session_id: SessionId,
        resume_secret: ResumeSecret,
        last_acked_offset: u64,
        send: quinn::SendStream,
        recv: quinn::RecvStream,
    },
    /// Client requested a listing of its persistent sessions.
    SessionList {
        conn: OxServerConnectionHandle,
        reply: oneshot::Sender<Vec<SessionSummary>>,
    },
    /// Client requested ending a persistent session.
    SessionEnd {
        conn: OxServerConnectionHandle,
        session_id: SessionId,
    },
    /// Client requested direct TCP forwarding (`-L` / `-D` / ProxyJump TCP).
    DirectTcpOpen {
        conn: OxServerConnectionHandle,
        target_host: String,
        target_port: u16,
        origin_host: String,
        origin_port: u16,
        recv: quinn::RecvStream,
        responder: OxChannelResponder,
    },
    /// Client requested stdio forwarding (`-W`).
    StdioForwardOpen {
        conn: OxServerConnectionHandle,
        target_host: String,
        target_port: u16,
        recv: quinn::RecvStream,
        responder: OxChannelResponder,
    },
    /// Client requested remote TCP port forwarding (`-R`).
    ReverseTcpListen {
        conn: OxServerConnectionHandle,
        bind_host: String,
        bind_port: u16,
        reply: oneshot::Sender<OxControlReply>,
    },
    /// Client cancelled remote TCP port forwarding.
    ReverseTcpCancel {
        conn: OxServerConnectionHandle,
        bind_host: String,
        bind_port: u16,
        reply: oneshot::Sender<OxControlReply>,
    },
    /// Client requested direct UDP forwarding (`-L udp:...`).
    DirectUdpOpen {
        conn: OxServerConnectionHandle,
        channel_id: u32,
        target_host: String,
        target_port: u16,
        responder: OxUdpChannelResponder,
    },
    /// Client requested remote UDP port forwarding (`-R udp:...`).
    ReverseUdpListen {
        conn: OxServerConnectionHandle,
        channel_id: u32,
        bind_host: String,
        bind_port: u16,
        responder: OxUdpChannelResponder,
    },
    /// Client cancelled remote UDP port forwarding.
    ReverseUdpCancel {
        conn: OxServerConnectionHandle,
        channel_id: u32,
        reply: oneshot::Sender<OxControlReply>,
    },
    /// Client requested direct Unix domain socket forwarding.
    StreamLocalOpen {
        conn: OxServerConnectionHandle,
        socket_path: String,
        recv: quinn::RecvStream,
        responder: OxChannelResponder,
    },
    /// Client requested remote Unix domain socket forwarding.
    StreamLocalListen {
        conn: OxServerConnectionHandle,
        socket_path: String,
        bind_mask: u32,
        unlink: bool,
        reply: oneshot::Sender<OxControlReply>,
    },
    /// Client cancelled remote Unix domain socket forwarding.
    StreamLocalCancel {
        conn: OxServerConnectionHandle,
        socket_path: String,
        reply: oneshot::Sender<OxControlReply>,
    },
    /// Client requested SSH agent forwarding.
    AgentForwardRequest {
        conn: OxServerConnectionHandle,
        reply: oneshot::Sender<OxControlReply>,
    },
    /// Client requested X11 forwarding.
    X11ForwardRequest {
        conn: OxServerConnectionHandle,
        single_connection: bool,
        auth_protocol: String,
        auth_cookie: String,
        screen_number: u32,
        reply: oneshot::Sender<OxControlReply>,
    },
    /// Client requested TUN/TAP forwarding (`-w`).
    TunnelOpen {
        conn: OxServerConnectionHandle,
        mode: TunnelMode,
        unit: Option<u32>,
        recv: quinn::RecvStream,
        responder: OxChannelResponder,
    },
    /// Client requested QUIC-over-QUIC ProxyJump UDP relay (`-J`).
    ProxyJumpUdpOpen {
        conn: OxServerConnectionHandle,
        channel_id: u32,
        target_host: String,
        target_port: u16,
        responder: OxUdpChannelResponder,
    },
    /// Authenticated client negotiated optional post-auth extensions (`"bulk-transport/1"`,
    /// `"app-transport/1"`, `"trusted-proxy/1"`).
    ExtensionNegotiate {
        conn: OxServerConnectionHandle,
        extensions: Vec<String>,
        reply: oneshot::Sender<ExtensionNegotiateAnswer>,
    },
    /// Authenticated `oxssh-bulk/1` sidecar QUIC connection cryptographically bound to
    /// primary connection `conn_id` via `HMAC(exporter_main, exporter_sidecar)`.
    BulkSidecarAttached {
        conn_id: OxConnectionId,
        username: String,
        group_id: [u8; 16],
        sidecar: crate::BulkSidecarServerHandle,
        max_rx_ram_bytes: u64,
    },
    /// Client opened an `OxAppTransport v1` rich transport stream (`mode = 1` SPLICE, `2` Deliver).
    RichTransportOpen {
        conn: OxServerConnectionHandle,
        mode: u8,
        max_rx_ram: u64,
        send: quinn::SendStream,
        recv: quinn::RecvStream,
    },
    /// Client opened an opt-in `TrustedProxyJump` custody relay stream (`PermitBulkRelay` gated).
    TrustedRelayOpen {
        conn: OxServerConnectionHandle,
        transfer_id: u32,
        target_host: String,
        target_port: u16,
        ticket: Vec<u8>,
        custody_ram_bytes: u64,
        send: quinn::SendStream,
        recv: quinn::RecvStream,
    },
    /// Authenticated client disconnected.
    Disconnected {
        conn_id: OxConnectionId,
        username: String,
        peer_addr: SocketAddr,
    },
}

/// Lock-free native `"oxssh/1"` QUIC server handler.
#[derive(Clone)]
pub struct OxQuicServer {
    config: Arc<OxQuicServerConfig>,
    next_conn_id: Arc<AtomicU64>,
    multipath_hub: OxMultipathHub,
    bulk_registry: BulkSidecarRegistry,
    relay_registry: crate::trusted_relay::RelayRegistry,
    notice_tx: broadcast::Sender<SystemNoticeEvent>,
}

impl fmt::Debug for OxQuicServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OxQuicServer")
            .field("config", &self.config)
            .finish()
    }
}

impl OxQuicServer {
    pub fn new(mut config: OxQuicServerConfig) -> Self {
        if let Some(pool) = &config.challenge_pool
            && pool.host_key_fingerprint() != config.host_key.fingerprint_sha256()
        {
            tracing::error!("disabling 0-RTT challenge pool bound to a different SSH host key");
            config.challenge_pool = None;
        }
        let multipath_hub = config
            .multipath_hub
            .clone()
            .unwrap_or_else(OxMultipathHub::spawn_default);
        let (notice_tx, _initial_rx) = broadcast::channel(64);
        let bulk_registry = multipath_hub.bulk_registry.clone();
        let relay_registry = multipath_hub.relay_registry.clone();
        Self {
            config: Arc::new(config),
            next_conn_id: multipath_hub.next_conn_id.clone(),
            multipath_hub,
            bulk_registry,
            relay_registry,
            notice_tx,
        }
    }

    /// Return the lock-free [`BulkSidecarRegistry`] owned by this server.
    pub fn bulk_registry(&self) -> &BulkSidecarRegistry {
        &self.bulk_registry
    }

    /// Authenticate and attach an incoming `oxssh-bulk/1` sidecar QUIC connection.
    ///
    /// Expects `OxMessage::BulkSidecarAuth` on the first client-initiated bi-stream,
    /// constant-time verifies `HMAC(exporter_main, exporter_sidecar)` against the
    /// single-use grant issued during `ExtensionNegotiate`, releases the pre-auth
    /// `StartupPermit`, and emits [`OxServerEvent::BulkSidecarAttached`].
    pub(crate) async fn handle_bulk_sidecar_connection(
        &self,
        registration: Arc<crate::bulk_dcid::Registration>,
        cc_bridge: Option<Arc<quinn_bulk::CcTelemetryBridge>>,
        conn: quinn::Connection,
        ddos: DdosHandle,
        permit: Option<StartupPermit>,
        event_tx: mpsc::Sender<OxServerEvent>,
    ) -> Result<()> {
        let peer_addr = conn.remote_address();
        let peer_ip = peer_addr.ip();

        let (mut auth_send, mut auth_recv) =
            tokio::time::timeout(self.config.login_grace_time, conn.accept_bi())
                .await
                .map_err(|_| OxError::Timeout("oxssh-bulk/1 auth stream timed out".into()))?
                .map_err(|e| OxError::Transport(format!("oxssh-bulk/1 accept_bi failed: {e}")))?;

        let msg = tokio::time::timeout(Duration::from_secs(10), read_message(&mut auth_recv))
            .await
            .map_err(|_| OxError::Timeout("oxssh-bulk/1 auth frame timed out".into()))??;

        // A relay leg can only deliver opaque datagrams to a previously registered
        // bulk receiver. Never emit a session or regular BulkSidecarAttached event.
        if let OxMessage::TrustedRelayOpen { ticket, .. } = msg {
            let accepted = self.relay_registry.attach(&ticket, &conn).await;
            if !accepted {
                let _ = ddos.record_auth_fail(peer_ip).await;
                return Err(OxError::AuthFailed("invalid relay leg".into()));
            }
            if let Some(p) = permit {
                p.release();
            }
            registration.enable();
            write_message(&mut auth_send, &OxMessage::ChannelResponse {
                ok: true, bound_port: None, message: "relay leg + qmux-order/1".into()
            }).await?;
            let _ = auth_send.finish();
            return Ok(());
        }
        let (handshake_id, grant_token, binding_mac, group_id, max_rx_ram_bytes, relay_secret, is_qmux) = match msg {
            OxMessage::BulkSidecarAuth {
                is_qmux,
                handshake_id,
                grant_token,
                binding_mac,
                group_id,
                max_rx_ram_bytes,
                relay_secret,
            } => (handshake_id, grant_token, binding_mac, group_id, max_rx_ram_bytes, relay_secret, is_qmux),
            _ => {
                let _ = ddos.record_no_auth(peer_ip).await;
                let _ = write_message(
                    &mut auth_send,
                    &OxMessage::ChannelResponse {
                        ok: false,
                        bound_port: None,
                        message: "expected BulkSidecarAuth".into(),
                    },
                )
                .await;
                let _ = auth_send.finish();
                conn.close(
                    quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL),
                    b"expected BulkSidecarAuth",
                );
                drop(permit);
                return Err(OxError::Protocol("unexpected oxssh-bulk/1 first message".into()));
            }
        };

        let exporter_sidecar = export_oxssh_auth_secret(&conn)?;
        let Some(verified) = self
            .bulk_registry
            .verify_and_consume(handshake_id, grant_token, exporter_sidecar, binding_mac)
            .await
        else {
            let _ = ddos.record_auth_fail(peer_ip).await;
            let _ = write_message(
                &mut auth_send,
                &OxMessage::ChannelResponse {
                    ok: false,
                    bound_port: None,
                    message: "invalid, expired, or replayed bulk sidecar grant".into(),
                },
            )
            .await;
            let _ = auth_send.finish();
            conn.close(
                quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                b"bulk auth failed",
            );
            drop(permit);
            return Err(OxError::AuthFailed("bulk sidecar auth failed".into()));
        };

        let max_rx_ram_bytes = max_rx_ram_bytes.min(verified.max_rx_ram_bytes);
        if max_rx_ram_bytes < 256 * 1024 {
            return Err(OxError::Protocol("invalid sidecar RAM budget".into()));
        }
        if let Some(p) = permit {
            p.release();
        }
        let mut shutdown = verified.shutdown;
        if *shutdown.borrow() || shutdown.has_changed().is_err() {
            return Err(OxError::AuthFailed("primary connection closed".into()));
        }
        registration.enable();
        let kind = if is_qmux {
            quinn_bulk::PathKind::ReliableUnderlayMux
        } else {
            quinn_bulk::PathKind::DirectUdp
        };
        let sidecar = crate::BulkSidecarServerHandle::new(conn.clone(), kind, cc_bridge, relay_secret, &self.relay_registry).await?;
        // Reserve the backend event before acknowledging. The client's next RPC on
        // the primary connection may be received immediately on a different worker.
        event_tx.send(OxServerEvent::BulkSidecarAttached {
            conn_id: verified.conn_id,
            username: verified.username,
            group_id,
            sidecar,
            max_rx_ram_bytes,
        }).await.map_err(|_| OxError::Transport("bulk sidecar backend closed".into()))?;
        tokio::spawn(async move {
            tokio::select! {
                _ = shutdown.changed() => conn.close(0u32.into(), b"primary closed"),
                _ = conn.closed() => {}
            }
        });
        write_message(
            &mut auth_send,
            &OxMessage::ChannelResponse {
                ok: true,
                bound_port: None,
                message: "ok".into(),
            },
        )
        .await?;
        let _ = auth_send.finish();
        Ok(())
    }

    /// Broadcast an `OxMessage::SystemNotice` onto every active authenticated `oxssh/1`
    /// connection's control stream. Returns the number of active subscribers reached.
    pub fn broadcast_system_notice(
        &self,
        kind: SystemNoticeKind,
        message: impl Into<String>,
        scheduled_unix_secs: Option<u64>,
    ) -> usize {
        self.notice_tx
            .send(SystemNoticeEvent {
                kind,
                message: message.into(),
                scheduled_unix_secs,
            })
            .unwrap_or(0)
    }

    fn check_nologin(&self, username: &str) -> Option<String> {
        self.config.nologin_check.as_ref().and_then(|f| f(username))
    }

    pub fn config(&self) -> &OxQuicServerConfig {
        &self.config
    }

    /// Return the lock-free [`MultipathGroupHandle`] owned by this server.
    pub fn multipath_groups(&self) -> &MultipathGroupHandle {
        self.multipath_hub.groups()
    }

    /// Return the lock-free [`OxMultipathHub`] coordinating bonded groups and stripe routers.
    pub fn multipath_hub(&self) -> &OxMultipathHub {
        &self.multipath_hub
    }

    /// Return the configured forward-secret 0-RTT [`ServerChallengePoolHandle`], if enabled.
    pub fn challenge_pool(&self) -> Option<&ServerChallengePoolHandle> {
        self.config.challenge_pool.as_ref()
    }

    /// Drive a single accepted `quinn::Connection` speaking ALPN `"oxssh/1"`.
    ///
    /// Runs `ClientHello` + anti-replay deduplication + 0-RTT / 1-RTT authentication within
    /// `login_grace_time`, releases `permit` as soon as authentication completes, and dispatches
    /// all post-auth control requests and streams into `event_tx`.
    pub async fn handle_connection(
        &self,
        conn: quinn::Connection,
        ddos: DdosHandle,
        permit: Option<StartupPermit>,
        event_tx: mpsc::Sender<OxServerEvent>,
    ) -> Result<()> {
        self.handle_connection_with_socket(conn, ddos, permit, event_tx, None)
            .await
    }

    /// Drive a single accepted `quinn::Connection` with an optional reference to the server's
    /// [`AdaptiveRedundancySocket`] so unreliable UDP tunnel datagrams suppress outer duplication.
    pub async fn handle_connection_with_socket(
        &self,
        conn: quinn::Connection,
        ddos: DdosHandle,
        permit: Option<StartupPermit>,
        event_tx: mpsc::Sender<OxServerEvent>,
        adaptive_socket: Option<Arc<AdaptiveRedundancySocket>>,
    ) -> Result<()> {
        require_primary_alpn(&conn)?;
        let (_sock_tx, sock_rx) = watch::channel(adaptive_socket);
        let sock_rx_opt = Some(sock_rx);
        let peer_addr = conn.remote_address();
        let peer_ip = peer_addr.ip();
        let conn_id = OxConnectionId(self.next_conn_id.fetch_add(1, Ordering::Relaxed));

        let pre_auth = tokio::time::timeout(
            self.config.login_grace_time,
            self.run_pre_auth(&conn, peer_addr, &ddos, &event_tx),
        )
        .await;

        let auth_ok = match pre_auth {
            Ok(Ok(PreAuthOutcome::Primary(ok))) => *ok,
            Ok(Ok(PreAuthOutcome::MultipathSibling {
                group_id,
                path_id,
                ctrl_send,
                ctrl_recv,
            })) => {
                // Authenticated sibling path: release StartupPermit immediately and drive
                // multipath stripe forwarding + RTT/loss telemetry until closed!
                if let Some(p) = permit {
                    p.release();
                }
                self.drive_multipath_sibling(conn, peer_addr, group_id, path_id, ctrl_send, ctrl_recv)
                    .await;
                return Ok(());
            }
            Ok(Err(OxError::DuplicateHandshake)) => {
                // Benign redundant UDP handshake attempt: ZERO DDoS penalty!
                drop(permit);
                return Ok(());
            }
            Ok(Err(e)) => {
                drop(permit);
                return Err(e);
            }
            Err(_) => {
                let _ = ddos.record_grace_timeout(peer_ip).await;
                conn.close(
                    quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                    b"login grace timeout",
                );
                drop(permit);
                return Err(OxError::Timeout("oxssh/1 login grace time expired".into()));
            }
        };

        // Authentication succeeded: release pre-auth startup slot immediately!
        if let Some(p) = permit {
            p.release();
        }

        let (ctrl_out_tx, mut ctrl_out_rx) = mpsc::channel::<OxMessage>(128);
        let (shutdown_tx, mut shutdown_rx_w) = watch::channel(false);
        let demux = DatagramDemuxHandle::spawn(conn.clone(), shutdown_tx.subscribe());

        let conn_handle = OxServerConnectionHandle {
            relay_bytes: Arc::new(AtomicU64::new(0)),
            relay_registry: self.relay_registry.clone(),
            conn_id,
            username: auth_ok.username.clone(),
            peer_addr,
            capabilities: auth_ok.capabilities,
            permissions: auth_ok.permissions,
            scoped_session_id: auth_ok.scoped_session_id,
            conn: conn.clone(),
            ctrl_out_tx: ctrl_out_tx.clone(),
            multipath_hub: self.multipath_hub.clone(),
        };

        let _ = event_tx
            .send(OxServerEvent::Authenticated {
                conn: conn_handle.clone(),
                zero_rtt_fresh: auth_ok.zero_rtt_fresh,
                resumed_session: auth_ok.resumed_session,
            })
            .await;

        // Spawn single-owner control stream writer actor.
        let mut ctrl_send = auth_ok.ctrl_send;
        let mut notice_rx = self.notice_tx.subscribe();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    res = shutdown_rx_w.changed() => {
                        if res.is_err() || *shutdown_rx_w.borrow() {
                            break;
                        }
                    }
                    maybe_notice = notice_rx.recv() => {
                        match maybe_notice {
                            Ok(ev) => {
                                let msg = OxMessage::SystemNotice {
                                    kind: ev.kind,
                                    message: ev.message,
                                    scheduled_unix_secs: ev.scheduled_unix_secs,
                                };
                                if write_message(&mut ctrl_send, &msg).await.is_err() {
                                    break;
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(_)) => continue,
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                    maybe_msg = ctrl_out_rx.recv() => {
                        let Some(msg) = maybe_msg else { break; };
                        if write_message(&mut ctrl_send, &msg).await.is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = ctrl_send.finish();
        });

        // Drive inbound control messages and client-initiated streams concurrently in one owner loop.
        let (mut ctrl_in_rx, ctrl_reader_task) = spawn_ox_message_reader(auth_ok.ctrl_recv);
        let primary_handshake_id = auth_ok.handshake_id;
        let primary_attempt_idx = auth_ok.attempt_idx;
        let authed_pubkey_openssh = auth_ok.authed_pubkey_openssh;
        let _authed_pubkey_fingerprint = auth_ok.authed_pubkey_fingerprint;
        let mut primary_mp: Option<PrimaryServerMultipath> = None;
        let max_channels = self.config.max_channels_per_conn;
        let active_channels = Arc::new(AtomicU32::new(0));

        loop {
            tokio::select! {
                biased;

                maybe_ctrl = ctrl_in_rx.recv() => {
                    let Some(ctrl_msg) = maybe_ctrl else { break; };
                    match ctrl_msg {
                        Ok(msg) => {
                            self.dispatch_control_msg(
                                msg,
                                &conn_handle,
                                primary_handshake_id,
                                primary_attempt_idx,
                                authed_pubkey_openssh.as_deref(),
                                &mut primary_mp,
                                &shutdown_tx,
                                &ctrl_out_tx,
                                &event_tx,
                            )
                            .await;
                        }
                        Err(_) => break,
                    }
                }

                bi = conn.accept_bi() => {
                    let (mut send, mut recv) = match bi {
                        Ok(pair) => pair,
                        Err(_) => break,
                    };
                    if active_channels.load(Ordering::Relaxed) as usize >= max_channels {
                        let _ = write_message(&mut send, &OxMessage::ChannelResponse {
                            ok: false,
                            bound_port: None,
                            message: "max channels per connection reached".into(),
                        }).await;
                        let _ = send.finish();
                        continue;
                    }
                    let this = self.clone();
                    let conn_h = conn_handle.clone();
                    let bulk_shutdown = shutdown_tx.subscribe();
                    let ev_tx = event_tx.clone();
                    let demux_c = demux.clone();
                    let conn_c = conn.clone();
                    let active_c = Arc::clone(&active_channels);
                    let sock_rx_c = sock_rx_opt.clone();
                    active_c.fetch_add(1, Ordering::Relaxed);

                    tokio::spawn(async move {
                        let res = tokio::time::timeout(
                            Duration::from_secs(10),
                            read_message(&mut recv),
                        ).await;
                        match res {
                            Ok(Ok(OxMessage::ZeroRttSessionChallengeRequest {
                                session_id,
                                resume_secret,
                                client_device_binding,
                                requested_count,
                            })) => {
                                this.handle_session_zero_rtt_challenge_request(
                                    &conn_h,
                                    session_id,
                                    resume_secret,
                                    client_device_binding,
                                    requested_count,
                                    send,
                                    &ev_tx,
                                )
                                .await;
                            }
                            Ok(Ok(OxMessage::ExtensionNegotiate { extensions })) => {
                                let (reply_tx, reply_rx) = oneshot::channel();
                                let answer = if ev_tx
                                    .send(OxServerEvent::ExtensionNegotiate {
                                        conn: conn_h.clone(),
                                        extensions,
                                        reply: reply_tx,
                                    })
                                    .await
                                    .is_ok()
                                {
                                    tokio::time::timeout(Duration::from_secs(5), reply_rx)
                                        .await
                                        .ok()
                                        .and_then(|r| r.ok())
                                        .unwrap_or_else(ExtensionNegotiateAnswer::empty)
                                } else {
                                    ExtensionNegotiateAnswer::empty()
                                };

                                let bulk_grant = if answer
                                    .supported
                                    .iter()
                                    .any(|ext| ext == EXT_BULK_TRANSPORT_V1)
                                {
                                    match export_oxssh_auth_secret(&conn_c) {
                                        Ok(exporter_main) => this
                                            .bulk_registry
                                            .issue_grant(
                                                conn_c.rtt(),
                                                bulk_shutdown,
                                                conn_h.conn_id,
                                                primary_handshake_id.0,
                                                exporter_main,
                                                conn_h.username.clone(),
                                                conn_h.peer_addr,
                                                answer.max_rx_ram_bytes,
                                                answer.max_datagram_bytes,
                                            )
                                            .await
                                            .ok(),
                                        Err(_) => None,
                                    }
                                } else {
                                    None
                                };

                                let mut s = send;
                                let _ = write_message(
                                    &mut s,
                                    &OxMessage::ExtensionNegotiateReply {
                                        supported: answer.supported,
                                        bulk_grant,
                                    },
                                )
                                .await;
                                let _ = s.finish();
                            }
                            Ok(Ok(hdr)) => {
                                dispatch_stream_open(
                                    hdr, conn_h, conn_c, demux_c, send, recv, ev_tx, sock_rx_c,
                                )
                                .await;
                            }
                            _ => {
                                let _ = send.reset(quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL));
                            }
                        }
                        active_c.fetch_sub(1, Ordering::Relaxed);
                    });
                }
            }
        }

        ctrl_reader_task.abort();
        let _ = shutdown_tx.send(true);
        self.bulk_registry.revoke_connection(conn_id).await;
        if let Some(mp) = primary_mp.take() {
            mp.outbound_pump.abort();
            mp.metrics_task.abort();
            self.multipath_hub.detach_path(mp.group_id, mp.path_id).await;
        }
        let _ = event_tx
            .send(OxServerEvent::Disconnected {
                conn_id,
                username: auth_ok.username,
                peer_addr,
            })
            .await;
        Ok(())
    }

    async fn drive_multipath_sibling(
        &self,
        conn: quinn::Connection,
        peer_addr: SocketAddr,
        group_id: MultipathGroupId,
        path_id: PathId,
        mut ctrl_send: quinn::SendStream,
        ctrl_recv: quinn::RecvStream,
    ) {
        let (path_out_tx, mut path_out_rx) = mpsc::channel::<StripeFrame>(256);
        let (bond, inbound_tx) = match self
            .multipath_hub
            .attach_sibling_bond(group_id, path_id, quinn_path_metrics(&conn), path_out_tx)
            .await
        {
            Ok(pair) => pair,
            Err(e) => {
                debug!(%peer_addr, %group_id, %path_id, error = %e, "multipath group unavailable for sibling");
                let _ = self.multipath_hub.groups().remove_path(group_id, path_id).await;
                conn.close(
                    quinn::VarInt::from_u32(OXSSH_APP_ERR_OK),
                    b"multipath group closed",
                );
                return;
            }
        };

        let (sib_stop_tx, sib_stop_rx) = watch::channel(false);
        let metrics_task =
            spawn_multipath_metrics_feeder(conn.clone(), bond, path_id, sib_stop_rx);
        let (mut sib_in_rx, sib_reader_task) = spawn_ox_message_reader(ctrl_recv);

        loop {
            tokio::select! {
                biased;

                maybe_out = path_out_rx.recv() => {
                    let Some(frame) = maybe_out else { break; };
                    let msg = OxMessage::MultipathStripe {
                        group_id: group_id.0,
                        stripe_seq: frame.stripe_seq,
                        stream_id: frame.stream_id,
                        flags: frame.flags,
                        payload: frame.payload.to_vec(),
                    };
                    if write_message(&mut ctrl_send, &msg).await.is_err() {
                        break;
                    }
                }

                maybe_inbound = sib_in_rx.recv() => {
                    let Some(inbound) = maybe_inbound else { break; };
                    match inbound {
                        Ok(OxMessage::MultipathStripe {
                            group_id: msg_gid,
                            stripe_seq,
                            stream_id,
                            flags,
                            payload,
                        }) if msg_gid == group_id.0 => {
                            let _ = inbound_tx.try_send((
                                path_id,
                                StripeFrame {
                                    stripe_seq,
                                    stream_id,
                                    flags,
                                    payload: Bytes::from(payload),
                                },
                            ));
                        }
                        Ok(OxMessage::MultipathStripeAck {
                            group_id: msg_gid,
                            acked_seq,
                            missing_seqs,
                            path_id: ack_pid,
                            ..
                        }) if msg_gid == group_id.0 => {
                            let frame =
                                stripe_control_frame_from_wire_ack(acked_seq, missing_seqs);
                            let _ = inbound_tx.try_send((PathId(ack_pid), frame));
                        }
                        Ok(OxMessage::Ping { id, sent_ms }) => {
                            if write_message(&mut ctrl_send, &OxMessage::Pong { id, sent_ms })
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        Ok(_) => {}
                        Err(_) => break,
                    }
                }
            }
        }

        sib_reader_task.abort();
        let _ = sib_stop_tx.send(true);
        metrics_task.abort();
        let _ = ctrl_send.finish();
        self.multipath_hub.detach_path(group_id, path_id).await;
    }

    async fn run_pre_auth(
        &self,
        conn: &quinn::Connection,
        peer_addr: SocketAddr,
        ddos: &DdosHandle,
        event_tx: &mpsc::Sender<OxServerEvent>,
    ) -> Result<PreAuthOutcome> {
        let peer_ip = peer_addr.ip();
        let (mut ctrl_send, mut ctrl_recv) = conn
            .accept_bi()
            .await
            .map_err(|e| OxError::Transport(format!("failed accepting control stream: {e}")))?;
        set_stream_priority(&ctrl_send, StreamPriority::Control);

        let mut used_zero_rtt_fallback = false;
        let (version, handshake_id, attempt_idx, username, client_caps, zero_rtt) = loop {
            let first_msg = match read_message(&mut ctrl_recv).await {
                Ok(msg) => msg,
                Err(e) => {
                    if !used_zero_rtt_fallback {
                        let _ = ddos.record_no_auth(peer_ip).await;
                    }
                    return Err(e);
                }
            };

            // Fast path 1: authenticated sibling joining an existing multipath group!
            if !used_zero_rtt_fallback
                && let OxMessage::MultipathJoin {
                    handshake_id,
                    group_id,
                    path_id,
                    attempt_idx,
                    timestamp_ms,
                    join_mac,
                } = first_msg
            {
                let gid = MultipathGroupId(group_id);
                let pid = PathId(path_id);
                let packet = MultipathJoinPacket {
                    handshake_id,
                    group_id: gid,
                    path_id: pid,
                    attempt_idx,
                    timestamp_ms,
                    join_mac,
                };
                let identity = PathIdentity::new(pid, peer_addr, "quic");
                let outcome = self
                    .multipath_hub
                    .groups()
                    .admit_sibling(packet, identity, now_unix_ms())
                    .await?;

                match outcome {
                    JoinOutcome::JoinedSibling {
                        group_id: joined_gid,
                        path_id: joined_pid,
                        active_paths,
                    } => {
                        write_message(
                            &mut ctrl_send,
                            &OxMessage::MultipathJoinAck {
                                accepted: true,
                                group_id: joined_gid.0,
                                path_id: joined_pid.0,
                                active_paths: active_paths.min(u16::MAX as usize) as u16,
                                message: "bonded".into(),
                            },
                        )
                        .await?;
                        return Ok(PreAuthOutcome::MultipathSibling {
                            group_id: joined_gid,
                            path_id: joined_pid,
                            ctrl_send,
                            ctrl_recv,
                        });
                    }
                    JoinOutcome::ReplayRejected => {
                        let _ = ddos.record_auth_fail(peer_ip).await;
                        let _ = write_message(
                            &mut ctrl_send,
                            &OxMessage::MultipathJoinAck {
                                accepted: false,
                                group_id,
                                path_id,
                                active_paths: 0,
                                message: "multipath join replay rejected".into(),
                            },
                        )
                        .await;
                        let _ = ctrl_send.finish();
                        tokio::time::sleep(Duration::from_millis(25)).await;
                        conn.close(
                            quinn::VarInt::from_u32(OXSSH_APP_ERR_REPLAY),
                            b"multipath replay rejected",
                        );
                        return Err(OxError::ReplayRejected(
                            "multipath join replay rejected".into(),
                        ));
                    }
                    JoinOutcome::GroupFull { max_paths, .. } => {
                        let _ = write_message(
                            &mut ctrl_send,
                            &OxMessage::MultipathJoinAck {
                                accepted: false,
                                group_id,
                                path_id,
                                active_paths: max_paths.min(u16::MAX as usize) as u16,
                                message: format!("multipath group full (max {max_paths})"),
                            },
                        )
                        .await;
                        let _ = ctrl_send.finish();
                        tokio::time::sleep(Duration::from_millis(25)).await;
                        conn.close(
                            quinn::VarInt::from_u32(OXSSH_APP_ERR_OK),
                            b"multipath group full",
                        );
                        return Err(OxError::RateLimited("multipath group full".into()));
                    }
                    JoinOutcome::AuthFailed | JoinOutcome::Primary { .. } => {
                        let _ = ddos.record_auth_fail(peer_ip).await;
                        let _ = write_message(
                            &mut ctrl_send,
                            &OxMessage::MultipathJoinAck {
                                accepted: false,
                                group_id,
                                path_id,
                                active_paths: 0,
                                message:
                                    "multipath join authentication failed or group not found"
                                        .into(),
                            },
                        )
                        .await;
                        let _ = ctrl_send.finish();
                        tokio::time::sleep(Duration::from_millis(25)).await;
                        conn.close(
                            quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                            b"multipath join failed",
                        );
                        return Err(OxError::AuthFailed(
                            "multipath join authentication failed or group not found".into(),
                        ));
                    }
                }
            }

            // Fast path 2: single-use forward-secret challenge-pool 0-RTT hello!
            if !used_zero_rtt_fallback
                && let OxMessage::ZeroRttChallengeHello {
                    version,
                    capabilities: client_caps,
                    envelope,
                } = first_msg
            {
                match self
                    .handle_forward_secret_zero_rtt_hello(
                        conn,
                        peer_addr,
                        ddos,
                        event_tx,
                        version,
                        client_caps,
                        envelope,
                        &mut ctrl_send,
                    )
                    .await?
                {
                    FsZeroRttStep::Authenticated(auth) => {
                        let FsZeroRttAuth {
                            handshake_id,
                            attempt_idx,
                            username,
                            capabilities,
                            permissions,
                            zero_rtt_fresh,
                            resumed_session,
                            scoped_session_id,
                            authed_pubkey_openssh,
                            authed_pubkey_fingerprint,
                        } = *auth;
                        return Ok(PreAuthOutcome::Primary(Box::new(PreAuthSuccess {
                            handshake_id,
                            attempt_idx,
                            username,
                            capabilities,
                            permissions,
                            ctrl_send,
                            ctrl_recv,
                            zero_rtt_fresh,
                            resumed_session,
                            scoped_session_id,
                            authed_pubkey_openssh,
                            authed_pubkey_fingerprint,
                        })));
                    }
                    FsZeroRttStep::ContinueAuthLoop {
                        handshake_id,
                        attempt_idx,
                        username,
                        capabilities,
                    } => {
                        return self
                            .run_standard_auth_loop(
                                conn,
                                peer_addr,
                                ddos,
                                event_tx,
                                handshake_id,
                                attempt_idx,
                                username,
                                capabilities,
                                ctrl_send,
                                ctrl_recv,
                            )
                            .await;
                    }
                    FsZeroRttStep::FallbackToClientHello => {
                        used_zero_rtt_fallback = true;
                        continue;
                    }
                }
            }

            match first_msg {
                OxMessage::ClientHello {
                    version,
                    handshake_id,
                    attempt_idx,
                    username,
                    capabilities: client_caps,
                    zero_rtt,
                } => break (version, handshake_id, attempt_idx, username, client_caps, zero_rtt),
                _ => {
                    let _ = ddos.record_no_auth(peer_ip).await;
                    conn.close(
                        quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL),
                        b"expected ClientHello, ZeroRttChallengeHello, or MultipathJoin",
                    );
                    return Err(OxError::Protocol(
                        "first message must be ClientHello, ZeroRttChallengeHello, or MultipathJoin"
                            .into(),
                    ));
                }
            }
        };

        if version != OXSSH_PROTO_VERSION {
            let _ = ddos.record_no_auth(peer_ip).await;
            let _ = write_message(
                &mut ctrl_send,
                &OxMessage::ServerHello {
                    version: OXSSH_PROTO_VERSION,
                    accepted: false,
                    duplicate_winner: false,
                    capabilities: Capabilities::default(),
                    server_time_ms: now_unix_ms(),
                    banner: Some(format!("unsupported oxssh protocol version {version}")),
                    resumed_session: None,
                },
            )
            .await;
            let _ = ctrl_send.finish();
            return Err(OxError::Protocol(format!("unsupported version {version}")));
        }

        // Enforce `/run/nologin` for non-root users, returning the nologin message before denying.
        if let Some(nologin_msg) = self.check_nologin(&username) {
            let _ = send_reject_hello(&mut ctrl_send, false, &nologin_msg).await;
            let _ = ctrl_send.finish();
            tokio::time::sleep(Duration::from_millis(25)).await;
            conn.close(
                quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                b"nologin active",
            );
            return Err(OxError::AuthFailed(nologin_msg));
        }

        let now_ms = now_unix_ms();
        let negotiated_caps = intersect_capabilities(self.config.capabilities, client_caps);

        // ---- Case 1: 0-RTT envelope attached inside ClientHello ----
        if let Some(env) = zero_rtt {
            let z_started = tokio::time::Instant::now();
            if env.handshake_id != handshake_id || env.attempt_idx != attempt_idx {
                debug!(%peer_addr, "0-RTT handshake metadata mismatch");
                let _ = ddos.record_auth_fail(peer_ip).await;
                tokio::time::sleep_until(auth_failure_deadline(
                    z_started,
                    self.config.auth_failure_floor,
                ))
                .await;
                let _ =
                    send_reject_hello(&mut ctrl_send, false, GENERIC_ZERO_RTT_REJECTED_MSG).await;
                let _ = ctrl_send.finish();
                tokio::time::sleep(Duration::from_millis(25)).await;
                conn.close(
                    quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                    GENERIC_ZERO_RTT_REJECTED_MSG.as_bytes(),
                );
                return Err(OxError::AuthFailed(GENERIC_ZERO_RTT_REJECTED_MSG.into()));
            }

            let pt = match open_zero_rtt(&env, self.config.host_key.x25519_secret_bytes()) {
                Ok(pt) => pt,
                Err(e) => {
                    debug!(%peer_addr, error = %e, "0-RTT decryption failed");
                    let _ = ddos.record_auth_fail(peer_ip).await;
                    tokio::time::sleep_until(auth_failure_deadline(
                        z_started,
                        self.config.auth_failure_floor,
                    ))
                    .await;
                    let _ = send_reject_hello(&mut ctrl_send, false, GENERIC_ZERO_RTT_REJECTED_MSG)
                        .await;
                    let _ = ctrl_send.finish();
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    conn.close(
                        quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                        GENERIC_ZERO_RTT_REJECTED_MSG.as_bytes(),
                    );
                    return Err(OxError::AuthFailed(GENERIC_ZERO_RTT_REJECTED_MSG.into()));
                }
            };

            if !ct_eq_sha256(pt.username.as_bytes(), username.as_bytes()) {
                debug!(%peer_addr, "0-RTT username mismatch");
                let _ = ddos.record_auth_fail(peer_ip).await;
                tokio::time::sleep_until(auth_failure_deadline(
                    z_started,
                    self.config.auth_failure_floor,
                ))
                .await;
                let _ =
                    send_reject_hello(&mut ctrl_send, false, GENERIC_ZERO_RTT_REJECTED_MSG).await;
                let _ = ctrl_send.finish();
                tokio::time::sleep(Duration::from_millis(25)).await;
                conn.close(
                    quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                    GENERIC_ZERO_RTT_REJECTED_MSG.as_bytes(),
                );
                return Err(OxError::AuthFailed(GENERIC_ZERO_RTT_REJECTED_MSG.into()));
            }

            let outcome = ddos
                .check_and_record_zero_rtt(pt.handshake_id, pt.attempt_idx, pt.timestamp_ms, now_ms)
                .await?;
            match outcome {
                DedupOutcome::AcceptFirst => {}
                DedupOutcome::BenignDuplicate { .. } => {
                    // Cleanly drop redundant dual-UDP sibling with ZERO DDoS penalty!
                    let _ = send_reject_hello(&mut ctrl_send, true, "duplicate winner").await;
                    let _ = ctrl_send.finish();
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    conn.close(
                        quinn::VarInt::from_u32(OXSSH_APP_ERR_DUPLICATE),
                        b"benign duplicate",
                    );
                    return Err(OxError::DuplicateHandshake);
                }
                DedupOutcome::ReplayAttack | DedupOutcome::ExpiredTimestamp => {
                    debug!(%peer_addr, ?outcome, "0-RTT replay or expired token rejected");
                    let _ = ddos.record_auth_fail(peer_ip).await;
                    tokio::time::sleep_until(auth_failure_deadline(
                        z_started,
                        self.config.auth_failure_floor,
                    ))
                    .await;
                    let _ = send_reject_hello(&mut ctrl_send, false, GENERIC_ZERO_RTT_REJECTED_MSG)
                        .await;
                    let _ = ctrl_send.finish();
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    conn.close(
                        quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                        GENERIC_ZERO_RTT_REJECTED_MSG.as_bytes(),
                    );
                    return Err(OxError::AuthFailed(GENERIC_ZERO_RTT_REJECTED_MSG.into()));
                }
            }

            // Evaluate the decrypted 0-RTT intent.
            match pt.intent {
                ZeroRttIntent::ResumeSession {
                    session_id,
                    resume_secret,
                    last_acked_offset,
                } => {
                    let maybe_perms = self
                        .verify_session_resume(
                            &username,
                            session_id,
                            resume_secret,
                            Some(last_acked_offset),
                            peer_addr,
                            event_tx,
                        )
                        .await?;

                    if let Some(permissions) = maybe_perms {
                        write_message(
                            &mut ctrl_send,
                            &OxMessage::ServerHello {
                                version: OXSSH_PROTO_VERSION,
                                accepted: true,
                                duplicate_winner: false,
                                capabilities: negotiated_caps,
                                server_time_ms: now_ms,
                                banner: self.config.banner.clone(),
                                resumed_session: Some(session_id),
                            },
                        )
                        .await?;
                        write_message(
                            &mut ctrl_send,
                            &OxMessage::AuthResult {
                                ok: true,
                                key_accepted_probe: false,
                                message: "0-RTT session resumed".into(),
                                server_x25519_pub: Some(self.config.host_key.x25519_public_bytes()),
                            },
                        )
                        .await?;
                        return Ok(PreAuthOutcome::Primary(Box::new(PreAuthSuccess {
                            handshake_id,
                            attempt_idx,
                            username,
                            capabilities: negotiated_caps,
                            permissions,
                            ctrl_send,
                            ctrl_recv,
                            zero_rtt_fresh: None,
                            resumed_session: Some(session_id),
                            scoped_session_id: Some(session_id),
                            authed_pubkey_openssh: None,
                            authed_pubkey_fingerprint: None,
                        })));
                    }

                    // Resume secret invalid/expired: allow fallback to standard 1-RTT auth.
                    debug!(%peer_addr, user = %username, "0-RTT session resume rejected");
                    let _ = ddos.record_auth_fail(peer_ip).await;
                    tokio::time::sleep_until(auth_failure_deadline(
                        z_started,
                        self.config.auth_failure_floor,
                    ))
                    .await;
                    write_message(
                        &mut ctrl_send,
                        &OxMessage::ServerHello {
                            version: OXSSH_PROTO_VERSION,
                            accepted: true,
                            duplicate_winner: false,
                            capabilities: negotiated_caps,
                            server_time_ms: now_ms,
                            banner: self.config.banner.clone(),
                            resumed_session: None,
                        },
                    )
                    .await?;
                    write_message(
                        &mut ctrl_send,
                        &OxMessage::AuthResult {
                            ok: false,
                            key_accepted_probe: false,
                            message: GENERIC_ZERO_RTT_REJECTED_MSG.into(),
                            server_x25519_pub: Some(self.config.host_key.x25519_public_bytes()),
                        },
                    )
                    .await?;
                }
                ZeroRttIntent::FreshConnect {
                    public_key_openssh,
                    signature_blob,
                    initial_command,
                    pty,
                } => {
                    let verified = self
                        .verify_zero_rtt_fresh_intent(
                            &username,
                            peer_ip,
                            pt.handshake_id,
                            pt.attempt_idx,
                            pt.timestamp_ms,
                            &pt.client_nonce,
                            &public_key_openssh,
                            &signature_blob,
                        )
                        .await;

                    match verified {
                        Ok((public_key, permissions)) => {
                            write_message(
                                &mut ctrl_send,
                                &OxMessage::ServerHello {
                                    version: OXSSH_PROTO_VERSION,
                                    accepted: true,
                                    duplicate_winner: false,
                                    capabilities: negotiated_caps,
                                    server_time_ms: now_ms,
                                    banner: self.config.banner.clone(),
                                    resumed_session: None,
                                },
                            )
                            .await?;
                            write_message(
                                &mut ctrl_send,
                                &OxMessage::AuthResult {
                                    ok: true,
                                    key_accepted_probe: false,
                                    message: "0-RTT fresh connect authenticated".into(),
                                    server_x25519_pub: Some(
                                        self.config.host_key.x25519_public_bytes(),
                                    ),
                                },
                            )
                            .await?;
                            let pk_str = format_openssh_pubkey(&public_key)
                                .unwrap_or(public_key_openssh);
                            let pk_fp = ssh_fingerprint_sha256(&public_key);
                            return Ok(PreAuthOutcome::Primary(Box::new(PreAuthSuccess {
                                handshake_id,
                                attempt_idx,
                                username,
                                capabilities: negotiated_caps,
                                permissions,
                                ctrl_send,
                                ctrl_recv,
                                zero_rtt_fresh: Some(ZeroRttFreshInfo {
                                    public_key,
                                    initial_command,
                                    pty,
                                }),
                                resumed_session: None,
                                scoped_session_id: None,
                                authed_pubkey_openssh: Some(pk_str),
                                authed_pubkey_fingerprint: Some(pk_fp),
                            })));
                        }
                        Err(e) => {
                            debug!(%peer_addr, user = %username, error = %e, "0-RTT fresh connect rejected");
                            let _ = ddos.record_auth_fail(peer_ip).await;
                            tokio::time::sleep_until(auth_failure_deadline(
                                z_started,
                                self.config.auth_failure_floor,
                            ))
                            .await;
                            write_message(
                                &mut ctrl_send,
                                &OxMessage::ServerHello {
                                    version: OXSSH_PROTO_VERSION,
                                    accepted: true,
                                    duplicate_winner: false,
                                    capabilities: negotiated_caps,
                                    server_time_ms: now_ms,
                                    banner: self.config.banner.clone(),
                                    resumed_session: None,
                                },
                            )
                            .await?;
                            write_message(
                                &mut ctrl_send,
                                &OxMessage::AuthResult {
                                    ok: false,
                                    key_accepted_probe: false,
                                    message: GENERIC_ZERO_RTT_REJECTED_MSG.into(),
                                    server_x25519_pub: Some(
                                        self.config.host_key.x25519_public_bytes(),
                                    ),
                                },
                            )
                            .await?;
                        }
                    }
                }
            }
        } else {
            // ---- Case 2: No 0-RTT envelope -> still validate dual-UDP (handshake_id, attempt_idx) ----
            let outcome = ddos
                .check_and_record_handshake(handshake_id, attempt_idx, now_ms, now_ms)
                .await?;
            match outcome {
                DedupOutcome::AcceptFirst => {}
                DedupOutcome::BenignDuplicate { .. } => {
                    let _ = send_reject_hello(&mut ctrl_send, true, "duplicate winner").await;
                    let _ = ctrl_send.finish();
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    conn.close(
                        quinn::VarInt::from_u32(OXSSH_APP_ERR_DUPLICATE),
                        b"benign duplicate",
                    );
                    return Err(OxError::DuplicateHandshake);
                }
                DedupOutcome::ReplayAttack | DedupOutcome::ExpiredTimestamp => {
                    let _ = ddos.record_auth_fail(peer_ip).await;
                    let _ = send_reject_hello(&mut ctrl_send, false, "handshake replay rejected").await;
                    let _ = ctrl_send.finish();
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    conn.close(quinn::VarInt::from_u32(OXSSH_APP_ERR_REPLAY), b"replay rejected");
                    return Err(OxError::ReplayRejected("handshake replay rejected".into()));
                }
            }

            write_message(
                &mut ctrl_send,
                &OxMessage::ServerHello {
                    version: OXSSH_PROTO_VERSION,
                    accepted: true,
                    duplicate_winner: false,
                    capabilities: negotiated_caps,
                    server_time_ms: now_ms,
                    banner: self.config.banner.clone(),
                    resumed_session: None,
                },
            )
            .await?;
        }

        self.run_standard_auth_loop(
            conn,
            peer_addr,
            ddos,
            event_tx,
            handshake_id,
            attempt_idx,
            username,
            negotiated_caps,
            ctrl_send,
            ctrl_recv,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_forward_secret_zero_rtt_hello(
        &self,
        conn: &quinn::Connection,
        peer_addr: SocketAddr,
        ddos: &DdosHandle,
        event_tx: &mpsc::Sender<OxServerEvent>,
        version: u16,
        client_caps: Capabilities,
        envelope: Vec<u8>,
        ctrl_send: &mut quinn::SendStream,
    ) -> Result<FsZeroRttStep> {
        let started = tokio::time::Instant::now();
        let peer_ip = peer_addr.ip();
        if version != OXSSH_PROTO_VERSION {
            let _ = ddos.record_no_auth(peer_ip).await;
            let _ = write_message(
                ctrl_send,
                &OxMessage::ServerHello {
                    version: OXSSH_PROTO_VERSION,
                    accepted: false,
                    duplicate_winner: false,
                    capabilities: Capabilities::default(),
                    server_time_ms: now_unix_ms(),
                    banner: Some(format!("unsupported oxssh protocol version {version}")),
                    resumed_session: None,
                },
            )
            .await;
            let _ = ctrl_send.finish();
            return Err(OxError::Protocol(format!("unsupported version {version}")));
        }

        let now_ms = now_unix_ms();
        let negotiated_caps = intersect_capabilities(self.config.capabilities, client_caps);

        // Under UDP flood load (> 50% MaxStartups), skip X25519 / vault work completely so the
        // server stays DoS-resistant and legitimate clients cleanly fall back to 1-RTT.
        if ddos.should_require_quic_retry() {
            debug!(%peer_addr, "0-RTT disabled under flood load; requesting 1-RTT fallback");
            write_message(
                ctrl_send,
                &OxMessage::ServerHello {
                    version: OXSSH_PROTO_VERSION,
                    accepted: false,
                    duplicate_winner: false,
                    capabilities: negotiated_caps,
                    server_time_ms: now_ms,
                    banner: Some(GENERIC_ZERO_RTT_REJECTED_MSG.into()),
                    resumed_session: None,
                },
            )
            .await?;
            return Ok(FsZeroRttStep::FallbackToClientHello);
        }

        let Some(pool) = &self.config.challenge_pool else {
            debug!(%peer_addr, "0-RTT challenge pool disabled; requesting 1-RTT fallback");
            tokio::time::sleep_until(started + ZERO_RTT_CHALLENGE_REJECT_FLOOR).await;
            write_message(
                ctrl_send,
                &OxMessage::ServerHello {
                    version: OXSSH_PROTO_VERSION,
                    accepted: false,
                    duplicate_winner: false,
                    capabilities: negotiated_caps,
                    server_time_ms: now_ms,
                    banner: Some(GENERIC_ZERO_RTT_REJECTED_MSG.into()),
                    resumed_session: None,
                },
            )
            .await?;
            return Ok(FsZeroRttStep::FallbackToClientHello);
        };

        let outcome = pool.verify_envelope(envelope).await?;
        match outcome {
            ChallengeVerifyOutcome::AcceptPrimary {
                body,
                client_ssh_pubkey_openssh,
                ssh_pubkey_fingerprint,
                username,
                ..
            } => {
                if !ct_eq_sha256(body.username.as_bytes(), username.as_bytes()) {
                    debug!(%peer_addr, "forward-secret 0-RTT username mismatch");
                    let _ = ddos.record_auth_fail(peer_ip).await;
                    tokio::time::sleep_until(auth_failure_deadline(
                        started,
                        self.config.auth_failure_floor.max(ZERO_RTT_CHALLENGE_REJECT_FLOOR),
                    ))
                    .await;
                    let _ = send_reject_hello(ctrl_send, false, GENERIC_ZERO_RTT_REJECTED_MSG).await;
                    let _ = ctrl_send.finish();
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    conn.close(
                        quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                        GENERIC_ZERO_RTT_REJECTED_MSG.as_bytes(),
                    );
                    return Err(OxError::AuthFailed(GENERIC_ZERO_RTT_REJECTED_MSG.into()));
                }

                // Enforce `/run/nologin` for non-root users before accepting 0-RTT login.
                if let Some(nologin_msg) = self.check_nologin(&username) {
                    let _ = send_reject_hello(ctrl_send, false, &nologin_msg).await;
                    let _ = ctrl_send.finish();
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    conn.close(
                        quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                        b"nologin active",
                    );
                    return Err(OxError::AuthFailed(nologin_msg));
                }

                // CRITICAL SECURITY CHECK: Re-verify the bound SSH public key / certificate
                // against `authorized_keys` / KRL / source-IP rules right now so revoked keys
                // can NEVER authenticate with unused challenges!
                let (presented_key, permissions) = match self
                    .authorize_presented_pubkey(
                        &username,
                        peer_ip,
                        &client_ssh_pubkey_openssh,
                        None,
                    )
                    .await
                {
                    Ok(pair) => pair,
                    Err(e) => {
                        debug!(%peer_addr, user = %username, error = %e, "0-RTT public key no longer authorized");
                        let _ = ddos.record_auth_fail(peer_ip).await;
                        tokio::time::sleep_until(auth_failure_deadline(
                            started,
                            self.config.auth_failure_floor.max(ZERO_RTT_CHALLENGE_REJECT_FLOOR),
                        ))
                        .await;
                        let _ =
                            send_reject_hello(ctrl_send, false, GENERIC_ZERO_RTT_REJECTED_MSG)
                                .await;
                        let _ = ctrl_send.finish();
                        tokio::time::sleep(Duration::from_millis(25)).await;
                        conn.close(
                            quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                            GENERIC_ZERO_RTT_REJECTED_MSG.as_bytes(),
                        );
                        return Err(OxError::AuthFailed(GENERIC_ZERO_RTT_REJECTED_MSG.into()));
                    }
                };

                match body.intent {
                    ZeroRttIntent::FreshConnect {
                        initial_command,
                        pty,
                        ..
                    } => {
                        write_message(
                            ctrl_send,
                            &OxMessage::ServerHello {
                                version: OXSSH_PROTO_VERSION,
                                accepted: true,
                                duplicate_winner: false,
                                capabilities: negotiated_caps,
                                server_time_ms: now_ms,
                                banner: self.config.banner.clone(),
                                resumed_session: None,
                            },
                        )
                        .await?;
                        write_message(
                            ctrl_send,
                            &OxMessage::AuthResult {
                                ok: true,
                                key_accepted_probe: false,
                                message: "0-RTT forward-secret fresh connect authenticated".into(),
                                server_x25519_pub: Some(
                                    self.config.host_key.x25519_public_bytes(),
                                ),
                            },
                        )
                        .await?;
                        Ok(FsZeroRttStep::Authenticated(Box::new(FsZeroRttAuth {
                            handshake_id: body.handshake_id,
                            attempt_idx: body.attempt_idx,
                            username,
                            capabilities: negotiated_caps,
                            permissions,
                            zero_rtt_fresh: Some(ZeroRttFreshInfo {
                                public_key: presented_key,
                                initial_command,
                                pty,
                            }),
                            resumed_session: None,
                            scoped_session_id: None,
                            authed_pubkey_openssh: Some(client_ssh_pubkey_openssh),
                            authed_pubkey_fingerprint: Some(ssh_pubkey_fingerprint),
                        })))
                    }
                    ZeroRttIntent::ResumeSession {
                        session_id,
                        resume_secret,
                        last_acked_offset,
                    } => {
                        let maybe_perms = self
                            .verify_session_resume(
                                &username,
                                session_id,
                                resume_secret,
                                Some(last_acked_offset),
                                peer_addr,
                                event_tx,
                            )
                            .await?;
                        if let Some(resume_perms) = maybe_perms {
                            write_message(
                                ctrl_send,
                                &OxMessage::ServerHello {
                                    version: OXSSH_PROTO_VERSION,
                                    accepted: true,
                                    duplicate_winner: false,
                                    capabilities: negotiated_caps,
                                    server_time_ms: now_ms,
                                    banner: self.config.banner.clone(),
                                    resumed_session: Some(session_id),
                                },
                            )
                            .await?;
                            write_message(
                                ctrl_send,
                                &OxMessage::AuthResult {
                                    ok: true,
                                    key_accepted_probe: false,
                                    message: "0-RTT forward-secret session resumed".into(),
                                    server_x25519_pub: Some(
                                        self.config.host_key.x25519_public_bytes(),
                                    ),
                                },
                            )
                            .await?;
                            Ok(FsZeroRttStep::Authenticated(Box::new(FsZeroRttAuth {
                                handshake_id: body.handshake_id,
                                attempt_idx: body.attempt_idx,
                                username,
                                capabilities: negotiated_caps,
                                permissions: resume_perms,
                                zero_rtt_fresh: None,
                                resumed_session: Some(session_id),
                                scoped_session_id: None,
                                authed_pubkey_openssh: Some(client_ssh_pubkey_openssh),
                                authed_pubkey_fingerprint: Some(ssh_pubkey_fingerprint),
                            })))
                        } else {
                            debug!(%peer_addr, user = %username, "forward-secret 0-RTT session resume rejected");
                            tokio::time::sleep_until(auth_failure_deadline(
                                started,
                                self.config.auth_failure_floor,
                            ))
                            .await;
                            write_message(
                                ctrl_send,
                                &OxMessage::ServerHello {
                                    version: OXSSH_PROTO_VERSION,
                                    accepted: true,
                                    duplicate_winner: false,
                                    capabilities: negotiated_caps,
                                    server_time_ms: now_ms,
                                    banner: self.config.banner.clone(),
                                    resumed_session: None,
                                },
                            )
                            .await?;
                            write_message(
                                ctrl_send,
                                &OxMessage::AuthResult {
                                    ok: false,
                                    key_accepted_probe: false,
                                    message: GENERIC_ZERO_RTT_REJECTED_MSG.into(),
                                    server_x25519_pub: Some(
                                        self.config.host_key.x25519_public_bytes(),
                                    ),
                                },
                            )
                            .await?;
                            Ok(FsZeroRttStep::ContinueAuthLoop {
                                handshake_id: body.handshake_id,
                                attempt_idx: body.attempt_idx,
                                username,
                                capabilities: negotiated_caps,
                            })
                        }
                    }
                }
            }
            ChallengeVerifyOutcome::AcceptSessionReconnectPrimary {
                body,
                username,
                session_id,
                ..
            } => {
                if !ct_eq_sha256(body.username.as_bytes(), username.as_bytes()) {
                    debug!(%peer_addr, "forward-secret 0-RTT session reconnect username mismatch");
                    let _ = ddos.record_auth_fail(peer_ip).await;
                    tokio::time::sleep_until(auth_failure_deadline(
                        started,
                        self.config
                            .auth_failure_floor
                            .max(ZERO_RTT_CHALLENGE_REJECT_FLOOR),
                    ))
                    .await;
                    let _ =
                        send_reject_hello(ctrl_send, false, GENERIC_ZERO_RTT_REJECTED_MSG).await;
                    let _ = ctrl_send.finish();
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    conn.close(
                        quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                        GENERIC_ZERO_RTT_REJECTED_MSG.as_bytes(),
                    );
                    return Err(OxError::AuthFailed(GENERIC_ZERO_RTT_REJECTED_MSG.into()));
                }

                // Enforce `/run/nologin` for non-root users before accepting 0-RTT reconnect.
                if let Some(nologin_msg) = self.check_nologin(&username) {
                    let _ = send_reject_hello(ctrl_send, false, &nologin_msg).await;
                    let _ = ctrl_send.finish();
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    conn.close(
                        quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                        b"nologin active",
                    );
                    return Err(OxError::AuthFailed(nologin_msg));
                }

                // Defense in depth: strictly require `ZeroRttIntent::ResumeSession` matching `session_id`.
                let ZeroRttIntent::ResumeSession {
                    session_id: intent_sid,
                    resume_secret,
                    ..
                } = body.intent
                else {
                    debug!(%peer_addr, "session-scoped 0-RTT challenge carried non-ResumeSession intent");
                    let _ = ddos.record_auth_fail(peer_ip).await;
                    tokio::time::sleep_until(auth_failure_deadline(
                        started,
                        self.config
                            .auth_failure_floor
                            .max(ZERO_RTT_CHALLENGE_REJECT_FLOOR),
                    ))
                    .await;
                    let _ =
                        send_reject_hello(ctrl_send, false, GENERIC_ZERO_RTT_REJECTED_MSG).await;
                    let _ = ctrl_send.finish();
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    conn.close(
                        quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                        GENERIC_ZERO_RTT_REJECTED_MSG.as_bytes(),
                    );
                    return Err(OxError::AuthFailed(GENERIC_ZERO_RTT_REJECTED_MSG.into()));
                };

                if intent_sid != session_id {
                    debug!(%peer_addr, "session-scoped 0-RTT challenge session_id mismatch");
                    let _ = ddos.record_auth_fail(peer_ip).await;
                    tokio::time::sleep_until(auth_failure_deadline(
                        started,
                        self.config
                            .auth_failure_floor
                            .max(ZERO_RTT_CHALLENGE_REJECT_FLOOR),
                    ))
                    .await;
                    let _ =
                        send_reject_hello(ctrl_send, false, GENERIC_ZERO_RTT_REJECTED_MSG).await;
                    let _ = ctrl_send.finish();
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    conn.close(
                        quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                        GENERIC_ZERO_RTT_REJECTED_MSG.as_bytes(),
                    );
                    return Err(OxError::AuthFailed(GENERIC_ZERO_RTT_REJECTED_MSG.into()));
                }

                // Non-destructively verify live session ownership (`last_acked_offset: None`) so
                // the live session's exact offset is preserved without stale-offset mismatch.
                let maybe_perms = self
                    .verify_session_resume(
                        &username,
                        session_id,
                        resume_secret,
                        None,
                        peer_addr,
                        event_tx,
                    )
                    .await?;

                if let Some(resume_perms) = maybe_perms {
                    write_message(
                        ctrl_send,
                        &OxMessage::ServerHello {
                            version: OXSSH_PROTO_VERSION,
                            accepted: true,
                            duplicate_winner: false,
                            capabilities: negotiated_caps,
                            server_time_ms: now_ms,
                            banner: self.config.banner.clone(),
                            resumed_session: Some(session_id),
                        },
                    )
                    .await?;
                    write_message(
                        ctrl_send,
                        &OxMessage::AuthResult {
                            ok: true,
                            key_accepted_probe: false,
                            message: "0-RTT session reconnect authenticated".into(),
                            server_x25519_pub: Some(self.config.host_key.x25519_public_bytes()),
                        },
                    )
                    .await?;
                    Ok(FsZeroRttStep::Authenticated(Box::new(FsZeroRttAuth {
                        handshake_id: body.handshake_id,
                        attempt_idx: body.attempt_idx,
                        username,
                        capabilities: negotiated_caps,
                        permissions: resume_perms,
                        zero_rtt_fresh: None,
                        resumed_session: Some(session_id),
                        scoped_session_id: Some(session_id),
                        authed_pubkey_openssh: None,
                        authed_pubkey_fingerprint: None,
                    })))
                } else {
                    debug!(%peer_addr, user = %username, %session_id, "0-RTT session reconnect rejected");
                    let _ = ddos.record_auth_fail(peer_ip).await;
                    tokio::time::sleep_until(auth_failure_deadline(
                        started,
                        self.config.auth_failure_floor,
                    ))
                    .await;
                    write_message(
                        ctrl_send,
                        &OxMessage::ServerHello {
                            version: OXSSH_PROTO_VERSION,
                            accepted: true,
                            duplicate_winner: false,
                            capabilities: negotiated_caps,
                            server_time_ms: now_ms,
                            banner: self.config.banner.clone(),
                            resumed_session: None,
                        },
                    )
                    .await?;
                    write_message(
                        ctrl_send,
                        &OxMessage::AuthResult {
                            ok: false,
                            key_accepted_probe: false,
                            message: GENERIC_ZERO_RTT_REJECTED_MSG.into(),
                            server_x25519_pub: Some(self.config.host_key.x25519_public_bytes()),
                        },
                    )
                    .await?;
                    Ok(FsZeroRttStep::ContinueAuthLoop {
                        handshake_id: body.handshake_id,
                        attempt_idx: body.attempt_idx,
                        username,
                        capabilities: negotiated_caps,
                    })
                }
            }
            ChallengeVerifyOutcome::AcceptSibling { .. }
            | ChallengeVerifyOutcome::AcceptSessionReconnectSibling { .. } => {
                // Benign parallel spearhead within `sibling_window` (same `handshake_id`, unseen
                // `attempt_idx`): cleanly deduplicate with ZERO DDoS penalty!
                let _ = send_reject_hello(ctrl_send, true, "duplicate winner").await;
                let _ = ctrl_send.finish();
                tokio::time::sleep(Duration::from_millis(25)).await;
                conn.close(
                    quinn::VarInt::from_u32(OXSSH_APP_ERR_DUPLICATE),
                    b"benign duplicate",
                );
                Err(OxError::DuplicateHandshake)
            }
            ChallengeVerifyOutcome::ReplayRejected
            | ChallengeVerifyOutcome::InvalidClientSignature
            | ChallengeVerifyOutcome::InvalidEnvelope => {
                debug!(%peer_addr, ?outcome, "forward-secret 0-RTT challenge rejected");
                let _ = ddos.record_auth_fail(peer_ip).await;
                tokio::time::sleep_until(started + ZERO_RTT_CHALLENGE_REJECT_FLOOR).await;
                let _ = send_reject_hello(ctrl_send, false, GENERIC_ZERO_RTT_REJECTED_MSG).await;
                let _ = ctrl_send.finish();
                tokio::time::sleep(Duration::from_millis(25)).await;
                conn.close(
                    quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                    GENERIC_ZERO_RTT_REJECTED_MSG.as_bytes(),
                );
                Err(OxError::AuthFailed(GENERIC_ZERO_RTT_REJECTED_MSG.into()))
            }
            ChallengeVerifyOutcome::UnknownOrBurned => {
                // Do NOT penalize (could be host key rotation or cleared ephemeral server vault):
                // reply with generic rejected ServerHello after uniform floor and allow seamless
                // 1-RTT ClientHello fallback!
                debug!(%peer_addr, "forward-secret 0-RTT challenge unknown or burned; falling back to 1-RTT");
                tokio::time::sleep_until(started + ZERO_RTT_CHALLENGE_REJECT_FLOOR).await;
                write_message(
                    ctrl_send,
                    &OxMessage::ServerHello {
                        version: OXSSH_PROTO_VERSION,
                        accepted: false,
                        duplicate_winner: false,
                        capabilities: negotiated_caps,
                        server_time_ms: now_ms,
                        banner: Some(GENERIC_ZERO_RTT_REJECTED_MSG.into()),
                        resumed_session: None,
                    },
                )
                .await?;
                Ok(FsZeroRttStep::FallbackToClientHello)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_standard_auth_loop(
        &self,
        conn: &quinn::Connection,
        peer_addr: SocketAddr,
        ddos: &DdosHandle,
        event_tx: &mpsc::Sender<OxServerEvent>,
        handshake_id: HandshakeId,
        attempt_idx: u8,
        username: String,
        negotiated_caps: Capabilities,
        mut ctrl_send: quinn::SendStream,
        mut ctrl_recv: quinn::RecvStream,
    ) -> Result<PreAuthOutcome> {
        let peer_ip = peer_addr.ip();
        // ---- Standard 1-RTT AuthRequest loop ----
        let exporter_secret = export_oxssh_auth_secret(conn)?;
        let host_fp = self.config.host_key.fingerprint_sha256();
        let mut failed_tries = 0usize;
        let mut probe_count = 0usize;

        loop {
            let req = match read_message(&mut ctrl_recv).await {
                Ok(m) => m,
                Err(e) => {
                    if failed_tries == 0 {
                        let _ = ddos.record_no_auth(peer_ip).await;
                    }
                    return Err(e);
                }
            };

            let started = tokio::time::Instant::now();
            let OxMessage::AuthRequest {
                username: req_user,
                method,
            } = req
            else {
                let _ = ddos.record_no_auth(peer_ip).await;
                return Err(OxError::Protocol("expected AuthRequest".into()));
            };

            let effective_user = if req_user.is_empty() {
                username.clone()
            } else {
                req_user
            };

            if let Some(nologin_msg) = self.check_nologin(&effective_user) {
                let _ = write_message(
                    &mut ctrl_send,
                    &OxMessage::AuthResult {
                        ok: false,
                        key_accepted_probe: false,
                        message: nologin_msg.clone(),
                        server_x25519_pub: None,
                    },
                )
                .await;
                let _ = ctrl_send.finish();
                tokio::time::sleep(Duration::from_millis(25)).await;
                conn.close(
                    quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                    b"nologin active",
                );
                return Err(OxError::AuthFailed(nologin_msg));
            }

            match method {
                AuthMethodPayload::PublicKeyProbe {
                    public_key_openssh,
                    certificate_openssh,
                } => {
                    probe_count = probe_count.saturating_add(1);
                    let probe_floor = self
                        .config
                        .auth_failure_floor
                        .min(PUBKEY_PROBE_REJECT_FLOOR);
                    if probe_count > MAX_PUBKEY_PROBES_PER_CONN {
                        debug!(
                            %peer_addr,
                            user = %effective_user,
                            probe_count,
                            "unsigned PublicKeyProbe per-connection cap exceeded"
                        );
                        if !probe_floor.is_zero() {
                            tokio::time::sleep_until(started + probe_floor).await;
                        }
                        let _ = write_message(
                            &mut ctrl_send,
                            &OxMessage::AuthResult {
                                ok: false,
                                key_accepted_probe: false,
                                message: GENERIC_AUTH_FAILED_MSG.into(),
                                server_x25519_pub: None,
                            },
                        )
                        .await;
                        conn.close(
                            quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                            GENERIC_AUTH_FAILED_MSG.as_bytes(),
                        );
                        return Err(OxError::AuthFailed(GENERIC_AUTH_FAILED_MSG.into()));
                    }

                    let accepted = self
                        .authorize_presented_pubkey(
                            &effective_user,
                            peer_ip,
                            &public_key_openssh,
                            certificate_openssh.as_deref(),
                        )
                        .await
                        .is_ok();
                    if !accepted && !probe_floor.is_zero() {
                        tokio::time::sleep_until(started + probe_floor).await;
                    }
                    write_message(
                        &mut ctrl_send,
                        &OxMessage::AuthResult {
                            ok: false,
                            key_accepted_probe: accepted,
                            message: if accepted {
                                "public key probe accepted".into()
                            } else {
                                GENERIC_AUTH_FAILED_MSG.into()
                            },
                            server_x25519_pub: None,
                        },
                    )
                    .await?;
                }
                AuthMethodPayload::PublicKey {
                    public_key_openssh,
                    certificate_openssh,
                    signature_blob,
                } => {
                    let presented_openssh = certificate_openssh
                        .clone()
                        .unwrap_or_else(|| public_key_openssh.clone());

                    // Always resolve verifier, parse presented key, check authorization, AND
                    // execute signature verification without early returns.
                    let verifier_res = self.resolve_pubkey_verifier(&effective_user, peer_ip).await;
                    let parsed_res = parse_openssh_pubkey(&presented_openssh);
                    let authz_res = match (&verifier_res, &parsed_res) {
                        (Ok(verifier), Ok(pk)) => verifier.authorize(&effective_user, pk, peer_ip),
                        (Err(e), _) => Err(OxError::AuthFailed(e.to_string())),
                        (_, Err(e)) => Err(OxError::AuthFailed(e.to_string())),
                    };

                    let sig_res = match &parsed_res {
                        Ok(pk) => verify_tls_binding(
                            pk,
                            &exporter_secret,
                            host_fp,
                            &effective_user,
                            &signature_blob,
                        ),
                        Err(_) => {
                            let dummy_pk = dummy_ed25519_public_key();
                            let dummy_sig = dummy_tls_binding_signature();
                            let _ = std::hint::black_box(verify_tls_binding(
                                &dummy_pk,
                                &[0u8; 32],
                                "SHA256:dummy",
                                "dummy",
                                &dummy_sig,
                            ));
                            Err(OxError::AuthFailed("invalid public key".into()))
                        }
                    };

                    let policy_ok = verifier_res.is_ok();
                    let key_ok = parsed_res.is_ok();
                    let authz_ok = authz_res.is_ok();
                    let sig_ok = sig_res.is_ok();
                    let all_ok = policy_ok & key_ok & authz_ok & sig_ok;

                    if all_ok {
                        let (Ok(presented_key), Ok(permissions)) = (parsed_res, authz_res) else {
                            unreachable!("all_ok implies parsed_res and authz_res are Ok");
                        };
                        let pk_fp = ssh_fingerprint_sha256(&presented_key);
                        write_message(
                            &mut ctrl_send,
                            &OxMessage::AuthResult {
                                ok: true,
                                key_accepted_probe: false,
                                message: "public key authenticated".into(),
                                server_x25519_pub: Some(
                                    self.config.host_key.x25519_public_bytes(),
                                ),
                            },
                        )
                        .await?;
                        return Ok(PreAuthOutcome::Primary(Box::new(PreAuthSuccess {
                            handshake_id,
                            attempt_idx,
                            username: effective_user,
                            capabilities: negotiated_caps,
                            permissions,
                            ctrl_send,
                            ctrl_recv,
                            zero_rtt_fresh: None,
                            resumed_session: None,
                            scoped_session_id: None,
                            authed_pubkey_openssh: Some(presented_openssh),
                            authed_pubkey_fingerprint: Some(pk_fp),
                        })));
                    }

                    debug!(
                        %peer_addr,
                        user = %effective_user,
                        verifier_err = ?verifier_res.err(),
                        parse_err = ?parsed_res.err(),
                        authz_err = ?authz_res.err(),
                        sig_err = ?sig_res.err(),
                        "public key auth rejected"
                    );
                    failed_tries += 1;
                    let _ = ddos.record_auth_fail(peer_ip).await;
                    tokio::time::sleep_until(auth_failure_deadline(
                        started,
                        self.config.auth_failure_floor,
                    ))
                    .await;
                    write_message(
                        &mut ctrl_send,
                        &OxMessage::AuthResult {
                            ok: false,
                            key_accepted_probe: false,
                            message: GENERIC_AUTH_FAILED_MSG.into(),
                            server_x25519_pub: None,
                        },
                    )
                    .await?;
                }
                AuthMethodPayload::Password { password } => {
                    let accepted = if let Some(ref verifier) = self.config.auth.password {
                        verifier(effective_user.clone(), Zeroizing::new(password), peer_ip)
                            .await?
                    } else {
                        None
                    };
                    if let Some(permissions) = accepted {
                        write_message(
                            &mut ctrl_send,
                            &OxMessage::AuthResult {
                                ok: true,
                                key_accepted_probe: false,
                                message: "password authenticated".into(),
                                server_x25519_pub: Some(self.config.host_key.x25519_public_bytes()),
                            },
                        )
                        .await?;
                        return Ok(PreAuthOutcome::Primary(Box::new(PreAuthSuccess {
                            handshake_id,
                            attempt_idx,
                            username: effective_user,
                            capabilities: negotiated_caps,
                            permissions,
                            ctrl_send,
                            ctrl_recv,
                            zero_rtt_fresh: None,
                            resumed_session: None,
                            scoped_session_id: None,
                            authed_pubkey_openssh: None,
                            authed_pubkey_fingerprint: None,
                        })));
                    }
                    debug!(%peer_addr, user = %effective_user, "password auth rejected");
                    failed_tries += 1;
                    let _ = ddos.record_auth_fail(peer_ip).await;
                    tokio::time::sleep_until(auth_failure_deadline(
                        started,
                        self.config.auth_failure_floor,
                    ))
                    .await;
                    write_message(
                        &mut ctrl_send,
                        &OxMessage::AuthResult {
                            ok: false,
                            key_accepted_probe: false,
                            message: GENERIC_AUTH_FAILED_MSG.into(),
                            server_x25519_pub: None,
                        },
                    )
                    .await?;
                }
                AuthMethodPayload::KeyboardInteractiveResponse { responses } => {
                    let step = if let Some(ref verifier) = self.config.auth.kbd_interactive {
                        verifier(effective_user.clone(), peer_ip, responses).await?
                    } else {
                        OxKbdStep::Reject
                    };
                    match step {
                        OxKbdStep::Accept(permissions) => {
                            write_message(
                                &mut ctrl_send,
                                &OxMessage::AuthResult {
                                    ok: true,
                                    key_accepted_probe: false,
                                    message: "keyboard-interactive authenticated".into(),
                                    server_x25519_pub: Some(
                                        self.config.host_key.x25519_public_bytes(),
                                    ),
                                },
                            )
                            .await?;
                            return Ok(PreAuthOutcome::Primary(Box::new(PreAuthSuccess {
                                handshake_id,
                                attempt_idx,
                                username: effective_user,
                                capabilities: negotiated_caps,
                                permissions,
                                ctrl_send,
                                ctrl_recv,
                                zero_rtt_fresh: None,
                                resumed_session: None,
                                scoped_session_id: None,
                                authed_pubkey_openssh: None,
                                authed_pubkey_fingerprint: None,
                            })));
                        }
                        OxKbdStep::Challenge {
                            name,
                            instruction,
                            prompts,
                        } => {
                            write_message(
                                &mut ctrl_send,
                                &OxMessage::AuthChallenge {
                                    name,
                                    instruction,
                                    prompts,
                                },
                            )
                            .await?;
                        }
                        OxKbdStep::Reject => {
                            debug!(%peer_addr, user = %effective_user, "keyboard-interactive auth rejected");
                            failed_tries += 1;
                            let _ = ddos.record_auth_fail(peer_ip).await;
                            tokio::time::sleep_until(auth_failure_deadline(
                                started,
                                self.config.auth_failure_floor,
                            ))
                            .await;
                            write_message(
                                &mut ctrl_send,
                                &OxMessage::AuthResult {
                                    ok: false,
                                    key_accepted_probe: false,
                                    message: GENERIC_AUTH_FAILED_MSG.into(),
                                    server_x25519_pub: None,
                                },
                            )
                            .await?;
                        }
                    }
                }
                AuthMethodPayload::SessionResume {
                    session_id,
                    resume_secret,
                } => {
                    let maybe_perms = self
                        .verify_session_resume(
                            &effective_user,
                            session_id,
                            resume_secret,
                            None,
                            peer_addr,
                            event_tx,
                        )
                        .await?;
                    if let Some(permissions) = maybe_perms {
                        write_message(
                            &mut ctrl_send,
                            &OxMessage::AuthResult {
                                ok: true,
                                key_accepted_probe: false,
                                message: "session resume authenticated".into(),
                                server_x25519_pub: Some(self.config.host_key.x25519_public_bytes()),
                            },
                        )
                        .await?;
                        return Ok(PreAuthOutcome::Primary(Box::new(PreAuthSuccess {
                            handshake_id,
                            attempt_idx,
                            username: effective_user,
                            capabilities: negotiated_caps,
                            permissions,
                            ctrl_send,
                            ctrl_recv,
                            zero_rtt_fresh: None,
                            resumed_session: Some(session_id),
                            scoped_session_id: Some(session_id),
                            authed_pubkey_openssh: None,
                            authed_pubkey_fingerprint: None,
                        })));
                    }
                    debug!(%peer_addr, user = %effective_user, "session resume auth rejected");
                    failed_tries += 1;
                    let _ = ddos.record_auth_fail(peer_ip).await;
                    tokio::time::sleep_until(auth_failure_deadline(
                        started,
                        self.config.auth_failure_floor,
                    ))
                    .await;
                    write_message(
                        &mut ctrl_send,
                        &OxMessage::AuthResult {
                            ok: false,
                            key_accepted_probe: false,
                            message: GENERIC_AUTH_FAILED_MSG.into(),
                            server_x25519_pub: None,
                        },
                    )
                    .await?;
                }
            }

            if failed_tries >= self.config.max_auth_tries {
                conn.close(
                    quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                    GENERIC_AUTH_FAILED_MSG.as_bytes(),
                );
                return Err(OxError::AuthFailed(GENERIC_AUTH_FAILED_MSG.into()));
            }
        }
    }

    async fn resolve_pubkey_verifier(
        &self,
        username: &str,
        peer_ip: IpAddr,
    ) -> Result<Arc<AuthorizedKeysVerifier>> {
        match &self.config.auth.pubkey {
            OxPubkeyAuthSource::Disabled => Err(OxError::AuthFailed(
                "public key authentication is disabled".into(),
            )),
            OxPubkeyAuthSource::Static(v) => Ok(Arc::clone(v)),
            OxPubkeyAuthSource::Dynamic(resolver) => resolver(username.to_owned(), peer_ip).await,
        }
    }

    async fn authorize_presented_pubkey(
        &self,
        username: &str,
        peer_ip: IpAddr,
        public_key_openssh: &str,
        certificate_openssh: Option<&str>,
    ) -> Result<(PublicKey, AuthorizedPermissions)> {
        let verifier = self.resolve_pubkey_verifier(username, peer_ip).await?;
        let presented = if let Some(cert_str) = certificate_openssh {
            parse_openssh_pubkey(cert_str)?
        } else {
            parse_openssh_pubkey(public_key_openssh)?
        };
        let perms = verifier.authorize(username, &presented, peer_ip)?;
        Ok((presented, perms))
    }

    #[allow(clippy::too_many_arguments)]
    async fn verify_zero_rtt_fresh_intent(
        &self,
        username: &str,
        peer_ip: IpAddr,
        handshake_id: HandshakeId,
        attempt_idx: u8,
        timestamp_ms: u64,
        client_nonce: &[u8; 16],
        public_key_openssh: &str,
        signature_blob: &[u8],
    ) -> Result<(PublicKey, AuthorizedPermissions)> {
        // Always resolve verifier, parse presented key, check authorization, AND execute
        // `verify_zero_rtt_fresh` (using a fixed dummy Ed25519 key + dummy transcript if parsing
        // fails) regardless of whether user/policy/authorized_keys lookup succeeded.
        let verifier_res = self.resolve_pubkey_verifier(username, peer_ip).await;
        let parsed_res = parse_openssh_pubkey(public_key_openssh);
        let authz_res = match (&verifier_res, &parsed_res) {
            (Ok(verifier), Ok(pk)) => verifier.authorize(username, pk, peer_ip),
            (Err(e), _) => Err(OxError::AuthFailed(e.to_string())),
            (_, Err(e)) => Err(OxError::AuthFailed(e.to_string())),
        };
        let sig_res = match &parsed_res {
            Ok(pk) => verify_zero_rtt_fresh(
                pk,
                handshake_id,
                attempt_idx,
                timestamp_ms,
                client_nonce,
                &self.config.host_key.x25519_public_bytes(),
                username,
                signature_blob,
            ),
            Err(_) => {
                let dummy_pk = dummy_ed25519_public_key();
                let dummy_sig = dummy_zero_rtt_fresh_signature();
                let _ = std::hint::black_box(verify_zero_rtt_fresh(
                    &dummy_pk,
                    HandshakeId([0u8; 16]),
                    0,
                    0,
                    &[0u8; 16],
                    &[0u8; 32],
                    "dummy",
                    &dummy_sig,
                ));
                Err(OxError::AuthFailed("invalid public key".into()))
            }
        };

        let policy_ok = verifier_res.is_ok();
        let key_ok = parsed_res.is_ok();
        let authz_ok = authz_res.is_ok();
        let sig_ok = sig_res.is_ok();
        let all_ok = policy_ok & key_ok & authz_ok & sig_ok;

        if all_ok {
            let (Ok(pubkey), Ok(perms)) = (parsed_res, authz_res) else {
                unreachable!("all_ok implies parsed_res and authz_res are Ok");
            };
            return Ok((pubkey, perms));
        }

        Err(verifier_res
            .err()
            .or_else(|| parsed_res.err())
            .or_else(|| authz_res.err())
            .or_else(|| sig_res.err())
            .unwrap_or_else(|| OxError::AuthFailed(GENERIC_ZERO_RTT_REJECTED_MSG.into())))
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_session_zero_rtt_challenge_request(
        &self,
        conn_handle: &OxServerConnectionHandle,
        session_id: SessionId,
        resume_secret: ResumeSecret,
        client_device_binding: [u8; 32],
        requested_count: u8,
        mut send: quinn::SendStream,
        event_tx: &mpsc::Sender<OxServerEvent>,
    ) {
        set_stream_priority(&send, StreamPriority::Control);

        if conn_handle
            .scoped_session_id
            .is_some_and(|scoped| scoped != session_id)
        {
            let _ = write_message(
                &mut send,
                &OxMessage::ErrorNotice {
                    code: OXSSH_APP_ERR_AUTH_FAILED,
                    message:
                        "session-scoped connection cannot request challenges for another session"
                            .into(),
                },
            )
            .await;
            let _ = send.finish();
            return;
        }

        let Some(pool) = &self.config.challenge_pool else {
            let _ = write_message(
                &mut send,
                &OxMessage::ErrorNotice {
                    code: OXSSH_APP_ERR_AUTH_FAILED,
                    message: "0-RTT challenge pool is disabled on this server".into(),
                },
            )
            .await;
            let _ = send.finish();
            return;
        };

        let verified = matches!(
            self.verify_session_resume(
                &conn_handle.username,
                session_id,
                resume_secret.clone(),
                None,
                conn_handle.peer_addr,
                event_tx,
            )
            .await,
            Ok(Some(_))
        );
        if !verified {
            let _ = write_message(
                &mut send,
                &OxMessage::ErrorNotice {
                    code: OXSSH_APP_ERR_AUTH_FAILED,
                    message: "session verification failed for 0-RTT challenge request".into(),
                },
            )
            .await;
            let _ = send.finish();
            return;
        }

        let resume_secret_digest = Zeroizing::new(*blake3::hash(&resume_secret.0).as_bytes());
        let count = (requested_count as usize).clamp(1, 8);
        match pool
            .issue_session_challenges(
                conn_handle.username.clone(),
                session_id,
                *resume_secret_digest,
                client_device_binding,
                count,
            )
            .await
        {
            Ok(issued) => {
                let wire_list: Vec<IssuedChallengeWire> =
                    issued.into_iter().map(IssuedChallengeWire::from).collect();
                let _ = write_message(
                    &mut send,
                    &OxMessage::ZeroRttSessionChallengeReplenish {
                        session_id,
                        host_key_fingerprint: self
                            .config
                            .host_key
                            .fingerprint_sha256()
                            .to_owned(),
                        server_x25519_pub: self.config.host_key.x25519_public_bytes(),
                        challenges: wire_list,
                    },
                )
                .await;
                let _ = send.finish();
            }
            Err(e) => {
                let _ = write_message(
                    &mut send,
                    &OxMessage::ErrorNotice {
                        code: OXSSH_APP_ERR_AUTH_FAILED,
                        message: format!("session 0-RTT challenge issuance failed: {e}"),
                    },
                )
                .await;
                let _ = send.finish();
            }
        }
    }

    async fn verify_session_resume(
        &self,
        username: &str,
        session_id: SessionId,
        resume_secret: ResumeSecret,
        last_acked_offset: Option<u64>,
        peer_addr: SocketAddr,
        event_tx: &mpsc::Sender<OxServerEvent>,
    ) -> Result<Option<AuthorizedPermissions>> {
        if let Some(ref verifier) = self.config.auth.resume_verifier {
            return verifier(
                username.to_owned(),
                session_id,
                resume_secret,
                last_acked_offset.unwrap_or(0),
                peer_addr.ip(),
            )
            .await;
        }
        let (reply, rx) = oneshot::channel();
        if event_tx
            .send(OxServerEvent::ZeroRttResumeCheck {
                username: username.to_owned(),
                peer_addr,
                session_id,
                resume_secret,
                last_acked_offset,
                reply,
            })
            .await
            .is_err()
        {
            return Ok(None);
        }
        Ok(rx.await.unwrap_or(None))
    }

    #[allow(clippy::too_many_arguments)]
    async fn dispatch_control_msg(
        &self,
        msg: OxMessage,
        conn_handle: &OxServerConnectionHandle,
        primary_handshake_id: HandshakeId,
        primary_attempt_idx: u8,
        authed_pubkey_openssh: Option<&str>,
        primary_mp: &mut Option<PrimaryServerMultipath>,
        shutdown_tx: &watch::Sender<bool>,
        ctrl_out_tx: &mpsc::Sender<OxMessage>,
        event_tx: &mpsc::Sender<OxServerEvent>,
    ) {
        match msg {
            OxMessage::Ping { id, sent_ms } => {
                let _ = ctrl_out_tx.send(OxMessage::Pong { id, sent_ms }).await;
            }
            OxMessage::Pong { .. } | OxMessage::KeystrokeChaff { .. } => {}
            OxMessage::RedundancyFeedback { .. } => {}
            OxMessage::ZeroRttDeviceRegister {
                client_device_binding,
                requested_count,
            } => {
                let Some(pool) = &self.config.challenge_pool else {
                    let _ = ctrl_out_tx
                        .send(OxMessage::ErrorNotice {
                            code: OXSSH_APP_ERR_PROTOCOL,
                            message: "0-RTT challenge pool is disabled on this server".into(),
                        })
                        .await;
                    return;
                };
                let Some(pubkey_openssh) = authed_pubkey_openssh else {
                    let _ = ctrl_out_tx
                        .send(OxMessage::ErrorNotice {
                            code: OXSSH_APP_ERR_AUTH_FAILED,
                            message:
                                "0-RTT challenge issuance requires public key authentication".into(),
                        })
                        .await;
                    return;
                };
                let pool_cap = self
                    .config
                    .zero_rtt_challenge_pool_size
                    .clamp(1, u8::MAX as usize);
                let count = (requested_count as usize).clamp(1, pool_cap);
                match pool
                    .issue_challenges(
                        conn_handle.username.clone(),
                        pubkey_openssh.to_owned(),
                        client_device_binding,
                        count,
                    )
                    .await
                {
                    Ok(issued) => {
                        let wire_list: Vec<IssuedChallengeWire> =
                            issued.into_iter().map(IssuedChallengeWire::from).collect();
                        let _ = ctrl_out_tx
                            .send(OxMessage::ZeroRttChallengeReplenish {
                                host_key_fingerprint: self
                                    .config
                                    .host_key
                                    .fingerprint_sha256()
                                    .to_owned(),
                                challenges: wire_list,
                            })
                            .await;
                    }
                    Err(e) => {
                        let _ = ctrl_out_tx
                            .send(OxMessage::ErrorNotice {
                                code: OXSSH_APP_ERR_PROTOCOL,
                                message: format!("0-RTT challenge issuance failed: {e}"),
                            })
                            .await;
                    }
                }
            }
            OxMessage::MultipathGroupRequest { handshake_id } => {
                if !conn_handle.capabilities.multipath {
                    let _ = ctrl_out_tx
                        .send(OxMessage::ErrorNotice {
                            code: OXSSH_APP_ERR_PROTOCOL,
                            message: "multipath capability is not enabled on this connection"
                                .into(),
                        })
                        .await;
                    return;
                }
                if handshake_id != primary_handshake_id {
                    let _ = ctrl_out_tx
                        .send(OxMessage::ErrorNotice {
                            code: OXSSH_APP_ERR_PROTOCOL,
                            message: "multipath handshake_id mismatch".into(),
                        })
                        .await;
                    return;
                }
                let exporter_secret = export_oxssh_auth_secret(conn_handle.connection())
                    .unwrap_or_else(|_| {
                        let mut random = [0u8; 32];
                        rand::rng().fill_bytes(&mut random);
                        random
                    });
                let (primary_out_tx, mut primary_out_rx) = mpsc::channel::<StripeFrame>(256);
                let initial_metrics = quinn_path_metrics(conn_handle.connection());
                match self
                    .multipath_hub
                    .ensure_primary_group(
                        handshake_id,
                        conn_handle.conn_id,
                        conn_handle.peer_addr,
                        primary_attempt_idx,
                        exporter_secret,
                        initial_metrics,
                        primary_out_tx,
                    )
                    .await
                {
                    Ok((gid, group_secret, primary_pid, bond, inbound_tx, created)) => {
                        if created {
                            let ctrl_tx_pump = ctrl_out_tx.clone();
                            let mut stop_rx_pump = shutdown_tx.subscribe();
                            let outbound_pump = tokio::spawn(async move {
                                loop {
                                    tokio::select! {
                                        biased;
                                        res = stop_rx_pump.changed() => {
                                            if res.is_err() || *stop_rx_pump.borrow() {
                                                break;
                                            }
                                        }
                                        maybe_frame = primary_out_rx.recv() => {
                                            let Some(frame) = maybe_frame else { break; };
                                            let wire = OxMessage::MultipathStripe {
                                                group_id: gid.0,
                                                stripe_seq: frame.stripe_seq,
                                                stream_id: frame.stream_id,
                                                flags: frame.flags,
                                                payload: frame.payload.to_vec(),
                                            };
                                            if ctrl_tx_pump.send(wire).await.is_err() {
                                                break;
                                            }
                                        }
                                    }
                                }
                            });
                            let metrics_task = spawn_multipath_metrics_feeder(
                                conn_handle.connection().clone(),
                                bond,
                                primary_pid,
                                shutdown_tx.subscribe(),
                            );
                            *primary_mp = Some(PrimaryServerMultipath {
                                group_id: gid,
                                path_id: primary_pid,
                                inbound_tx,
                                outbound_pump,
                                metrics_task,
                            });
                        }
                        let _ = ctrl_out_tx
                            .send(OxMessage::MultipathGroupGrant {
                                group_id: gid.0,
                                group_secret,
                                primary_path_id: primary_pid.0,
                            })
                            .await;
                    }
                    Err(e) => {
                        let _ = ctrl_out_tx
                            .send(OxMessage::ErrorNotice {
                                code: OXSSH_APP_ERR_AUTH_FAILED,
                                message: format!("multipath group grant failed: {e}"),
                            })
                            .await;
                    }
                }
            }
            OxMessage::MultipathStripe {
                group_id,
                stripe_seq,
                stream_id,
                flags,
                payload,
            } => {
                if let Some(mp) = primary_mp.as_ref()
                    && mp.group_id.0 == group_id
                {
                    let _ = mp.inbound_tx.try_send((
                        mp.path_id,
                        StripeFrame {
                            stripe_seq,
                            stream_id,
                            flags,
                            payload: Bytes::from(payload),
                        },
                    ));
                }
            }
            OxMessage::MultipathStripeAck {
                group_id,
                acked_seq,
                missing_seqs,
                path_id,
                ..
            } => {
                if let Some(mp) = primary_mp.as_ref()
                    && mp.group_id.0 == group_id
                {
                    let frame = stripe_control_frame_from_wire_ack(acked_seq, missing_seqs);
                    let _ = mp.inbound_tx.try_send((PathId(path_id), frame));
                }
            }
            OxMessage::SessionListRequest => {
                let (reply, rx) = oneshot::channel();
                let _ = event_tx
                    .send(OxServerEvent::SessionList {
                        conn: conn_handle.clone(),
                        reply,
                    })
                    .await;
                let sessions = rx.await.unwrap_or_default();
                let _ = ctrl_out_tx
                    .send(OxMessage::SessionListResponse { sessions })
                    .await;
            }
            OxMessage::SessionEnd { session_id } => {
                let _ = event_tx
                    .send(OxServerEvent::SessionEnd {
                        conn: conn_handle.clone(),
                        session_id,
                    })
                    .await;
            }
            OxMessage::ReverseTcpListen {
                bind_host,
                bind_port,
            } => {
                let (reply, rx) = oneshot::channel();
                let _ = event_tx
                    .send(OxServerEvent::ReverseTcpListen {
                        conn: conn_handle.clone(),
                        bind_host,
                        bind_port,
                        reply,
                    })
                    .await;
                send_control_reply(ctrl_out_tx, rx.await).await;
            }
            OxMessage::ReverseTcpCancel {
                bind_host,
                bind_port,
            } => {
                let (reply, rx) = oneshot::channel();
                let _ = event_tx
                    .send(OxServerEvent::ReverseTcpCancel {
                        conn: conn_handle.clone(),
                        bind_host,
                        bind_port,
                        reply,
                    })
                    .await;
                send_control_reply(ctrl_out_tx, rx.await).await;
            }
            OxMessage::ReverseUdpCancel { channel_id } => {
                let (reply, rx) = oneshot::channel();
                let _ = event_tx
                    .send(OxServerEvent::ReverseUdpCancel {
                        conn: conn_handle.clone(),
                        channel_id,
                        reply,
                    })
                    .await;
                send_control_reply(ctrl_out_tx, rx.await).await;
            }
            OxMessage::StreamLocalListen {
                socket_path,
                bind_mask,
                unlink,
            } => {
                let (reply, rx) = oneshot::channel();
                let _ = event_tx
                    .send(OxServerEvent::StreamLocalListen {
                        conn: conn_handle.clone(),
                        socket_path,
                        bind_mask,
                        unlink,
                        reply,
                    })
                    .await;
                send_control_reply(ctrl_out_tx, rx.await).await;
            }
            OxMessage::StreamLocalCancel { socket_path } => {
                let (reply, rx) = oneshot::channel();
                let _ = event_tx
                    .send(OxServerEvent::StreamLocalCancel {
                        conn: conn_handle.clone(),
                        socket_path,
                        reply,
                    })
                    .await;
                send_control_reply(ctrl_out_tx, rx.await).await;
            }
            OxMessage::AgentForwardRequest => {
                let (reply, rx) = oneshot::channel();
                let _ = event_tx
                    .send(OxServerEvent::AgentForwardRequest {
                        conn: conn_handle.clone(),
                        reply,
                    })
                    .await;
                send_control_reply(ctrl_out_tx, rx.await).await;
            }
            OxMessage::X11ForwardRequest {
                single_connection,
                auth_protocol,
                auth_cookie,
                screen_number,
            } => {
                let (reply, rx) = oneshot::channel();
                let _ = event_tx
                    .send(OxServerEvent::X11ForwardRequest {
                        conn: conn_handle.clone(),
                        single_connection,
                        auth_protocol,
                        auth_cookie,
                        screen_number,
                        reply,
                    })
                    .await;
                send_control_reply(ctrl_out_tx, rx.await).await;
            }
            other => {
                debug!(?other, "ignoring unexpected control message on oxssh/1 server");
            }
        }
    }
}

enum PreAuthOutcome {
    Primary(Box<PreAuthSuccess>),
    MultipathSibling {
        group_id: MultipathGroupId,
        path_id: PathId,
        ctrl_send: quinn::SendStream,
        ctrl_recv: quinn::RecvStream,
    },
}

struct PrimaryServerMultipath {
    group_id: MultipathGroupId,
    path_id: PathId,
    inbound_tx: mpsc::Sender<(PathId, StripeFrame)>,
    outbound_pump: JoinHandle<()>,
    metrics_task: JoinHandle<()>,
}

struct FsZeroRttAuth {
    handshake_id: HandshakeId,
    attempt_idx: u8,
    username: String,
    capabilities: Capabilities,
    permissions: AuthorizedPermissions,
    zero_rtt_fresh: Option<ZeroRttFreshInfo>,
    resumed_session: Option<SessionId>,
    scoped_session_id: Option<SessionId>,
    authed_pubkey_openssh: Option<String>,
    authed_pubkey_fingerprint: Option<String>,
}

enum FsZeroRttStep {
    Authenticated(Box<FsZeroRttAuth>),
    ContinueAuthLoop {
        handshake_id: HandshakeId,
        attempt_idx: u8,
        username: String,
        capabilities: Capabilities,
    },
    FallbackToClientHello,
}

struct PreAuthSuccess {
    handshake_id: HandshakeId,
    attempt_idx: u8,
    username: String,
    capabilities: Capabilities,
    permissions: AuthorizedPermissions,
    ctrl_send: quinn::SendStream,
    ctrl_recv: quinn::RecvStream,
    zero_rtt_fresh: Option<ZeroRttFreshInfo>,
    resumed_session: Option<SessionId>,
    scoped_session_id: Option<SessionId>,
    authed_pubkey_openssh: Option<String>,
    authed_pubkey_fingerprint: Option<String>,
}

async fn send_reject_hello(
    send: &mut quinn::SendStream,
    duplicate_winner: bool,
    reason: &str,
) -> Result<()> {
    write_message(
        send,
        &OxMessage::ServerHello {
            version: OXSSH_PROTO_VERSION,
            accepted: false,
            duplicate_winner,
            capabilities: Capabilities::default(),
            server_time_ms: now_unix_ms(),
            banner: Some(reason.to_owned()),
            resumed_session: None,
        },
    )
    .await
}

async fn send_control_reply(
    ctrl_out_tx: &mpsc::Sender<OxMessage>,
    reply: std::result::Result<OxControlReply, oneshot::error::RecvError>,
) {
    let r = reply.unwrap_or_else(|_| OxControlReply::reject("backend dropped reply"));
    let _ = ctrl_out_tx
        .send(OxMessage::ChannelResponse {
            ok: r.ok,
            bound_port: r.bound_port,
            message: r.message,
        })
        .await;
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_stream_open(
    hdr: OxMessage,
    conn_handle: OxServerConnectionHandle,
    conn: quinn::Connection,
    demux: DatagramDemuxHandle,
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    event_tx: mpsc::Sender<OxServerEvent>,
    adaptive_socket: Option<watch::Receiver<Option<Arc<AdaptiveRedundancySocket>>>>,
) {
    let ev = match hdr {
        OxMessage::SessionOpen { name, persist } => {
            set_stream_priority(&send, StreamPriority::Shell);
            OxServerEvent::SessionOpen {
                conn: conn_handle,
                name,
                persist,
                send,
                recv,
            }
        }
        OxMessage::SessionResume {
            session_id,
            resume_secret,
            last_acked_offset,
        } => {
            set_stream_priority(&send, StreamPriority::Shell);
            OxServerEvent::SessionResume {
                conn: conn_handle,
                session_id,
                resume_secret,
                last_acked_offset,
                send,
                recv,
            }
        }
        OxMessage::DirectTcpOpen {
            target_host,
            target_port,
            origin_host,
            origin_port,
        } => {
            set_stream_priority(&send, StreamPriority::Forward);
            OxServerEvent::DirectTcpOpen {
                conn: conn_handle,
                target_host,
                target_port,
                origin_host,
                origin_port,
                recv,
                responder: OxChannelResponder::new(send),
            }
        }
        OxMessage::StdioForwardOpen {
            target_host,
            target_port,
        } => {
            set_stream_priority(&send, StreamPriority::Forward);
            OxServerEvent::StdioForwardOpen {
                conn: conn_handle,
                target_host,
                target_port,
                recv,
                responder: OxChannelResponder::new(send),
            }
        }
        OxMessage::DirectUdpOpen {
            channel_id,
            target_host,
            target_port,
        } => {
            set_stream_priority(&send, StreamPriority::Forward);
            OxServerEvent::DirectUdpOpen {
                conn: conn_handle,
                channel_id,
                target_host,
                target_port,
                responder: OxUdpChannelResponder {
                    channel_id,
                    conn,
                    demux,
                    send: Some(send),
                    recv: Some(recv),
                    adaptive_socket,
                },
            }
        }
        OxMessage::ReverseUdpListen {
            channel_id,
            bind_host,
            bind_port,
        } => {
            set_stream_priority(&send, StreamPriority::Forward);
            OxServerEvent::ReverseUdpListen {
                conn: conn_handle,
                channel_id,
                bind_host,
                bind_port,
                responder: OxUdpChannelResponder {
                    channel_id,
                    conn,
                    demux,
                    send: Some(send),
                    recv: Some(recv),
                    adaptive_socket,
                },
            }
        }
        OxMessage::StreamLocalOpen { socket_path } => {
            set_stream_priority(&send, StreamPriority::Forward);
            OxServerEvent::StreamLocalOpen {
                conn: conn_handle,
                socket_path,
                recv,
                responder: OxChannelResponder::new(send),
            }
        }
        OxMessage::TunnelOpen { mode, unit } => {
            set_stream_priority(&send, StreamPriority::Tunnel);
            OxServerEvent::TunnelOpen {
                conn: conn_handle,
                mode,
                unit,
                recv,
                responder: OxChannelResponder::new(send),
            }
        }
        OxMessage::ProxyJumpUdpOpen {
            channel_id,
            target_host,
            target_port,
        } => {
            set_stream_priority(&send, StreamPriority::Forward);
            OxServerEvent::ProxyJumpUdpOpen {
                conn: conn_handle,
                channel_id,
                target_host,
                target_port,
                responder: OxUdpChannelResponder {
                    channel_id,
                    conn,
                    demux,
                    send: Some(send),
                    recv: Some(recv),
                    adaptive_socket,
                },
            }
        }
        OxMessage::RichTransportOpen { mode, max_rx_ram } => {
            set_stream_priority(&send, StreamPriority::Shell);
            OxServerEvent::RichTransportOpen {
                conn: conn_handle,
                mode,
                max_rx_ram,
                send,
                recv,
            }
        }
        OxMessage::TrustedRelayOpen {
            transfer_id,
            target_host,
            target_port,
            ticket,
            custody_ram_bytes,
        } => {
            set_stream_priority(&send, StreamPriority::Bulk);
            OxServerEvent::TrustedRelayOpen {
                conn: conn_handle,
                transfer_id,
                target_host,
                target_port,
                ticket,
                custody_ram_bytes,
                send,
                recv,
            }
        }
        _ => {
            let mut s = send;
            let _ = write_message(
                &mut s,
                &OxMessage::ChannelResponse {
                    ok: false,
                    bound_port: None,
                    message: "unexpected stream header".into(),
                },
            )
            .await;
            let _ = s.finish();
            return;
        }
    };

    let _ = event_tx.send(ev).await;
}

fn intersect_capabilities(a: Capabilities, b: Capabilities) -> Capabilities {
    a.intersect(b)
}

// ============================================================================
// Reusable Server-Side Bastion Forwarding Helpers (TCP & UDP ProxyJump)
// ============================================================================

/// Helper for `oxssh-server` and bastion handlers: dial `(target_host, target_port)` over TCP,
/// accept the `OxChannelResponder`, and bridge bidirectionally until EOF.
pub async fn serve_direct_tcp_relay(
    target_host: &str,
    target_port: u16,
    recv: quinn::RecvStream,
    responder: OxChannelResponder,
) -> Result<()> {
    let mut tcp = match TcpStream::connect((target_host, target_port)).await {
        Ok(s) => s,
        Err(e) => {
            responder
                .reject(format!("TCP connect to {target_host}:{target_port} failed: {e}"))
                .await;
            return Err(OxError::Io(e));
        }
    };
    let _ = tcp.set_nodelay(true);
    let send = responder.accept(None, "direct-tcp connected").await?;
    let mut quic_stream = OxByteStream::new(send, recv);
    let _ = tokio::io::copy_bidirectional(&mut quic_stream, &mut tcp).await;
    let _ = quic_stream.finish();
    Ok(())
}

/// Helper for `oxssh-server` and bastion handlers: resolve `(target_host, target_port)`, bind an
/// ephemeral UDP socket, accept the `OxUdpChannelResponder`, and relay UDP datagrams bidirectionally
/// (supporting end-to-end QUIC-over-QUIC ProxyJump and `-L udp:...`).
pub async fn serve_udp_relay(
    target_host: &str,
    target_port: u16,
    responder: OxUdpChannelResponder,
) -> Result<()> {
    let target_addr = match tokio::net::lookup_host((target_host, target_port)).await {
        Ok(mut addrs) => match addrs.next() {
            Some(a) => a,
            None => {
                responder
                    .reject(format!("no addresses resolved for {target_host}:{target_port}"))
                    .await;
                return Err(OxError::Transport("DNS resolution returned empty list".into()));
            }
        },
        Err(e) => {
            responder
                .reject(format!("DNS lookup failed for {target_host}:{target_port}: {e}"))
                .await;
            return Err(OxError::Io(e));
        }
    };

    let bind_addr = if target_addr.is_ipv6() {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let udp = match UdpSocket::bind(bind_addr).await {
        Ok(s) => s,
        Err(e) => {
            responder.reject(format!("UDP bind failed: {e}")).await;
            return Err(OxError::Io(e));
        }
    };
    if let Err(e) = udp.connect(target_addr).await {
        responder
            .reject(format!("UDP connect to {target_addr} failed: {e}"))
            .await;
        return Err(OxError::Io(e));
    }

    let channel = responder.accept(None, "udp relay ready").await?;
    let (sender, mut receiver) = channel.split();
    let target_str = target_addr.to_string();
    let mut buf = vec![0u8; 65_535];

    loop {
        tokio::select! {
            biased;
            maybe_in = receiver.recv() => {
                let Some((_, payload)) = maybe_in else { break; };
                if udp.send(&payload).await.is_err() {
                    break;
                }
            }
            recv_res = udp.recv(&mut buf) => {
                match recv_res {
                    Ok(n) => {
                        if sender.send(target_str.clone(), buf[..n].to_vec()).await.is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        }
    }
    receiver.close();
    Ok(())
}

/// Re-export helper for unrestricted permissions when implementing custom server callbacks.
pub fn unrestricted_permissions() -> AuthorizedPermissions {
    default_authorized_permissions()
}

/// Re-export helper to convert a `SendStream` write error into `OxError`.
pub fn map_quic_write_error(e: quinn::WriteError) -> OxError {
    map_write_err(e)
}

#[allow(dead_code)]
fn _assert_send_sync() {
    fn assert_send<T: Send>() {}
    fn assert_sync<T: Sync>() {}
    assert_send::<OxQuicClient>();
    assert_sync::<OxQuicClient>();
    assert_send::<OxQuicServer>();
    assert_sync::<OxQuicServer>();
    assert_send::<OxByteStream>();
    assert_send::<OxSessionStream>();
    assert_send::<OxUdpChannel>();
}
