//! Lock-free `oxssh-bulk/1` sidecar authentication grant registry, client sidecar
//! handle, and opt-in `TrustedProxyJump` custody relay bridge.
//!
//! Architectural guarantees:
//! - `#![forbid(unsafe_code)]`
//! - Zero locks (`mpsc`/`oneshot` single-owner actor only)
//! - Sidecar QUIC connections are cryptographically bound to an already-authenticated
//!   primary `oxssh/1` session via `HMAC-SHA256(exporter_main, domain || handshake_id || grant_token || exporter_sidecar)`
//!   and verified in constant time.
//! - Trusted ProxyJump custody relay forwards strictly opaque E2E ciphertexts inside
//!   a bounded custody RAM budget (top 20% reserved exclusively for `A -> B` gap repairs)
//!   and never decrypts payloads or issues E2E `CommitAck`s.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aws_lc_rs::{digest, hmac};
use oxbulk_core::{
    BulkDatagramHeader, RelayCustodyConfig, RelayCustodyEngine, RelayIngressOutcome, RelayStats,
    RelayTransmitCmd, WireDatagram,
};
use oxssh_core::{
    EXT_APP_TRANSPORT_V1, EXT_BULK_TRANSPORT_V1, EXT_TRUSTED_PROXY_V1, OxError, Result, actor::ask,
};
use oxssh_crypto::ct_eq_sha256;
use oxssh_proto::BulkSidecarGrantWire;
use quinn_bulk::{BulkConfig, BulkSidecarDriver, CcTelemetryBridge, E2eChunkCipher};
use rand::RngCore;
use rustls::pki_types::CertificateDer;
use tokio::sync::{mpsc, oneshot};

use crate::oxssh_quic::OxConnectionId;

/// Domain-separation prefix for `oxssh-bulk/1` sidecar channel-binding MACs.
const BULK_BINDING_DOMAIN: &[u8] = b"oxssh-bulk-sidecar-v1";

/// Domain-separation prefix for `TrustedRelayTicket` MACs.
const RELAY_TICKET_DOMAIN: &[u8] = b"oxssh-trusted-relay-ticket-v1";

/// Default lifetime of an unused single-use `BulkSidecarGrant`.
pub const DEFAULT_BULK_GRANT_TTL: Duration = Duration::from_secs(60);

/// Hard upper bound on simultaneously pending unused bulk sidecar grants (DoS cap).
const MAX_PENDING_BULK_GRANTS: usize = 2048;

/// Compute the 32-byte constant-time channel-binding MAC linking a newly dialed
/// `oxssh-bulk/1` sidecar QUIC connection to its authenticated primary `oxssh/1` session.
pub fn compute_bulk_binding_mac(
    exporter_main: &[u8; 32],
    exporter_sidecar: &[u8; 32],
    handshake_id: &[u8; 16],
    grant_token: &[u8; 32],
) -> [u8; 32] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, exporter_main);
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(BULK_BINDING_DOMAIN);
    ctx.update(handshake_id);
    ctx.update(grant_token);
    ctx.update(exporter_sidecar);
    let tag = ctx.sign();
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

/// Extract the SHA-256 fingerprint of a `quinn::Connection`'s peer leaf TLS certificate
/// so an `oxssh-bulk/1` sidecar can pin the exact same host certificate without re-prompting.
pub fn peer_leaf_cert_sha256(conn: &quinn::Connection) -> Result<[u8; 32]> {
    let certs = conn
        .peer_identity()
        .and_then(|id| id.downcast::<Vec<CertificateDer<'static>>>().ok())
        .ok_or_else(|| OxError::HostKeyMismatch("missing peer TLS certificate chain".into()))?;
    let leaf = certs
        .first()
        .ok_or_else(|| OxError::HostKeyMismatch("empty peer TLS certificate chain".into()))?;
    let hash = digest::digest(&digest::SHA256, leaf.as_ref());
    let mut out = [0u8; 32];
    out.copy_from_slice(hash.as_ref());
    Ok(out)
}

/// Result of post-auth `ExtensionNegotiate` on a dedicated bi-stream.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NegotiatedExtensions {
    pub supported: Vec<String>,
    pub bulk_grant: Option<BulkSidecarGrantWire>,
}

impl NegotiatedExtensions {
    pub fn supports(&self, ext: &str) -> bool {
        self.supported.iter().any(|s| s == ext)
    }

    pub fn supports_bulk(&self) -> bool {
        self.supports(EXT_BULK_TRANSPORT_V1) && self.bulk_grant.is_some()
    }

    pub fn supports_app_transport(&self) -> bool {
        self.supports(EXT_APP_TRANSPORT_V1)
    }

    pub fn supports_trusted_proxy(&self) -> bool {
        self.supports(EXT_TRUSTED_PROXY_V1)
    }
}

/// Server-backend policy response to [`crate::OxServerEvent::ExtensionNegotiate`].
#[derive(Debug, Clone)]
pub struct ExtensionNegotiateAnswer {
    /// Intersection of requested extensions permitted for this login.
    pub supported: Vec<String>,
    /// Server receive RAM budget in bytes advertised in `BulkSidecarGrantWire` (when bulk is permitted).
    pub max_rx_ram_bytes: u64,
    /// Optional datagram payload cap (`0` = negotiate from QUIC path MTU).
    pub max_datagram_bytes: u16,
}

impl ExtensionNegotiateAnswer {
    pub fn empty() -> Self {
        Self {
            supported: Vec::new(),
            max_rx_ram_bytes: 0,
            max_datagram_bytes: 0,
        }
    }
}

/// Verified identity returned when a `BulkSidecarAuth` handshake succeeds.
#[derive(Debug, Clone)]
pub struct VerifiedBulkSidecarGrant {
    pub(crate) shutdown: tokio::sync::watch::Receiver<bool>,
    pub conn_id: OxConnectionId,
    pub username: String,
    pub peer_addr: SocketAddr,
    pub max_rx_ram_bytes: u64,
}

// Quinn chooses TransportConfig before it knows the negotiated ALPN. Use
// a random-looking, single-grant lookup hint in the original Initial DCID,
// including after a stateless Retry. A hit changes only congestion settings.
// Admission always requires the full exporter MAC on the encrypted channel.
fn profile_digest(token: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key("oxssh-bulk/1 original destination CID profile", token)
}

fn profile_index(token: &[u8; 32]) -> [u8; 12] {
    profile_digest(token)[..12]
        .try_into()
        .expect("96 bit index")
}

pub(crate) fn initial_bulk_cid(
    token: &[u8; 32],
    is_qmux: bool,
    interactive: bool,
) -> quinn_proto::ConnectionId {
    let digest = profile_digest(token);
    let mut cid: [u8; 20] = rand::random();
    cid[..12].copy_from_slice(&digest[..12]);
    let flags = u8::from(is_qmux) | (u8::from(interactive) << 1);
    cid[12] = (cid[12] & !3) | ((digest[12] ^ flags) & 3);
    quinn_proto::ConnectionId::new(&cid)
}

#[derive(Clone)]
struct PendingBulkGrant {
    rtt: Duration,
    shutdown: tokio::sync::watch::Receiver<bool>,
    conn_id: OxConnectionId,
    handshake_id: [u8; 16],
    grant_token: [u8; 32],
    exporter_main: [u8; 32],
    username: String,
    peer_addr: SocketAddr,
    max_rx_ram_bytes: u64,
    expires_at: Instant,
}

enum RegistryCmd {
    Profile {
        index: [u8; 12],
        flags: u8,
        reply: oneshot::Sender<Option<quinn_bulk::BulkTransportConfig>>,
    },
    Issue {
        rtt: Duration,
        shutdown: tokio::sync::watch::Receiver<bool>,
        conn_id: OxConnectionId,
        handshake_id: [u8; 16],
        exporter_main: [u8; 32],
        username: String,
        peer_addr: SocketAddr,
        max_rx_ram_bytes: u64,
        max_datagram_bytes: u16,
        reply: oneshot::Sender<BulkSidecarGrantWire>,
    },
    VerifyAndConsume {
        handshake_id: [u8; 16],
        grant_token: [u8; 32],
        exporter_sidecar: [u8; 32],
        binding_mac: [u8; 32],
        reply: oneshot::Sender<Option<VerifiedBulkSidecarGrant>>,
    },
    RevokeConnection {
        conn_id: OxConnectionId,
    },
}

/// Lock-free single-owner actor tracking pending single-use `oxssh-bulk/1` sidecar grants.
#[derive(Clone)]
pub struct BulkSidecarRegistry {
    tx: mpsc::Sender<RegistryCmd>,
}

impl std::fmt::Debug for BulkSidecarRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BulkSidecarRegistry").finish()
    }
}

impl BulkSidecarRegistry {
    /// Spawn a new single-owner grant registry actor with [`DEFAULT_BULK_GRANT_TTL`].
    pub fn spawn() -> Self {
        Self::spawn_with_ttl(DEFAULT_BULK_GRANT_TTL)
    }

    /// Spawn a grant registry actor with a custom grant TTL.
    pub fn spawn_with_ttl(ttl: Duration) -> Self {
        let (tx, mut rx) = mpsc::channel::<RegistryCmd>(256);
        tokio::spawn(async move {
            let mut pending: HashMap<[u8; 12], PendingBulkGrant> = HashMap::new();
            while let Some(cmd) = rx.recv().await {
                let now = Instant::now();
                // Keep untrusted Initial lookups O(1), including misses.
                if let RegistryCmd::Profile {
                    index,
                    flags,
                    reply,
                } = cmd
                {
                    let profile = pending
                        .get(&index)
                        .filter(|entry| entry.expires_at > now)
                        .map(|entry| {
                            let flags = flags ^ profile_digest(&entry.grant_token)[12];
                            let ram = entry.max_rx_ram_bytes.min(512 << 20) as usize;
                            let mut config = quinn_bulk::BulkTransportConfig::new(
                                entry.rtt,
                                quinn_bulk::MemoryBudget::new(ram, ram),
                            );
                            if flags & 1 != 0 {
                                config = config
                                    .with_path_kind(quinn_bulk::PathKind::ReliableUnderlayMux)
                                    .with_mtu_upper_bound(1350);
                            }
                            if flags & 2 != 0 {
                                config = config.with_delay_target(
                                    quinn_bulk::DelayTargetMode::InteractiveCoexistence,
                                );
                            }
                            config
                        });
                    let _ = reply.send(profile);
                    continue;
                }
                pending.retain(|_, g| {
                    g.expires_at > now && !*g.shutdown.borrow() && g.shutdown.has_changed().is_ok()
                });

                match cmd {
                    RegistryCmd::Profile { .. } => unreachable!(),
                    RegistryCmd::Issue {
                        rtt,
                        shutdown,
                        conn_id,
                        handshake_id,
                        exporter_main,
                        username,
                        peer_addr,
                        max_rx_ram_bytes,
                        max_datagram_bytes,
                        reply,
                    } => {
                        if pending.len() >= MAX_PENDING_BULK_GRANTS {
                            // Evict the soonest-expiring grant so active sessions never wedge.
                            if let Some(oldest_key) = pending
                                .iter()
                                .min_by_key(|(_, g)| g.expires_at)
                                .map(|(k, _)| *k)
                            {
                                pending.remove(&oldest_key);
                            }
                        }
                        let mut grant_token = [0u8; 32];
                        rand::rng().fill_bytes(&mut grant_token);
                        pending.insert(
                            profile_index(&grant_token),
                            PendingBulkGrant {
                                rtt,
                                shutdown,
                                conn_id,
                                handshake_id,
                                grant_token,
                                exporter_main,
                                username,
                                peer_addr,
                                max_rx_ram_bytes,
                                expires_at: now + ttl,
                            },
                        );
                        let _ = reply.send(BulkSidecarGrantWire {
                            handshake_id,
                            grant_token,
                            max_rx_ram_bytes,
                            max_datagram_bytes,
                        });
                    }
                    RegistryCmd::VerifyAndConsume {
                        handshake_id,
                        grant_token,
                        exporter_sidecar,
                        binding_mac,
                        reply,
                    } => {
                        let index = profile_index(&grant_token);
                        let verified = if let Some(entry) = pending.get(&index) {
                            let expected = compute_bulk_binding_mac(
                                &entry.exporter_main,
                                &exporter_sidecar,
                                &entry.handshake_id,
                                &entry.grant_token,
                            );
                            let hs_ok = entry.handshake_id == handshake_id;
                            let mac_ok = ct_eq_sha256(&expected, &binding_mac);
                            if hs_ok && mac_ok && ct_eq_sha256(&entry.grant_token, &grant_token) {
                                pending.remove(&index).map(|e| VerifiedBulkSidecarGrant {
                                    shutdown: e.shutdown,
                                    conn_id: e.conn_id,
                                    username: e.username,
                                    peer_addr: e.peer_addr,
                                    max_rx_ram_bytes: e.max_rx_ram_bytes,
                                })
                            } else {
                                None
                            }
                        } else {
                            None
                        };
                        let _ = reply.send(verified);
                    }
                    RegistryCmd::RevokeConnection { conn_id } => {
                        pending.retain(|_, g| g.conn_id != conn_id);
                    }
                }
            }
        });
        Self { tx }
    }

    /// A CID can select a transport profile but cannot authenticate or consume a grant.
    pub(crate) async fn profile(
        &self,
        original_cid: quinn_proto::ConnectionId,
    ) -> Option<quinn_bulk::BulkTransportConfig> {
        if original_cid.len() != 20 {
            return None;
        }
        let index = original_cid[..12].try_into().ok()?;
        let flags = original_cid[12];
        ask(&self.tx, |reply| RegistryCmd::Profile {
            index,
            flags,
            reply,
        })
        .await
        .ok()
        .flatten()
    }

    /// Issue a fresh single-use bulk sidecar grant bound to `conn_id` and `exporter_main`.
    #[allow(clippy::too_many_arguments)]
    pub async fn issue_grant(
        &self,
        rtt: Duration,
        shutdown: tokio::sync::watch::Receiver<bool>,
        conn_id: OxConnectionId,
        handshake_id: [u8; 16],
        exporter_main: [u8; 32],
        username: String,
        peer_addr: SocketAddr,
        max_rx_ram_bytes: u64,
        max_datagram_bytes: u16,
    ) -> Result<BulkSidecarGrantWire> {
        ask(&self.tx, |reply| RegistryCmd::Issue {
            rtt,
            shutdown,
            conn_id,
            handshake_id,
            exporter_main,
            username,
            peer_addr,
            max_rx_ram_bytes,
            max_datagram_bytes,
            reply,
        })
        .await
        .map_err(|_| OxError::Transport("bulk sidecar registry actor closed".into()))
    }

    /// Constant-time verify and consume a single-use grant presented on `oxssh-bulk/1`.
    pub async fn verify_and_consume(
        &self,
        handshake_id: [u8; 16],
        grant_token: [u8; 32],
        exporter_sidecar: [u8; 32],
        binding_mac: [u8; 32],
    ) -> Option<VerifiedBulkSidecarGrant> {
        ask(&self.tx, |reply| RegistryCmd::VerifyAndConsume {
            handshake_id,
            grant_token,
            exporter_sidecar,
            binding_mac,
            reply,
        })
        .await
        .ok()
        .flatten()
    }

    /// Remove all unused grants belonging to a closed primary connection.
    pub async fn revoke_connection(&self, conn_id: OxConnectionId) {
        let _ = self
            .tx
            .send(RegistryCmd::RevokeConnection { conn_id })
            .await;
    }
}

/// Client-side handle to an authenticated `oxssh-bulk/1` QUIC sidecar connection.
#[derive(Clone)]
pub struct BulkSidecarClientHandle {
    path_kind: quinn_bulk::PathKind,
    relay: Option<quinn::Connection>,
    pub(crate) siblings: Vec<Self>,
    conn: quinn::Connection,
    _owned_endpoint: Option<quinn::Endpoint>,
    cc_telemetry: Arc<CcTelemetryBridge>,
    server_max_rx_ram_bytes: u64,
    server_max_datagram_bytes: u16,
}

impl std::fmt::Debug for BulkSidecarClientHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BulkSidecarClientHandle")
            .field("remote_addr", &self.conn.remote_address())
            .field("server_max_rx_ram_bytes", &self.server_max_rx_ram_bytes)
            .field("server_max_datagram_bytes", &self.server_max_datagram_bytes)
            .finish()
    }
}

impl BulkSidecarClientHandle {
    pub fn has_relay(&self) -> bool {
        self.relay.is_some()
    }

    pub(crate) async fn with_relay(
        mut self,
        route: Option<crate::trusted_relay::Prepared>,
    ) -> Self {
        if let Some(route) = route {
            match route.connect().await {
                Ok(c) => {
                    tracing::debug!("trusted custody relay connected");
                    self.relay = Some(c);
                }
                Err(e) => tracing::debug!(error=%e, "relay unavailable, using E2E sidecar"),
            }
        }
        self
    }

    pub fn new(
        conn: quinn::Connection,
        owned_endpoint: Option<quinn::Endpoint>,
        path_kind: quinn_bulk::PathKind,
        cc_telemetry: Arc<CcTelemetryBridge>,
        server_max_rx_ram_bytes: u64,
        server_max_datagram_bytes: u16,
    ) -> Self {
        Self {
            conn,
            siblings: Vec::new(),
            relay: None,
            _owned_endpoint: owned_endpoint,
            path_kind,
            cc_telemetry,
            server_max_rx_ram_bytes,
            server_max_datagram_bytes,
        }
    }

    pub fn connection(&self) -> &quinn::Connection {
        &self.conn
    }

    pub fn cc_telemetry(&self) -> &Arc<CcTelemetryBridge> {
        &self.cc_telemetry
    }

    pub fn server_max_rx_ram_bytes(&self) -> u64 {
        self.server_max_rx_ram_bytes
    }

    pub fn server_max_datagram_bytes(&self) -> u16 {
        self.server_max_datagram_bytes
    }

    /// Construct a [`BulkSidecarDriver`] bound to this authenticated sidecar connection.
    pub fn driver(&self, config: BulkConfig) -> BulkSidecarDriver {
        self.multipath_driver(Vec::new(), config)
    }

    /// Number of successfully authenticated bulk paths in this transfer group.
    pub fn path_count(&self) -> usize {
        1 + self.siblings.len()
    }

    /// Construct a multipath [`BulkSidecarDriver`] bonding this primary sidecar with sibling sidecars.
    pub fn multipath_driver(
        &self,
        siblings: Vec<quinn::Connection>,
        config: BulkConfig,
    ) -> BulkSidecarDriver {
        let mut conns = Vec::with_capacity(self.path_count() + siblings.len());
        let mut bridges = Vec::with_capacity(conns.capacity());
        let mut kinds = Vec::with_capacity(conns.capacity());
        for path in std::iter::once(self).chain(&self.siblings) {
            conns.push(path.conn.clone());
            kinds.push(path.path_kind);
            bridges.push(Some(Arc::clone(&path.cc_telemetry)));
        }
        conns.extend(siblings);
        bridges.resize(conns.len(), None);
        kinds.resize(conns.len(), config.path_kind);
        let driver = BulkSidecarDriver::new(conns, config)
            .expect("primary bulk connection is always present")
            .with_path_kinds(kinds)
            .with_cc_bridges(bridges);
        if let Some(leg) = &self.relay {
            driver.with_custody_leg(leg.clone())
        } else {
            driver
        }
    }

    /// Gracefully close the sidecar connection.
    pub fn close(&self) {
        for path in std::iter::once(self).chain(&self.siblings) {
            path.conn.close(0u32.into(), b"bulk sidecar done");
            if let Some(leg) = &path.relay {
                leg.close(0u32.into(), b"relay done");
            }
        }
    }
}

// ============================================================================
// Opt-In TrustedProxyJump Custody Relay Bridge (Encrypt-then-Code)
// ============================================================================

/// Signed authorization ticket scoped strictly to one `(transfer_id, target_host, target_port)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedRelayTicket {
    pub transfer_id: u32,
    pub expires_unix_ms: u64,
    pub mac: [u8; 32],
}

impl TrustedRelayTicket {
    /// Compute and construct a MAC-authenticated relay ticket keyed with `relay_secret`.
    pub fn issue(
        relay_secret: &[u8; 32],
        transfer_id: u32,
        target_host: &str,
        target_port: u16,
        expires_unix_ms: u64,
    ) -> Self {
        let mac = compute_relay_ticket_mac(
            relay_secret,
            transfer_id,
            target_host,
            target_port,
            expires_unix_ms,
        );
        Self {
            transfer_id,
            expires_unix_ms,
            mac,
        }
    }

    /// Constant-time verify ticket authenticity and expiration.
    pub fn verify(
        &self,
        relay_secret: &[u8; 32],
        target_host: &str,
        target_port: u16,
        now_unix_ms: u64,
    ) -> bool {
        if self.expires_unix_ms < now_unix_ms {
            return false;
        }
        let expected = compute_relay_ticket_mac(
            relay_secret,
            self.transfer_id,
            target_host,
            target_port,
            self.expires_unix_ms,
        );
        ct_eq_sha256(&expected, &self.mac)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + 8 + 32);
        out.extend_from_slice(&self.transfer_id.to_be_bytes());
        out.extend_from_slice(&self.expires_unix_ms.to_be_bytes());
        out.extend_from_slice(&self.mac);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != 44 {
            return Err(OxError::Protocol(format!(
                "invalid TrustedRelayTicket length {} (expected 44)",
                bytes.len()
            )));
        }
        let transfer_id = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let expires_unix_ms = u64::from_be_bytes([
            bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10], bytes[11],
        ]);
        let mut mac = [0u8; 32];
        mac.copy_from_slice(&bytes[12..44]);
        Ok(Self {
            transfer_id,
            expires_unix_ms,
            mac,
        })
    }
}

/// Compute the 32-byte MAC for a [`TrustedRelayTicket`].
pub fn compute_relay_ticket_mac(
    relay_secret: &[u8; 32],
    transfer_id: u32,
    target_host: &str,
    target_port: u16,
    expires_unix_ms: u64,
) -> [u8; 32] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, relay_secret);
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(RELAY_TICKET_DOMAIN);
    ctx.update(&transfer_id.to_be_bytes());
    ctx.update(target_host.as_bytes());
    ctx.update(&target_port.to_be_bytes());
    ctx.update(&expires_unix_ms.to_be_bytes());
    let tag = ctx.sign();
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

/// Run an opaque, single-transfer custody bridge. Data has a tagged 4-byte global
/// chunk index prefix, so file ordering and manifests stay on the original path.
pub async fn run_trusted_relay_bridge(
    upstream_a: quinn::Connection,
    downstream_c: quinn::Connection,
    config: RelayCustodyConfig,
) -> Result<RelayStats> {
    bridge(
        upstream_a,
        downstream_c,
        config.max_relay_ram_bytes,
        None,
        Some(config),
    )
    .await
}

fn relay_config(id: u32, limit: usize, rtt: u64, mux: bool) -> RelayCustodyConfig {
    RelayCustodyConfig {
        transfer_id: id,
        max_relay_ram_bytes: limit,
        downstream_max_rx_ram_bytes: limit,
        downstream_path: if mux {
            oxbulk_core::PathConfig::reliable_underlay_mux(0, rtt)
        } else {
            oxbulk_core::PathConfig::direct_udp(0, rtt)
        },
        ab_nack_maturity_us: 15_000,
        // TCP already recovers dropped segments. Give its delayed slots
        // time to drain before spending custody bandwidth on another copy.
        bc_repair_cooldown_us: if mux {
            rtt.saturating_mul(3).max(700_000)
        } else {
            rtt.max(20_000)
        },
    }
}

// One actor per sidecar. A transfer may be either an upload or a download.
// A new transfer ID replaces the previous custody state. Delayed datagrams
// never authorize delivery: both AEAD and the manifest are checked at the peer.
pub(crate) async fn bridge(
    a: quinn::Connection,
    c: quinn::Connection,
    limit: usize,
    mux: Option<oxssh_udpmux::MuxPoolHandle>,
    fixed: Option<RelayCustodyConfig>,
) -> Result<RelayStats> {
    let mut engine: Option<(u32, bool, RelayCustodyEngine)> = None;
    let start = Instant::now();
    let mut tick = tokio::time::interval(Duration::from_millis(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_feedback = 0;
    let mut next_send = 0;
    let mut idle = Instant::now();
    loop {
        let packet = tokio::select! {
            result=a.read_datagram()=>match result {Ok(raw)=>Some((true,raw)),Err(_)=>break},
            result=c.read_datagram()=>match result {Ok(raw)=>Some((false,raw)),Err(_)=>break},
            _=tick.tick(),if engine.is_some()=>None,
        };
        let now = start.elapsed().as_micros() as u64;
        if let Some((from_a, raw)) = packet {
            idle = Instant::now();
            if raw.len() > 1500 {
                continue;
            }
            if raw.len() > 5
                && raw[0] == 0xc1
                && let Ok(WireDatagram::Data { header, payload }) =
                    WireDatagram::decode(raw.slice(5..))
                && header.is_e2e_encrypted()
                && payload.len() >= quinn_bulk::E2E_TAG_LEN
            {
                let id = header.transfer_id;
                let cid = u32::from_be_bytes(raw[1..5].try_into().unwrap());
                if fixed.is_some_and(|cfg| cfg.transfer_id != id) {
                    continue;
                }
                if engine
                    .as_ref()
                    .is_none_or(|(prev, dir, _)| *prev != id || *dir != from_a)
                {
                    let rtt = if from_a { c.rtt() } else { a.rtt() }.as_micros() as u64;
                    let cfg = fixed
                        .unwrap_or_else(|| relay_config(id, limit, rtt, mux.is_some() && from_a));
                    engine = Some((
                        id,
                        from_a,
                        RelayCustodyEngine::new(cfg)
                            .map_err(|e| OxError::Protocol(e.to_string()))?,
                    ));
                    next_send = now;
                }
                if let Some((_, _, e)) = &mut engine {
                    let _ = e.handle_upstream_datagram(now, cid, &header, None, payload);
                }
            } else if let Some((id, dir, e)) = &mut engine
                && *dir != from_a
                && let Ok(WireDatagram::Feedback(fb)) = WireDatagram::decode(raw)
                && *id == fb.transfer_id
            {
                e.handle_downstream_feedback(now, &fb);
            }
        }
        let Some((_, dir, e)) = &mut engine else {
            continue;
        };
        let (up, down) = if *dir { (&a, &c) } else { (&c, &a) };
        if idle.elapsed() > Duration::from_secs(3) {
            engine = None;
            continue;
        }
        if now >= last_feedback + 20_000 {
            if *dir && let Some(pool) = &mux {
                let t = pool.local_telemetry();
                if t.stalled_slots > 0 {
                    e.record_downstream_stall(u32::from(t.stalled_slots));
                }
            }
            let mut fb = e.build_upstream_feedback(now);
            // Bound advisory reports even during a burst. Prioritize actual
            // gaps; a lost cumulative report is superseded by the next one.
            fb.nacks_ab.truncate(128);
            fb.b_sack_ranges.truncate(40);
            if *dir && mux.is_some() {
                let ceiling = 1_000_000 * oxbulk_core::DEFAULT_CHUNK_PAYLOAD_BYTES as u64
                    / oxssh_udpmux::RELAY_MIN_GAP_US;
                fb.bc_rate_bps = fb.bc_rate_bps.min(ceiling);
            }
            let _ = up.send_datagram(WireDatagram::RelayFeedback(fb).encode());
            last_feedback = now;
        }
        // Catch up at most one bounded burst after timer granularity or a late wakeup.
        next_send = next_send.max(now.saturating_sub(2_000));
        for _ in 0..64 {
            if next_send > now {
                break;
            }
            let send_slot = next_send;
            let cmd = e.poll_downstream_transmit(next_send);
            next_send = e.bc_pacer().next_send_us();
            match cmd {
                Some(RelayTransmitCmd::SendChunk { header, payload }) => {
                    if *dir && mux.is_some() {
                        // Do not outrun the receiver's finite reordering buffer during HOL.
                        next_send =
                            next_send.max(send_slot.saturating_add(oxssh_udpmux::RELAY_MIN_GAP_US));
                    }
                    let _ = down.send_datagram(WireDatagram::Data { header, payload }.encode());
                }
                Some(RelayTransmitCmd::SendParity {
                    header,
                    sub,
                    payload,
                }) => {
                    let _ = down.send_datagram(
                        WireDatagram::Parity {
                            header,
                            sub,
                            payload,
                        }
                        .encode(),
                    );
                }
                Some(RelayTransmitCmd::SendGenDescriptor { descriptor }) => {
                    let _ = down.send_datagram(WireDatagram::GenDescriptor(descriptor).encode());
                }
                None => break,
            }
        }
    }
    Ok(engine.map(|(_, _, e)| e.stats()).unwrap_or_default())
}

/// Verify an E2E Encrypt-then-Code chunk ciphertext and surface a clean
/// [`OxError::Crypto`] if an intermediate relay tampered with even a single bit
/// (triggering client fallback to untrusted end-to-end ProxyJump).
pub fn verify_and_decrypt_relayed_chunk(
    cipher: &E2eChunkCipher,
    header: &BulkDatagramHeader,
    ciphertext: &[u8],
) -> Result<bytes::Bytes> {
    cipher
        .decrypt_chunk(
            header.object_id,
            header.chunk_id,
            ciphertext.len().saturating_sub(quinn_bulk::E2E_TAG_LEN) as u32,
            header.flags,
            ciphertext,
        )
        .map(bytes::Bytes::from)
        .map_err(|e| {
            OxError::Crypto(format!(
                "trusted relay E2E AEAD authentication failed on obj={} chunk={}: {e}",
                header.object_id, header.chunk_id
            ))
        })
}

/// Check whether a [`RelayIngressOutcome`] accepted an inbound opaque chunk into custody.
pub fn relay_outcome_accepted(outcome: &RelayIngressOutcome) -> bool {
    matches!(
        outcome,
        RelayIngressOutcome::Accepted | RelayIngressOutcome::Duplicate
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use oxbulk_core::{BulkDatagramHeader, FLAG_IS_E2E_ENCRYPTED};

    #[tokio::test]
    async fn bulk_sidecar_registry_rejects_expired_and_disconnected_grants() {
        for ttl in [Duration::ZERO, DEFAULT_BULK_GRANT_TTL] {
            let reg = BulkSidecarRegistry::spawn_with_ttl(ttl);
            let (shutdown, rx) = tokio::sync::watch::channel(false);
            let grant = reg
                .issue_grant(
                    Duration::from_millis(350),
                    rx,
                    OxConnectionId(42),
                    [1; 16],
                    [2; 32],
                    "alice".into(),
                    "127.0.0.1:42".parse().unwrap(),
                    1 << 20,
                    1200,
                )
                .await
                .unwrap();
            if !ttl.is_zero() {
                shutdown.send(true).unwrap();
            }
            let mac = compute_bulk_binding_mac(
                &[2; 32],
                &[3; 32],
                &grant.handshake_id,
                &grant.grant_token,
            );
            assert!(
                reg.verify_and_consume(grant.handshake_id, grant.grant_token, [3; 32], mac,)
                    .await
                    .is_none()
            );
        }
    }

    #[tokio::test]
    async fn bulk_sidecar_registry_verifies_single_use_and_rejects_tamper_or_replay() {
        let reg = BulkSidecarRegistry::spawn();
        let conn_id = OxConnectionId(7);
        let handshake_id = [0x42u8; 16];
        let exporter_main = [0x11u8; 32];
        let exporter_sidecar = [0x22u8; 32];
        let peer: SocketAddr = "127.0.0.1:44444".parse().unwrap();

        let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
        let grant = reg
            .issue_grant(
                Duration::from_millis(350),
                shutdown_rx,
                conn_id,
                handshake_id,
                exporter_main,
                "alice".into(),
                peer,
                16 * 1024 * 1024,
                1200,
            )
            .await
            .expect("issue grant");

        let mac = compute_bulk_binding_mac(
            &exporter_main,
            &exporter_sidecar,
            &grant.handshake_id,
            &grant.grant_token,
        );

        // Wrong MAC must fail without consuming grant.
        let mut bad_mac = mac;
        bad_mac[0] ^= 0x01;
        assert!(
            reg.verify_and_consume(
                grant.handshake_id,
                grant.grant_token,
                exporter_sidecar,
                bad_mac
            )
            .await
            .is_none()
        );

        // Valid MAC succeeds once.
        let ok = reg
            .verify_and_consume(grant.handshake_id, grant.grant_token, exporter_sidecar, mac)
            .await
            .expect("valid grant must verify");
        assert_eq!(ok.conn_id, conn_id);
        assert_eq!(ok.username, "alice");
        assert_eq!(ok.max_rx_ram_bytes, 16 * 1024 * 1024);

        // Replay of the same grant token must be rejected.
        assert!(
            reg.verify_and_consume(grant.handshake_id, grant.grant_token, exporter_sidecar, mac)
                .await
                .is_none()
        );
    }

    #[test]
    fn trusted_relay_ticket_and_e2e_tamper_detection() {
        let secret = [0x99u8; 32];
        let ticket = TrustedRelayTicket::issue(&secret, 55, "target.internal", 2222, 10_000);
        let raw = ticket.encode();
        let decoded = TrustedRelayTicket::decode(&raw).expect("decode ticket");
        assert!(decoded.verify(&secret, "target.internal", 2222, 9_999));
        assert!(!decoded.verify(&secret, "target.internal", 2222, 10_001));
        assert!(!decoded.verify(&secret, "evil.internal", 2222, 9_999));

        // Simulate A -> B (custody) -> C with E2E Encrypt-then-Code + 1-bit tamper by relay B.
        let cipher = E2eChunkCipher::from_exporter_secret(&[0x55u8; 32], 55);
        let plaintext = b"nix-store-nar-chunk-payload-verified-e2e";
        let header = BulkDatagramHeader {
            transfer_id: 55,
            object_id: 1,
            chunk_id: 0,
            path_tx_seq: 1,
            send_time_us: 100,
            flags: FLAG_IS_E2E_ENCRYPTED,
            gen_id: 0,
            reserved: 0,
        };
        let ct = cipher
            .encrypt_chunk(1, 0, plaintext.len() as u32, header.flags, plaintext)
            .expect("encrypt");

        // Custody relay B stores opaque ciphertext and forwards it verbatim.
        let mut relay =
            RelayCustodyEngine::new(relay_config(55, 4 * 1024 * 1024, 10_000, false)).unwrap();
        let outcome = relay
            .handle_upstream_datagram(1000, 0, &header, None, ct.clone())
            .unwrap();
        assert!(relay_outcome_accepted(&outcome));

        // Untampered ciphertext decrypts identically at C.
        let cipher = E2eChunkCipher::from_exporter_secret(&[0x55u8; 32], 55);
        let pt = verify_and_decrypt_relayed_chunk(&cipher, &header, &ct).expect("decrypt");
        assert_eq!(pt.as_ref(), plaintext);

        // 1-bit modification by relay B is caught immediately by Poly1305 AEAD.
        let mut tampered = ct.to_vec();
        tampered[4] ^= 0x80;
        let err = verify_and_decrypt_relayed_chunk(&cipher, &header, &Bytes::from(tampered))
            .expect_err("tampered ciphertext must fail AEAD");
        assert!(matches!(err, OxError::Crypto(_)));
    }
}
