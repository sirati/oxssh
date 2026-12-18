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

/// Result of post-auth `ExtensionNegotiate` on a dedicated bi-stream.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NegotiatedExtensions {
    pub supported: Vec<String>,
    pub bulk_grant: Option<BulkSidecarGrantWire>,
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

/// Verified identity returned when a `BulkSidecarAuth` handshake succeeds.
#[derive(Debug, Clone)]
pub struct VerifiedBulkSidecarGrant {
    pub(crate) shutdown: tokio::sync::watch::Receiver<bool>,
    pub conn_id: OxConnectionId,
    pub username: String,
    pub peer_addr: SocketAddr,
    pub max_rx_ram_bytes: u64,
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

#[cfg(test)]
mod tests;

mod compute_bulk_binding_mac;
pub use compute_bulk_binding_mac::*;
mod bulk_sidecar_registry;
pub(crate) use bulk_sidecar_registry::*;
mod bulk_sidecar_client_handle;
mod trusted_relay_ticket;
pub use trusted_relay_ticket::*;
mod bridge;
pub use bridge::*;
