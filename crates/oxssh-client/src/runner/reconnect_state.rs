use super::*;

pub(super) struct OxConnectionStatusSnapshot {
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) remote_addr: SocketAddr,
    pub(super) alpn: String,
    pub(super) direct_holder: bool,
    pub(super) used_zero_rtt: bool,
    pub(super) persist_session: bool,
    pub(super) server_banner: Option<String>,
    pub(super) jump_chain: Option<String>,
    pub(super) primary_kind: OxTransportKind,
    pub(super) primary_qmux_links: Option<usize>,
    pub(super) primary_rtt_ms: u64,
    pub(super) primary_tx_dgrams: u64,
    pub(super) primary_rx_dgrams: u64,
    pub(super) primary_lost_pkts: u64,
    pub(super) flaky: FlakyMetrics,
    pub(super) siblings: Vec<BondedPathInfo>,
    pub(super) multipath_policy: SplitPolicy,
    pub(super) handoff: Option<SessionHandoffInfo>,
}

pub(super) enum CommandTarget<'a> {
    Registry(&'a ForwardRegistryHandle),
    ControlClient(&'a ControlClient),
}

pub(super) enum BackoffWaitOutcome {
    Elapsed,
    UserDisconnect,
    LocalDetached,
}

pub(super) enum AttemptWaitOutcome<T> {
    Finished(Result<T>),
    UserDisconnect,
    LocalDetached,
}

// ============================================================================
// Forward-Secret Single-Use 0-RTT Challenge Vault Replenishment & Sealing
// ============================================================================

/// Minimum unused single-use 0-RTT challenges before triggering background replenishment.
pub(super) const ZERO_RTT_VAULT_LOW_WATERMARK: usize = 4;
/// Number of fresh single-use 0-RTT challenges requested per replenishment batch.
pub(super) const ZERO_RTT_VAULT_REPLENISH_COUNT: u8 = 16;
/// Maximum cached single-use challenges kept per host in the local sealed vault.
pub(super) const ZERO_RTT_VAULT_MAX_PER_HOST: usize = 32;

// ============================================================================
// Persistent Session Resume Metadata Store (`0600` atomic JSON)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct SavedSessionRecord {
    #[serde(default)]
    pub(super) remote_user: Option<String>,
    pub(super) host: String,
    pub(super) quic_port: u16,
    pub(super) session_id: SessionId,
    pub(super) name: Option<String>,
    pub(super) resume_secret: ResumeSecret,
    pub(super) server_x25519_pub: Option<[u8; 32]>,
    #[serde(default)]
    pub(super) host_key_fingerprint: Option<String>,
}
