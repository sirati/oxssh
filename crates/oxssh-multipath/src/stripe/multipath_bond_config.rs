use super::*;

/// Ordered frame delivered upstream by a [`MultipathBond`] actor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliveredFrame {
    pub stripe_seq: u64,
    pub stream_id: u32,
    pub flags: u8,
    pub payload: Bytes,
}

/// Configuration for a [`MultipathBond`] actor.
#[derive(Debug, Clone)]
pub struct MultipathBondConfig {
    pub policy: SplitPolicy,
    pub max_buffered_frames: usize,
    pub max_buffered_bytes: usize,
    pub max_inflight_frames: usize,
    pub max_inflight_bytes: usize,
    pub tick_interval: Duration,
    pub min_rto_ms: u64,
    pub max_rto_ms: u64,
    pub ack_every_n_frames: u32,
    pub enable_ack_retransmit: bool,
    pub delivered_channel_capacity: usize,
    pub inbound_channel_capacity: usize,
}

impl Default for MultipathBondConfig {
    fn default() -> Self {
        Self {
            policy: SplitPolicy::Auto,
            max_buffered_frames: DEFAULT_MAX_REORDER_FRAMES,
            max_buffered_bytes: DEFAULT_MAX_REORDER_BYTES,
            max_inflight_frames: DEFAULT_MAX_INFLIGHT_FRAMES,
            max_inflight_bytes: DEFAULT_MAX_INFLIGHT_BYTES,
            tick_interval: Duration::from_millis(5),
            min_rto_ms: 25,
            max_rto_ms: 2_000,
            ack_every_n_frames: 8,
            enable_ack_retransmit: true,
            delivered_channel_capacity: 4096,
            inbound_channel_capacity: 4096,
        }
    }
}

/// Per-path telemetry reported inside [`MultipathBondSnapshot`].
#[derive(Debug, Clone, PartialEq)]
pub struct PathTelemetry {
    pub path_id: PathId,
    pub state: PathState,
    pub weight: f64,
    pub metrics: PathMetrics,
    pub bytes_sent: u64,
    pub frames_sent: u64,
    pub bytes_received: u64,
    pub frames_received: u64,
    pub retransmits_sent: u64,
}

/// Telemetry snapshot of a live [`MultipathBond`] actor.
#[derive(Debug, Clone, PartialEq)]
pub struct MultipathBondSnapshot {
    pub active_paths: Vec<PathId>,
    pub paths: Vec<PathTelemetry>,
    pub total_bytes_sent: u64,
    pub total_bytes_received: u64,
    pub total_frames_sent: u64,
    pub total_frames_received: u64,
    pub redundant_copies_sent: u64,
    pub duplicates_dropped_rx: u64,
    pub retransmits_sent: u64,
    pub failover_count: u64,
    pub inflight_frames: usize,
    pub buffered_reorder_frames: usize,
    pub next_send_seq: u64,
    pub next_expected_recv_seq: u64,
}
