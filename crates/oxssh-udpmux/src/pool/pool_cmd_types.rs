use super::*;

/// Configuration for [`MuxPool`].
#[derive(Debug, Clone)]
pub struct MuxPoolConfig {
    /// Number of parallel link slots (default: 20).
    pub num_links: usize,
    /// Soft/hard frame size budget (including 4-byte header) for oversize accounting.
    pub max_frame: usize,
    /// If true, drop outbound frames exceeding `max_frame`; otherwise forward and count.
    pub drop_oversize: bool,
    /// Hard maximum inbound payload accepted from peers (clamped to `MAX_PAYLOAD`).
    pub max_inbound_payload: usize,
    /// Bounded outbound queue depth per individual link (default: 32).
    pub link_queue_depth: usize,
    /// Bounded ingress queue depth into the dispatcher actor (default: 4096).
    pub data_channel_depth: usize,
    /// Bounded inbound frame queue depth delivered to the consumer (default: 4096).
    pub inbound_channel_depth: usize,
    /// Full cycle interval for staggered per-link keepalives.
    pub keepalive_interval: Duration,
    /// Enable automatic staggered per-link keepalives on idle links.
    pub enable_keepalives: bool,
    /// Periodic interval for emitting `KIND_TELEMETRY` frames (`Duration::ZERO` disables periodic timer).
    pub telemetry_interval: Duration,
}

impl Default for MuxPoolConfig {
    fn default() -> Self {
        Self {
            num_links: DEFAULT_UDPMUX_LINKS,
            max_frame: DEFAULT_MAX_FRAME_BYTES,
            drop_oversize: false,
            max_inbound_payload: MAX_PAYLOAD,
            link_queue_depth: DEFAULT_LINK_QUEUE_DEPTH,
            data_channel_depth: DEFAULT_DATA_CHANNEL_DEPTH,
            inbound_channel_depth: DEFAULT_INBOUND_CHANNEL_DEPTH,
            keepalive_interval: DEFAULT_KEEPALIVE_INTERVAL,
            enable_keepalives: true,
            telemetry_interval: DEFAULT_TELEMETRY_INTERVAL,
        }
    }
}

/// Live health and throughput statistics published by [`MuxPool`].
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct MuxStats {
    pub total_slots: usize,
    pub up_count: usize,
    pub sent: u64,
    pub sent_bytes: u64,
    pub recv: u64,
    pub recv_bytes: u64,
    pub rx_any: u64,
    pub ctrl_sent: u64,
    pub ctrl_recv: u64,
    pub dropped_full: u64,
    pub oversize: u64,
    pub mean_queue: f64,
    pub peak_frame: u64,
    pub peak_frame_in: u64,
}

/// Control commands sent to the single-owner [`MuxPool`] dispatcher actor.
pub enum PoolCmd {
    /// Attach a freshly connected link pair to slot `idx`, replacing any prior link.
    /// Replies with a `oneshot::Receiver<()>` that fires when this link generation dies.
    InstallLink {
        idx: usize,
        reader: BoxRead,
        writer: BoxWrite,
        down_reply: oneshot::Sender<Result<oneshot::Receiver<()>>>,
    },
    /// Send a frame directly on one specific slot (bypassing round-robin).
    SendOn {
        idx: usize,
        frame: Frame,
        reply: oneshot::Sender<bool>,
    },
    /// Send a control frame onto every currently live slot.
    Broadcast {
        frame: Frame,
        reply: oneshot::Sender<usize>,
    },
    /// Dynamically adjust the single-segment frame budget.
    SetMaxFrame(usize),
    /// Request an exact synchronized stats snapshot from the dispatcher actor.
    FlushStats(oneshot::Sender<MuxStats>),
    /// Immediately emit a `KIND_TELEMETRY` snapshot onto the least-queued live link.
    EmitTelemetry(oneshot::Sender<bool>),
    /// Tear down all active links and terminate the dispatcher actor.
    Shutdown,
}

impl SharedCounters {
    pub(super) fn record_rx(&self, frame: &Frame) {
        self.rx_any.fetch_add(1, Ordering::Relaxed);
        self.peak_frame_in
            .fetch_max(frame.encoded_len() as u64, Ordering::Relaxed);
        if matches!(
            kind_of(frame.kind),
            KIND_DATA | crate::frame::KIND_SEQUENCED
        ) {
            self.recv.fetch_add(1, Ordering::Relaxed);
            self.recv_bytes
                .fetch_add(frame.payload.len() as u64, Ordering::Relaxed);
        } else {
            self.ctrl_recv.fetch_add(1, Ordering::Relaxed);
        }
    }
}
