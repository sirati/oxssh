//! Lossless ordered multipath striping, bounded lock-free receiver reorder
//! buffering, fast NACK/RTO sibling retransmission, and instant 0-RTT failover.
//!
//! Works identically over QUIC streams, QUIC datagrams, TCP SSHv2 channels, or
//! UDP tunnels by communicating purely through typed Tokio `mpsc` channels.
//!
//! Zero locks, `#![forbid(unsafe_code)]`.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::time::{Duration, Instant};

use bytes::{BufMut, Bytes, BytesMut};
use oxssh_core::actor::ask;
use oxssh_core::{MAX_FRAME_BYTES, OxError, Result};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, trace, warn};

use crate::group::{PathId, PathState};
use crate::scheduler::{MultipathScheduler, PathMetrics, ScheduleDecision, SplitPolicy, TrafficClass};

/// Fixed wire header size for [`StripeFrame`]:
/// `stripe_seq(8) + stream_id(4) + flags(1) + payload_len(4) = 17` bytes.
pub const STRIPE_HEADER_LEN: usize = 17;

/// Regular ordered data frame.
pub const STRIPE_FLAG_DATA: u8 = 0x00;
/// Frame transmitted as part of a path-diverse redundant set.
pub const STRIPE_FLAG_REDUNDANT: u8 = 0x01;
/// Frame retransmitted due to NACK, RTO, or live path failover.
pub const STRIPE_FLAG_RETRANSMIT: u8 = 0x02;
/// Internal control frame carrying a serialized [`StripeAck`].
pub const STRIPE_FLAG_ACK: u8 = 0x04;
/// Internal control frame carrying a serialized [`MissingSeqRequest`].
pub const STRIPE_FLAG_NACK: u8 = 0x08;
/// End-of-stream marker on a data frame.
pub const STRIPE_FLAG_FIN: u8 = 0x10;

/// Default maximum out-of-order frames retained by [`MultipathReorderBuffer`].
pub const DEFAULT_MAX_REORDER_FRAMES: usize = 4096;

/// Default maximum out-of-order payload bytes retained by [`MultipathReorderBuffer`] (16 MiB).
pub const DEFAULT_MAX_REORDER_BYTES: usize = 16 * 1024 * 1024;

/// Default maximum unacknowledged frames retained in the sender replay window.
pub const DEFAULT_MAX_INFLIGHT_FRAMES: usize = 4096;

/// Default maximum unacknowledged payload bytes retained in the sender replay window (16 MiB).
pub const DEFAULT_MAX_INFLIGHT_BYTES: usize = 16 * 1024 * 1024;

/// Maximum missing sequence numbers included in a single [`MissingSeqRequest`].
const MAX_NACK_SEQS_PER_REQUEST: usize = 64;

/// Maximum selective-ACK sequence numbers attached to a [`StripeAck`].
const MAX_SACK_SEQS_PER_ACK: usize = 32;

/// Compact zero-copy multipath stripe frame carried over any physical transport path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StripeFrame {
    pub stripe_seq: u64,
    pub stream_id: u32,
    pub flags: u8,
    pub payload: Bytes,
}

impl StripeFrame {
    fn valid_flags(flags: u8) -> bool {
        matches!(flags, STRIPE_FLAG_ACK | STRIPE_FLAG_NACK)
            || flags & !(STRIPE_FLAG_REDUNDANT | STRIPE_FLAG_RETRANSMIT | STRIPE_FLAG_FIN) == 0
    }

    pub fn data(stripe_seq: u64, stream_id: u32, payload: Bytes) -> Self {
        Self {
            stripe_seq,
            stream_id,
            flags: STRIPE_FLAG_DATA,
            payload,
        }
    }

    pub const fn is_ack(&self) -> bool {
        (self.flags & STRIPE_FLAG_ACK) != 0
    }

    pub const fn is_nack(&self) -> bool {
        (self.flags & STRIPE_FLAG_NACK) != 0
    }

    pub const fn is_control(&self) -> bool {
        self.is_ack() || self.is_nack()
    }

    /// Encode into a compact binary frame (`17 + payload.len()` bytes).
    pub fn encode(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(STRIPE_HEADER_LEN + self.payload.len());
        buf.put_u64(self.stripe_seq);
        buf.put_u32(self.stream_id);
        buf.put_u8(self.flags);
        buf.put_u32(self.payload.len() as u32);
        buf.extend_from_slice(&self.payload);
        buf.freeze()
    }

    /// Decode a [`StripeFrame`] from `Bytes` without copying the payload.
    pub fn decode(buf: Bytes) -> Result<Self> {
        if buf.len() < STRIPE_HEADER_LEN {
            return Err(OxError::Protocol(format!(
                "truncated StripeFrame header: got {} bytes, need at least {STRIPE_HEADER_LEN}",
                buf.len()
            )));
        }
        let stripe_seq = u64::from_be_bytes([
            buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
        ]);
        let stream_id = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
        let flags = buf[12];
        if !Self::valid_flags(flags) {
            return Err(OxError::Protocol("invalid multipath stripe flags".into()));
        }
        let payload_len = u32::from_be_bytes([buf[13], buf[14], buf[15], buf[16]]) as usize;

        if payload_len > MAX_FRAME_BYTES {
            return Err(OxError::FrameTooLarge {
                actual: payload_len,
                max: MAX_FRAME_BYTES,
            });
        }
        let expected_total = STRIPE_HEADER_LEN.saturating_add(payload_len);
        if buf.len() != expected_total {
            return Err(OxError::Protocol(format!(
                "StripeFrame length mismatch: header declares {payload_len} payload bytes ({expected_total} total), got {}",
                buf.len()
            )));
        }

        let payload = buf.slice(STRIPE_HEADER_LEN..expected_total);
        Ok(Self {
            stripe_seq,
            stream_id,
            flags,
            payload,
        })
    }

    /// Convenience decoder from a borrowed slice.
    pub fn decode_slice(buf: &[u8]) -> Result<Self> {
        Self::decode(Bytes::copy_from_slice(buf))
    }
}

/// Receiver-generated fast-retransmit request for sequences missing longer than `2 * max_active_rtt`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MissingSeqRequest {
    pub stream_id: u32,
    pub cumulative_ack: u64,
    pub missing_seqs: Vec<u64>,
}

impl MissingSeqRequest {
    pub fn encode(&self) -> Bytes {
        let count = self.missing_seqs.len().min(u16::MAX as usize);
        let mut buf = BytesMut::with_capacity(8 + 2 + count * 8);
        buf.put_u64(self.cumulative_ack);
        buf.put_u16(count as u16);
        for &seq in &self.missing_seqs[..count] {
            buf.put_u64(seq);
        }
        buf.freeze()
    }

    pub fn decode(stream_id: u32, buf: &[u8]) -> Result<Self> {
        if buf.len() < 10 {
            return Err(OxError::Protocol("truncated MissingSeqRequest".into()));
        }
        let cumulative_ack = u64::from_be_bytes([
            buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
        ]);
        let count = u16::from_be_bytes([buf[8], buf[9]]) as usize;
        if count > MAX_NACK_SEQS_PER_REQUEST * 4 || buf.len() != 10 + count * 8 {
            return Err(OxError::Protocol(format!(
                "invalid MissingSeqRequest count={count}, len={}",
                buf.len()
            )));
        }
        let mut missing_seqs = Vec::with_capacity(count);
        for i in 0..count {
            let off = 10 + i * 8;
            missing_seqs.push(u64::from_be_bytes([
                buf[off],
                buf[off + 1],
                buf[off + 2],
                buf[off + 3],
                buf[off + 4],
                buf[off + 5],
                buf[off + 6],
                buf[off + 7],
            ]));
        }
        Ok(Self {
            stream_id,
            cumulative_ack,
            missing_seqs,
        })
    }

    pub fn into_control_frame(&self) -> StripeFrame {
        StripeFrame {
            stripe_seq: self.cumulative_ack,
            stream_id: self.stream_id,
            flags: STRIPE_FLAG_NACK,
            payload: self.encode(),
        }
    }
}

/// Cumulative + selective acknowledgement emitted by the receiver bond.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StripeAck {
    /// All sequence numbers `< cumulative_seq` have been delivered in order.
    pub cumulative_seq: u64,
    /// Most recently observed data sequence number (for sender RTT sampling).
    pub echoed_seq: Option<u64>,
    /// Out-of-order sequences already buffered above `cumulative_seq`.
    pub selective_seqs: Vec<u64>,
}

impl StripeAck {
    pub fn encode(&self) -> Bytes {
        let count = self.selective_seqs.len().min(u16::MAX as usize);
        let mut buf = BytesMut::with_capacity(8 + 1 + 8 + 2 + count * 8);
        buf.put_u64(self.cumulative_seq);
        match self.echoed_seq {
            Some(seq) => {
                buf.put_u8(1);
                buf.put_u64(seq);
            }
            None => {
                buf.put_u8(0);
                buf.put_u64(0);
            }
        }
        buf.put_u16(count as u16);
        for &seq in &self.selective_seqs[..count] {
            buf.put_u64(seq);
        }
        buf.freeze()
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < 19 {
            return Err(OxError::Protocol("truncated StripeAck".into()));
        }
        let cumulative_seq = u64::from_be_bytes([
            buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
        ]);
        let has_echoed = match buf[8] {
            0 => false,
            1 => true,
            _ => return Err(OxError::Protocol("invalid StripeAck echo flag".into())),
        };
        let echoed_raw = u64::from_be_bytes([
            buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15], buf[16],
        ]);
        let count = u16::from_be_bytes([buf[17], buf[18]]) as usize;
        if count > MAX_SACK_SEQS_PER_ACK * 4 || buf.len() != 19 + count * 8 {
            return Err(OxError::Protocol(format!(
                "invalid StripeAck count={count}, len={}",
                buf.len()
            )));
        }
        let mut selective_seqs = Vec::with_capacity(count);
        for i in 0..count {
            let off = 19 + i * 8;
            selective_seqs.push(u64::from_be_bytes([
                buf[off],
                buf[off + 1],
                buf[off + 2],
                buf[off + 3],
                buf[off + 4],
                buf[off + 5],
                buf[off + 6],
                buf[off + 7],
            ]));
        }
        Ok(Self {
            cumulative_seq,
            echoed_seq: if has_echoed { Some(echoed_raw) } else { None },
            selective_seqs,
        })
    }

    pub fn into_control_frame(&self) -> StripeFrame {
        StripeFrame {
            stripe_seq: self.cumulative_seq,
            stream_id: 0,
            flags: STRIPE_FLAG_ACK,
            payload: self.encode(),
        }
    }
}

/// Outcome of inserting a frame into [`MultipathReorderBuffer`].
#[derive(Debug, PartialEq, Eq)]
pub enum ReorderOutcome {
    /// One or more frames are now ready in strictly monotonic `stripe_seq` order.
    Delivered(Vec<StripeFrame>),
    /// Frame arrived ahead of `next_expected_seq` and is buffered waiting for earlier gap(s).
    Buffered {
        gap_start: u64,
        buffered_frames: usize,
    },
    /// Duplicate sequence (already delivered or already buffered) — silently dropped.
    Duplicate,
    /// Rejected because out-of-order buffer exceeded its frame or byte cap.
    BufferFull,
}

/// Bounded, zero-lock receiver reorder buffer with silent deduplication and per-gap
/// fast-retransmit trigger detection.
#[derive(Debug)]
pub struct MultipathReorderBuffer {
    next_expected_seq: u64,
    highest_seen_seq: Option<u64>,
    max_buffered_frames: usize,
    max_buffered_bytes: usize,
    buffered_bytes: usize,
    buffered: BTreeMap<u64, StripeFrame>,
    gap_first_seen_ms: BTreeMap<u64, u64>,
    last_nack_sent_ms: BTreeMap<u64, u64>,
    duplicates_dropped: u64,
    overflow_drops: u64,
    delivered_frames: u64,
}

impl Default for MultipathReorderBuffer {
    fn default() -> Self {
        Self::with_defaults()
    }
}

impl MultipathReorderBuffer {
    pub fn new(max_buffered_frames: usize, max_buffered_bytes: usize) -> Self {
        Self {
            next_expected_seq: 0,
            highest_seen_seq: None,
            max_buffered_frames: max_buffered_frames.max(16),
            max_buffered_bytes: max_buffered_bytes.max(4096),
            buffered_bytes: 0,
            buffered: BTreeMap::new(),
            gap_first_seen_ms: BTreeMap::new(),
            last_nack_sent_ms: BTreeMap::new(),
            duplicates_dropped: 0,
            overflow_drops: 0,
            delivered_frames: 0,
        }
    }

    pub fn with_defaults() -> Self {
        Self::new(DEFAULT_MAX_REORDER_FRAMES, DEFAULT_MAX_REORDER_BYTES)
    }

    /// Insert an inbound [`StripeFrame`] arriving at monotonic timestamp `now_ms`.
    pub fn insert(&mut self, frame: StripeFrame, now_ms: u64) -> ReorderOutcome {
        let seq = frame.stripe_seq;

        if seq < self.next_expected_seq {
            self.duplicates_dropped += 1;
            return ReorderOutcome::Duplicate;
        }

        if seq == self.next_expected_seq {
            self.gap_first_seen_ms.remove(&seq);
            self.last_nack_sent_ms.remove(&seq);

            let mut ready = Vec::with_capacity(1);
            ready.push(frame);
            self.next_expected_seq += 1;
            self.delivered_frames += 1;

            while let Some(next_frame) = self.buffered.remove(&self.next_expected_seq) {
                self.buffered_bytes = self.buffered_bytes.saturating_sub(next_frame.payload.len());
                self.gap_first_seen_ms.remove(&self.next_expected_seq);
                self.last_nack_sent_ms.remove(&self.next_expected_seq);
                self.next_expected_seq += 1;
                self.delivered_frames += 1;
                ready.push(next_frame);
            }

            let last_delivered = self.next_expected_seq - 1;
            self.highest_seen_seq = Some(
                self.highest_seen_seq
                    .map_or(last_delivered, |h| h.max(last_delivered)),
            );

            return ReorderOutcome::Delivered(ready);
        }

        // Out-of-order frame (`seq > next_expected_seq`).
        if self.buffered.contains_key(&seq) {
            self.duplicates_dropped += 1;
            return ReorderOutcome::Duplicate;
        }

        let ahead = seq - self.next_expected_seq;
        if ahead >= self.max_buffered_frames as u64
            || self.buffered.len() >= self.max_buffered_frames
            || self.buffered_bytes.saturating_add(frame.payload.len()) > self.max_buffered_bytes
        {
            self.overflow_drops += 1;
            return ReorderOutcome::BufferFull;
        }

        // Record gap-start timestamps amortized O(1) for newly revealed missing sequences.
        let scan_start = match self.highest_seen_seq {
            Some(prev_high) if prev_high >= self.next_expected_seq => prev_high.saturating_add(1),
            _ => self.next_expected_seq,
        };
        for missing in scan_start..seq {
            if !self.buffered.contains_key(&missing) {
                self.gap_first_seen_ms.entry(missing).or_insert(now_ms);
            }
        }
        // Always ensure head-of-line missing sequence is tracked.
        if !self.buffered.contains_key(&self.next_expected_seq) {
            self.gap_first_seen_ms
                .entry(self.next_expected_seq)
                .or_insert(now_ms);
        }

        self.highest_seen_seq = Some(self.highest_seen_seq.map_or(seq, |h| h.max(seq)));
        self.gap_first_seen_ms.remove(&seq);
        self.last_nack_sent_ms.remove(&seq);
        self.buffered_bytes += frame.payload.len();
        self.buffered.insert(seq, frame);

        ReorderOutcome::Buffered {
            gap_start: self.next_expected_seq,
            buffered_frames: self.buffered.len(),
        }
    }

    /// Check whether any missing sequence has waited longer than `2 * max_active_rtt_us`
    /// and emit a [`MissingSeqRequest`] for fast sibling retransmission.
    pub fn poll_missing_requests(
        &mut self,
        stream_id: u32,
        now_ms: u64,
        max_active_rtt_us: u64,
    ) -> Option<MissingSeqRequest> {
        if self.gap_first_seen_ms.is_empty() {
            return None;
        }

        let gap_timeout_ms = (max_active_rtt_us.saturating_mul(2) / 1000).max(5);
        let mut missing = Vec::new();

        for (&seq, &first_seen) in &self.gap_first_seen_ms {
            if seq < self.next_expected_seq || self.buffered.contains_key(&seq) {
                continue;
            }
            if now_ms.saturating_sub(first_seen) < gap_timeout_ms {
                continue;
            }
            let nack_ready = self
                .last_nack_sent_ms
                .get(&seq)
                .is_none_or(|&last| now_ms.saturating_sub(last) >= gap_timeout_ms);
            if nack_ready {
                missing.push(seq);
                if missing.len() >= MAX_NACK_SEQS_PER_REQUEST {
                    break;
                }
            }
        }

        if missing.is_empty() {
            return None;
        }

        for &seq in &missing {
            self.last_nack_sent_ms.insert(seq, now_ms);
        }

        Some(MissingSeqRequest {
            stream_id,
            cumulative_ack: self.next_expected_seq,
            missing_seqs: missing,
        })
    }

    /// Return up to `max_count` buffered out-of-order sequence numbers for selective ACKs.
    pub fn selective_acks(&self, max_count: usize) -> Vec<u64> {
        self.buffered.keys().copied().take(max_count).collect()
    }

    pub const fn next_expected_seq(&self) -> u64 {
        self.next_expected_seq
    }

    pub fn buffered_frames(&self) -> usize {
        self.buffered.len()
    }

    pub const fn buffered_bytes(&self) -> usize {
        self.buffered_bytes
    }

    pub const fn duplicates_dropped(&self) -> u64 {
        self.duplicates_dropped
    }

    pub const fn overflow_drops(&self) -> u64 {
        self.overflow_drops
    }

    pub const fn delivered_frames(&self) -> u64 {
        self.delivered_frames
    }
}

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

struct AttachedPath {
    tx: Option<mpsc::Sender<StripeFrame>>,
    outbound_queue: VecDeque<StripeFrame>,
    state: PathState,
    bytes_sent: u64,
    frames_sent: u64,
    bytes_received: u64,
    frames_received: u64,
    retransmits_sent: u64,
}

struct InflightEntry {
    frame: StripeFrame,
    class: TrafficClass,
    sent_paths: Vec<PathId>,
    first_sent_us: u64,
    last_sent_ms: u64,
    retries: u8,
}

struct PendingSend {
    stream_id: u32,
    class: TrafficClass,
    payload: Bytes,
    flags: u8,
    reply: oneshot::Sender<Result<u64>>,
}

enum BondCmd {
    AddPath {
        path_id: PathId,
        metrics: PathMetrics,
        tx: mpsc::Sender<StripeFrame>,
        reply: oneshot::Sender<Result<()>>,
    },
    RemovePath {
        path_id: PathId,
        reply: oneshot::Sender<Result<()>>,
    },
    MarkPathDead {
        path_id: PathId,
        reply: oneshot::Sender<Result<()>>,
    },
    UpdateMetrics {
        path_id: PathId,
        metrics: PathMetrics,
        reply: oneshot::Sender<Result<()>>,
    },
    SetPolicy {
        policy: SplitPolicy,
        reply: oneshot::Sender<()>,
    },
    Send(PendingSend),
    Snapshot {
        reply: oneshot::Sender<MultipathBondSnapshot>,
    },
    Shutdown {
        reply: oneshot::Sender<()>,
    },
}

/// Single-owner Tokio actor orchestrating multipath scheduling, ordered striping,
/// bounded reorder reassembly, NACK/RTO recovery, and instant 0-RTT failover.
///
/// Zero locks — all mutable state lives exclusively inside this actor task.
pub struct MultipathBond {
    cfg: MultipathBondConfig,
    started_at: Instant,
    scheduler: MultipathScheduler,
    reorder: MultipathReorderBuffer,
    paths: HashMap<PathId, AttachedPath>,
    inflight: BTreeMap<u64, InflightEntry>,
    inflight_bytes: usize,
    deferred_sends: VecDeque<PendingSend>,
    deferred_bytes: usize,
    upstream_queue: VecDeque<DeliveredFrame>,
    upstream_bytes: usize,
    require_attached_path: bool,
    next_send_seq: u64,
    frames_since_ack: u32,
    last_rx_data_seq: Option<u64>,
    last_rx_stream_id: u32,
    total_bytes_sent: u64,
    total_bytes_received: u64,
    total_frames_sent: u64,
    total_frames_received: u64,
    redundant_copies_sent: u64,
    retransmits_sent: u64,
    failover_count: u64,
}

impl MultipathBond {
    /// Spawn a new [`MultipathBond`] actor with an internal inbound channel.
    pub fn spawn(cfg: MultipathBondConfig) -> (MultipathBondHandle, mpsc::Receiver<DeliveredFrame>) {
        let (inbound_tx, inbound_rx) =
            mpsc::channel::<(PathId, StripeFrame)>(cfg.inbound_channel_capacity.max(64));
        Self::spawn_inner(cfg, Some(inbound_tx), inbound_rx)
    }

    /// Spawn a new [`MultipathBond`] actor consuming frames from an externally supplied
    /// `inbound_rx: mpsc::Receiver<(PathId, StripeFrame)>`.
    /// The caller must authenticate and authorize path IDs on this receive-only interface.
    pub fn spawn_with_inbound(
        cfg: MultipathBondConfig,
        inbound_rx: mpsc::Receiver<(PathId, StripeFrame)>,
    ) -> (MultipathBondHandle, mpsc::Receiver<DeliveredFrame>) {
        Self::spawn_inner(cfg, None, inbound_rx)
    }

    fn spawn_inner(
        cfg: MultipathBondConfig,
        inbound_tx: Option<mpsc::Sender<(PathId, StripeFrame)>>,
        inbound_rx: mpsc::Receiver<(PathId, StripeFrame)>,
    ) -> (MultipathBondHandle, mpsc::Receiver<DeliveredFrame>) {
        let (cmd_tx, cmd_rx) = mpsc::channel::<BondCmd>(2048);
        let (delivered_tx, delivered_rx) =
            mpsc::channel::<DeliveredFrame>(cfg.delivered_channel_capacity.max(64));
        let (closed_path_tx, closed_path_rx) = mpsc::channel::<PathId>(128);

        let actor = Self {
            scheduler: MultipathScheduler::new(cfg.policy.clone()),
            reorder: MultipathReorderBuffer::new(cfg.max_buffered_frames, cfg.max_buffered_bytes),
            cfg,
            started_at: Instant::now(),
            paths: HashMap::new(),
            inflight: BTreeMap::new(),
            inflight_bytes: 0,
            deferred_sends: VecDeque::new(),
            deferred_bytes: 0,
            upstream_queue: VecDeque::new(),
            upstream_bytes: 0,
            require_attached_path: inbound_tx.is_some(),
            next_send_seq: 0,
            frames_since_ack: 0,
            last_rx_data_seq: None,
            last_rx_stream_id: 0,
            total_bytes_sent: 0,
            total_bytes_received: 0,
            total_frames_sent: 0,
            total_frames_received: 0,
            redundant_copies_sent: 0,
            retransmits_sent: 0,
            failover_count: 0,
        };

        tokio::spawn(actor.run(cmd_rx, inbound_rx, closed_path_rx, delivered_tx));

        let handle = MultipathBondHandle {
            cmd_tx,
            inbound_tx,
            closed_path_tx,
        };
        (handle, delivered_rx)
    }

    fn now_us(&self) -> u64 {
        self.started_at.elapsed().as_micros() as u64
    }

    fn now_ms(&self) -> u64 {
        self.started_at.elapsed().as_millis() as u64
    }

    fn needs_fast_tick(&self) -> bool {
        !self.inflight.is_empty()
            || self.reorder.buffered_frames() > 0
            || self.frames_since_ack > 0
            || !self.deferred_sends.is_empty()
            || self.paths.values().any(|p| !p.outbound_queue.is_empty())
    }

    async fn run(
        mut self,
        mut cmd_rx: mpsc::Receiver<BondCmd>,
        mut inbound_rx: mpsc::Receiver<(PathId, StripeFrame)>,
        mut closed_path_rx: mpsc::Receiver<PathId>,
        delivered_tx: mpsc::Sender<DeliveredFrame>,
    ) {
        let fast_period = self.cfg.tick_interval.max(Duration::from_millis(1));
        let mut fast_tick = tokio::time::interval(fast_period);
        fast_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        // When no stripe frames are in flight, queued, or awaiting ACK/reorder, avoid 200 Hz
        // wakeups (`syscw` eventfd churn) while still checking for dropped channels periodically.
        let mut idle_tick =
            tokio::time::interval(fast_period.max(Duration::from_millis(250)));
        idle_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        let mut inbound_open = true;

        loop {
            let active_work = self.needs_fast_tick();
            tokio::select! {
                biased;

                // Deliver ordered upstream frames immediately when consumer has capacity.
                permit = delivered_tx.reserve(), if !self.upstream_queue.is_empty() => {
                    match permit {
                        Ok(p) => {
                            if let Some(frame) = self.upstream_queue.pop_front() {
                                self.upstream_bytes -= frame.payload.len();
                                p.send(frame);
                            }
                        }
                        Err(_) => {
                            // Upstream consumer dropped; clear queue to avoid unbounded growth.
                            self.upstream_queue.clear();
                            self.upstream_bytes = 0;
                        }
                    }
                }

                // Process explicit path-close notifications immediately for 0-RTT failover.
                Some(dead_pid) = closed_path_rx.recv() => {
                    let now_ms = self.now_ms();
                    self.handle_path_failure(dead_pid, now_ms);
                }

                // Process inbound frames from all bonded physical paths.
                // Backpressure a slow consumer. One insert can additionally release
                // the bounded reorder window when it fills a gap.
                inbound = inbound_rx.recv(), if inbound_open
                    && self.upstream_queue.len() < self.cfg.max_buffered_frames.max(1)
                    && self.upstream_bytes < self.cfg.max_buffered_bytes.max(1) => {
                    match inbound {
                        Some((path_id, frame)) => {
                            self.handle_inbound(path_id, frame);
                            self.drain_deferred_sends();
                        }
                        None => {
                            inbound_open = false;
                        }
                    }
                }

                // Process commands from handle(s).
                cmd = cmd_rx.recv() => {
                    let Some(cmd) = cmd else {
                        break;
                    };
                    if self.handle_command(cmd) {
                        break;
                    }
                }

                // Maintenance tick: 5 ms when stripe traffic is active, coarse 250 ms when idle.
                _ = fast_tick.tick(), if active_work => {
                    self.on_tick();
                }
                _ = idle_tick.tick(), if !active_work => {
                    self.on_tick();
                }
            }
        }
    }

    /// Returns `true` if the actor should shut down.
    fn handle_command(&mut self, cmd: BondCmd) -> bool {
        match cmd {
            BondCmd::AddPath {
                path_id,
                metrics,
                tx,
                reply,
            } => {
                let had_healthy = !self.scheduler.healthy_paths().is_empty();
                let state = if metrics.healthy {
                    PathState::Active
                } else {
                    PathState::Standby
                };
                self.scheduler.update_metrics(path_id, metrics);
                self.paths.insert(
                    path_id,
                    AttachedPath {
                        tx: Some(tx),
                        outbound_queue: VecDeque::new(),
                        state,
                        bytes_sent: 0,
                        frames_sent: 0,
                        bytes_received: 0,
                        frames_received: 0,
                        retransmits_sent: 0,
                    },
                );
                // If we were in total blackout and a healthy path just arrived, kick inflight frames!
                if !had_healthy && metrics.healthy {
                    let now_ms = self.now_ms();
                    self.retransmit_orphaned_inflight(now_ms);
                    self.drain_deferred_sends();
                }
                let _ = reply.send(Ok(()));
                false
            }
            BondCmd::RemovePath { path_id, reply } => {
                let now_ms = self.now_ms();
                self.handle_path_failure(path_id, now_ms);
                self.paths.remove(&path_id);
                self.scheduler.remove_path(path_id);
                let _ = reply.send(Ok(()));
                false
            }
            BondCmd::MarkPathDead { path_id, reply } => {
                let now_ms = self.now_ms();
                self.handle_path_failure(path_id, now_ms);
                let _ = reply.send(Ok(()));
                false
            }
            BondCmd::UpdateMetrics {
                path_id,
                mut metrics,
                reply,
            } => {
                let res = if let Some(path) = self.paths.get_mut(&path_id) {
                    if !metrics.healthy {
                        let now_ms = self.now_ms();
                        self.handle_path_failure(path_id, now_ms);
                    } else {
                        path.state = PathState::Active;
                        // Count each outstanding stripe once per path, including
                        // retransmits. A QUIC sample cannot see this actor's ACKs.
                        metrics.inflight_bytes = self.inflight.values()
                            .filter(|entry| entry.sent_paths.contains(&path_id))
                            .map(|entry| entry.frame.payload.len() as u64)
                            .sum();
                        self.scheduler.update_metrics(path_id, metrics);
                    }
                    Ok(())
                } else {
                    Err(OxError::Transport(format!("unknown path {path_id}")))
                };
                let _ = reply.send(res);
                false
            }
            BondCmd::SetPolicy { policy, reply } => {
                self.scheduler.set_policy(policy);
                let _ = reply.send(());
                false
            }
            BondCmd::Send(pending) => {
                let len = pending.payload.len();
                let limit = if self.cfg.enable_ack_retransmit {
                    MAX_FRAME_BYTES.min(self.cfg.max_inflight_bytes)
                } else {
                    MAX_FRAME_BYTES
                };
                if len > limit {
                    let _ = pending.reply.send(Err(OxError::FrameTooLarge {
                        actual: len,
                        max: limit,
                    }));
                } else if self.can_accept_inflight(len) {
                    let res = self.execute_send(
                        pending.stream_id,
                        pending.class,
                        pending.payload,
                        pending.flags,
                    );
                    let _ = pending.reply.send(res);
                } else if self.deferred_sends.len() >= self.cfg.max_inflight_frames
                    || self.deferred_bytes.saturating_add(len) > self.cfg.max_inflight_bytes
                {
                    let _ = pending.reply.send(Err(OxError::RateLimited(
                        "multipath send backlog full".into(),
                    )));
                } else {
                    self.deferred_bytes += len;
                    self.deferred_sends.push_back(pending);
                }
                false
            }
            BondCmd::Snapshot { reply } => {
                let _ = reply.send(self.build_snapshot());
                false
            }
            BondCmd::Shutdown { reply } => {
                let _ = reply.send(());
                true
            }
        }
    }

    fn can_accept_inflight(&self, payload_len: usize) -> bool {
        if !self.cfg.enable_ack_retransmit {
            return true;
        }
        self.inflight.len() < self.cfg.max_inflight_frames
            && self.inflight_bytes.saturating_add(payload_len) <= self.cfg.max_inflight_bytes
    }

    fn drain_deferred_sends(&mut self) {
        while let Some(front) = self.deferred_sends.front() {
            if !self.can_accept_inflight(front.payload.len()) {
                break;
            }
            if let Some(pending) = self.deferred_sends.pop_front() {
                self.deferred_bytes -= pending.payload.len();
                let res = self.execute_send(
                    pending.stream_id,
                    pending.class,
                    pending.payload,
                    pending.flags,
                );
                let _ = pending.reply.send(res);
            }
        }
    }

    fn execute_send(
        &mut self,
        stream_id: u32,
        class: TrafficClass,
        payload: Bytes,
        extra_flags: u8,
    ) -> Result<u64> {
        let Some(decision) = self.scheduler.select(class, payload.len()) else {
            return Err(OxError::Transport(
                "no healthy multipath routes available".into(),
            ));
        };

        let seq = self.next_send_seq;
        self.next_send_seq += 1;

        let now_us = self.now_us();
        let now_ms = now_us / 1000;

        let (flags, target_paths) = match decision {
            ScheduleDecision::Primary(pid) => (extra_flags, vec![pid]),
            ScheduleDecision::Redundant(pids) => {
                if pids.len() > 1 {
                    self.redundant_copies_sent += (pids.len() - 1) as u64;
                }
                (extra_flags | STRIPE_FLAG_REDUNDANT, pids)
            }
        };

        let frame = StripeFrame {
            stripe_seq: seq,
            stream_id,
            flags,
            payload,
        };

        // Keep inflight bounded even in unidirectional mode (`enable_ack_retransmit == false`).
        if !self.cfg.enable_ack_retransmit {
            while self.inflight.len() >= self.cfg.max_inflight_frames
                || self.inflight_bytes.saturating_add(frame.payload.len())
                    > self.cfg.max_inflight_bytes
            {
                if let Some((&oldest_seq, _)) = self.inflight.first_key_value() {
                    if let Some(removed) = self.inflight.remove(&oldest_seq) {
                        self.inflight_bytes =
                            self.inflight_bytes.saturating_sub(removed.frame.payload.len());
                    }
                } else {
                    break;
                }
            }
        }

        self.inflight_bytes += frame.payload.len();
        self.inflight.insert(
            seq,
            InflightEntry {
                frame: frame.clone(),
                class,
                sent_paths: target_paths.clone(),
                first_sent_us: now_us,
                last_sent_ms: now_ms,
                retries: 0,
            },
        );

        for pid in target_paths {
            self.send_on_path(pid, frame.clone(), false, now_ms);
        }

        Ok(seq)
    }

    /// Transmit a frame onto `path_id` without blocking the actor loop.
    /// If the path's channel has closed, triggers immediate 0-RTT live failover!
    fn send_on_path(
        &mut self,
        path_id: PathId,
        frame: StripeFrame,
        is_retransmit: bool,
        now_ms: u64,
    ) {
        let mut path_closed = false;

        if let Some(path) = self.paths.get_mut(&path_id) {
            if let Some(tx) = &path.tx {
                if path.outbound_queue.is_empty() {
                    let payload_len = frame.payload.len() as u64;
                    let is_control = frame.is_control();
                    match tx.try_send(frame) {
                        Ok(()) => {
                            if !is_control {
                                path.bytes_sent += payload_len;
                                path.frames_sent += 1;
                                self.total_bytes_sent += payload_len;
                                self.total_frames_sent += 1;
                                if is_retransmit {
                                    path.retransmits_sent += 1;
                                    self.retransmits_sent += 1;
                                }
                                if let Some(m) = self.scheduler.get_metrics_mut(path_id) {
                                    m.inflight_bytes = m.inflight_bytes.saturating_add(payload_len);
                                }
                            }
                        }
                        Err(TrySendError::Full(unsent)) => {
                            path.outbound_queue.push_back(unsent);
                        }
                        Err(TrySendError::Closed(_)) => {
                            path_closed = true;
                        }
                    }
                } else {
                    path.outbound_queue.push_back(frame);
                    path_closed = self.flush_path_queue_inner(path_id);
                }
            } else {
                path_closed = true;
            }
        } else {
            path_closed = true;
        }

        if path_closed {
            self.handle_path_failure(path_id, now_ms);
        }
    }

    /// Attempt to drain queued frames for `path_id`; returns `true` if channel closed.
    fn flush_path_queue_inner(&mut self, path_id: PathId) -> bool {
        let Some(path) = self.paths.get_mut(&path_id) else {
            return false;
        };
        let Some(tx) = &path.tx else {
            return !path.outbound_queue.is_empty();
        };

        while let Some(front) = path.outbound_queue.pop_front() {
            let payload_len = front.payload.len() as u64;
            let is_control = front.is_control();
            let is_retransmit = (front.flags & STRIPE_FLAG_RETRANSMIT) != 0;
            match tx.try_send(front) {
                Ok(()) => {
                    if !is_control {
                        path.bytes_sent += payload_len;
                        path.frames_sent += 1;
                        self.total_bytes_sent += payload_len;
                        self.total_frames_sent += 1;
                        if is_retransmit {
                            path.retransmits_sent += 1;
                            self.retransmits_sent += 1;
                        }
                        if let Some(m) = self.scheduler.get_metrics_mut(path_id) {
                            m.inflight_bytes = m.inflight_bytes.saturating_add(payload_len);
                        }
                    }
                }
                Err(TrySendError::Full(unsent)) => {
                    path.outbound_queue.push_front(unsent);
                    return false;
                }
                Err(TrySendError::Closed(_)) => {
                    return true;
                }
            }
        }
        false
    }

    /// Mark `dead_pid` dead and IMMEDIATELY retransmit every unacknowledged in-flight frame
    /// that has no live surviving transmission path onto a healthy sibling path!
    fn handle_path_failure(&mut self, dead_pid: PathId, now_ms: u64) {
        let newly_dead = if let Some(path) = self.paths.get_mut(&dead_pid) {
            if path.state == PathState::Dead && path.tx.is_none() {
                false
            } else {
                path.state = PathState::Dead;
                path.tx = None;
                path.outbound_queue.clear();
                true
            }
        } else {
            false
        };

        self.scheduler.mark_path_dead(dead_pid);

        if newly_dead {
            self.failover_count += 1;
            if !self.inflight.is_empty() {
                warn!(
                    path = %dead_pid,
                    failover_count = self.failover_count,
                    inflight_frames = self.inflight.len(),
                    "multipath route failed; triggering instant 0-RTT sibling failover"
                );
            } else {
                debug!(
                    path = %dead_pid,
                    failover_count = self.failover_count,
                    "idle multipath route detached"
                );
            }
        }

        self.retransmit_orphaned_inflight(now_ms);
    }

    fn retransmit_orphaned_inflight(&mut self, now_ms: u64) {
        let healthy = self.scheduler.healthy_paths();
        if healthy.is_empty() {
            return;
        }

        let orphaned_seqs: Vec<u64> = self
            .inflight
            .iter()
            .filter(|(_, entry)| !entry.sent_paths.iter().any(|p| healthy.contains(p)))
            .map(|(&seq, _)| seq)
            .collect();

        for seq in orphaned_seqs {
            let Some(entry) = self.inflight.get_mut(&seq) else {
                continue;
            };
            let payload_len = entry.frame.payload.len();
            let target = match self.scheduler.select(entry.class, payload_len) {
                Some(ScheduleDecision::Primary(p)) => p,
                Some(ScheduleDecision::Redundant(ps)) => ps[0],
                None => break,
            };

            let mut retransmit_frame = entry.frame.clone();
            retransmit_frame.flags |= STRIPE_FLAG_RETRANSMIT;
            entry.sent_paths.push(target);
            entry.last_sent_ms = now_ms;
            entry.retries = entry.retries.saturating_add(1);

            self.send_on_path(target, retransmit_frame, true, now_ms);
        }
    }

    fn handle_inbound(&mut self, path_id: PathId, frame: StripeFrame) {
        if !StripeFrame::valid_flags(frame.flags) || frame.payload.len() > MAX_FRAME_BYTES {
            return;
        }
        // External receive-only bonds rely on the caller to validate path membership.
        if self.require_attached_path
            && self.paths.get(&path_id).is_none_or(|path| path.tx.is_none())
        {
            return;
        }
        let now_us = self.now_us();
        let now_ms = now_us / 1000;

        if let Some(path) = self.paths.get_mut(&path_id)
            && !frame.is_control()
        {
            let len = frame.payload.len() as u64;
            path.bytes_received += len;
            path.frames_received += 1;
            self.total_bytes_received += len;
            self.total_frames_received += 1;
        }
        if let Some(m) = self.scheduler.get_metrics_mut(path_id) {
            m.last_seen_ms = now_ms;
        }

        if frame.is_ack() {
            self.handle_ack(frame.payload.as_ref(), now_us, now_ms);
            return;
        }

        if frame.is_nack() {
            self.handle_nack(frame.stream_id, frame.payload.as_ref(), now_ms);
            return;
        }

        // Data frame!
        let seq = frame.stripe_seq;
        let stream_id = frame.stream_id;
        let urgent_ack = (frame.flags & (STRIPE_FLAG_FIN | STRIPE_FLAG_REDUNDANT | STRIPE_FLAG_RETRANSMIT)) != 0;
        self.last_rx_data_seq = Some(seq);
        self.last_rx_stream_id = stream_id;

        match self.reorder.insert(frame, now_ms) {
            ReorderOutcome::Delivered(ready) => {
                let recovered_gap = ready.len() > 1;
                let delivered_count = ready.len() as u32;
                for f in ready {
                    self.upstream_bytes += f.payload.len();
                    self.upstream_queue.push_back(DeliveredFrame {
                        stripe_seq: f.stripe_seq,
                        stream_id: f.stream_id,
                        flags: f.flags,
                        payload: f.payload,
                    });
                }
                self.frames_since_ack = self.frames_since_ack.saturating_add(delivered_count);
                if self.frames_since_ack >= self.cfg.ack_every_n_frames
                    || recovered_gap
                    || urgent_ack
                {
                    self.emit_ack(now_ms);
                }
            }
            ReorderOutcome::Buffered { .. } => {
                self.frames_since_ack = self.frames_since_ack.saturating_add(1);
                if self.frames_since_ack >= self.cfg.ack_every_n_frames {
                    self.emit_ack(now_ms);
                }
            }
            ReorderOutcome::Duplicate => {
                trace!(seq, path = %path_id, "dropped duplicate multipath stripe frame");
            }
            ReorderOutcome::BufferFull => {
                warn!(
                    seq,
                    next_expected = self.reorder.next_expected_seq(),
                    "multipath reorder buffer full; emitting immediate NACK for head-of-line"
                );
                let nack = MissingSeqRequest {
                    stream_id,
                    cumulative_ack: self.reorder.next_expected_seq(),
                    missing_seqs: vec![self.reorder.next_expected_seq()],
                };
                self.emit_control_frame(nack.into_control_frame(), now_ms);
            }
        }
    }

    fn handle_ack(&mut self, payload: &[u8], now_us: u64, now_ms: u64) {
        let Ok(ack) = StripeAck::decode(payload) else {
            warn!("ignoring malformed StripeAck payload");
            return;
        };

        if ack.cumulative_seq > self.next_send_seq
            || ack.selective_seqs.iter().any(|&seq| seq >= self.next_send_seq)
        {
            return;
        }

        // Sample RTT using Karn's algorithm on clean single-path non-retransmitted frames.
        if let Some(echo_seq) = ack.echoed_seq
            && let Some(entry) = self.inflight.get(&echo_seq)
            && entry.retries == 0
            && entry.sent_paths.len() == 1
        {
            let pid = entry.sent_paths[0];
            let sample_us = now_us.saturating_sub(entry.first_sent_us);
            if sample_us > 0
                && let Some(m) = self.scheduler.get_metrics_mut(pid)
            {
                m.record_rtt_sample(sample_us, now_ms);
            }
        }

        // Collect all cumulatively and selectively acknowledged sequence numbers.
        let mut acked_seqs: Vec<u64> = self
            .inflight
            .range(..ack.cumulative_seq)
            .map(|(&s, _)| s)
            .collect();
        for s in ack.selective_seqs {
            if self.inflight.contains_key(&s) {
                acked_seqs.push(s);
            }
        }

        for seq in acked_seqs {
            if let Some(entry) = self.inflight.remove(&seq) {
                let len = entry.frame.payload.len();
                self.inflight_bytes = self.inflight_bytes.saturating_sub(len);
                let single_clean = entry.retries == 0 && entry.sent_paths.len() == 1;
                for pid in entry.sent_paths {
                    if let Some(m) = self.scheduler.get_metrics_mut(pid) {
                        m.inflight_bytes = m.inflight_bytes.saturating_sub(len as u64);
                        if single_clean {
                            m.record_loss_event(false);
                        }
                    }
                }
            }
        }
    }

    fn handle_nack(&mut self, stream_id: u32, payload: &[u8], now_ms: u64) {
        let Ok(req) = MissingSeqRequest::decode(stream_id, payload) else {
            warn!("ignoring malformed MissingSeqRequest payload");
            return;
        };

        if req.cumulative_ack > self.next_send_seq {
            return;
        }

        // First clear anything already below cumulative_ack.
        let cum_acked: Vec<u64> = self
            .inflight
            .range(..req.cumulative_ack)
            .map(|(&s, _)| s)
            .collect();
        for seq in cum_acked {
            if let Some(entry) = self.inflight.remove(&seq) {
                let len = entry.frame.payload.len();
                self.inflight_bytes = self.inflight_bytes.saturating_sub(len);
                for pid in entry.sent_paths {
                    if let Some(m) = self.scheduler.get_metrics_mut(pid) {
                        m.inflight_bytes = m.inflight_bytes.saturating_sub(len as u64);
                    }
                }
            }
        }

        // Fast-retransmit each requested missing sequence onto a healthy sibling path!
        for missing_seq in req.missing_seqs {
            let Some(entry) = self.inflight.get_mut(&missing_seq) else {
                continue;
            };

            // Record loss on path(s) where this frame failed to arrive.
            for &prev_pid in &entry.sent_paths {
                if let Some(m) = self.scheduler.get_metrics_mut(prev_pid) {
                    m.record_loss_event(true);
                }
            }

            let Some(target) = self.scheduler.select_sibling_path(&entry.sent_paths) else {
                break;
            };

            let mut frame = entry.frame.clone();
            frame.flags |= STRIPE_FLAG_RETRANSMIT;
            if !entry.sent_paths.contains(&target) {
                entry.sent_paths.push(target);
            }
            entry.last_sent_ms = now_ms;
            entry.retries = entry.retries.saturating_add(1);

            debug!(seq = missing_seq, target = %target, "fast-retransmitting NACKed stripe frame on sibling path");
            self.send_on_path(target, frame, true, now_ms);
        }
    }

    fn emit_ack(&mut self, now_ms: u64) {
        if self.scheduler.healthy_paths().is_empty() {
            return;
        }
        let ack = StripeAck {
            cumulative_seq: self.reorder.next_expected_seq(),
            echoed_seq: self.last_rx_data_seq,
            selective_seqs: self.reorder.selective_acks(MAX_SACK_SEQS_PER_ACK),
        };
        self.frames_since_ack = 0;
        self.emit_control_frame(ack.into_control_frame(), now_ms);
    }

    fn emit_control_frame(&mut self, frame: StripeFrame, now_ms: u64) {
        match self.scheduler.select(TrafficClass::Control, frame.payload.len()) {
            Some(ScheduleDecision::Primary(pid)) => {
                self.send_on_path(pid, frame, false, now_ms);
            }
            Some(ScheduleDecision::Redundant(pids)) => {
                for pid in pids {
                    self.send_on_path(pid, frame.clone(), false, now_ms);
                }
            }
            None => {}
        }
    }

    fn on_tick(&mut self) {
        let now_ms = self.now_ms();

        // 1) Proactively detect closed path channels and drain queued outbound frames.
        let path_ids: Vec<PathId> = self.paths.keys().copied().collect();
        let mut newly_closed = Vec::new();
        for pid in path_ids {
            let closed = if let Some(path) = self.paths.get(&pid) {
                path.state != PathState::Dead
                    && path.tx.as_ref().is_some_and(mpsc::Sender::is_closed)
            } else {
                false
            };
            if closed || self.flush_path_queue_inner(pid) {
                newly_closed.push(pid);
            }
        }
        for pid in newly_closed {
            self.handle_path_failure(pid, now_ms);
        }

        // 2) Flush delayed ACK if frames were received since last ACK.
        if self.frames_since_ack > 0 {
            self.emit_ack(now_ms);
        }

        // 3) Receiver reorder gap timeout -> emit MissingSeqRequest NACK over healthy path.
        let max_rtt_us = self.scheduler.max_active_rtt_us();
        if let Some(nack) = self
            .reorder
            .poll_missing_requests(self.last_rx_stream_id, now_ms, max_rtt_us)
        {
            self.emit_control_frame(nack.into_control_frame(), now_ms);
        }

        // 4) Sender-side RTO scan for unacked frames when ACK retransmit is enabled.
        if self.cfg.enable_ack_retransmit && !self.inflight.is_empty() {
            let base_rto_ms = ((max_rtt_us.saturating_mul(2) / 1000).saturating_add(20))
                .clamp(self.cfg.min_rto_ms, self.cfg.max_rto_ms);

            let timed_out: Vec<u64> = self
                .inflight
                .iter()
                .filter(|(_, entry)| {
                    let shift = entry.retries.min(4) as u32;
                    let rto = base_rto_ms
                        .saturating_mul(1u64 << shift)
                        .min(self.cfg.max_rto_ms);
                    now_ms.saturating_sub(entry.last_sent_ms) >= rto
                })
                .map(|(&seq, _)| seq)
                .take(64)
                .collect();

            for seq in timed_out {
                let Some(entry) = self.inflight.get_mut(&seq) else {
                    continue;
                };
                for &prev_pid in &entry.sent_paths {
                    if let Some(m) = self.scheduler.get_metrics_mut(prev_pid) {
                        m.record_loss_event(true);
                    }
                }
                let Some(target) = self.scheduler.select_sibling_path(&entry.sent_paths) else {
                    break;
                };
                let mut retransmit = entry.frame.clone();
                retransmit.flags |= STRIPE_FLAG_RETRANSMIT;
                if !entry.sent_paths.contains(&target) {
                    entry.sent_paths.push(target);
                }
                entry.last_sent_ms = now_ms;
                entry.retries = entry.retries.saturating_add(1);
                self.send_on_path(target, retransmit, true, now_ms);
            }
        }

        self.drain_deferred_sends();
    }

    fn build_snapshot(&self) -> MultipathBondSnapshot {
        let weights: HashMap<PathId, f64> = self.scheduler.compute_weights().into_iter().collect();
        let active_paths = self.scheduler.healthy_paths();

        let mut paths: Vec<PathTelemetry> = self
            .paths
            .iter()
            .map(|(&pid, p)| PathTelemetry {
                path_id: pid,
                state: p.state,
                weight: weights.get(&pid).copied().unwrap_or(0.0),
                metrics: self
                    .scheduler
                    .get_metrics(pid)
                    .copied()
                    .unwrap_or_default(),
                bytes_sent: p.bytes_sent,
                frames_sent: p.frames_sent,
                bytes_received: p.bytes_received,
                frames_received: p.frames_received,
                retransmits_sent: p.retransmits_sent,
            })
            .collect();
        paths.sort_by_key(|p| p.path_id);

        MultipathBondSnapshot {
            active_paths,
            paths,
            total_bytes_sent: self.total_bytes_sent,
            total_bytes_received: self.total_bytes_received,
            total_frames_sent: self.total_frames_sent,
            total_frames_received: self.total_frames_received,
            redundant_copies_sent: self.redundant_copies_sent,
            duplicates_dropped_rx: self.reorder.duplicates_dropped(),
            retransmits_sent: self.retransmits_sent,
            failover_count: self.failover_count,
            inflight_frames: self.inflight.len(),
            buffered_reorder_frames: self.reorder.buffered_frames(),
            next_send_seq: self.next_send_seq,
            next_expected_recv_seq: self.reorder.next_expected_seq(),
        }
    }
}

/// Cloneable, lock-free handle to a running [`MultipathBond`] actor.
#[derive(Clone)]
pub struct MultipathBondHandle {
    cmd_tx: mpsc::Sender<BondCmd>,
    inbound_tx: Option<mpsc::Sender<(PathId, StripeFrame)>>,
    closed_path_tx: mpsc::Sender<PathId>,
}

impl MultipathBondHandle {
    /// Return a cloneable sender for pushing inbound `(PathId, StripeFrame)` frames
    /// when this bond was created with [`MultipathBond::spawn`].
    pub fn inbound_sender(&self) -> Option<mpsc::Sender<(PathId, StripeFrame)>> {
        self.inbound_tx.clone()
    }

    /// Dynamically attach an outbound physical path channel to this bond.
    pub async fn add_path(
        &self,
        path_id: PathId,
        metrics: PathMetrics,
        tx: mpsc::Sender<StripeFrame>,
    ) -> Result<()> {
        ask(&self.cmd_tx, |reply| BondCmd::AddPath {
            path_id,
            metrics,
            tx,
            reply,
        })
        .await?
    }

    /// Dynamically attach a full-duplex physical path `(outbound_tx, inbound_rx)`.
    /// Spawns a lightweight lock-free relay forwarding inbound frames tagged with `path_id`
    /// and immediately notifies the bond if `inbound_rx` closes.
    pub async fn attach_duplex_path(
        &self,
        path_id: PathId,
        metrics: PathMetrics,
        tx: mpsc::Sender<StripeFrame>,
        mut rx: mpsc::Receiver<StripeFrame>,
    ) -> Result<()> {
        let Some(inbound_tx) = self.inbound_tx.clone() else {
            return Err(OxError::Config(
                "attach_duplex_path requires MultipathBond::spawn (internal inbound channel)".into(),
            ));
        };
        self.add_path(path_id, metrics, tx).await?;
        let closed_tx = self.closed_path_tx.clone();
        tokio::spawn(async move {
            while let Some(frame) = rx.recv().await {
                if inbound_tx.send((path_id, frame)).await.is_err() {
                    return;
                }
            }
            let _ = closed_tx.send(path_id).await;
        });
        Ok(())
    }

    /// Remove a physical path and immediately fail over its in-flight frames to surviving siblings.
    pub async fn remove_path(&self, path_id: PathId) -> Result<()> {
        ask(&self.cmd_tx, |reply| BondCmd::RemovePath { path_id, reply }).await?
    }

    /// Mark a path dead while preserving its telemetry record, immediately failing over in-flight frames.
    pub async fn mark_path_dead(&self, path_id: PathId) -> Result<()> {
        ask(&self.cmd_tx, |reply| BondCmd::MarkPathDead {
            path_id,
            reply,
        })
        .await?
    }

    /// Update live telemetry metrics for an attached path.
    pub async fn update_path_metrics(&self, path_id: PathId, metrics: PathMetrics) -> Result<()> {
        ask(&self.cmd_tx, |reply| BondCmd::UpdateMetrics {
            path_id,
            metrics,
            reply,
        })
        .await?
    }

    /// Change the active [`SplitPolicy`] dynamically at runtime.
    pub async fn set_policy(&self, policy: SplitPolicy) -> Result<()> {
        ask(&self.cmd_tx, |reply| BondCmd::SetPolicy { policy, reply }).await
    }

    /// Send a single frame on the bonded multipath group, returning its monotonic `stripe_seq`.
    pub async fn send(&self, stream_id: u32, class: TrafficClass, payload: Bytes) -> Result<u64> {
        self.send_with_flags(stream_id, class, payload, STRIPE_FLAG_DATA)
            .await
    }

    /// Send a single frame with explicit extra stripe flags (e.g., [`STRIPE_FLAG_FIN`]).
    pub async fn send_with_flags(
        &self,
        stream_id: u32,
        class: TrafficClass,
        payload: Bytes,
        flags: u8,
    ) -> Result<u64> {
        ask(&self.cmd_tx, |reply| {
            BondCmd::Send(PendingSend {
                stream_id,
                class,
                payload,
                flags,
                reply,
            })
        })
        .await?
    }

    /// Slice a large payload into `max_chunk_bytes` frames and stripe them across the bond.
    pub async fn send_chunked(
        &self,
        stream_id: u32,
        class: TrafficClass,
        payload: Bytes,
        max_chunk_bytes: usize,
    ) -> Result<Vec<u64>> {
        let chunk_size = max_chunk_bytes.max(1);
        let mut seqs = Vec::with_capacity(payload.len().div_ceil(chunk_size));
        let mut offset = 0;
        while offset < payload.len() {
            let end = (offset + chunk_size).min(payload.len());
            let chunk = payload.slice(offset..end);
            let seq = self.send(stream_id, class, chunk).await?;
            seqs.push(seq);
            offset = end;
        }
        Ok(seqs)
    }

    /// Capture a lock-free telemetry snapshot of the bond's active paths, weights, bytes, and failovers.
    pub async fn snapshot(&self) -> Result<MultipathBondSnapshot> {
        ask(&self.cmd_tx, |reply| BondCmd::Snapshot { reply }).await
    }

    /// Gracefully shut down the [`MultipathBond`] actor task.
    pub async fn shutdown(&self) -> Result<()> {
        ask(&self.cmd_tx, |reply| BondCmd::Shutdown { reply }).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stripe_frame_zero_copy_encode_decode_roundtrip() {
        let frame = StripeFrame {
            stripe_seq: 42,
            stream_id: 7,
            flags: STRIPE_FLAG_REDUNDANT | STRIPE_FLAG_FIN,
            payload: Bytes::from_static(b"oxssh-multipath-payload"),
        };
        let encoded = frame.encode();
        assert_eq!(encoded.len(), STRIPE_HEADER_LEN + frame.payload.len());

        let decoded = StripeFrame::decode(encoded).unwrap();
        assert_eq!(decoded, frame);

        // Truncated rejected.
        assert!(StripeFrame::decode(Bytes::from_static(&[0u8; 8])).is_err());

        // Ack & Nack roundtrip.
        let ack = StripeAck {
            cumulative_seq: 99,
            echoed_seq: Some(102),
            selective_seqs: vec![100, 102],
        };
        assert_eq!(StripeAck::decode(&ack.encode()).unwrap(), ack);

        let nack = MissingSeqRequest {
            stream_id: 3,
            cumulative_ack: 10,
            missing_seqs: vec![10, 12, 13],
        };
        assert_eq!(MissingSeqRequest::decode(3, &nack.encode()).unwrap(), nack);
    }

    #[test]
    fn reorder_buffer_reassembles_deduplicates_bounds_memory_and_emits_nack() {
        let mut buf = MultipathReorderBuffer::new(16, 1024);

        // Frame 2 arrives before 0 and 1 (out-of-order across paths).
        let f2 = StripeFrame::data(2, 1, Bytes::from_static(b"two"));
        assert!(matches!(
            buf.insert(f2.clone(), 100),
            ReorderOutcome::Buffered {
                gap_start: 0,
                buffered_frames: 1
            }
        ));

        // Duplicate frame 2 silently dropped.
        assert_eq!(buf.insert(f2, 105), ReorderOutcome::Duplicate);
        assert_eq!(buf.duplicates_dropped(), 1);

        // Frame 1 arrives; still waiting on 0.
        let f1 = StripeFrame::data(1, 1, Bytes::from_static(b"one"));
        assert!(matches!(
            buf.insert(f1, 108),
            ReorderOutcome::Buffered {
                gap_start: 0,
                buffered_frames: 2
            }
        ));

        // Before 2 * max_active_rtt (2 * 10ms = 20ms), no NACK yet.
        assert!(buf.poll_missing_requests(1, 115, 10_000).is_none());

        // At t=125ms (25ms >= 20ms), NACK triggers for missing seq 0!
        let nack = buf.poll_missing_requests(1, 125, 10_000).unwrap();
        assert_eq!(nack.cumulative_ack, 0);
        assert_eq!(nack.missing_seqs, vec![0]);

        // Frame 0 arrives -> delivers 0, 1, 2 in strictly monotonic order!
        let f0 = StripeFrame::data(0, 1, Bytes::from_static(b"zero"));
        match buf.insert(f0, 130) {
            ReorderOutcome::Delivered(ready) => {
                let seqs: Vec<u64> = ready.iter().map(|f| f.stripe_seq).collect();
                assert_eq!(seqs, vec![0, 1, 2]);
            }
            other => panic!("expected Delivered, got {other:?}"),
        }
        assert_eq!(buf.next_expected_seq(), 3);
        assert_eq!(buf.buffered_frames(), 0);
        assert_eq!(buf.buffered_bytes(), 0);

        // Late duplicate of seq 0 silently dropped.
        assert_eq!(
            buf.insert(StripeFrame::data(0, 1, Bytes::from_static(b"dup")), 135),
            ReorderOutcome::Duplicate
        );
        assert_eq!(buf.duplicates_dropped(), 2);

        // Far-future frame beyond window rejected with BufferFull (OOM protection).
        let huge_jump = StripeFrame::data(100, 1, Bytes::from_static(b"attack"));
        assert_eq!(buf.insert(huge_jump, 140), ReorderOutcome::BufferFull);
        assert_eq!(buf.overflow_drops(), 1);
    }

    #[test]
    fn ambiguous_control_flags_are_rejected() {
        for flags in [
            STRIPE_FLAG_ACK | STRIPE_FLAG_NACK,
            STRIPE_FLAG_ACK | STRIPE_FLAG_FIN,
            0x80,
        ] {
            let mut frame = StripeFrame::data(0, 0, Bytes::new());
            frame.flags = flags;
            assert!(StripeFrame::decode(frame.encode()).is_err());
        }
        let mut ack = [0; 19];
        ack[8] = 2;
        assert!(StripeAck::decode(&ack).is_err());
    }

    #[tokio::test]
    async fn internal_bond_ignores_removed_and_unknown_paths() {
        let (bond, mut delivered) = MultipathBond::spawn(Default::default());
        let inbound = bond.inbound_sender().unwrap();
        let (tx, _rx) = mpsc::channel(8);
        bond.add_path(PathId(1), PathMetrics::default(), tx.clone())
            .await
            .unwrap();
        bond.add_path(PathId(2), PathMetrics::default(), tx)
            .await
            .unwrap();
        bond.remove_path(PathId(1)).await.unwrap();
        for n in [1, 3, 2] {
            inbound
                .send((PathId(n), StripeFrame::data(0, n, Bytes::new())))
                .await
                .unwrap();
        }
        let frame = tokio::time::timeout(Duration::from_secs(2), delivered.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(frame.stream_id, 2);
        bond.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn slow_reader_backpressures_inbound_until_delivery_resumes() {
        let cfg = MultipathBondConfig {
            delivered_channel_capacity: 64,
            max_buffered_bytes: 1,
            ..Default::default()
        };
        let (tx, rx) = mpsc::channel(1);
        let (bond, mut delivered) = MultipathBond::spawn_with_inbound(cfg, rx);
        for n in 0..66 {
            let frame = StripeFrame::data(n, 1, Bytes::from_static(b"x"));
            tokio::time::timeout(Duration::from_secs(2), tx.send((PathId(1), frame)))
                .await
                .unwrap()
                .unwrap();
        }
        // The channel holds 64 frames and the actor can queue one more.
        let snapshot = bond.snapshot().await.unwrap();
        assert_eq!(snapshot.next_expected_recv_seq, 65);
        for n in 0..66 {
            let frame = tokio::time::timeout(Duration::from_secs(2), delivered.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(frame.stripe_seq, n);
        }
        bond.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn oversized_send_cannot_block_deferred_queue() {
        let cfg = MultipathBondConfig {
            max_inflight_bytes: 1,
            ..Default::default()
        };
        let (bond, _delivered) = MultipathBond::spawn(cfg);
        let (tx, _rx) = mpsc::channel(8);
        bond.add_path(PathId(1), PathMetrics::default(), tx)
            .await
            .unwrap();
        let send = bond.send(0, TrafficClass::Bulk, Bytes::from_static(b"ab"));
        let result = tokio::time::timeout(Duration::from_secs(2), send)
            .await
            .unwrap();
        assert!(matches!(result, Err(OxError::FrameTooLarge { .. })));
        assert_eq!(
            bond.send(0, TrafficClass::Bulk, Bytes::from_static(b"a"))
                .await
                .unwrap(),
            0
        );
        bond.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn impossible_control_sequences_do_not_clear_inflight_data() {
        let (bond, mut delivered) = MultipathBond::spawn(Default::default());
        let inbound = bond.inbound_sender().unwrap();
        let (tx, _rx) = mpsc::channel(8);
        let path = PathId(1);
        bond.add_path(path, PathMetrics::default(), tx)
            .await
            .unwrap();
        bond.send(0, TrafficClass::Bulk, Bytes::from_static(b"x"))
            .await
            .unwrap();
        let ack = StripeAck {
            cumulative_seq: 2,
            echoed_seq: None,
            selective_seqs: vec![],
        };
        let nack = MissingSeqRequest {
            stream_id: 0,
            cumulative_ack: 2,
            missing_seqs: vec![],
        };
        inbound
            .send((path, ack.into_control_frame()))
            .await
            .unwrap();
        inbound
            .send((path, nack.into_control_frame()))
            .await
            .unwrap();
        inbound
            .send((path, StripeFrame::data(0, 0, Bytes::new())))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), delivered.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(bond.snapshot().await.unwrap().inflight_frames, 1);
        bond.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn bond_with_external_inbound_channel_delivers_out_of_order_frames_monotonically() {
        let (in_tx, in_rx) = mpsc::channel::<(PathId, StripeFrame)>(32);
        let (bond, mut delivered_rx) =
            MultipathBond::spawn_with_inbound(MultipathBondConfig::default(), in_rx);

        // Push frames out of order across two paths (IPv4 + IPv6) plus a duplicate.
        in_tx
            .send((PathId(2), StripeFrame::data(2, 1, Bytes::from_static(b"C"))))
            .await
            .unwrap();
        in_tx
            .send((PathId(1), StripeFrame::data(1, 1, Bytes::from_static(b"B"))))
            .await
            .unwrap();
        in_tx
            .send((PathId(2), StripeFrame::data(1, 1, Bytes::from_static(b"B"))))
            .await
            .unwrap();
        in_tx
            .send((PathId(1), StripeFrame::data(0, 1, Bytes::from_static(b"A"))))
            .await
            .unwrap();

        let mut out = Vec::new();
        for expected_seq in 0..3u64 {
            let f = tokio::time::timeout(Duration::from_secs(2), delivered_rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(f.stripe_seq, expected_seq);
            out.extend_from_slice(&f.payload);
        }
        assert_eq!(out, b"ABC");

        let snap = bond.snapshot().await.unwrap();
        assert_eq!(snap.duplicates_dropped_rx, 1);
        assert_eq!(snap.next_expected_recv_seq, 3);
        bond.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn telemetry_tick_keeps_outstanding_stripe_bytes() {
        let (bond, _rx) = MultipathBond::spawn(MultipathBondConfig::default());
        let (tx, mut outgoing) = mpsc::channel(16);
        let path = PathId(1);
        let metrics = PathMetrics::new_healthy(350_000, 10_000_000);
        bond.add_path(path, metrics, tx).await.unwrap();
        bond.send(0, TrafficClass::Bulk, Bytes::from_static(b"payload"))
            .await
            .unwrap();
        outgoing.recv().await.unwrap();
        bond.update_path_metrics(path, metrics).await.unwrap();
        assert_eq!(bond.snapshot().await.unwrap().paths[0].metrics.inflight_bytes, 7);
        bond.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn bond_idle_path_detach_does_not_block_and_updates_telemetry() {
        let (bond, _rx) = MultipathBond::spawn(MultipathBondConfig::default());
        let (tx1, _rx1) = mpsc::channel(16);
        let (tx2, _rx2) = mpsc::channel(16);
        bond.add_path(PathId(1), PathMetrics::new_healthy(10_000, 10_000_000), tx1)
            .await
            .unwrap();
        bond.add_path(PathId(2), PathMetrics::new_healthy(20_000, 10_000_000), tx2)
            .await
            .unwrap();

        let snap_before = bond.snapshot().await.unwrap();
        assert_eq!(snap_before.active_paths.len(), 2);
        assert_eq!(snap_before.inflight_frames, 0);

        // Detaching an idle path updates failover_count and active paths cleanly.
        bond.mark_path_dead(PathId(2)).await.unwrap();
        let snap_after = bond.snapshot().await.unwrap();
        assert_eq!(snap_after.active_paths, vec![PathId(1)]);
        assert_eq!(snap_after.failover_count, 1);
        bond.shutdown().await.unwrap();
    }
}
