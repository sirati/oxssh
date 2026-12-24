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
use tokio::sync::{mpsc, oneshot, watch};
use tracing::{debug, trace, warn};

use crate::group::{PathId, PathState};
use crate::scheduler::{
    MultipathScheduler, PathMetrics, ScheduleDecision, SplitPolicy, TrafficClass,
};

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

/// Receiver-generated fast-retransmit request for sequences missing longer than `2 * max_active_rtt`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MissingSeqRequest {
    pub stream_id: u32,
    pub cumulative_ack: u64,
    pub missing_seqs: Vec<u64>,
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
        standby: bool,
        tx: mpsc::Sender<StripeFrame>,
        reply: oneshot::Sender<Result<()>>,
    },
    SetPathStandby {
        path_id: PathId,
        standby: bool,
        reply: oneshot::Sender<Result<()>>,
    },
    SetPathStalled {
        path_id: PathId,
        stalled: bool,
        reply: oneshot::Sender<Result<()>>,
    },
    SetAutoStandbyOnInbound {
        enabled: bool,
        reply: oneshot::Sender<()>,
    },
    SetNonStandbyStalled {
        stalled: bool,
        reply: oneshot::Sender<()>,
    },
    EmitAck {
        reply: oneshot::Sender<()>,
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
    standby_active_tx: watch::Sender<bool>,
    auto_standby_on_inbound: bool,
}

/// Cloneable, lock-free handle to a running [`MultipathBond`] actor.
#[derive(Clone)]
pub struct MultipathBondHandle {
    cmd_tx: mpsc::Sender<BondCmd>,
    inbound_tx: Option<mpsc::Sender<(PathId, StripeFrame)>>,
    closed_path_tx: mpsc::Sender<PathId>,
    standby_active_rx: watch::Receiver<bool>,
}

#[cfg(test)]
mod tests;

mod stripe_frame;
pub use stripe_frame::*;
mod missing_seq_request;
pub use missing_seq_request::*;
mod stripe_ack;
pub use stripe_ack::*;
mod multipath_bond_config;
mod multipath_reorder_buffer;
pub use multipath_bond_config::*;
mod multipath_bond_ack;
mod multipath_bond_command;
mod multipath_bond_handle;
mod multipath_bond_send_on_path;
mod multipath_bond_spawn;
