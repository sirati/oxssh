//! Lock-free, single-owner actor-based multiplexer pool (`MuxPool`).
//!
//! All mutable slot state (`Vec<SlotState>`) is owned exclusively by a single
//! Tokio dispatcher actor task communicating via typed `mpsc`, `oneshot`, and
//! `watch` channels plus lock-free atomics for reader/queue counters.
//!
//! Spreading whole datagrams across `N` (default 20) independent TCP or SSH2
//! `direct-tcpip` streams with stall-aware `LeastQueued` slot selection and
//! strict interactive priority (`port_idx = 0` over `port_idx != 0`) prevents
//! single-stream TCP head-of-line blocking. Congested or dead links are skipped
//! immediately via non-blocking `try_send` onto small bounded per-link queues
//! (`LINK_QUEUE_CAP = 32`), dropping packets when all links are saturated so
//! real UDP/QUIC congestion control semantics are preserved.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use oxssh_core::{DEFAULT_UDPMUX_LINKS, OxError, Result};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, MissedTickBehavior};
use tracing::{debug, warn};

use crate::frame::{
    Frame, HEADER_LEN, Hello, KIND_DATA, KIND_TELEMETRY, MAX_PAYLOAD, MAX_SLOTS, MuxTelemetry,
    SESSION_TOKEN_LEN, kind_of, read_frame_bounded, write_hello,
};

/// Type-erased async reader for a mux link half (TCP stream, SSH2 channel, duplex pipe, etc.).
pub type BoxRead = Box<dyn AsyncRead + Unpin + Send + 'static>;

/// Type-erased async writer for a mux link half.
pub type BoxWrite = Box<dyn AsyncWrite + Unpin + Send + 'static>;

/// Outbound frame dispatched into `MuxPool`.
pub type OutboundFrame = Frame;

/// Bounded per-link userspace queue capacity (32 frames), keeping 20-link
/// userspace buffering under ~900 KiB so stalled links trigger early skip/drop
/// rather than multi-megabyte bufferbloat.
pub const LINK_QUEUE_CAP: usize = 32;

/// Bounded per-link queue depth (alias for [`LINK_QUEUE_CAP`] = 32).
pub const DEFAULT_LINK_QUEUE_DEPTH: usize = LINK_QUEUE_CAP;

/// Default periodic interval for emitting `KIND_TELEMETRY` (`MuxTelemetry`) frames.
pub const DEFAULT_TELEMETRY_INTERVAL: Duration = Duration::from_millis(250);

/// Minimum spacing between threshold-triggered `KIND_TELEMETRY` emissions.
const TELEMETRY_THRESHOLD_COOLDOWN: Duration = Duration::from_millis(20);

/// Bounded ingress channel depth into the dispatcher actor.
pub const DEFAULT_DATA_CHANNEL_DEPTH: usize = 4096;

/// Bounded inbound channel depth from link reader tasks to the consumer.
pub const DEFAULT_INBOUND_CHANNEL_DEPTH: usize = 4096;

/// Default single-segment frame budget (fits comfortably inside typical TCP MSS + SSH overhead).
pub const DEFAULT_MAX_FRAME_BYTES: usize = 1400;

/// Default per-link keepalive period for quiet links.
pub const DEFAULT_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);

/// Default minimum reconnect backoff for link supervisors.
pub const DEFAULT_SUPERVISOR_BACKOFF_MIN: Duration = Duration::from_millis(200);

/// Default maximum reconnect backoff for link supervisors.
pub const DEFAULT_SUPERVISOR_BACKOFF_MAX: Duration = Duration::from_secs(5);

/// Default duration a link must stay healthy before resetting reconnect backoff.
pub const DEFAULT_STABLE_RESET_AFTER: Duration = Duration::from_secs(2);

/// Maximum number of queued outbound data frames drained per actor turn before
/// re-checking control commands and link-down events.
const DISPATCH_BURST_LIMIT: usize = 64;

/// Lock-free atomic counters shared with link reader tasks and handles.
#[derive(Default)]
struct SharedCounters {
    seq: Arc<crate::reorder::Sequence>,
    up_count: AtomicUsize,
    recv: AtomicU64,
    recv_bytes: AtomicU64,
    rx_any: AtomicU64,
    ctrl_recv: AtomicU64,
    peak_frame_in: AtomicU64,
    dropped_ingress_full: AtomicU64,
}

/// Internal notifications from link reader/writer tasks back to the dispatcher actor.
enum LinkEvent {
    Down { idx: usize, gen_id: u64 },
}

/// Per-slot mutable state owned exclusively by the dispatcher actor.
struct SlotState {
    gen_id: u64,
    prio_tx: Option<mpsc::Sender<Bytes>>,
    bulk_tx: Option<mpsc::Sender<Bytes>>,
    up: bool,
    queued: Arc<AtomicUsize>,
    sent: u64,
    last_keepalive_sent: u64,
    down_tx: Option<oneshot::Sender<()>>,
    cancel_tx: Option<watch::Sender<bool>>,
}

/// Cheaply cloneable lock-free handle to a running [`MuxPool`] actor.
#[derive(Clone)]
pub struct MuxPoolHandle {
    tx_priority: mpsc::Sender<OutboundFrame>,
    tx_bulk: mpsc::Sender<OutboundFrame>,
    tx_ctrl: mpsc::Sender<PoolCmd>,
    stats_rx: watch::Receiver<MuxStats>,
    telemetry_rx: watch::Receiver<MuxTelemetry>,
    local_telemetry_rx: watch::Receiver<MuxTelemetry>,
    shared: Arc<SharedCounters>,
    num_links: usize,
}

/// Factory for spawning a lock-free actor-based multiplexer pool.
pub struct MuxPool;

struct MuxPoolActor {
    slots: Vec<SlotState>,
    next_slot: usize,
    keepalive_cursor: usize,
    max_frame: usize,
    drop_oversize: bool,
    max_inbound_payload: usize,
    link_queue_depth: usize,
    keepalive_interval: Duration,
    enable_keepalives: bool,
    telemetry_interval: Duration,
    inbound_tx: mpsc::Sender<Frame>,
    event_tx: mpsc::UnboundedSender<LinkEvent>,
    stats_tx: watch::Sender<MuxStats>,
    telemetry_tx: watch::Sender<MuxTelemetry>,
    local_telemetry_tx: watch::Sender<MuxTelemetry>,
    shared: Arc<SharedCounters>,
    sent: u64,
    sent_bytes: u64,
    ctrl_sent: u64,
    dropped_full: u64,
    oversize: u64,
    peak_frame: u64,
    last_sent_telemetry: MuxTelemetry,
    last_telemetry_sent_at: Option<Instant>,
}

/// Built-in [`LinkConnector`] that opens direct TCP streams to `remote`, sets
/// `TCP_NODELAY`, and writes the 24-byte `"QMUX"` [`Hello`] handshake.
#[derive(Clone)]
pub struct TcpLinkConnector {
    remote: SocketAddr,
    session_token: [u8; SESSION_TOKEN_LEN],
    total_slots: u16,
    connect_timeout: Duration,
}

/// Handle managing the set of per-slot supervisor tasks spawned for a pool.
///
/// Dropping this handle automatically signals all supervisor tasks to stop.
pub struct SupervisorGroup {
    stop_tx: watch::Sender<bool>,
    handles: Vec<JoinHandle<()>>,
}

#[cfg(test)]
mod tests;

mod pool_cmd_types;
pub use pool_cmd_types::*;

impl SlotState {
    fn new() -> Self {
        Self {
            gen_id: 0,
            prio_tx: None,
            bulk_tx: None,
            up: false,
            queued: Arc::new(AtomicUsize::new(0)),
            sent: 0,
            last_keepalive_sent: 0,
            down_tx: None,
            cancel_tx: None,
        }
    }
}

mod mux_pool;
mod mux_pool_actor_dispatch_least_queued;
mod mux_pool_actor_install_slot;
mod mux_pool_actor_run;
mod mux_pool_handle;
mod tcp_link_connector;
pub use tcp_link_connector::*;
mod supervise_slot;
pub use supervise_slot::*;
