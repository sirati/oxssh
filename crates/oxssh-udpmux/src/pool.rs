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

impl SharedCounters {
    fn record_rx(&self, frame: &Frame) {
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

impl std::fmt::Debug for MuxPoolHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MuxPoolHandle")
            .field("num_links", &self.num_links)
            .field("up_count", &self.up_count())
            .field("closed", &self.is_closed())
            .finish()
    }
}

impl MuxPoolHandle {
    /// Enable sequencing only on a dedicated, authenticated relay that
    /// announced support in the QUIC setup response.
    pub fn enable_relay_ordering(&self) {
        self.shared.seq.enable();
    }

    pub(crate) fn sequence(&self) -> Arc<crate::reorder::Sequence> {
        self.shared.seq.clone()
    }

    /// Total configured slot count.
    #[inline]
    pub fn num_links(&self) -> usize {
        self.num_links
    }

    /// Current number of live links (lock-free atomic load).
    #[inline]
    pub fn up_count(&self) -> usize {
        self.shared.up_count.load(Ordering::Relaxed)
    }

    /// True if the pool dispatcher actor has exited or shut down.
    #[inline]
    pub fn is_closed(&self) -> bool {
        self.tx_ctrl.is_closed() || (self.tx_priority.is_closed() && self.tx_bulk.is_closed())
    }

    /// Subscribe to live [`MuxStats`] snapshots published by the dispatcher actor.
    pub fn stats_rx(&self) -> watch::Receiver<MuxStats> {
        self.stats_rx.clone()
    }

    /// Subscribe to decoded inbound `KIND_TELEMETRY` ([`MuxTelemetry`]) frames received from the peer.
    pub fn telemetry_rx(&self) -> watch::Receiver<MuxTelemetry> {
        self.telemetry_rx.clone()
    }

    /// Read the most recent [`MuxTelemetry`] received from the remote peer.
    pub fn telemetry(&self) -> MuxTelemetry {
        *self.telemetry_rx.borrow()
    }

    /// Subscribe to local [`MuxTelemetry`] snapshots computed by this pool's dispatcher actor.
    pub fn local_telemetry_rx(&self) -> watch::Receiver<MuxTelemetry> {
        self.local_telemetry_rx.clone()
    }

    /// Read the most recent local [`MuxTelemetry`] snapshot for this pool.
    pub fn local_telemetry(&self) -> MuxTelemetry {
        *self.local_telemetry_rx.borrow()
    }

    /// Force an immediate outbound `KIND_TELEMETRY` frame carrying this pool's current health.
    pub async fn emit_telemetry(&self) -> Result<bool> {
        let (tx, rx) = oneshot::channel();
        self.tx_ctrl
            .send(PoolCmd::EmitTelemetry(tx))
            .await
            .map_err(|_| OxError::ActorClosed("mux pool closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("mux pool dropped telemetry reply".into()))
    }

    /// Read the most recent [`MuxStats`] combined with live lock-free reader counters.
    pub fn stats(&self) -> MuxStats {
        let mut s = *self.stats_rx.borrow();
        s.up_count = self.shared.up_count.load(Ordering::Relaxed);
        s.recv = self.shared.recv.load(Ordering::Relaxed);
        s.recv_bytes = self.shared.recv_bytes.load(Ordering::Relaxed);
        s.rx_any = self.shared.rx_any.load(Ordering::Relaxed);
        s.ctrl_recv = self.shared.ctrl_recv.load(Ordering::Relaxed);
        s.peak_frame_in = self.shared.peak_frame_in.load(Ordering::Relaxed);
        s.dropped_full = s
            .dropped_full
            .saturating_add(self.shared.dropped_ingress_full.load(Ordering::Relaxed));
        s
    }

    /// Synchronize with the dispatcher actor and return an exact up-to-date [`MuxStats`].
    pub async fn flush_stats(&self) -> Result<MuxStats> {
        let (tx, rx) = oneshot::channel();
        self.tx_ctrl
            .send(PoolCmd::FlushStats(tx))
            .await
            .map_err(|_| OxError::ActorClosed("mux pool closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("mux pool dropped stats reply".into()))
    }

    /// Non-blocking enqueue of a frame into the dispatcher actor.
    ///
    /// Frames on `port_idx == 0` are routed to the high-priority interactive ingress queue,
    /// strictly preempting `port_idx != 0` bulk frames.
    ///
    /// Returns `Ok(true)` if accepted, `Ok(false)` if dropped because the ingress
    /// queue was full (UDP drop semantics), or `Err(OxError::ActorClosed)` if shut down.
    pub fn try_send_frame(&self, frame: Frame) -> Result<bool> {
        let frame = self.shared.seq.wrap(frame);
        let tx = if frame.port_idx == 0 {
            &self.tx_priority
        } else {
            &self.tx_bulk
        };
        match tx.try_send(frame) {
            Ok(()) => Ok(true),
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.shared
                    .dropped_ingress_full
                    .fetch_add(1, Ordering::Relaxed);
                Ok(false)
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                Err(OxError::ActorClosed("mux pool closed".into()))
            }
        }
    }

    /// Non-blocking UDP datagram dispatch (on `port_idx = 0`, IPv4 flag = false).
    ///
    /// Drops silently (incrementing `dropped_full`) on ingress saturation to preserve
    /// UDP semantics; returns `Err(OxError::ActorClosed)` only if the pool is closed.
    pub fn try_send_datagram(&self, payload: &[u8]) -> Result<()> {
        let frame = Frame::data(0, Bytes::copy_from_slice(payload), false);
        let _ = self.try_send_frame(frame)?;
        Ok(())
    }

    /// Async send into the dispatcher actor (waits for ingress queue space).
    ///
    /// Routes `port_idx == 0` to the priority ingress queue and `port_idx != 0` to the bulk queue.
    pub async fn send_frame(&self, frame: Frame) -> Result<()> {
        let tx = if frame.port_idx == 0 {
            &self.tx_priority
        } else {
            &self.tx_bulk
        };
        tx.send(frame)
            .await
            .map_err(|_| OxError::ActorClosed("mux pool closed".into()))
    }

    /// Install a freshly connected `(reader, writer)` pair into slot `idx`.
    ///
    /// Returns a `oneshot::Receiver<()>` that resolves as soon as this link fails,
    /// closes, or is replaced.
    pub async fn install_link(
        &self,
        idx: usize,
        reader: BoxRead,
        writer: BoxWrite,
    ) -> Result<oneshot::Receiver<()>> {
        let (down_reply, reply_rx) = oneshot::channel();
        self.tx_ctrl
            .send(PoolCmd::InstallLink {
                idx,
                reader,
                writer,
                down_reply,
            })
            .await
            .map_err(|_| OxError::ActorClosed("mux pool closed".into()))?;
        reply_rx
            .await
            .map_err(|_| OxError::ActorClosed("mux pool dropped install reply".into()))?
    }

    /// Convenience helper to configure `TCP_NODELAY` and install a [`TcpStream`] into slot `idx`.
    pub async fn install_tcp_link(
        &self,
        idx: usize,
        stream: TcpStream,
    ) -> Result<oneshot::Receiver<()>> {
        if let Err(e) = stream.set_nodelay(true) {
            warn!(link = idx, error = %e, "failed to set TCP_NODELAY on mux link");
        }
        let (rd, wr) = stream.into_split();
        self.install_link(idx, Box::new(rd), Box::new(wr)).await
    }

    /// Send a frame directly on slot `idx` without advancing round-robin.
    pub async fn send_on(&self, idx: usize, frame: Frame) -> Result<bool> {
        let (reply, rx) = oneshot::channel();
        self.tx_ctrl
            .send(PoolCmd::SendOn { idx, frame, reply })
            .await
            .map_err(|_| OxError::ActorClosed("mux pool closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("mux pool dropped send_on reply".into()))
    }

    /// Broadcast a control frame (e.g. `Frame::shutdown()`) across every currently live slot.
    pub async fn broadcast(&self, frame: Frame) -> Result<usize> {
        let (reply, rx) = oneshot::channel();
        self.tx_ctrl
            .send(PoolCmd::Broadcast { frame, reply })
            .await
            .map_err(|_| OxError::ActorClosed("mux pool closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("mux pool dropped broadcast reply".into()))
    }

    /// Update the single-segment frame budget dynamically.
    pub async fn set_max_frame(&self, max_frame: usize) -> Result<()> {
        self.tx_ctrl
            .send(PoolCmd::SetMaxFrame(max_frame))
            .await
            .map_err(|_| OxError::ActorClosed("mux pool closed".into()))
    }

    /// Shut down the pool, terminating all link reader/writer tasks and closing the actor.
    pub async fn shutdown(&self) -> Result<()> {
        let _ = self.tx_ctrl.send(PoolCmd::Shutdown).await;
        Ok(())
    }

    /// Wait until at least `min_up` links are online or `timeout` elapses.
    /// Returns the observed live link count.
    pub async fn wait_for_links(&self, min_up: usize, timeout: Duration) -> usize {
        let target = min_up.min(self.num_links);
        let mut rx = self.stats_rx.clone();
        let deadline = Instant::now() + timeout;
        loop {
            let up = self.up_count();
            if up >= target {
                return up;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return self.up_count();
            }
            match tokio::time::timeout(remaining, rx.changed()).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => return self.up_count(),
                Err(_) => return self.up_count(),
            }
        }
    }
}

/// Factory for spawning a lock-free actor-based multiplexer pool.
pub struct MuxPool;

impl MuxPool {
    /// Spawn a new [`MuxPool`] dispatcher actor task.
    ///
    /// Returns the cloneable [`MuxPoolHandle`] and the `mpsc::Receiver<Frame>` carrying
    /// all frames received across the pool's links.
    pub fn spawn(config: MuxPoolConfig) -> Result<(MuxPoolHandle, mpsc::Receiver<Frame>)> {
        if config.num_links == 0 || config.num_links > MAX_SLOTS as usize {
            return Err(OxError::Config(format!(
                "num_links {} must be in 1..={MAX_SLOTS}",
                config.num_links
            )));
        }
        if config.link_queue_depth == 0 {
            return Err(OxError::Config("link_queue_depth must be > 0".into()));
        }
        if config.data_channel_depth == 0 || config.inbound_channel_depth == 0 {
            return Err(OxError::Config(
                "data_channel_depth and inbound_channel_depth must be > 0".into(),
            ));
        }

        let (tx_priority, priority_rx) = mpsc::channel(config.data_channel_depth);
        let (tx_bulk, bulk_rx) = mpsc::channel(config.data_channel_depth);
        let (tx_ctrl, ctrl_rx) = mpsc::channel(256);
        let (inbound_tx, inbound_rx) = mpsc::channel(config.inbound_channel_depth);
        let (event_tx, event_rx) = mpsc::unbounded_channel();

        let initial_stats = MuxStats {
            total_slots: config.num_links,
            ..MuxStats::default()
        };
        let (stats_tx, stats_rx) = watch::channel(initial_stats);
        let (telemetry_tx, telemetry_rx) = watch::channel(MuxTelemetry::default());
        let (local_telemetry_tx, local_telemetry_rx) = watch::channel(MuxTelemetry::default());
        let shared = Arc::new(SharedCounters::default());

        let actor = MuxPoolActor {
            slots: (0..config.num_links).map(|_| SlotState::new()).collect(),
            next_slot: 0,
            keepalive_cursor: 0,
            max_frame: config.max_frame,
            drop_oversize: config.drop_oversize,
            max_inbound_payload: config.max_inbound_payload.min(MAX_PAYLOAD),
            link_queue_depth: config.link_queue_depth,
            keepalive_interval: config.keepalive_interval,
            enable_keepalives: config.enable_keepalives,
            telemetry_interval: config.telemetry_interval,
            inbound_tx,
            event_tx,
            stats_tx,
            telemetry_tx,
            local_telemetry_tx,
            shared: shared.clone(),
            sent: 0,
            sent_bytes: 0,
            ctrl_sent: 0,
            dropped_full: 0,
            oversize: 0,
            peak_frame: 0,
            last_sent_telemetry: MuxTelemetry::default(),
            last_telemetry_sent_at: None,
        };

        tokio::spawn(actor.run(priority_rx, bulk_rx, ctrl_rx, event_rx));

        let handle = MuxPoolHandle {
            tx_priority,
            tx_bulk,
            tx_ctrl,
            stats_rx,
            telemetry_rx,
            local_telemetry_rx,
            shared,
            num_links: config.num_links,
        };

        Ok((handle, inbound_rx))
    }
}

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

impl MuxPoolActor {
    async fn run(
        mut self,
        mut priority_rx: mpsc::Receiver<OutboundFrame>,
        mut bulk_rx: mpsc::Receiver<OutboundFrame>,
        mut ctrl_rx: mpsc::Receiver<PoolCmd>,
        mut event_rx: mpsc::UnboundedReceiver<LinkEvent>,
    ) {
        let mut keepalive_timer = if self.enable_keepalives && !self.keepalive_interval.is_zero() {
            let step = (self.keepalive_interval / (self.slots.len() as u32).max(1))
                .max(Duration::from_millis(5));
            let mut iv = tokio::time::interval_at(Instant::now() + step, step);
            iv.set_missed_tick_behavior(MissedTickBehavior::Skip);
            Some(iv)
        } else {
            None
        };

        let mut telemetry_timer = if !self.telemetry_interval.is_zero() {
            let step = self.telemetry_interval.max(Duration::from_millis(10));
            let mut iv = tokio::time::interval_at(Instant::now() + step, step);
            iv.set_missed_tick_behavior(MissedTickBehavior::Skip);
            Some(iv)
        } else {
            None
        };

        let mut stats_timer = tokio::time::interval_at(
            Instant::now() + Duration::from_millis(50),
            Duration::from_millis(50),
        );
        stats_timer.set_missed_tick_behavior(MissedTickBehavior::Skip);

        let mut ctrl_closed = false;
        let mut prio_closed = false;
        let mut bulk_closed = false;

        loop {
            if ctrl_closed && prio_closed && bulk_closed {
                break;
            }

            tokio::select! {
                biased;

                maybe_cmd = ctrl_rx.recv(), if !ctrl_closed => {
                    match maybe_cmd {
                        Some(PoolCmd::Shutdown) => {
                            self.teardown_all_slots();
                            self.publish_stats();
                            break;
                        }
                        Some(PoolCmd::FlushStats(reply)) => {
                            while let Ok(frame) = priority_rx.try_recv() {
                                self.dispatch_least_queued(frame);
                            }
                            while let Ok(frame) = bulk_rx.try_recv() {
                                while let Ok(prio) = priority_rx.try_recv() {
                                    self.dispatch_least_queued(prio);
                                }
                                self.dispatch_least_queued(frame);
                            }
                            let snap = self.snapshot_stats();
                            self.stats_tx.send_replace(snap);
                            let _ = reply.send(snap);
                        }
                        Some(cmd) => self.handle_cmd(cmd),
                        None => {
                            ctrl_closed = true;
                        }
                    }
                }

                Some(ev) = event_rx.recv() => {
                    self.handle_event(ev);
                }

                // Strict interactive priority: always drain port_idx == 0 ahead of port_idx != 0.
                maybe_frame = priority_rx.recv(), if !prio_closed => {
                    match maybe_frame {
                        Some(frame) => {
                            self.dispatch_least_queued(frame);
                            for _ in 1..DISPATCH_BURST_LIMIT {
                                match priority_rx.try_recv() {
                                    Ok(next) => self.dispatch_least_queued(next),
                                    Err(mpsc::error::TryRecvError::Empty) => break,
                                    Err(mpsc::error::TryRecvError::Disconnected) => {
                                        prio_closed = true;
                                        break;
                                    }
                                }
                            }
                        }
                        None => {
                            prio_closed = true;
                        }
                    }
                }

                maybe_bulk = bulk_rx.recv(), if !bulk_closed => {
                    match maybe_bulk {
                        Some(frame) => {
                            self.dispatch_least_queued(frame);
                            for _ in 1..DISPATCH_BURST_LIMIT {
                                // Preempt bulk burst immediately if interactive traffic arrives.
                                if !prio_closed {
                                    while let Ok(prio) = priority_rx.try_recv() {
                                        self.dispatch_least_queued(prio);
                                    }
                                }
                                match bulk_rx.try_recv() {
                                    Ok(next) => self.dispatch_least_queued(next),
                                    Err(mpsc::error::TryRecvError::Empty) => break,
                                    Err(mpsc::error::TryRecvError::Disconnected) => {
                                        bulk_closed = true;
                                        break;
                                    }
                                }
                            }
                        }
                        None => {
                            bulk_closed = true;
                        }
                    }
                }

                _ = async {
                    match keepalive_timer.as_mut() {
                        Some(iv) => { iv.tick().await; }
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    self.tick_keepalive();
                }

                _ = async {
                    match telemetry_timer.as_mut() {
                        Some(iv) => { iv.tick().await; }
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    self.maybe_emit_telemetry(false);
                }

                _ = stats_timer.tick() => {
                    self.publish_stats();
                }
            }
        }

        self.teardown_all_slots();
        self.publish_stats();
    }

    fn handle_cmd(&mut self, cmd: PoolCmd) {
        match cmd {
            PoolCmd::InstallLink {
                idx,
                reader,
                writer,
                down_reply,
            } => {
                let res = self.install_slot(idx, reader, writer);
                let _ = down_reply.send(res);
                self.publish_stats();
            }
            PoolCmd::SendOn { idx, frame, reply } => {
                let ok = self.send_on_slot(idx, &frame);
                let _ = reply.send(ok);
                self.publish_stats();
            }
            PoolCmd::Broadcast { frame, reply } => {
                let mut delivered = 0usize;
                for idx in 0..self.slots.len() {
                    if self.send_on_slot(idx, &frame) {
                        delivered += 1;
                    }
                }
                let _ = reply.send(delivered);
                self.publish_stats();
            }
            PoolCmd::SetMaxFrame(n) => {
                self.max_frame = n.max(HEADER_LEN);
            }
            PoolCmd::FlushStats(reply) => {
                let snap = self.snapshot_stats();
                self.stats_tx.send_replace(snap);
                let _ = reply.send(snap);
            }
            PoolCmd::EmitTelemetry(reply) => {
                let sent = self.emit_telemetry_now();
                let _ = reply.send(sent);
            }
            PoolCmd::Shutdown => {
                self.teardown_all_slots();
                self.publish_stats();
            }
        }
    }

    fn handle_event(&mut self, ev: LinkEvent) {
        match ev {
            LinkEvent::Down { idx, gen_id } => {
                if let Some(slot) = self.slots.get_mut(idx)
                    && slot.gen_id == gen_id
                {
                    self.mark_slot_down(idx);
                    self.publish_stats();
                    self.maybe_emit_telemetry(true);
                }
            }
        }
    }

    fn install_slot(
        &mut self,
        idx: usize,
        mut reader: BoxRead,
        mut writer: BoxWrite,
    ) -> Result<oneshot::Receiver<()>> {
        if idx >= self.slots.len() {
            return Err(OxError::Protocol(format!(
                "slot index {idx} out of bounds for pool size {}",
                self.slots.len()
            )));
        }

        // Cancel and cleanly close any previous link occupying this slot.
        if self.slots[idx].up || self.slots[idx].cancel_tx.is_some() {
            self.mark_slot_down(idx);
        }

        let (down_tx, down_rx) = oneshot::channel();
        let (cancel_tx, cancel_rx_writer) = watch::channel(false);
        let cancel_rx_reader = cancel_tx.subscribe();
        let (prio_tx, mut prio_rx) = mpsc::channel::<Bytes>(self.link_queue_depth);
        let (bulk_tx, mut bulk_rx) = mpsc::channel::<Bytes>(self.link_queue_depth);
        let queued = Arc::new(AtomicUsize::new(0));

        let slot = &mut self.slots[idx];
        slot.gen_id = slot.gen_id.wrapping_add(1);
        let gen_id = slot.gen_id;
        slot.prio_tx = Some(prio_tx);
        slot.bulk_tx = Some(bulk_tx);
        slot.up = true;
        slot.queued = queued.clone();
        slot.last_keepalive_sent = slot.sent;
        slot.down_tx = Some(down_tx);
        slot.cancel_tx = Some(cancel_tx);
        self.recount_up();

        // Spawn link writer task (strict priority: `prio_rx` always drains ahead of `bulk_rx`).
        let w_event_tx = self.event_tx.clone();
        let w_queued = queued;
        let mut w_cancel = cancel_rx_writer;
        tokio::spawn(async move {
            loop {
                let next_buf = tokio::select! {
                    biased;
                    res = w_cancel.changed() => {
                        if res.is_err() || *w_cancel.borrow() {
                            break;
                        }
                        continue;
                    }
                    maybe = prio_rx.recv() => maybe,
                    maybe = bulk_rx.recv() => maybe,
                };
                let Some(buf) = next_buf else {
                    break;
                };
                let write_res = tokio::select! {
                    biased;
                    res = w_cancel.changed() => {
                        if res.is_err() || *w_cancel.borrow() {
                            break;
                        }
                        continue;
                    }
                    res = writer.write_all(&buf) => res,
                };
                w_queued.fetch_sub(1, Ordering::Relaxed);
                if let Err(e) = write_res {
                    debug!(link = idx, gen_id, error = %e, "mux link write failed");
                    break;
                }
                if prio_rx.is_empty() && bulk_rx.is_empty() {
                    let flush_res = tokio::select! {
                        biased;
                        res = w_cancel.changed() => {
                            if res.is_err() || *w_cancel.borrow() {
                                break;
                            }
                            continue;
                        }
                        res = writer.flush() => res,
                    };
                    if let Err(e) = flush_res {
                        debug!(link = idx, gen_id, error = %e, "mux link flush failed");
                        break;
                    }
                }
            }
            let _ = w_event_tx.send(LinkEvent::Down { idx, gen_id });
        });

        // Spawn link reader task.
        let r_event_tx = self.event_tx.clone();
        let r_inbound = self.inbound_tx.clone();
        let r_telemetry = self.telemetry_tx.clone();
        let r_shared = self.shared.clone();
        let max_inbound_payload = self.max_inbound_payload;
        let mut r_cancel = cancel_rx_reader;
        tokio::spawn(async move {
            loop {
                let read_res = tokio::select! {
                    biased;
                    res = r_cancel.changed() => {
                        if res.is_err() || *r_cancel.borrow() {
                            break;
                        }
                        continue;
                    }
                    res = read_frame_bounded(&mut reader, max_inbound_payload) => res,
                };
                match read_res {
                    Ok(frame) => {
                        r_shared.record_rx(&frame);
                        if kind_of(frame.kind) == KIND_TELEMETRY {
                            if let Ok(tel) = MuxTelemetry::decode(&frame.payload) {
                                r_telemetry.send_replace(tel);
                            } else {
                                debug!(
                                    link = idx,
                                    len = frame.payload.len(),
                                    "ignoring non-standard KIND_TELEMETRY payload"
                                );
                            }
                            continue;
                        }
                        let delivered = tokio::select! {
                            biased;
                            res = r_cancel.changed() => {
                                if res.is_err() || *r_cancel.borrow() {
                                    break;
                                }
                                continue;
                            }
                            res = r_inbound.send(frame) => res,
                        };
                        if delivered.is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        debug!(link = idx, gen_id, error = %e, "mux link read ended");
                        break;
                    }
                }
            }
            let _ = r_event_tx.send(LinkEvent::Down { idx, gen_id });
        });

        Ok(down_rx)
    }

    fn mark_slot_down(&mut self, idx: usize) {
        let slot = &mut self.slots[idx];
        slot.up = false;
        slot.prio_tx = None;
        slot.bulk_tx = None;
        if let Some(cancel) = slot.cancel_tx.take() {
            let _ = cancel.send(true);
        }
        if let Some(down_tx) = slot.down_tx.take() {
            let _ = down_tx.send(());
        }
        self.recount_up();
    }

    fn teardown_all_slots(&mut self) {
        for idx in 0..self.slots.len() {
            self.mark_slot_down(idx);
        }
    }

    fn recount_up(&self) {
        let up = self.slots.iter().filter(|s| s.up).count();
        self.shared.up_count.store(up, Ordering::Relaxed);
    }

    /// Select the least-queued up link slot (preferring lowest active queue depth and
    /// highest channel `tx.capacity()`, breaking ties round-robin starting at `self.next_slot`)
    /// so stalled or congested TCP links are skipped immediately.
    fn select_least_queued_slot(
        &self,
        is_prio: bool,
        excluded: &[bool; MAX_SLOTS as usize],
    ) -> Option<usize> {
        let len = self.slots.len();
        if len == 0 {
            return None;
        }
        let start = self.next_slot % len;
        let mut best: Option<(usize, usize, usize)> = None; // (idx, load, capacity)

        for probe in 0..len {
            let idx = (start + probe) % len;
            if excluded[idx] || !self.slots[idx].up {
                continue;
            }
            let tx = if is_prio {
                self.slots[idx].prio_tx.as_ref()
            } else {
                self.slots[idx].bulk_tx.as_ref()
            };
            let Some(tx) = tx else {
                continue;
            };
            let cap = tx.capacity();
            if cap == 0 {
                continue;
            }
            let load = self.slots[idx].queued.load(Ordering::Relaxed);
            let better = match best {
                None => true,
                Some((_, best_load, best_cap)) => {
                    load < best_load || (load == best_load && cap > best_cap)
                }
            };
            if better {
                best = Some((idx, load, cap));
                // Fast-path exit: an idle link with full capacity is optimal!
                if load == 0 && cap >= self.link_queue_depth {
                    break;
                }
            }
        }

        best.map(|(idx, _, _)| idx)
    }

    fn dispatch_least_queued(&mut self, frame: Frame) {
        let Ok(encoded) = frame.encode() else {
            self.oversize += 1;
            self.dropped_full += 1;
            self.maybe_emit_telemetry(true);
            return;
        };

        self.peak_frame = self.peak_frame.max(encoded.len() as u64);

        if encoded.len() > self.max_frame {
            self.oversize += 1;
            if self.oversize % 256 == 1 {
                warn!(
                    size = encoded.len(),
                    max = self.max_frame,
                    count = self.oversize,
                    drop = self.drop_oversize,
                    "mux datagram exceeds single-segment frame budget"
                );
            }
            if self.drop_oversize {
                self.dropped_full += 1;
                self.maybe_emit_telemetry(true);
                return;
            }
        }

        let len = self.slots.len();
        let is_prio = frame.port_idx == 0
            || !matches!(
                kind_of(frame.kind),
                KIND_DATA | crate::frame::KIND_SEQUENCED
            );
        let mut excluded = [false; MAX_SLOTS as usize];

        while let Some(idx) = self.select_least_queued_slot(is_prio, &excluded) {
            excluded[idx] = true;
            let try_res = {
                let tx = if is_prio {
                    self.slots[idx].prio_tx.as_ref()
                } else {
                    self.slots[idx].bulk_tx.as_ref()
                };
                match tx {
                    Some(tx) => tx.try_send(encoded.clone()),
                    None => continue,
                }
            };
            match try_res {
                Ok(()) => {
                    self.next_slot = (idx + 1) % len;
                    let slot = &mut self.slots[idx];
                    slot.queued.fetch_add(1, Ordering::Relaxed);
                    if matches!(
                        kind_of(frame.kind),
                        KIND_DATA | crate::frame::KIND_SEQUENCED
                    ) {
                        slot.sent += 1;
                        self.sent += 1;
                        self.sent_bytes += frame.payload.len() as u64;
                    } else {
                        self.ctrl_sent += 1;
                    }
                    return;
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    continue;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    self.mark_slot_down(idx);
                    self.maybe_emit_telemetry(true);
                    continue;
                }
            }
        }

        self.dropped_full += 1;
        self.maybe_emit_telemetry(true);
        if self.dropped_full % 4096 == 1 {
            if self.shared.up_count.load(Ordering::Relaxed) == 0 {
                debug!(
                    dropped = self.dropped_full,
                    "all mux links down; dropping datagram"
                );
            } else {
                warn!(
                    dropped = self.dropped_full,
                    "all mux links saturated; dropping datagram"
                );
            }
        }
    }

    fn send_on_slot(&mut self, idx: usize, frame: &Frame) -> bool {
        let Some(slot) = self.slots.get(idx) else {
            return false;
        };
        if !slot.up {
            return false;
        }
        let Ok(encoded) = frame.encode() else {
            return false;
        };
        let is_prio = frame.port_idx == 0
            || !matches!(
                kind_of(frame.kind),
                KIND_DATA | crate::frame::KIND_SEQUENCED
            );
        let try_res = match if is_prio {
            slot.prio_tx.as_ref()
        } else {
            slot.bulk_tx.as_ref()
        } {
            Some(tx) => tx.try_send(encoded),
            None => return false,
        };
        match try_res {
            Ok(()) => {
                self.slots[idx].queued.fetch_add(1, Ordering::Relaxed);
                if matches!(
                    kind_of(frame.kind),
                    KIND_DATA | crate::frame::KIND_SEQUENCED
                ) {
                    self.slots[idx].sent += 1;
                    self.sent += 1;
                    self.sent_bytes += frame.payload.len() as u64;
                } else {
                    self.ctrl_sent += 1;
                }
                true
            }
            Err(mpsc::error::TrySendError::Full(_)) => false,
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.mark_slot_down(idx);
                false
            }
        }
    }

    fn compute_local_telemetry(&self) -> MuxTelemetry {
        let stall_threshold = (self.link_queue_depth / 2).max(1);
        let mut active_links = 0usize;
        let mut stalled_slots = 0usize;
        let mut max_queue_depth = 0usize;

        for slot in &self.slots {
            if !slot.up {
                continue;
            }
            active_links += 1;
            let q = slot.queued.load(Ordering::Relaxed);
            max_queue_depth = max_queue_depth.max(q);
            let prio_full = slot.prio_tx.as_ref().is_some_and(|tx| tx.capacity() == 0);
            let bulk_full = slot.bulk_tx.as_ref().is_some_and(|tx| tx.capacity() == 0);
            if q >= stall_threshold || prio_full || bulk_full {
                stalled_slots += 1;
            }
        }

        MuxTelemetry {
            dropped_full: self
                .dropped_full
                .saturating_add(self.shared.dropped_ingress_full.load(Ordering::Relaxed)),
            stalled_slots: stalled_slots.min(u16::MAX as usize) as u16,
            max_queue_depth: max_queue_depth.min(u16::MAX as usize) as u16,
            active_links: active_links.min(u16::MAX as usize) as u16,
        }
    }

    fn emit_telemetry_now(&mut self) -> bool {
        let tel = self.compute_local_telemetry();
        self.local_telemetry_tx.send_replace(tel);
        if tel.active_links == 0 {
            return false;
        }
        let frame = tel.to_frame();
        let excluded = [false; MAX_SLOTS as usize];
        let Some(idx) = self.select_least_queued_slot(true, &excluded) else {
            return false;
        };
        if self.send_on_slot(idx, &frame) {
            self.last_sent_telemetry = tel;
            self.last_telemetry_sent_at = Some(Instant::now());
            true
        } else {
            false
        }
    }

    fn maybe_emit_telemetry(&mut self, threshold_event: bool) {
        let tel = self.compute_local_telemetry();
        self.local_telemetry_tx.send_replace(tel);
        if tel.active_links == 0 {
            return;
        }
        if threshold_event {
            let significant = tel.dropped_full > self.last_sent_telemetry.dropped_full
                || tel.stalled_slots > self.last_sent_telemetry.stalled_slots
                || tel.active_links < self.last_sent_telemetry.active_links;
            if !significant {
                return;
            }
            if self
                .last_telemetry_sent_at
                .is_some_and(|t| t.elapsed() < TELEMETRY_THRESHOLD_COOLDOWN)
            {
                return;
            }
        }
        let frame = tel.to_frame();
        let excluded = [false; MAX_SLOTS as usize];
        if let Some(idx) = self.select_least_queued_slot(true, &excluded)
            && self.send_on_slot(idx, &frame)
        {
            self.last_sent_telemetry = tel;
            self.last_telemetry_sent_at = Some(Instant::now());
        }
    }

    fn tick_keepalive(&mut self) {
        if self.slots.is_empty() {
            return;
        }
        let idx = self.keepalive_cursor;
        self.keepalive_cursor = (self.keepalive_cursor + 1) % self.slots.len();

        let slot = &mut self.slots[idx];
        if !slot.up {
            return;
        }
        if slot.sent != slot.last_keepalive_sent {
            // Link carried real data since its previous beat: skip keepalive.
            slot.last_keepalive_sent = slot.sent;
            return;
        }

        let _ = self.send_on_slot(idx, &Frame::keepalive());
    }

    fn snapshot_stats(&self) -> MuxStats {
        let mut up_count = 0usize;
        let mut total_queued = 0usize;
        for slot in &self.slots {
            if slot.up {
                up_count += 1;
                total_queued += slot.queued.load(Ordering::Relaxed);
            }
        }
        let mean_queue = if up_count == 0 {
            0.0
        } else {
            total_queued as f64 / up_count as f64
        };
        MuxStats {
            total_slots: self.slots.len(),
            up_count,
            sent: self.sent,
            sent_bytes: self.sent_bytes,
            recv: self.shared.recv.load(Ordering::Relaxed),
            recv_bytes: self.shared.recv_bytes.load(Ordering::Relaxed),
            rx_any: self.shared.rx_any.load(Ordering::Relaxed),
            ctrl_sent: self.ctrl_sent,
            ctrl_recv: self.shared.ctrl_recv.load(Ordering::Relaxed),
            dropped_full: self.dropped_full,
            oversize: self.oversize,
            mean_queue,
            peak_frame: self.peak_frame,
            peak_frame_in: self.shared.peak_frame_in.load(Ordering::Relaxed),
        }
    }

    fn publish_stats(&self) {
        self.stats_tx.send_replace(self.snapshot_stats());
        self.local_telemetry_tx
            .send_replace(self.compute_local_telemetry());
    }
}

/// Abstract factory for establishing one parallel mux link slot (e.g. plain TCP
/// or an in-process SSH2 `direct-tcpip` channel).
pub trait LinkConnector: Send + Sync + 'static {
    fn connect_slot(
        &self,
        slot_idx: usize,
    ) -> impl Future<Output = Result<(BoxRead, BoxWrite)>> + Send;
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

impl std::fmt::Debug for TcpLinkConnector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TcpLinkConnector")
            .field("remote", &self.remote)
            .field("total_slots", &self.total_slots)
            .field("connect_timeout", &self.connect_timeout)
            .finish_non_exhaustive()
    }
}

impl TcpLinkConnector {
    pub fn new(
        remote: SocketAddr,
        session_token: [u8; SESSION_TOKEN_LEN],
        total_slots: u16,
    ) -> Self {
        Self {
            remote,
            session_token,
            total_slots,
            connect_timeout: Duration::from_secs(10),
        }
    }

    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }
}

impl LinkConnector for TcpLinkConnector {
    async fn connect_slot(&self, slot_idx: usize) -> Result<(BoxRead, BoxWrite)> {
        let mut stream = tokio::time::timeout(self.connect_timeout, TcpStream::connect(self.remote))
            .await
            .map_err(|_| {
                OxError::Timeout(format!(
                    "TCP connect timeout for slot {slot_idx} to {}",
                    self.remote
                ))
            })??;
        let _ = stream.set_nodelay(true);
        let hello = Hello::new(self.session_token, slot_idx as u16, self.total_slots)?;
        write_hello(&mut stream, &hello).await?;
        let (rd, wr) = stream.into_split();
        Ok((Box::new(rd), Box::new(wr)))
    }
}

/// Tuning parameters for per-slot link reconnect supervisors.
#[derive(Debug, Clone)]
pub struct SupervisorConfig {
    /// Initial reconnect delay after failure or disconnect (default: 200ms).
    pub backoff_min: Duration,
    /// Upper cap on exponential reconnect backoff (default: 5s).
    pub backoff_max: Duration,
    /// Duration a link must stay up before resetting backoff to `backoff_min`.
    pub stable_reset_after: Duration,
    /// Optional cap on simultaneous in-flight handshakes (useful to stay under
    /// remote `sshd` `MaxStartups` limits).
    pub max_concurrent_connects: Option<usize>,
}

impl Default for SupervisorConfig {
    fn default() -> Self {
        Self {
            backoff_min: DEFAULT_SUPERVISOR_BACKOFF_MIN,
            backoff_max: DEFAULT_SUPERVISOR_BACKOFF_MAX,
            stable_reset_after: DEFAULT_STABLE_RESET_AFTER,
            max_concurrent_connects: None,
        }
    }
}

/// Handle managing the set of per-slot supervisor tasks spawned for a pool.
///
/// Dropping this handle automatically signals all supervisor tasks to stop.
pub struct SupervisorGroup {
    stop_tx: watch::Sender<bool>,
    handles: Vec<JoinHandle<()>>,
}

impl SupervisorGroup {
    /// Signal all supervisors to exit without waiting.
    pub fn stop(&self) {
        let _ = self.stop_tx.send(true);
    }

    /// Signal all supervisors to exit and wait for every task to finish.
    pub async fn shutdown(mut self) {
        let _ = self.stop_tx.send(true);
        for handle in self.handles.drain(..) {
            let _ = handle.await;
        }
    }
}

impl Drop for SupervisorGroup {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
    }
}

/// Spawn `num_links` independent link supervisor tasks with default exponential
/// backoff (200ms -> 5s) that reconnect dead links transparently without disturbing
/// other live slots.
pub fn spawn_link_supervisors<C: LinkConnector>(
    handle: MuxPoolHandle,
    connector: Arc<C>,
    num_links: usize,
) -> SupervisorGroup {
    spawn_link_supervisors_with_config(handle, connector, num_links, SupervisorConfig::default())
}

/// Spawn `num_links` independent link supervisor tasks with custom [`SupervisorConfig`].
pub fn spawn_link_supervisors_with_config<C: LinkConnector>(
    handle: MuxPoolHandle,
    connector: Arc<C>,
    num_links: usize,
    config: SupervisorConfig,
) -> SupervisorGroup {
    let (stop_tx, _) = watch::channel(false);
    let gate = config
        .max_concurrent_connects
        .filter(|&n| n > 0)
        .map(|n| Arc::new(Semaphore::new(n)));

    let mut handles = Vec::with_capacity(num_links);
    for slot_idx in 0..num_links {
        let h = handle.clone();
        let conn = connector.clone();
        let cfg = config.clone();
        let stop_rx = stop_tx.subscribe();
        let gate_clone = gate.clone();
        handles.push(tokio::spawn(supervise_slot(
            slot_idx, h, conn, cfg, gate_clone, stop_rx,
        )));
    }

    SupervisorGroup { stop_tx, handles }
}

async fn supervise_slot<C: LinkConnector>(
    slot_idx: usize,
    handle: MuxPoolHandle,
    connector: Arc<C>,
    config: SupervisorConfig,
    gate: Option<Arc<Semaphore>>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let backoff_min = config.backoff_min.max(Duration::from_millis(1));
    let backoff_max = config.backoff_max.max(backoff_min);
    let mut backoff = backoff_min;

    loop {
        if *stop_rx.borrow() || handle.is_closed() {
            break;
        }

        let _permit = if let Some(ref sem) = gate {
            let acquired = tokio::select! {
                biased;
                res = stop_rx.changed() => {
                    if res.is_err() || *stop_rx.borrow() {
                        break;
                    }
                    continue;
                }
                res = sem.acquire() => res,
            };
            match acquired {
                Ok(p) => Some(p),
                Err(_) => break,
            }
        } else {
            None
        };

        let connect_res = tokio::select! {
            biased;
            res = stop_rx.changed() => {
                if res.is_err() || *stop_rx.borrow() {
                    break;
                }
                continue;
            }
            res = connector.connect_slot(slot_idx) => res,
        };

        drop(_permit);

        match connect_res {
            Ok((reader, writer)) => {
                let connected_at = Instant::now();
                match handle.install_link(slot_idx, reader, writer).await {
                    Ok(down_rx) => {
                        debug!(slot = slot_idx, "mux link connected");
                        tokio::select! {
                            biased;
                            res = stop_rx.changed() => {
                                if res.is_err() || *stop_rx.borrow() {
                                    break;
                                }
                            }
                            _ = down_rx => {
                                debug!(slot = slot_idx, "mux link went down; scheduling reconnect");
                            }
                        }
                        if *stop_rx.borrow() || handle.is_closed() {
                            break;
                        }
                        if connected_at.elapsed() >= config.stable_reset_after {
                            backoff = backoff_min;
                        }
                    }
                    Err(_) => {
                        // Pool has shut down.
                        break;
                    }
                }
            }
            Err(e) => {
                debug!(slot = slot_idx, error = %e, ?backoff, "mux link connect failed");
            }
        }

        // Sleep for `backoff`, exiting immediately if stopped.
        tokio::select! {
            biased;
            res = stop_rx.changed() => {
                if res.is_err() || *stop_rx.borrow() {
                    break;
                }
            }
            _ = tokio::time::sleep(backoff) => {}
        }

        backoff = backoff.saturating_mul(2).min(backoff_max);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{KIND_KEEPALIVE, random_session_token, read_hello};
    use std::collections::HashSet;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::ReadBuf;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn twenty_links_carry_1000_datagrams_with_zero_drops() {
        const LINKS: usize = 20;
        const COUNT: usize = 1000;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let token = random_session_token();

        let (server_pool, mut server_rx) = MuxPool::spawn(MuxPoolConfig {
            num_links: LINKS,
            enable_keepalives: false,
            ..Default::default()
        })
        .unwrap();

        // Accept server-side links.
        let srv_pool_accept = server_pool.clone();
        let accept_task = tokio::spawn(async move {
            for _ in 0..LINKS {
                let (mut stream, _) = listener.accept().await.unwrap();
                let hello = read_hello(&mut stream).await.unwrap();
                assert_eq!(hello.session_token, token);
                assert_eq!(hello.total_slots as usize, LINKS);
                let _link = srv_pool_accept
                    .install_tcp_link(hello.slot_idx as usize, stream)
                    .await
                    .unwrap();
            }
        });

        let (client_pool, mut client_rx) = MuxPool::spawn(MuxPoolConfig {
            num_links: LINKS,
            enable_keepalives: false,
            ..Default::default()
        })
        .unwrap();

        let connector = Arc::new(TcpLinkConnector::new(addr, token, LINKS as u16));
        let supervisors = spawn_link_supervisors(client_pool.clone(), connector, LINKS);

        assert_eq!(
            client_pool.wait_for_links(LINKS, Duration::from_secs(5)).await,
            LINKS
        );
        assert_eq!(
            server_pool.wait_for_links(LINKS, Duration::from_secs(5)).await,
            LINKS
        );
        accept_task.await.unwrap();

        // Send 1,000 tagged datagrams client -> server.
        for seq in 0..COUNT as u32 {
            let mut payload = vec![0u8; 64];
            payload[0..4].copy_from_slice(&seq.to_be_bytes());
            client_pool
                .send_frame(Frame::data(0, Bytes::from(payload), false))
                .await
                .unwrap();
        }

        // Receive all 1,000 datagrams on the server side (order may vary across links)
        // and echo them back server -> client.
        let mut seen_server = HashSet::with_capacity(COUNT);
        for _ in 0..COUNT {
            let frame = tokio::time::timeout(Duration::from_secs(5), server_rx.recv())
                .await
                .expect("server recv timed out")
                .expect("server inbound closed");
            assert_eq!(frame.kind_base(), KIND_DATA);
            assert_eq!(frame.payload.len(), 64);
            let seq = u32::from_be_bytes(frame.payload[0..4].try_into().unwrap());
            assert!(seen_server.insert(seq), "duplicate seq {seq}");
            server_pool.send_frame(frame).await.unwrap();
        }
        assert_eq!(seen_server.len(), COUNT);

        // Verify all 1,000 echoes arrive back at client with 0 drops.
        let mut seen_client = HashSet::with_capacity(COUNT);
        for _ in 0..COUNT {
            let frame = tokio::time::timeout(Duration::from_secs(5), client_rx.recv())
                .await
                .expect("client recv timed out")
                .expect("client inbound closed");
            let seq = u32::from_be_bytes(frame.payload[0..4].try_into().unwrap());
            assert!(seen_client.insert(seq), "duplicate echo seq {seq}");
        }
        assert_eq!(seen_client.len(), COUNT);

        let c_stats = client_pool.flush_stats().await.unwrap();
        let s_stats = server_pool.flush_stats().await.unwrap();
        assert_eq!(c_stats.sent, COUNT as u64);
        assert_eq!(c_stats.recv, COUNT as u64);
        assert_eq!(c_stats.dropped_full, 0);
        assert_eq!(s_stats.sent, COUNT as u64);
        assert_eq!(s_stats.recv, COUNT as u64);
        assert_eq!(s_stats.dropped_full, 0);

        supervisors.shutdown().await;
        client_pool.shutdown().await.unwrap();
        server_pool.shutdown().await.unwrap();
    }

    /// Lock-free killable stream wrapper for deterministic mid-stream link-death testing.
    struct KillableHalf<T> {
        inner: T,
        my_gen: u64,
        kill_rx: watch::Receiver<u64>,
    }

    impl<T: AsyncRead + Unpin> AsyncRead for KillableHalf<T> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            if *self.kill_rx.borrow() >= self.my_gen {
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    "simulated link kill",
                )));
            }
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl<T: AsyncWrite + Unpin> AsyncWrite for KillableHalf<T> {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            if *self.kill_rx.borrow() >= self.my_gen {
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "simulated link kill",
                )));
            }
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            if *self.kill_rx.borrow() >= self.my_gen {
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "simulated link kill",
                )));
            }
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    struct KillableTcpConnector {
        inner: TcpLinkConnector,
        connect_counts: Arc<Vec<AtomicU64>>,
        kill_txs: Arc<Vec<watch::Sender<u64>>>,
    }

    impl LinkConnector for KillableTcpConnector {
        async fn connect_slot(&self, slot_idx: usize) -> Result<(BoxRead, BoxWrite)> {
            let my_gen = self.connect_counts[slot_idx].fetch_add(1, Ordering::SeqCst) + 1;
            let (rd, wr) = self.inner.connect_slot(slot_idx).await?;
            let kill_rx_r = self.kill_txs[slot_idx].subscribe();
            let kill_rx_w = self.kill_txs[slot_idx].subscribe();
            Ok((
                Box::new(KillableHalf {
                    inner: rd,
                    my_gen,
                    kill_rx: kill_rx_r,
                }),
                Box::new(KillableHalf {
                    inner: wr,
                    my_gen,
                    kill_rx: kill_rx_w,
                }),
            ))
        }
    }

    #[tokio::test]
    async fn kill_5_of_20_links_mid_stream_flows_and_reconnects() {
        const LINKS: usize = 20;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let token = random_session_token();

        let (server_pool, mut server_rx) = MuxPool::spawn(MuxPoolConfig {
            num_links: LINKS,
            enable_keepalives: false,
            ..Default::default()
        })
        .unwrap();

        // Continuous server accept loop (handles initial connects + reconnects).
        let srv_pool_accept = server_pool.clone();
        let (stop_accept_tx, mut stop_accept_rx) = watch::channel(false);
        let accept_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = stop_accept_rx.changed() => break,
                    res = listener.accept() => {
                        let Ok((mut stream, _)) = res else { break; };
                        let p = srv_pool_accept.clone();
                        tokio::spawn(async move {
                            if let Ok(hello) = read_hello(&mut stream).await {
                                let _ = p.install_tcp_link(hello.slot_idx as usize, stream).await;
                            }
                        });
                    }
                }
            }
        });

        let (client_pool, _client_rx) = MuxPool::spawn(MuxPoolConfig {
            num_links: LINKS,
            enable_keepalives: false,
            ..Default::default()
        })
        .unwrap();

        let connect_counts = Arc::new((0..LINKS).map(|_| AtomicU64::new(0)).collect::<Vec<_>>());
        let kill_txs = Arc::new(
            (0..LINKS)
                .map(|_| watch::channel(0u64).0)
                .collect::<Vec<_>>(),
        );

        let connector = Arc::new(KillableTcpConnector {
            inner: TcpLinkConnector::new(addr, token, LINKS as u16),
            connect_counts: connect_counts.clone(),
            kill_txs: kill_txs.clone(),
        });

        let supervisors = spawn_link_supervisors_with_config(
            client_pool.clone(),
            connector,
            LINKS,
            SupervisorConfig {
                backoff_min: Duration::from_millis(100),
                backoff_max: Duration::from_secs(2),
                stable_reset_after: Duration::from_secs(1),
                max_concurrent_connects: None,
            },
        );

        assert_eq!(
            client_pool.wait_for_links(LINKS, Duration::from_secs(5)).await,
            LINKS
        );
        assert_eq!(
            server_pool.wait_for_links(LINKS, Duration::from_secs(5)).await,
            LINKS
        );

        // Drain frames on server continuously and track how many arrive across phases.
        let received_total = Arc::new(AtomicUsize::new(0));
        let recv_counter = received_total.clone();
        let drain_task = tokio::spawn(async move {
            while let Some(frame) = server_rx.recv().await {
                if frame.kind_base() == KIND_DATA {
                    recv_counter.fetch_add(1, Ordering::Relaxed);
                }
            }
        });

        // Phase 1: send 200 datagrams with all 20 links healthy.
        for i in 0..200u32 {
            client_pool
                .send_frame(Frame::data(0, Bytes::copy_from_slice(&i.to_be_bytes()), false))
                .await
                .unwrap();
        }

        // Wait until first 200 are received.
        tokio::time::timeout(Duration::from_secs(3), async {
            while received_total.load(Ordering::Relaxed) < 200 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("phase 1 datagrams should arrive");

        // Phase 2: kill 5 of the 20 links (slots 0..5) mid-stream while continuously sending!
        for slot in 0..5 {
            let _ = kill_txs[slot].send(1);
        }

        // Immediately push 400 datagrams across the remaining live links while the 5 killed links
        // error out and reconnect.
        for i in 200..600u32 {
            client_pool
                .send_frame(Frame::data(0, Bytes::copy_from_slice(&i.to_be_bytes()), false))
                .await
                .unwrap();
            if i % 25 == 0 {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        }

        // Verify substantial traffic kept flowing immediately without stalling.
        tokio::time::timeout(Duration::from_secs(3), async {
            while received_total.load(Ordering::Relaxed) < 450 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("datagrams must keep flowing over remaining 15 links");

        // Verify all 5 killed slots reconnect automatically and pool returns to 20/20 live links!
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let reconnected = (0..5).all(|s| connect_counts[s].load(Ordering::SeqCst) >= 2);
                if reconnected && client_pool.up_count() == LINKS && server_pool.up_count() == LINKS
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("all 5 killed links must reconnect cleanly");

        // Phase 3: after recovery, send another 200 datagrams and verify all 200 arrive!
        let before_phase3 = received_total.load(Ordering::Relaxed);
        for i in 600..800u32 {
            client_pool
                .send_frame(Frame::data(0, Bytes::copy_from_slice(&i.to_be_bytes()), false))
                .await
                .unwrap();
        }
        tokio::time::timeout(Duration::from_secs(3), async {
            while received_total.load(Ordering::Relaxed) < before_phase3 + 200 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("all post-recovery datagrams must arrive");

        let _ = stop_accept_tx.send(true);
        supervisors.shutdown().await;
        client_pool.shutdown().await.unwrap();
        server_pool.shutdown().await.unwrap();
        let _ = accept_task.await;
        let _ = drain_task.await;
    }

    #[tokio::test]
    async fn staggered_keepalives_fire_on_idle_links_and_skip_active_links() {
        let (client_pool, _c_rx) = MuxPool::spawn(MuxPoolConfig {
            num_links: 2,
            keepalive_interval: Duration::from_millis(80),
            enable_keepalives: true,
            ..Default::default()
        })
        .unwrap();

        // Read directly from each peer end so we can inspect slot 0 (idle) vs slot 1 (active).
        let (c0, mut s0) = tokio::io::duplex(4096);
        let (c0r, c0w) = tokio::io::split(c0);
        let (c1, mut s1) = tokio::io::duplex(4096);
        let (c1r, c1w) = tokio::io::split(c1);

        let _d0 = client_pool
            .install_link(0, Box::new(c0r), Box::new(c0w))
            .await
            .unwrap();
        let _d1 = client_pool
            .install_link(1, Box::new(c1r), Box::new(c1w))
            .await
            .unwrap();

        // Continuously push data onto slot 1 so it is never idle.
        let p_active = client_pool.clone();
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let feeder = tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = stop_rx.changed() => break,
                    _ = tokio::time::sleep(Duration::from_millis(10)) => {
                        let _ = p_active
                            .send_on(1, Frame::data(0, Bytes::from_static(b"data"), false))
                            .await;
                    }
                }
            }
        });

        let slot1_keepalives = Arc::new(AtomicUsize::new(0));
        let slot1_ka_clone = slot1_keepalives.clone();
        let drain_s1 = tokio::spawn(async move {
            while let Ok(f) = crate::frame::read_frame(&mut s1).await {
                if f.kind_base() == KIND_KEEPALIVE {
                    slot1_ka_clone.fetch_add(1, Ordering::Relaxed);
                }
            }
        });

        // Slot 0 (idle) must receive keepalives promptly.
        let mut slot0_keepalives = 0usize;
        tokio::time::timeout(Duration::from_secs(2), async {
            while slot0_keepalives < 3 {
                let f = crate::frame::read_frame(&mut s0).await.unwrap();
                if f.kind_base() == KIND_KEEPALIVE {
                    slot0_keepalives += 1;
                }
            }
        })
        .await
        .expect("idle slot 0 should emit keepalives");

        let _ = stop_tx.send(true);
        let _ = feeder.await;

        assert!(slot0_keepalives >= 3);
        assert_eq!(
            slot1_keepalives.load(Ordering::Relaxed),
            0,
            "active slot 1 carrying data must skip keepalives"
        );

        client_pool.shutdown().await.unwrap();
        let _ = drain_s1.await;
    }

    #[tokio::test]
    async fn down_and_saturated_links_drop_without_blocking() {
        let (pool, _rx) = MuxPool::spawn(MuxPoolConfig {
            num_links: 2,
            link_queue_depth: 2,
            enable_keepalives: false,
            ..Default::default()
        })
        .unwrap();

        // With 0 links installed, datagrams must drop immediately without blocking.
        for _ in 0..10 {
            pool.send_frame(Frame::data(0, Bytes::from_static(b"drop-me"), false))
                .await
                .unwrap();
        }
        let stats = pool.flush_stats().await.unwrap();
        assert_eq!(stats.sent, 0);
        assert_eq!(stats.dropped_full, 10);

        // Install a link whose peer never reads, filling both kernel duplex buffer and
        // per-link queue, and verify subsequent sends drop rather than deadlocking.
        let (c, _stalled_peer) = tokio::io::duplex(64);
        let (cr, cw) = tokio::io::split(c);
        let _d = pool.install_link(0, Box::new(cr), Box::new(cw)).await.unwrap();

        let chunk = Bytes::from(vec![0xABu8; 512]);
        for _ in 0..50 {
            pool.send_frame(Frame::data(0, chunk.clone(), false))
                .await
                .unwrap();
        }
        let stats2 = pool.flush_stats().await.unwrap();
        assert!(
            stats2.dropped_full > 10,
            "saturated link must drop excess datagrams instead of blocking"
        );

        pool.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn least_queued_skips_stalled_or_full_slot() {
        assert_eq!(DEFAULT_LINK_QUEUE_DEPTH, 32);
        assert_eq!(LINK_QUEUE_CAP, 32);

        let (pool, _rx) = MuxPool::spawn(MuxPoolConfig {
            num_links: 2,
            link_queue_depth: 4,
            enable_keepalives: false,
            telemetry_interval: Duration::ZERO,
            ..Default::default()
        })
        .unwrap();

        // Slot 0: peer never reads and duplex buffer is tiny (64B) -> stalls immediately!
        let (c0, _stalled_s0) = tokio::io::duplex(64);
        let (c0r, c0w) = tokio::io::split(c0);
        let _d0 = pool
            .install_link(0, Box::new(c0r), Box::new(c0w))
            .await
            .unwrap();

        // Slot 1: healthy peer continuously reading frames.
        let (c1, mut healthy_s1) = tokio::io::duplex(64 * 1024);
        let (c1r, c1w) = tokio::io::split(c1);
        let _d1 = pool
            .install_link(1, Box::new(c1r), Box::new(c1w))
            .await
            .unwrap();

        // Pre-stall slot 0 directly so it blocks inside writer.write_all with queued >= 1.
        let big = Bytes::from(vec![0xAAu8; 256]);
        assert!(pool.send_on(0, Frame::data(1, big.clone(), false)).await.unwrap());
        assert!(pool.send_on(0, Frame::data(1, big.clone(), false)).await.unwrap());
        tokio::time::sleep(Duration::from_millis(15)).await;

        let slot1_received = Arc::new(AtomicUsize::new(0));
        let slot1_rx_count = slot1_received.clone();
        let reader_task = tokio::spawn(async move {
            while let Ok(frame) = crate::frame::read_frame(&mut healthy_s1).await {
                if frame.kind_base() == KIND_DATA {
                    slot1_rx_count.fetch_add(1, Ordering::Relaxed);
                }
            }
        });

        // Dispatch 40 bulk frames: LeastQueued MUST skip stalled slot 0 and deliver all 40 on slot 1!
        for i in 0..40u32 {
            let mut payload = vec![0u8; 64];
            payload[0..4].copy_from_slice(&i.to_be_bytes());
            pool.send_frame(Frame::data(1, Bytes::from(payload), false))
                .await
                .unwrap();
            tokio::task::yield_now().await;
        }

        tokio::time::timeout(Duration::from_secs(3), async {
            while slot1_received.load(Ordering::Relaxed) < 40 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("healthy slot 1 must carry all 40 frames while stalled slot 0 is skipped");

        let stats = pool.flush_stats().await.unwrap();
        assert_eq!(stats.dropped_full, 0);
        assert_eq!(slot1_received.load(Ordering::Relaxed), 40);

        pool.shutdown().await.unwrap();
        let _ = reader_task.await;
    }

    #[tokio::test]
    async fn interactive_port_zero_preempts_bulk_port_one() {
        let (pool, _rx) = MuxPool::spawn(MuxPoolConfig {
            num_links: 1,
            link_queue_depth: 32,
            enable_keepalives: false,
            telemetry_interval: Duration::ZERO,
            ..Default::default()
        })
        .unwrap();

        // Install a single link with a small 128B duplex pipe so the first write blocks
        // while remaining frames queue inside the per-link `prio_rx` and `bulk_rx` channels.
        let (c0, mut s0) = tokio::io::duplex(128);
        let (c0r, c0w) = tokio::io::split(c0);
        let _d0 = pool
            .install_link(0, Box::new(c0r), Box::new(c0w))
            .await
            .unwrap();

        // Enqueue a blocker bulk frame (256B > 128B duplex cap) + 12 queued bulk frames (port_idx = 1).
        for seq in 0..13u8 {
            let mut payload = vec![seq; 256];
            payload[0] = b'B';
            payload[1] = seq;
            pool.send_frame(Frame::data(1, Bytes::from(payload), false))
                .await
                .unwrap();
        }
        // Ensure dispatcher actor has moved those bulk frames into slot 0's bulk queue.
        let _ = pool.flush_stats().await.unwrap();

        // Now enqueue 3 interactive frames on port_idx = 0!
        for seq in 0..3u8 {
            let payload = vec![b'I', seq, 0x42, 0x42];
            pool.send_frame(Frame::data(0, Bytes::from(payload), false))
                .await
                .unwrap();
        }
        let _ = pool.flush_stats().await.unwrap();

        // Now start reading from s0. After the single in-flight blocker frame (`B`, 0) finishes
        // writing, ALL 3 interactive frames (`port_idx = 0`) MUST arrive BEFORE the remaining
        // queued bulk frames (`port_idx = 1`)!
        let mut received = Vec::new();
        for _ in 0..16 {
            let frame = tokio::time::timeout(Duration::from_secs(3), crate::frame::read_frame(&mut s0))
                .await
                .expect("read frame timed out")
                .expect("read frame");
            received.push((frame.port_idx, frame.payload[0], frame.payload[1]));
        }

        // Frame 0 was already in-flight in `write_all`; frames 1, 2, 3 must be the 3 interactive frames!
        assert_eq!(received[0], (1, b'B', 0));
        assert_eq!(received[1], (0, b'I', 0));
        assert_eq!(received[2], (0, b'I', 1));
        assert_eq!(received[3], (0, b'I', 2));
        for (idx, item) in received[4..].iter().enumerate() {
            assert_eq!(*item, (1, b'B', (idx + 1) as u8));
        }

        pool.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn kind_telemetry_roundtrips_into_watch_channel() {
        let (pool_a, _rx_a) = MuxPool::spawn(MuxPoolConfig {
            num_links: 2,
            link_queue_depth: 2,
            enable_keepalives: false,
            telemetry_interval: Duration::from_millis(40),
            ..Default::default()
        })
        .unwrap();

        let (pool_b, mut rx_b) = MuxPool::spawn(MuxPoolConfig {
            num_links: 2,
            link_queue_depth: 2,
            enable_keepalives: false,
            telemetry_interval: Duration::from_millis(40),
            ..Default::default()
        })
        .unwrap();

        // Cause 3 drops on pool_a while 0 links are installed so `dropped_full == 3`.
        for _ in 0..3 {
            pool_a
                .send_frame(Frame::data(0, Bytes::from_static(b"drop"), false))
                .await
                .unwrap();
        }
        assert_eq!(pool_a.flush_stats().await.unwrap().dropped_full, 3);

        // Connect 2 duplex links between pool_a and pool_b.
        let mut tel_rx_b = pool_b.telemetry_rx();
        let mut down_rxs = Vec::new();
        for slot in 0..2 {
            let (a, b) = tokio::io::duplex(8192);
            let (ar, aw) = tokio::io::split(a);
            let (br, bw) = tokio::io::split(b);
            down_rxs.push(
                pool_a
                    .install_link(slot, Box::new(ar), Box::new(aw))
                    .await
                    .unwrap(),
            );
            down_rxs.push(
                pool_b
                    .install_link(slot, Box::new(br), Box::new(bw))
                    .await
                    .unwrap(),
            );
        }

        // Wait for pool_a's periodic KIND_TELEMETRY frame to arrive and decode into pool_b's watch!
        let got = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let snap = *tel_rx_b.borrow_and_update();
                if snap.active_links == 2 && snap.dropped_full == 3 {
                    return snap;
                }
                tel_rx_b.changed().await.unwrap();
            }
        })
        .await
        .expect("pool_b must receive decoded MuxTelemetry from pool_a");

        assert_eq!(got.dropped_full, 3);
        assert_eq!(got.active_links, 2);
        assert_eq!(got.stalled_slots, 0);

        // Confirm KIND_TELEMETRY frames did NOT pollute data consumer `rx_b`.
        pool_a
            .send_frame(Frame::data(0, Bytes::from_static(b"hello-data"), false))
            .await
            .unwrap();
        let data_frame = tokio::time::timeout(Duration::from_secs(2), rx_b.recv())
            .await
            .expect("data frame timeout")
            .expect("data frame");
        assert_eq!(data_frame.kind_base(), KIND_DATA);
        assert_eq!(&data_frame.payload[..], b"hello-data");

        pool_a.shutdown().await.unwrap();
        pool_b.shutdown().await.unwrap();
    }
}
