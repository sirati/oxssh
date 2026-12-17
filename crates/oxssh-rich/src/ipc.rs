//! Single-owner async local IPC driver (`RichIpcSession`), `CREDIT` flow control
//! (`CreditGate`), clean `ACCEPT`/`DECLINE` handshake, `ObjCommitted` notifications,
//! and private `0600` Unix domain socket helpers.
//!
//! Contains zero `unsafe` code and zero locks.

use std::collections::{HashMap, VecDeque};
use std::future::poll_fn;
use std::pin::Pin;
use std::task::Poll;

use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, oneshot, watch};

use crate::error::{Result, RichError};
use crate::protocol::{
    APP_TRANSPORT_VERSION, MAX_RICH_RECORD_BYTES, ObjectCodec, ObjectDeliveryMode,
    RICH_FRAME_HEADER_BYTES, RICH_FRAME_PREFIX_BYTES, RichFrame, RichRecord, decode_rich_frame,
    encode_rich_frame_into, read_rich_record, validate_record_wire_size, write_rich_record,
};

const MAX_WRITE_BUF_BYTES: usize = 4 * MAX_RICH_RECORD_BYTES;
const READ_SCRATCH_BYTES: usize = 16 * 1024;

/// Parameters advertised by `oxssh` in the `ACCEPT` handshake record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptInfo {
    pub version: u8,
    pub features: Vec<String>,
    pub max_tx_ram: u64,
    pub max_rx_ram: u64,
    pub path_count: u16,
}

impl AcceptInfo {
    /// Construct a version-1 `AcceptInfo` with the given features and budgets.
    pub fn new(
        features: Vec<String>,
        max_tx_ram: u64,
        max_rx_ram: u64,
        path_count: u16,
    ) -> Self {
        Self {
            version: APP_TRANSPORT_VERSION,
            features,
            max_tx_ram,
            max_rx_ram,
            path_count,
        }
    }
}

/// End-to-end object commit result delivered via `RichRecord::ObjCommitted`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectCommit {
    pub obj_id: u64,
    pub ok: bool,
    pub message: String,
}

/// Latest transport telemetry delivered via `RichRecord::Stats`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionStats {
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub srtt_ms: u32,
    pub loss_ppm: u32,
    pub inflight_bytes: u64,
}

/// Observable snapshot of [`CreditGate`] accounting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CreditSnapshot {
    pub available_bytes: u64,
    pub total_granted_bytes: u64,
    pub total_consumed_bytes: u64,
}

/// Lock-free byte credit ledger enforcing `CREDIT` backpressure for outbound bulk objects.
#[derive(Debug, Clone)]
pub struct CreditGate {
    available: u64,
    max_credit: u64,
    total_granted: u64,
    total_consumed: u64,
}

impl CreditGate {
    /// Create a new `CreditGate`.
    ///
    /// If `max_credit > 0`, `available` is clamped to `max_credit` on every grant.
    /// If `max_credit == 0`, no local cap is applied beyond the peer's explicit grants.
    pub fn new(initial_credit: u64, max_credit: u64) -> Self {
        let clamped = if max_credit > 0 {
            initial_credit.min(max_credit)
        } else {
            initial_credit
        };
        Self {
            available: clamped,
            max_credit,
            total_granted: clamped,
            total_consumed: 0,
        }
    }

    /// Add `add_bytes` of credit granted by the peer, returning the updated balance.
    pub fn add_credit(&mut self, add_bytes: u64) -> u64 {
        self.total_granted = self.total_granted.saturating_add(add_bytes);
        let next = self.available.saturating_add(add_bytes);
        self.available = if self.max_credit > 0 {
            next.min(self.max_credit)
        } else {
            next
        };
        self.available
    }

    /// Returns `true` if `bytes` can currently be consumed without waiting for more credit.
    pub fn can_consume(&self, bytes: u64) -> bool {
        bytes <= self.available
    }

    /// Attempt to consume `bytes` of TX credit.
    pub fn try_consume(&mut self, bytes: u64) -> Result<()> {
        if bytes > self.available {
            return Err(RichError::InsufficientCredit {
                requested: bytes,
                available: self.available,
            });
        }
        self.available -= bytes;
        self.total_consumed = self.total_consumed.saturating_add(bytes);
        Ok(())
    }

    /// Currently available TX credit bytes.
    pub fn available(&self) -> u64 {
        self.available
    }

    /// Cumulative bytes granted over the lifetime of this gate.
    pub fn total_granted(&self) -> u64 {
        self.total_granted
    }

    /// Cumulative bytes consumed over the lifetime of this gate.
    pub fn total_consumed(&self) -> u64 {
        self.total_consumed
    }

    /// Capture an immutable [`CreditSnapshot`].
    pub fn snapshot(&self) -> CreditSnapshot {
        CreditSnapshot {
            available_bytes: self.available,
            total_granted_bytes: self.total_granted,
            total_consumed_bytes: self.total_consumed,
        }
    }
}

/// Configuration for [`RichIpcSession`].
#[derive(Debug, Clone)]
pub struct RichIpcConfig {
    /// When `true`, outbound `ObjData` records consume credit from [`CreditGate`] and
    /// park asynchronously under backpressure until peer `Credit` records replenish it.
    pub enforce_tx_credit: bool,
    /// Initial TX credit balance before any `Credit` record arrives from the peer.
    pub initial_tx_credit: u64,
    /// Optional upper clamp on locally accumulated TX credit (`0` = peer-controlled).
    pub max_tx_credit: u64,
    /// Bounded capacity of the outbound actor command queue.
    pub cmd_queue_capacity: usize,
    /// Bounded capacity of the inbound received-frame queue.
    pub inbound_queue_capacity: usize,
}

impl Default for RichIpcConfig {
    fn default() -> Self {
        Self::client()
    }
}

impl RichIpcConfig {
    /// Default configuration for the local App (client) side: enforces TX `CREDIT`.
    pub fn client() -> Self {
        Self {
            enforce_tx_credit: true,
            initial_tx_credit: 0,
            max_tx_credit: 0,
            cmd_queue_capacity: 128,
            inbound_queue_capacity: 256,
        }
    }

    /// Default configuration for the Mode 1 `oxssh` (server) side: grants `CREDIT`
    /// and receives `StreamData`/`ObjData`/`Splice` records.
    pub fn server() -> Self {
        Self {
            enforce_tx_credit: false,
            initial_tx_credit: 0,
            max_tx_credit: 0,
            cmd_queue_capacity: 128,
            inbound_queue_capacity: 256,
        }
    }

    /// Default configuration for Mode 2 `oxsshd` delivering `ObjData` to a remote App
    /// gated by remote `CREDIT`.
    pub fn deliver_server() -> Self {
        Self {
            enforce_tx_credit: true,
            initial_tx_credit: 0,
            max_tx_credit: 0,
            cmd_queue_capacity: 128,
            inbound_queue_capacity: 256,
        }
    }
}

enum ActorCmd {
    Send {
        flags: u16,
        record: RichRecord,
        ack: oneshot::Sender<Result<()>>,
    },
    WaitCommit {
        obj_id: u64,
        reply: oneshot::Sender<Result<ObjectCommit>>,
    },
    Shutdown {
        ack: oneshot::Sender<Result<()>>,
    },
}

struct PendingBulkTx {
    flags: u16,
    record: RichRecord,
    cost: u64,
    obj_id: u64,
    is_data: bool,
    ack: oneshot::Sender<Result<()>>,
}

/// Cloneable send/control half of a [`RichIpcSession`].
#[derive(Clone)]
pub struct RichIpcSender {
    cmd_tx: mpsc::Sender<ActorCmd>,
    credit_rx: watch::Receiver<CreditSnapshot>,
    stats_rx: watch::Receiver<Option<SessionStats>>,
    accept_info: Option<AcceptInfo>,
}

impl RichIpcSender {
    /// Negotiated `AcceptInfo` from handshake, if this session performed `ACCEPT`.
    pub fn accept_info(&self) -> Option<&AcceptInfo> {
        self.accept_info.as_ref()
    }

    /// Latest TX [`CreditSnapshot`].
    pub fn credit_snapshot(&self) -> CreditSnapshot {
        *self.credit_rx.borrow()
    }

    /// Subscribe to live [`CreditSnapshot`] updates via a lock-free Tokio `watch` channel.
    pub fn subscribe_credit(&self) -> watch::Receiver<CreditSnapshot> {
        self.credit_rx.clone()
    }

    /// Most recently received [`SessionStats`] record, if any.
    pub fn latest_stats(&self) -> Option<SessionStats> {
        *self.stats_rx.borrow()
    }

    /// Subscribe to live [`SessionStats`] updates.
    pub fn subscribe_stats(&self) -> watch::Receiver<Option<SessionStats>> {
        self.stats_rx.clone()
    }

    /// Send an arbitrary [`RichRecord`] with `flags = 0`.
    ///
    /// For `RichRecord::ObjData` when `enforce_tx_credit` is enabled, this asynchronously
    /// waits under `CREDIT` backpressure until sufficient peer credit is available.
    pub async fn send_record(&self, record: RichRecord) -> Result<()> {
        self.send_record_with_flags(0, record).await
    }

    /// Send an arbitrary [`RichRecord`] with explicit `flags`.
    pub async fn send_record_with_flags(&self, flags: u16, record: RichRecord) -> Result<()> {
        // Validate eagerly on the caller side before entering the actor queue.
        record.validate()?;
        let (ack_tx, ack_rx) = oneshot::channel();
        self.cmd_tx
            .send(ActorCmd::Send {
                flags,
                record,
                ack: ack_tx,
            })
            .await
            .map_err(|_| RichError::ChannelClosed)?;
        ack_rx.await.map_err(|_| RichError::ChannelClosed)?
    }

    /// Send ordered low-latency control bytes (`StreamData`).
    pub async fn send_stream_data(&self, bytes: Bytes) -> Result<()> {
        self.send_record(RichRecord::StreamData { bytes }).await
    }

    /// Declare an independent bulk object (`ObjOpen`).
    #[allow(clippy::too_many_arguments)]
    pub async fn send_obj_open(
        &self,
        obj_id: u64,
        total_len: Option<u64>,
        mode: ObjectDeliveryMode,
        codec: ObjectCodec,
        prio: u32,
        deps: Vec<u64>,
        regen: bool,
    ) -> Result<()> {
        self.send_record(RichRecord::ObjOpen {
            obj_id,
            total_len,
            mode,
            codec,
            prio,
            deps,
            regen,
        })
        .await
    }

    /// Send bulk object bytes (`ObjData`), gated by `CREDIT` when enabled.
    pub async fn send_obj_data(&self, obj_id: u64, offset: u64, bytes: Bytes) -> Result<()> {
        self.send_record(RichRecord::ObjData {
            obj_id,
            offset,
            bytes,
        })
        .await
    }

    /// Emit a Mode 1 ordered `Splice` directive.
    pub async fn send_splice(&self, obj_id: u64, offset: u64, len: u64) -> Result<()> {
        self.send_record(RichRecord::Splice {
            obj_id,
            offset,
            len,
        })
        .await
    }

    /// Emit a `BatchHint` advisory record.
    pub async fn send_batch_hint(&self, remaining_objects: u64, remaining_bytes: u64) -> Result<()> {
        self.send_record(RichRecord::BatchHint {
            remaining_objects,
            remaining_bytes,
        })
        .await
    }

    /// Finalize an object with an optional BLAKE3 digest (`ObjEnd`).
    pub async fn send_obj_end(&self, obj_id: u64, blake3: Option<[u8; 32]>) -> Result<()> {
        self.send_record(RichRecord::ObjEnd { obj_id, blake3 })
            .await
    }

    /// Abort an in-flight object (`ObjAbort`).
    pub async fn send_obj_abort(&self, obj_id: u64, reason: impl Into<String>) -> Result<()> {
        self.send_record(RichRecord::ObjAbort {
            obj_id,
            reason: reason.into(),
        })
        .await
    }

    /// Grant additional TX byte credit to the peer (`Credit`).
    pub async fn grant_credit(&self, add_bytes: u64) -> Result<()> {
        self.send_record(RichRecord::Credit { add_bytes }).await
    }

    /// Request byte range re-emission from a regenerable object (`Refill`).
    pub async fn send_refill(&self, obj_id: u64, offset: u64, len: u64) -> Result<()> {
        self.send_record(RichRecord::Refill {
            obj_id,
            offset,
            len,
        })
        .await
    }

    /// Notify the peer of end-to-end object commit status (`ObjCommitted`).
    pub async fn send_obj_committed(
        &self,
        obj_id: u64,
        ok: bool,
        message: impl Into<String>,
    ) -> Result<()> {
        self.send_record(RichRecord::ObjCommitted {
            obj_id,
            ok,
            message: message.into(),
        })
        .await
    }

    /// Emit a transport telemetry snapshot (`Stats`).
    pub async fn send_stats(&self, stats: SessionStats) -> Result<()> {
        self.send_record(RichRecord::Stats {
            tx_bytes: stats.tx_bytes,
            rx_bytes: stats.rx_bytes,
            srtt_ms: stats.srtt_ms,
            loss_ppm: stats.loss_ppm,
            inflight_bytes: stats.inflight_bytes,
        })
        .await
    }

    /// Announce a Mode 2 incoming object (`ObjIncoming`).
    pub async fn send_obj_incoming(
        &self,
        obj_id: u64,
        total_len: Option<u64>,
        mode: ObjectDeliveryMode,
        prio: u32,
        deps: Vec<u64>,
    ) -> Result<()> {
        self.send_record(RichRecord::ObjIncoming {
            obj_id,
            total_len,
            mode,
            prio,
            deps,
        })
        .await
    }

    /// Signal completion of a Mode 2 object (`ObjComplete`).
    pub async fn send_obj_complete(
        &self,
        obj_id: u64,
        blake3: [u8; 32],
        total_len: u64,
    ) -> Result<()> {
        self.send_record(RichRecord::ObjComplete {
            obj_id,
            blake3,
            total_len,
        })
        .await
    }

    /// Send a Mode 2 remote application commit acknowledgment (`Commit`).
    pub async fn send_commit(
        &self,
        obj_id: u64,
        ok: bool,
        message: impl Into<String>,
    ) -> Result<()> {
        self.send_record(RichRecord::Commit {
            obj_id,
            ok,
            message: message.into(),
        })
        .await
    }

    /// Wait asynchronously until `ObjCommitted` arrives for `obj_id` (returns immediately
    /// if the notification has already been received).
    pub async fn wait_obj_committed(&self, obj_id: u64) -> Result<ObjectCommit> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(ActorCmd::WaitCommit { obj_id, reply: tx })
            .await
            .map_err(|_| RichError::ChannelClosed)?;
        rx.await.map_err(|_| RichError::ChannelClosed)?
    }

    /// Flush all buffered outbound frames and half-close the underlying write stream.
    pub async fn shutdown(&self) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(ActorCmd::Shutdown { ack: tx })
            .await
            .map_err(|_| RichError::ChannelClosed)?;
        rx.await.map_err(|_| RichError::ChannelClosed)?
    }
}

/// Receive half of a [`RichIpcSession`].
pub struct RichIpcReceiver {
    inbound_rx: mpsc::Receiver<Result<RichFrame>>,
}

impl RichIpcReceiver {
    /// Receive the next decoded inbound [`RichFrame`], or `Ok(None)` on clean EOF.
    ///
    /// Note: `Credit` records are applied automatically to the session's [`CreditGate`],
    /// `Stats` records update [`RichIpcSender::latest_stats`], and `ObjCommitted` records
    /// resolve [`RichIpcSender::wait_obj_committed`] waiters (while also being forwarded
    /// here unless the inbound queue is full).
    pub async fn recv(&mut self) -> Result<Option<RichFrame>> {
        match self.inbound_rx.recv().await {
            Some(Ok(frame)) => Ok(Some(frame)),
            Some(Err(err)) => Err(err),
            None => Ok(None),
        }
    }
}

/// Single-owner async `OxAppTransport v1` IPC session over any `AsyncRead + AsyncWrite`.
///
/// Internally driven by a lock-free Tokio actor task owning the transport stream,
/// [`CreditGate`], cancel-safe frame buffers, and `ObjCommitted` waiters.
pub struct RichIpcSession {
    sender: RichIpcSender,
    receiver: RichIpcReceiver,
}

impl RichIpcSession {
    /// Server (`oxssh`) side: send `ACCEPT` (and optional initial `CREDIT`), then start
    /// the single-owner IPC session actor.
    pub async fn accept<S>(
        mut stream: S,
        accept: AcceptInfo,
        initial_credit: u64,
        config: RichIpcConfig,
    ) -> Result<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let accept_rec = RichRecord::Accept {
            version: accept.version,
            features: accept.features.clone(),
            max_tx_ram: accept.max_tx_ram,
            max_rx_ram: accept.max_rx_ram,
            path_count: accept.path_count,
        };
        let mut next_seq = 0u64;
        write_rich_record(&mut stream, next_seq, 0, &accept_rec).await?;
        next_seq += 1;

        if initial_credit > 0 {
            let credit_rec = RichRecord::Credit {
                add_bytes: initial_credit,
            };
            write_rich_record(&mut stream, next_seq, 0, &credit_rec).await?;
            next_seq += 1;
        }
        stream.flush().await?;

        Ok(Self::spawn_actor(stream, config, next_seq, Some(accept)))
    }

    /// Server (`oxssh`) side: send `DECLINE { reason }`, flush, and shut down the socket.
    pub async fn decline<S>(mut stream: S, reason: impl Into<String>) -> Result<()>
    where
        S: AsyncWrite + Unpin,
    {
        let rec = RichRecord::Decline {
            reason: reason.into(),
        };
        write_rich_record(&mut stream, 0, 0, &rec).await?;
        stream.flush().await?;
        let _ = stream.shutdown().await;
        Ok(())
    }

    /// Client (App) side: await the peer's `ACCEPT` or `DECLINE` handshake record and
    /// start the single-owner IPC session actor on acceptance.
    pub async fn connect_client<S>(mut stream: S, config: RichIpcConfig) -> Result<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let frame = read_rich_record(&mut stream)
            .await?
            .ok_or(RichError::UnexpectedEof)?;

        match frame.record {
            RichRecord::Accept {
                version,
                features,
                max_tx_ram,
                max_rx_ram,
                path_count,
            } => {
                if version != APP_TRANSPORT_VERSION {
                    return Err(RichError::UnsupportedVersion {
                        got: version,
                        expected: APP_TRANSPORT_VERSION,
                    });
                }
                let info = AcceptInfo {
                    version,
                    features,
                    max_tx_ram,
                    max_rx_ram,
                    path_count,
                };
                Ok(Self::spawn_actor(stream, config, 0, Some(info)))
            }
            RichRecord::Decline { reason } => Err(RichError::HandshakeDeclined { reason }),
            other => Err(RichError::UnexpectedHandshakeRecord {
                got: other.kind_name(),
            }),
        }
    }

    /// Wrap an already-negotiated stream in a single-owner `RichIpcSession` actor
    /// (for Mode 2 or custom handshakes).
    pub fn from_stream<S>(stream: S, config: RichIpcConfig) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::spawn_actor(stream, config, 0, None)
    }

    fn spawn_actor<S>(
        stream: S,
        config: RichIpcConfig,
        initial_seq: u64,
        accept_info: Option<AcceptInfo>,
    ) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let cmd_cap = config.cmd_queue_capacity.max(1);
        let in_cap = config.inbound_queue_capacity.max(1);
        let (cmd_tx, cmd_rx) = mpsc::channel(cmd_cap);
        let (inbound_tx, inbound_rx) = mpsc::channel(in_cap);

        let gate = CreditGate::new(config.initial_tx_credit, config.max_tx_credit);
        let (credit_tx, credit_rx) = watch::channel(gate.snapshot());
        let (stats_tx, stats_rx) = watch::channel(None);

        let actor = IpcActor {
            stream,
            read_buf: BytesMut::with_capacity(READ_SCRATCH_BYTES),
            expected_frame_len: None,
            write_buf: BytesMut::with_capacity(READ_SCRATCH_BYTES),
            needs_flush: false,
            write_eof_requested: false,
            write_shutdown_done: false,
            shutdown_acks: Vec::new(),
            read_eof: false,
            cmd_closed: false,
            inbound_closed: false,
            next_seq: initial_seq,
            enforce_tx_credit: config.enforce_tx_credit,
            credit_gate: gate,
            pending_bulk: VecDeque::new(),
            pending_bulk_counts: HashMap::new(),
            commit_waiters: HashMap::new(),
            completed_commits: HashMap::new(),
            cmd_rx,
            inbound_tx: Some(inbound_tx),
            credit_tx,
            stats_tx,
            stashed_inbound: None,
        };

        tokio::spawn(actor.run());

        Self {
            sender: RichIpcSender {
                cmd_tx,
                credit_rx,
                stats_rx,
                accept_info,
            },
            receiver: RichIpcReceiver { inbound_rx },
        }
    }

    /// Split into cloneable [`RichIpcSender`] and [`RichIpcReceiver`] halves for
    /// concurrent multi-task send and receive pipelines.
    pub fn split(self) -> (RichIpcSender, RichIpcReceiver) {
        (self.sender, self.receiver)
    }

    /// Borrow the send/control half.
    pub fn sender(&self) -> &RichIpcSender {
        &self.sender
    }

    /// Negotiated `AcceptInfo` from handshake, if any.
    pub fn accept_info(&self) -> Option<&AcceptInfo> {
        self.sender.accept_info()
    }

    /// Current TX [`CreditSnapshot`].
    pub fn credit_snapshot(&self) -> CreditSnapshot {
        self.sender.credit_snapshot()
    }

    /// Subscribe to live [`CreditSnapshot`] changes.
    pub fn subscribe_credit(&self) -> watch::Receiver<CreditSnapshot> {
        self.sender.subscribe_credit()
    }

    /// Latest received [`SessionStats`].
    pub fn latest_stats(&self) -> Option<SessionStats> {
        self.sender.latest_stats()
    }

    /// Send an arbitrary [`RichRecord`].
    pub async fn send_record(&self, record: RichRecord) -> Result<()> {
        self.sender.send_record(record).await
    }

    /// Send an arbitrary [`RichRecord`] with explicit wire flags.
    pub async fn send_record_with_flags(&self, flags: u16, record: RichRecord) -> Result<()> {
        self.sender.send_record_with_flags(flags, record).await
    }

    /// Send ordered control bytes (`StreamData`).
    pub async fn send_stream_data(&self, bytes: Bytes) -> Result<()> {
        self.sender.send_stream_data(bytes).await
    }

    /// Open a bulk object (`ObjOpen`).
    #[allow(clippy::too_many_arguments)]
    pub async fn send_obj_open(
        &self,
        obj_id: u64,
        total_len: Option<u64>,
        mode: ObjectDeliveryMode,
        codec: ObjectCodec,
        prio: u32,
        deps: Vec<u64>,
        regen: bool,
    ) -> Result<()> {
        self.sender
            .send_obj_open(obj_id, total_len, mode, codec, prio, deps, regen)
            .await
    }

    /// Send bulk object data (`ObjData`) under `CREDIT` flow control.
    pub async fn send_obj_data(&self, obj_id: u64, offset: u64, bytes: Bytes) -> Result<()> {
        self.sender.send_obj_data(obj_id, offset, bytes).await
    }

    /// Send a Mode 1 ordered `Splice` directive.
    pub async fn send_splice(&self, obj_id: u64, offset: u64, len: u64) -> Result<()> {
        self.sender.send_splice(obj_id, offset, len).await
    }

    /// Send a `BatchHint` advisory record.
    pub async fn send_batch_hint(&self, remaining_objects: u64, remaining_bytes: u64) -> Result<()> {
        self.sender
            .send_batch_hint(remaining_objects, remaining_bytes)
            .await
    }

    /// Finalize an object (`ObjEnd`).
    pub async fn send_obj_end(&self, obj_id: u64, blake3: Option<[u8; 32]>) -> Result<()> {
        self.sender.send_obj_end(obj_id, blake3).await
    }

    /// Abort an object (`ObjAbort`).
    pub async fn send_obj_abort(&self, obj_id: u64, reason: impl Into<String>) -> Result<()> {
        self.sender.send_obj_abort(obj_id, reason).await
    }

    /// Grant TX byte credit to the peer (`Credit`).
    pub async fn grant_credit(&self, add_bytes: u64) -> Result<()> {
        self.sender.grant_credit(add_bytes).await
    }

    /// Request range regeneration (`Refill`).
    pub async fn send_refill(&self, obj_id: u64, offset: u64, len: u64) -> Result<()> {
        self.sender.send_refill(obj_id, offset, len).await
    }

    /// Emit end-to-end object commit result (`ObjCommitted`).
    pub async fn send_obj_committed(
        &self,
        obj_id: u64,
        ok: bool,
        message: impl Into<String>,
    ) -> Result<()> {
        self.sender.send_obj_committed(obj_id, ok, message).await
    }

    /// Emit transport telemetry (`Stats`).
    pub async fn send_stats(&self, stats: SessionStats) -> Result<()> {
        self.sender.send_stats(stats).await
    }

    /// Wait for end-to-end `ObjCommitted` for `obj_id`.
    pub async fn wait_obj_committed(&self, obj_id: u64) -> Result<ObjectCommit> {
        self.sender.wait_obj_committed(obj_id).await
    }

    /// Receive the next decoded inbound [`RichFrame`], or `Ok(None)` on clean EOF.
    pub async fn recv(&mut self) -> Result<Option<RichFrame>> {
        self.receiver.recv().await
    }

    /// Flush buffered outbound frames and shut down the write half cleanly.
    pub async fn shutdown(&self) -> Result<()> {
        self.sender.shutdown().await
    }
}

enum ReactorEvent {
    InboundFrame(RichFrame),
    InboundEof,
    Command(Option<ActorCmd>),
    WriteShutdownDone,
    IoError(std::io::Error),
    ProtocolError(RichError),
}

struct IpcActor<S> {
    stream: S,
    read_buf: BytesMut,
    expected_frame_len: Option<usize>,
    write_buf: BytesMut,
    needs_flush: bool,
    write_eof_requested: bool,
    write_shutdown_done: bool,
    shutdown_acks: Vec<oneshot::Sender<Result<()>>>,
    read_eof: bool,
    cmd_closed: bool,
    inbound_closed: bool,
    next_seq: u64,
    enforce_tx_credit: bool,
    credit_gate: CreditGate,
    pending_bulk: VecDeque<PendingBulkTx>,
    pending_bulk_counts: HashMap<u64, usize>,
    commit_waiters: HashMap<u64, Vec<oneshot::Sender<Result<ObjectCommit>>>>,
    completed_commits: HashMap<u64, ObjectCommit>,
    cmd_rx: mpsc::Receiver<ActorCmd>,
    inbound_tx: Option<mpsc::Sender<Result<RichFrame>>>,
    credit_tx: watch::Sender<CreditSnapshot>,
    stats_tx: watch::Sender<Option<SessionStats>>,
    stashed_inbound: Option<RichFrame>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> IpcActor<S> {
    async fn run(mut self) {
        loop {
            if self.inbound_tx.as_ref().is_none_or(|tx| tx.is_closed()) {
                self.inbound_closed = true;
                self.inbound_tx = None;
            }
            if self.cmd_closed && self.write_shutdown_done && (self.read_eof || self.inbound_closed)
            {
                break;
            }

            let event = if self.stashed_inbound.is_some() {
                if let Some(inbound_tx) = self.inbound_tx.clone() {
                    // Pause socket reads until the bounded inbound channel accepts the stashed frame,
                    // while continuing to flush outbound writes and accept outbound commands.
                    tokio::select! {
                        biased;
                        permit = inbound_tx.reserve() => {
                            match permit {
                                Ok(permit) => {
                                    if let Some(frame) = self.stashed_inbound.take() {
                                        permit.send(Ok(frame));
                                    }
                                }
                                Err(_) => {
                                    self.inbound_closed = true;
                                    self.inbound_tx = None;
                                    self.stashed_inbound = None;
                                }
                            }
                            continue;
                        }
                        ev = self.poll_reactor_step(false) => ev,
                    }
                } else {
                    self.inbound_closed = true;
                    self.stashed_inbound = None;
                    continue;
                }
            } else {
                self.poll_reactor_step(true).await
            };

            match event {
                ReactorEvent::InboundFrame(frame) => {
                    self.handle_inbound_frame(frame);
                }
                ReactorEvent::InboundEof => {
                    self.read_eof = true;
                    // Close the inbound receiver channel immediately so `recv()` observes clean EOF
                    // even while the local write half remains open.
                    self.inbound_tx = None;
                    self.inbound_closed = true;
                    // No further Credit or ObjCommitted can arrive once the peer closes.
                    self.fail_pending_bulk_and_commits();
                    if self.cmd_closed && self.write_shutdown_done {
                        break;
                    }
                }
                ReactorEvent::Command(Some(cmd)) => {
                    self.handle_command(cmd);
                }
                ReactorEvent::Command(None) => {
                    self.cmd_closed = true;
                    self.write_eof_requested = true;
                    self.fail_pending_bulk();
                }
                ReactorEvent::WriteShutdownDone => {
                    self.write_shutdown_done = true;
                    for ack in self.shutdown_acks.drain(..) {
                        let _ = ack.send(Ok(()));
                    }
                    if self.cmd_closed && (self.read_eof || self.inbound_closed) {
                        break;
                    }
                }
                ReactorEvent::IoError(err) => {
                    tracing::debug!(error = %err, "rich IPC stream I/O error");
                    self.fail_all_with_error(RichError::Io(err));
                    break;
                }
                ReactorEvent::ProtocolError(err) => {
                    tracing::warn!(error = %err, "rich IPC protocol error");
                    self.fail_all_with_error(err);
                    break;
                }
            }
        }
    }

    async fn poll_reactor_step(&mut self, allow_read: bool) -> ReactorEvent {
        poll_fn(|cx| {
            // 1. Drain outbound `write_buf` and flush/shutdown if requested.
            while !self.write_buf.is_empty() {
                match Pin::new(&mut self.stream).poll_write(cx, &self.write_buf) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(ReactorEvent::IoError(std::io::Error::new(
                            std::io::ErrorKind::WriteZero,
                            "write returned 0 bytes on rich IPC stream",
                        )));
                    }
                    Poll::Ready(Ok(n)) => {
                        self.write_buf.advance(n);
                        self.needs_flush = true;
                    }
                    Poll::Ready(Err(err)) => return Poll::Ready(ReactorEvent::IoError(err)),
                    Poll::Pending => break,
                }
            }

            if self.write_buf.is_empty() && self.needs_flush {
                match Pin::new(&mut self.stream).poll_flush(cx) {
                    Poll::Ready(Ok(())) => {
                        self.needs_flush = false;
                    }
                    Poll::Ready(Err(err)) => return Poll::Ready(ReactorEvent::IoError(err)),
                    Poll::Pending => {}
                }
            }

            if self.write_buf.is_empty()
                && !self.needs_flush
                && self.write_eof_requested
                && !self.write_shutdown_done
            {
                match Pin::new(&mut self.stream).poll_shutdown(cx) {
                    Poll::Ready(Ok(())) => return Poll::Ready(ReactorEvent::WriteShutdownDone),
                    Poll::Ready(Err(err))
                        if matches!(
                            err.kind(),
                            std::io::ErrorKind::NotConnected | std::io::ErrorKind::BrokenPipe
                        ) =>
                    {
                        return Poll::Ready(ReactorEvent::WriteShutdownDone);
                    }
                    Poll::Ready(Err(err)) => return Poll::Ready(ReactorEvent::IoError(err)),
                    Poll::Pending => {}
                }
            }

            // 2. Check buffered inbound bytes before issuing a new syscall.
            if allow_read && !self.read_eof {
                if let Some(res) =
                    try_extract_frame(&mut self.read_buf, &mut self.expected_frame_len)
                {
                    return match res {
                        Ok(frame) => Poll::Ready(ReactorEvent::InboundFrame(frame)),
                        Err(err) => Poll::Ready(ReactorEvent::ProtocolError(err)),
                    };
                }

                // Loop poll_read until we assemble a frame, hit EOF/error, or register waker via Pending.
                let mut tmp = [0u8; READ_SCRATCH_BYTES];
                loop {
                    let mut rbuf = ReadBuf::new(&mut tmp);
                    match Pin::new(&mut self.stream).poll_read(cx, &mut rbuf) {
                        Poll::Ready(Ok(())) => {
                            let n = rbuf.filled().len();
                            if n == 0 {
                                if self.read_buf.is_empty() {
                                    return Poll::Ready(ReactorEvent::InboundEof);
                                }
                                return Poll::Ready(ReactorEvent::ProtocolError(
                                    RichError::UnexpectedEof,
                                ));
                            }
                            self.read_buf.extend_from_slice(rbuf.filled());
                            if let Some(res) = try_extract_frame(
                                &mut self.read_buf,
                                &mut self.expected_frame_len,
                            ) {
                                return match res {
                                    Ok(frame) => Poll::Ready(ReactorEvent::InboundFrame(frame)),
                                    Err(err) => Poll::Ready(ReactorEvent::ProtocolError(err)),
                                };
                            }
                        }
                        Poll::Ready(Err(err)) => return Poll::Ready(ReactorEvent::IoError(err)),
                        Poll::Pending => break,
                    }
                }
            }

            // 3. Poll outbound commands when `write_buf` has headroom.
            if !self.cmd_closed && self.write_buf.len() < MAX_WRITE_BUF_BYTES {
                match self.cmd_rx.poll_recv(cx) {
                    Poll::Ready(cmd) => return Poll::Ready(ReactorEvent::Command(cmd)),
                    Poll::Pending => {}
                }
            }

            Poll::Pending
        })
        .await
    }

    fn handle_inbound_frame(&mut self, frame: RichFrame) {
        match &frame.record {
            RichRecord::Credit { add_bytes } => {
                self.credit_gate.add_credit(*add_bytes);
                self.drain_pending_bulk();
                let _ = self.credit_tx.send(self.credit_gate.snapshot());
                return;
            }
            RichRecord::Stats {
                tx_bytes,
                rx_bytes,
                srtt_ms,
                loss_ppm,
                inflight_bytes,
            } => {
                let _ = self.stats_tx.send(Some(SessionStats {
                    tx_bytes: *tx_bytes,
                    rx_bytes: *rx_bytes,
                    srtt_ms: *srtt_ms,
                    loss_ppm: *loss_ppm,
                    inflight_bytes: *inflight_bytes,
                }));
            }
            RichRecord::ObjCommitted {
                obj_id,
                ok,
                message,
            } => {
                let commit = ObjectCommit {
                    obj_id: *obj_id,
                    ok: *ok,
                    message: message.clone(),
                };
                self.completed_commits.insert(*obj_id, commit.clone());
                if let Some(waiters) = self.commit_waiters.remove(obj_id) {
                    for tx in waiters {
                        let _ = tx.send(Ok(commit.clone()));
                    }
                }
                // Best-effort forward to `recv()` without stalling `Credit` / `wait_obj_committed`.
                if let Some(tx) = &self.inbound_tx {
                    match tx.try_send(Ok(frame)) {
                        Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => {}
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            self.inbound_closed = true;
                            self.inbound_tx = None;
                        }
                    }
                }
                return;
            }
            _ => {}
        }

        let Some(tx) = &self.inbound_tx else {
            return;
        };
        match tx.try_send(Ok(frame)) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(Ok(frame))) => {
                self.stashed_inbound = Some(frame);
            }
            Err(mpsc::error::TrySendError::Full(Err(_))) => {}
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.inbound_closed = true;
                self.inbound_tx = None;
            }
        }
    }

    fn handle_command(&mut self, cmd: ActorCmd) {
        match cmd {
            ActorCmd::Send { flags, record, ack } => {
                if self.write_eof_requested || self.write_shutdown_done {
                    let _ = ack.send(Err(RichError::ChannelClosed));
                    return;
                }

                // Pre-check frame size and invariants without allocating before queuing.
                if let Err(err) = validate_record_wire_size(&record) {
                    let _ = ack.send(Err(err));
                    return;
                }

                if self.enforce_tx_credit {
                    match &record {
                        RichRecord::ObjData { obj_id, bytes, .. } => {
                            let cost = bytes.len() as u64;
                            let obj_id = *obj_id;
                            if self.pending_bulk.is_empty() && self.credit_gate.can_consume(cost) {
                                let _ = self.credit_gate.try_consume(cost);
                                let _ = self.credit_tx.send(self.credit_gate.snapshot());
                                self.enqueue_encoded_frame(flags, record, ack);
                            } else if self.read_eof {
                                let _ = ack.send(Err(RichError::ChannelClosed));
                            } else {
                                *self.pending_bulk_counts.entry(obj_id).or_insert(0) += 1;
                                self.pending_bulk.push_back(PendingBulkTx {
                                    flags,
                                    record,
                                    cost,
                                    obj_id,
                                    is_data: true,
                                    ack,
                                });
                            }
                            return;
                        }
                        RichRecord::ObjEnd { obj_id, .. }
                            if self.pending_bulk_counts.get(obj_id).copied().unwrap_or(0) > 0 =>
                        {
                            let obj_id = *obj_id;
                            if self.read_eof {
                                let _ = ack.send(Err(RichError::ChannelClosed));
                            } else {
                                self.pending_bulk.push_back(PendingBulkTx {
                                    flags,
                                    record,
                                    cost: 0,
                                    obj_id,
                                    is_data: false,
                                    ack,
                                });
                            }
                            return;
                        }
                        _ => {}
                    }
                }

                self.enqueue_encoded_frame(flags, record, ack);
            }
            ActorCmd::WaitCommit { obj_id, reply } => {
                if let Some(commit) = self.completed_commits.get(&obj_id).cloned() {
                    let _ = reply.send(Ok(commit));
                } else if self.read_eof {
                    let _ = reply.send(Err(RichError::ChannelClosed));
                } else {
                    self.commit_waiters.entry(obj_id).or_default().push(reply);
                }
            }
            ActorCmd::Shutdown { ack } => {
                self.write_eof_requested = true;
                self.fail_pending_bulk();
                if self.write_shutdown_done {
                    let _ = ack.send(Ok(()));
                } else {
                    self.shutdown_acks.push(ack);
                }
            }
        }
    }

    fn drain_pending_bulk(&mut self) {
        while let Some(front) = self.pending_bulk.front() {
            if front.cost > 0 && !self.credit_gate.can_consume(front.cost) {
                break;
            }
            let item = self.pending_bulk.pop_front().expect("front exists");
            if item.cost > 0 {
                let _ = self.credit_gate.try_consume(item.cost);
            }
            if item.is_data
                && let Some(cnt) = self.pending_bulk_counts.get_mut(&item.obj_id)
            {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    self.pending_bulk_counts.remove(&item.obj_id);
                }
            }
            self.enqueue_encoded_frame(item.flags, item.record, item.ack);
        }
    }

    fn enqueue_encoded_frame(
        &mut self,
        flags: u16,
        record: RichRecord,
        ack: oneshot::Sender<Result<()>>,
    ) {
        let seq = self.next_seq;
        let frame = RichFrame::with_flags(seq, flags, record);
        match encode_rich_frame_into(&frame, &mut self.write_buf) {
            Ok(()) => {
                self.next_seq = self.next_seq.wrapping_add(1);
                let _ = ack.send(Ok(()));
            }
            Err(err) => {
                let _ = ack.send(Err(err));
            }
        }
    }

    fn fail_pending_bulk(&mut self) {
        while let Some(item) = self.pending_bulk.pop_front() {
            let _ = item.ack.send(Err(RichError::ChannelClosed));
        }
        self.pending_bulk_counts.clear();
    }

    fn fail_pending_bulk_and_commits(&mut self) {
        self.fail_pending_bulk();
        for (_, waiters) in self.commit_waiters.drain() {
            for tx in waiters {
                let _ = tx.send(Err(RichError::ChannelClosed));
            }
        }
    }

    fn fail_all_with_error(&mut self, err: RichError) {
        self.fail_pending_bulk_and_commits();
        for ack in self.shutdown_acks.drain(..) {
            let _ = ack.send(Err(RichError::ChannelClosed));
        }
        if let Some(tx) = self.inbound_tx.take() {
            let _ = tx.try_send(Err(err));
        }
        self.inbound_closed = true;
    }
}

fn try_extract_frame(
    buf: &mut BytesMut,
    expected_len: &mut Option<usize>,
) -> Option<Result<RichFrame>> {
    if expected_len.is_none() {
        if buf.len() < RICH_FRAME_PREFIX_BYTES {
            return None;
        }
        let body_len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        if body_len > MAX_RICH_RECORD_BYTES {
            return Some(Err(RichError::RecordTooLarge {
                len: body_len,
                max: MAX_RICH_RECORD_BYTES,
            }));
        }
        if body_len < RICH_FRAME_HEADER_BYTES {
            return Some(Err(RichError::TruncatedFrame {
                expected: RICH_FRAME_HEADER_BYTES,
                actual: body_len,
            }));
        }
        *expected_len = Some(body_len);
    }

    let body_len = (*expected_len)?;
    let total = RICH_FRAME_PREFIX_BYTES + body_len;
    if buf.len() < total {
        return None;
    }

    *expected_len = None;
    let raw = buf.split_to(total);
    Some(decode_rich_frame(&raw[RICH_FRAME_PREFIX_BYTES..]))
}

#[cfg(unix)]
mod unix_sock {
    use std::fs::Permissions;
    use std::io::ErrorKind;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use tokio::net::{UnixListener, UnixStream};

    use crate::error::{Result, RichError};

    /// Private `0600` Unix domain socket listener with `peer_cred` UID verification and
    /// RAII socket cleanup on drop.
    pub struct PrivateUnixListener {
        inner: UnixListener,
        path: PathBuf,
        expected_uid: u32,
        bound_inode: Option<(u64, u64)>,
    }

    impl PrivateUnixListener {
        /// Path of the bound Unix domain socket.
        pub fn local_path(&self) -> &Path {
            &self.path
        }

        /// Accept the next peer connection whose effective UID matches the current user.
        pub async fn accept(&mut self) -> Result<UnixStream> {
            loop {
                let (stream, _addr) = self.inner.accept().await?;
                match stream.peer_cred() {
                    Ok(cred) if cred.uid() == self.expected_uid => return Ok(stream),
                    Ok(cred) => {
                        tracing::warn!(
                            peer_uid = cred.uid(),
                            expected_uid = self.expected_uid,
                            socket = %self.path.display(),
                            "rejecting rich IPC peer with mismatched UID"
                        );
                        drop(stream);
                    }
                    Err(err) => {
                        tracing::warn!(
                            error = %err,
                            socket = %self.path.display(),
                            "rejecting rich IPC peer: failed to inspect peer credentials"
                        );
                        drop(stream);
                    }
                }
            }
        }
    }

    impl Drop for PrivateUnixListener {
        fn drop(&mut self) {
            if let Some((dev, ino)) = self.bound_inode {
                if let Ok(meta) = std::fs::symlink_metadata(&self.path)
                    && meta.dev() == dev
                    && meta.ino() == ino
                {
                    let _ = std::fs::remove_file(&self.path);
                }
            } else {
                let _ = std::fs::remove_file(&self.path);
            }
        }
    }

    /// Bind a private `0600` Unix domain socket at `path`, ensuring secure `0700` parent
    /// directory permissions (outside sticky shared dirs like `/tmp`), removing stale
    /// sockets, and verifying `peer_cred` UID on `accept()`.
    pub async fn bind_private_unix_socket(path: impl AsRef<Path>) -> Result<PrivateUnixListener> {
        let path = path.as_ref();
        ensure_secure_parent_dir(path)?;
        cleanup_stale_socket(path).await?;

        let inner = UnixListener::bind(path)?;

        if let Err(err) = std::fs::set_permissions(path, Permissions::from_mode(0o600)) {
            let _ = std::fs::remove_file(path);
            return Err(RichError::Io(err));
        }

        let expected_uid = current_effective_uid(Some(path))?;
        let bound_inode = std::fs::symlink_metadata(path)
            .ok()
            .map(|m| (m.dev(), m.ino()));

        Ok(PrivateUnixListener {
            inner,
            path: path.to_path_buf(),
            expected_uid,
            bound_inode,
        })
    }

    /// Connect to a local Unix domain socket at `path` and verify the peer's UID matches
    /// the current effective UID.
    pub async fn connect_unix_socket(path: impl AsRef<Path>) -> Result<UnixStream> {
        let path = path.as_ref();
        let stream = UnixStream::connect(path).await?;
        if let Ok(expected_uid) = current_effective_uid(None) {
            let cred = stream.peer_cred().map_err(|err| {
                RichError::PermissionDenied(format!(
                    "failed to inspect rich IPC peer credentials: {err}"
                ))
            })?;
            if cred.uid() != expected_uid {
                return Err(RichError::PermissionDenied(format!(
                    "rich IPC socket at {} is owned by uid {} (expected {})",
                    path.display(),
                    cred.uid(),
                    expected_uid
                )));
            }
        }
        Ok(stream)
    }

    /// Create a connected pair of anonymous local Unix sockets (suitable for inherited-fd
    /// attachment and tests).
    pub fn unix_socketpair() -> Result<(UnixStream, UnixStream)> {
        Ok(UnixStream::pair()?)
    }

    fn current_effective_uid(fallback_path: Option<&Path>) -> Result<u32> {
        if let Ok((a, _b)) = UnixStream::pair()
            && let Ok(cred) = a.peer_cred()
        {
            return Ok(cred.uid());
        }
        if let Some(path) = fallback_path {
            let meta = std::fs::metadata(path)?;
            return Ok(meta.uid());
        }
        Err(RichError::PermissionDenied(
            "unable to determine current effective UID".into(),
        ))
    }

    fn ensure_secure_parent_dir(socket_path: &Path) -> Result<()> {
        let Some(parent) = socket_path.parent() else {
            return Ok(());
        };
        if parent.as_os_str().is_empty() {
            return Ok(());
        }

        if !parent.exists() {
            std::fs::create_dir_all(parent)?;
            std::fs::set_permissions(parent, Permissions::from_mode(0o700))?;
            return Ok(());
        }

        let meta = std::fs::metadata(parent)?;
        if !meta.is_dir() {
            return Err(RichError::InvalidField(format!(
                "socket parent {} is not a directory",
                parent.display()
            )));
        }

        // Skip chmod on shared sticky directories such as `/tmp`.
        if (meta.mode() & 0o1000) != 0 {
            return Ok(());
        }

        if let Ok(our_uid) = current_effective_uid(None) {
            if meta.uid() == our_uid {
                if (meta.mode() & 0o077) != 0 {
                    std::fs::set_permissions(parent, Permissions::from_mode(0o700))?;
                }
            } else if meta.uid() != 0 {
                return Err(RichError::PermissionDenied(format!(
                    "socket parent {} is owned by uid {} (expected {})",
                    parent.display(),
                    meta.uid(),
                    our_uid
                )));
            }
        }

        Ok(())
    }

    async fn cleanup_stale_socket(path: &Path) -> Result<()> {
        let meta = match std::fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(RichError::Io(err)),
        };

        if !meta.file_type().is_socket() {
            return Err(RichError::InvalidField(format!(
                "path {} already exists and is not a Unix socket",
                path.display()
            )));
        }

        match tokio::time::timeout(Duration::from_millis(200), UnixStream::connect(path)).await {
            Ok(Ok(_live)) => Err(RichError::InvalidField(format!(
                "rich IPC socket {} is already bound by an active listener",
                path.display()
            ))),
            Ok(Err(err))
                if matches!(err.kind(), ErrorKind::ConnectionRefused | ErrorKind::NotFound) =>
            {
                let _ = std::fs::remove_file(path);
                Ok(())
            }
            Ok(Err(err)) => Err(RichError::Io(err)),
            Err(_elapsed) => Err(RichError::InvalidField(format!(
                "rich IPC socket {} did not respond during liveness probe",
                path.display()
            ))),
        }
    }
}

#[cfg(unix)]
pub use unix_sock::{
    PrivateUnixListener, bind_private_unix_socket, connect_unix_socket, unix_socketpair,
};
