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

/// Receive half of a [`RichIpcSession`].
pub struct RichIpcReceiver {
    inbound_rx: mpsc::Receiver<Result<RichFrame>>,
}

/// Single-owner async `OxAppTransport v1` IPC session over any `AsyncRead + AsyncWrite`.
///
/// Internally driven by a lock-free Tokio actor task owning the transport stream,
/// [`CreditGate`], cancel-safe frame buffers, and `ObjCommitted` waiters.
pub struct RichIpcSession {
    sender: RichIpcSender,
    receiver: RichIpcReceiver,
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

#[cfg(unix)]
mod unix_sock;

#[cfg(unix)]
pub use unix_sock::{
    PrivateUnixListener, bind_private_unix_socket, connect_unix_socket, unix_socketpair,
};

impl AcceptInfo {
    /// Construct a version-1 `AcceptInfo` with the given features and budgets.
    pub fn new(features: Vec<String>, max_tx_ram: u64, max_rx_ram: u64, path_count: u16) -> Self {
        Self {
            version: APP_TRANSPORT_VERSION,
            features,
            max_tx_ram,
            max_rx_ram,
            path_count,
        }
    }
}

mod credit_gate;
mod rich_ipc_config;
mod rich_ipc_sender;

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

mod ipc_actor_command;
mod ipc_actor_run;
mod rich_ipc_session_accept;
use ipc_actor_command::*;
