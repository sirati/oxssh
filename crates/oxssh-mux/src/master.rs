//! Pure lock-free Tokio actor implementing OpenSSH-compatible `ControlMaster`
//! connection multiplexing with `ControlPersist` lifecycle management.
//!
//! All mutable master state is owned exclusively by `ControlMasterActor` inside
//! a single Tokio task. External callers and per-connection client handlers
//! communicate solely via `mpsc`, `oneshot`, and `watch` channels — zero locks.

use crate::ipc::{self, IpcListener, IpcServerStream};
use crate::protocol::{
    ActiveForwardInfo, ForwardId, MuxClientFrame, MuxRequest, MuxResponse, MuxServerFrame, PtySpec,
    read_client_frame_opt, read_request_opt, write_response, write_server_frame,
};
use oxssh_core::actor::ask;
use oxssh_core::{ForwardSpec, OxError, Result, WindowSize};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::panic::{RefUnwindSafe, UnwindSafe};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::sync::{mpsc, oneshot, watch};

/// Timeout for reading the initial control request after a client connects.
const INITIAL_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Maximum time to wait for `-O exit`/`-O stop` `Ack` flush before exiting.
const ACK_FLUSH_TIMEOUT: Duration = Duration::from_millis(200);
/// Maximum time allowed for backend cleanup on shutdown.
const SHUTDOWN_CLEANUP_TIMEOUT: Duration = Duration::from_millis(500);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MasterLifecycleState {
    Running,
    Exited(MasterExitReason),
}

/// Bidirectional channel endpoints for a live multiplexed session.
pub struct BackendSessionIo {
    pub input_tx: mpsc::Sender<SessionInputEvent>,
    pub output_rx: mpsc::Receiver<SessionOutputEvent>,
    /// Whether the backend accepted and attached `params.app_transport_sock`.
    pub rich_accepted: bool,
}

/// Lock-free `MuxBackend` backed by a Tokio `mpsc::Sender<BackendCmd>`.
#[derive(Clone, Debug)]
pub struct ChannelMuxBackend {
    tx: mpsc::Sender<BackendCmd>,
}

// ---------------------------------------------------------------------------
// Internal actor commands & handle
// ---------------------------------------------------------------------------

enum MasterCmd {
    Status {
        reply: oneshot::Sender<MasterStatus>,
    },
    AttachPrimary {
        reply: oneshot::Sender<Result<()>>,
    },
    DetachPrimary {
        reply: oneshot::Sender<()>,
    },
    RegisterSession {
        reply: oneshot::Sender<Result<(u64, watch::Receiver<bool>)>>,
    },
    SessionClosed {
        session_id: u64,
    },
    AddForward {
        spec: ForwardSpec,
        reply: oneshot::Sender<Result<ActiveForwardInfo>>,
    },
    AddForwardCompleted {
        id: ForwardId,
        spec: ForwardSpec,
        res: Result<String>,
        reply: oneshot::Sender<Result<ActiveForwardInfo>>,
    },
    CancelForward {
        spec: ForwardSpec,
        reply: oneshot::Sender<Result<()>>,
    },
    CancelForwardCompleted {
        info: ActiveForwardInfo,
        res: Result<()>,
        reply: oneshot::Sender<Result<()>>,
    },
    ListForwards {
        reply: oneshot::Sender<Vec<ActiveForwardInfo>>,
    },
    Stop {
        ack_rx: Option<oneshot::Receiver<()>>,
        reply: oneshot::Sender<Result<()>>,
    },
    Exit {
        ack_rx: Option<oneshot::Receiver<()>>,
        reply: oneshot::Sender<Result<()>>,
    },
}

/// Lock-free handle for inspecting and controlling a running `ControlMasterActor`.
#[derive(Clone, Debug)]
pub struct ControlMasterHandle {
    control_path: PathBuf,
    cmd_tx: mpsc::Sender<MasterCmd>,
    state_rx: watch::Receiver<MasterLifecycleState>,
}

// ---------------------------------------------------------------------------
// ControlMasterActor
// ---------------------------------------------------------------------------

type ForwardSnapshot =
    dyn Fn() -> Vec<ActiveForwardInfo> + Send + Sync + RefUnwindSafe + UnwindSafe;

/// Single-owner Tokio actor hosting an OpenSSH-compatible `ControlMaster` IPC endpoint.
pub struct ControlMasterActor<B: MuxBackend> {
    config: ControlMasterConfig,
    backend: B,
    listener: Option<IpcListener>,
    cmd_tx: mpsc::Sender<MasterCmd>,
    cmd_rx: mpsc::Receiver<MasterCmd>,
    state_tx: watch::Sender<MasterLifecycleState>,
    force_exit_tx: watch::Sender<bool>,
    master_pid: u32,
    primary_attached: bool,
    had_any_session: bool,
    stopping: bool,
    exiting: bool,
    next_session_id: u64,
    next_forward_id: ForwardId,
    active_sessions: HashSet<u64>,
    active_forwards: HashMap<ForwardId, ActiveForwardInfo>,
    forward_snapshot: Option<Box<ForwardSnapshot>>,
    pending_forwards: usize,
}

// ---------------------------------------------------------------------------
// Per-client IPC request & multiplexed session bridge
// ---------------------------------------------------------------------------

struct SessionGuard {
    session_id: u64,
    actor_tx: mpsc::Sender<MasterCmd>,
    disarmed: bool,
}

mod mux_backend_types;
pub use mux_backend_types::*;
mod channel_mux_backend;
mod control_master_actor_bind;
mod control_master_actor_cmd;
mod control_master_handle;
mod ipc_client;
mod sender;
use ipc_client::*;
mod open_session;
use open_session::*;
