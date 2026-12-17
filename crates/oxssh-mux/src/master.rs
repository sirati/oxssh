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

/// OpenSSH-compatible `ControlPersist` policy for `ControlMasterActor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ControlPersist {
    /// Exit immediately once the primary session and all multiplexed slave sessions exit.
    #[default]
    No,
    /// Stay alive in the background indefinitely until `-O exit` or `-O stop`.
    Yes,
    /// Stay alive for `n` seconds after the last active session/forward closes.
    /// Resets the idle countdown whenever activity resumes and subsequently finishes.
    Seconds(u64),
}

/// Configuration for creating a `ControlMasterActor`.
#[derive(Debug, Clone)]
pub struct ControlMasterConfig {
    /// Resolved socket path (Unix domain socket) or pipe path (Windows).
    pub control_path: PathBuf,
    /// Background persistence policy.
    pub persist: ControlPersist,
    /// Whether the master starts with an attached primary session (e.g. foreground `oxssh`).
    pub primary_attached: bool,
    /// Bounded depth of the actor's internal command queue.
    pub cmd_channel_capacity: usize,
}

impl ControlMasterConfig {
    pub fn new(control_path: impl Into<PathBuf>, persist: ControlPersist) -> Self {
        Self {
            control_path: control_path.into(),
            persist,
            primary_attached: false,
            cmd_channel_capacity: 256,
        }
    }

    pub fn with_primary_attached(mut self, attached: bool) -> Self {
        self.primary_attached = attached;
        self
    }

    pub fn with_cmd_channel_capacity(mut self, capacity: usize) -> Self {
        self.cmd_channel_capacity = capacity.max(16);
        self
    }
}

/// Snapshot of live `ControlMasterActor` state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MasterStatus {
    pub master_pid: u32,
    pub control_path: PathBuf,
    pub primary_attached: bool,
    pub active_sessions: usize,
    pub active_forwards: usize,
    pub stopping: bool,
}

/// Reason why a `ControlMasterActor` exited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MasterExitReason {
    /// Terminated immediately by `-O exit` or `ControlMasterHandle::exit()`.
    ExitCommand,
    /// Terminated cleanly by `-O stop` or `ControlMasterHandle::stop()` once sessions drained.
    StopCommand,
    /// All sessions closed under `ControlPersist::No`.
    AllSessionsClosed,
    /// Idle timeout elapsed under `ControlPersist::Seconds(n)`.
    PersistTimeout,
    /// Underlying transport backend closed unexpectedly.
    BackendClosed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MasterLifecycleState {
    Running,
    Exited(MasterExitReason),
}

// ---------------------------------------------------------------------------
// Pluggable lock-free backend trait & channel implementation
// ---------------------------------------------------------------------------

/// Parameters passed to a `MuxBackend` when opening a new multiplexed session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionOpenParams {
    pub session_id: u64,
    pub command: Option<String>,
    pub pty: Option<PtySpec>,
    pub env: Vec<(String, String)>,
    pub forward_agent: bool,
    pub subsystem: Option<String>,
    pub app_transport_sock: Option<String>,
    pub sftp_bulk: bool,
    pub sftp_bulk_auto: bool,
}

/// Events forwarded from a slave IPC client into a backend session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionInputEvent {
    Stdin(Vec<u8>),
    StdinEof,
    Resize(WindowSize),
    Signal(String),
    Close,
}

/// Events emitted by a backend session back to the slave IPC client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionOutputEvent {
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    ExitStatus(i32),
    ExitSignal {
        signal: String,
        core_dumped: bool,
        message: String,
    },
    Eof,
    Error(String),
}

/// Bidirectional channel endpoints for a live multiplexed session.
pub struct BackendSessionIo {
    pub input_tx: mpsc::Sender<SessionInputEvent>,
    pub output_rx: mpsc::Receiver<SessionOutputEvent>,
    /// Whether the backend accepted and attached `params.app_transport_sock`.
    pub rich_accepted: bool,
}

impl BackendSessionIo {
    pub fn new(
        input_tx: mpsc::Sender<SessionInputEvent>,
        output_rx: mpsc::Receiver<SessionOutputEvent>,
    ) -> Self {
        Self {
            input_tx,
            output_rx,
            rich_accepted: false,
        }
    }

    pub fn with_rich_accepted(mut self, rich_accepted: bool) -> Self {
        self.rich_accepted = rich_accepted;
        self
    }
}

/// Command sent over an `mpsc::Sender<BackendCmd>` to an underlying transport
/// actor (QUIC `oxssh/1`, SSH3, TCP SSHv2, or a mock actor in tests).
pub enum BackendCmd {
    OpenSession {
        params: SessionOpenParams,
        reply: oneshot::Sender<Result<BackendSessionIo>>,
    },
    AddForward {
        id: ForwardId,
        spec: ForwardSpec,
        reply: oneshot::Sender<Result<String>>,
    },
    CancelForward {
        id: ForwardId,
        spec: ForwardSpec,
        reply: oneshot::Sender<Result<()>>,
    },
    Shutdown,
}

/// Pluggable transport backend consumed by `ControlMasterActor`.
///
/// Implementations are lock-free and cloneable (typically wrapping an
/// `mpsc::Sender<BackendCmd>`).
pub trait MuxBackend: Clone + Send + Sync + 'static {
    fn open_session(
        &self,
        params: SessionOpenParams,
    ) -> impl Future<Output = Result<BackendSessionIo>> + Send;

    fn add_forward(
        &self,
        id: ForwardId,
        spec: ForwardSpec,
    ) -> impl Future<Output = Result<String>> + Send;

    fn cancel_forward(
        &self,
        id: ForwardId,
        spec: ForwardSpec,
    ) -> impl Future<Output = Result<()>> + Send;

    fn shutdown(&self) -> impl Future<Output = ()> + Send;

    /// Resolves when the underlying transport backend has closed permanently.
    /// Defaults to pending forever for backends without closure tracking.
    fn closed(&self) -> impl Future<Output = ()> + Send {
        std::future::pending()
    }
}

/// Lock-free `MuxBackend` backed by a Tokio `mpsc::Sender<BackendCmd>`.
#[derive(Clone, Debug)]
pub struct ChannelMuxBackend {
    tx: mpsc::Sender<BackendCmd>,
}

impl ChannelMuxBackend {
    pub fn new(tx: mpsc::Sender<BackendCmd>) -> Self {
        Self { tx }
    }

    pub fn channel(buffer: usize) -> (Self, mpsc::Receiver<BackendCmd>) {
        let (tx, rx) = mpsc::channel(buffer);
        (Self { tx }, rx)
    }

    pub fn sender(&self) -> &mpsc::Sender<BackendCmd> {
        &self.tx
    }

    pub fn is_closed(&self) -> bool {
        self.tx.is_closed()
    }
}

impl MuxBackend for ChannelMuxBackend {
    fn open_session(
        &self,
        params: SessionOpenParams,
    ) -> impl Future<Output = Result<BackendSessionIo>> + Send {
        let tx = self.tx.clone();
        async move {
            ask(&tx, |reply| BackendCmd::OpenSession { params, reply })
                .await?
        }
    }

    fn add_forward(
        &self,
        id: ForwardId,
        spec: ForwardSpec,
    ) -> impl Future<Output = Result<String>> + Send {
        let tx = self.tx.clone();
        async move {
            ask(&tx, |reply| BackendCmd::AddForward { id, spec, reply })
                .await?
        }
    }

    fn cancel_forward(
        &self,
        id: ForwardId,
        spec: ForwardSpec,
    ) -> impl Future<Output = Result<()>> + Send {
        let tx = self.tx.clone();
        async move {
            ask(&tx, |reply| BackendCmd::CancelForward { id, spec, reply })
                .await?
        }
    }

    fn shutdown(&self) -> impl Future<Output = ()> + Send {
        let tx = self.tx.clone();
        async move {
            let _ = tx.send(BackendCmd::Shutdown).await;
        }
    }

    fn closed(&self) -> impl Future<Output = ()> + Send {
        let tx = self.tx.clone();
        async move {
            tx.closed().await;
        }
    }
}

impl MuxBackend for mpsc::Sender<BackendCmd> {
    fn open_session(
        &self,
        params: SessionOpenParams,
    ) -> impl Future<Output = Result<BackendSessionIo>> + Send {
        let tx = self.clone();
        async move {
            ask(&tx, |reply| BackendCmd::OpenSession { params, reply })
                .await?
        }
    }

    fn add_forward(
        &self,
        id: ForwardId,
        spec: ForwardSpec,
    ) -> impl Future<Output = Result<String>> + Send {
        let tx = self.clone();
        async move {
            ask(&tx, |reply| BackendCmd::AddForward { id, spec, reply })
                .await?
        }
    }

    fn cancel_forward(
        &self,
        id: ForwardId,
        spec: ForwardSpec,
    ) -> impl Future<Output = Result<()>> + Send {
        let tx = self.clone();
        async move {
            ask(&tx, |reply| BackendCmd::CancelForward { id, spec, reply })
                .await?
        }
    }

    fn shutdown(&self) -> impl Future<Output = ()> + Send {
        let tx = self.clone();
        async move {
            let _ = tx.send(BackendCmd::Shutdown).await;
        }
    }

    fn closed(&self) -> impl Future<Output = ()> + Send {
        let tx = self.clone();
        async move {
            tx.closed().await;
        }
    }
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

impl ControlMasterHandle {
    pub fn control_path(&self) -> &Path {
        &self.control_path
    }

    pub fn is_running(&self) -> bool {
        matches!(*self.state_rx.borrow(), MasterLifecycleState::Running)
    }

    pub async fn status(&self) -> Result<MasterStatus> {
        ask(&self.cmd_tx, |reply| MasterCmd::Status { reply }).await
    }

    /// Mark the primary (foreground) session as attached.
    pub async fn attach_primary(&self) -> Result<()> {
        ask(&self.cmd_tx, |reply| MasterCmd::AttachPrimary { reply }).await?
    }

    /// Mark the primary (foreground) session as detached.
    pub async fn detach_primary(&self) -> Result<()> {
        ask(&self.cmd_tx, |reply| MasterCmd::DetachPrimary { reply }).await
    }

    /// Request the master to establish a new port/socket forward (e.g. from `~C`).
    pub async fn add_forward(&self, spec: ForwardSpec) -> Result<ActiveForwardInfo> {
        ask(&self.cmd_tx, |reply| MasterCmd::AddForward { spec, reply }).await?
    }

    /// Request the master to cancel an active port/socket forward.
    pub async fn cancel_forward(&self, spec: ForwardSpec) -> Result<()> {
        ask(&self.cmd_tx, |reply| MasterCmd::CancelForward { spec, reply }).await?
    }

    /// Retrieve all currently active forwards managed by the master.
    pub async fn list_forwards(&self) -> Result<Vec<ActiveForwardInfo>> {
        ask(&self.cmd_tx, |reply| MasterCmd::ListForwards { reply }).await
    }

    /// Equivalent to `-O stop`: stop accepting new clients and exit once active sessions finish.
    pub async fn stop(&self) -> Result<()> {
        ask(&self.cmd_tx, |reply| MasterCmd::Stop {
            ack_rx: None,
            reply,
        })
        .await?
    }

    /// Equivalent to `-O exit`: immediately terminate master and all active sessions.
    pub async fn exit(&self) -> Result<()> {
        ask(&self.cmd_tx, |reply| MasterCmd::Exit {
            ack_rx: None,
            reply,
        })
        .await?
    }

    /// Wait until the `ControlMasterActor` exits and return the exit reason.
    pub async fn wait_exit(&mut self) -> MasterExitReason {
        loop {
            if let MasterLifecycleState::Exited(reason) = *self.state_rx.borrow() {
                return reason;
            }
            if self.state_rx.changed().await.is_err() {
                return match *self.state_rx.borrow() {
                    MasterLifecycleState::Exited(reason) => reason,
                    MasterLifecycleState::Running => MasterExitReason::BackendClosed,
                };
            }
        }
    }
}

// ---------------------------------------------------------------------------
// ControlMasterActor
// ---------------------------------------------------------------------------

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
    pending_forwards: usize,
}

impl<B: MuxBackend> ControlMasterActor<B> {
    /// Bind the IPC listener at `config.control_path` (enforcing `0700` parent
    /// directory permissions, `0600` socket permissions, stale socket cleanup,
    /// and `peer_cred` UID enforcement on Unix) and return the actor paired
    /// with its lock-free `ControlMasterHandle`.
    pub async fn bind(
        config: ControlMasterConfig,
        backend: B,
    ) -> Result<(Self, ControlMasterHandle)> {
        let listener = IpcListener::bind(&config.control_path).await?;
        let (cmd_tx, cmd_rx) = mpsc::channel(config.cmd_channel_capacity.max(16));
        let (state_tx, state_rx) = watch::channel(MasterLifecycleState::Running);
        let (force_exit_tx, _force_exit_rx) = watch::channel(false);

        let handle = ControlMasterHandle {
            control_path: config.control_path.clone(),
            cmd_tx: cmd_tx.clone(),
            state_rx,
        };

        let primary_attached = config.primary_attached;
        let actor = Self {
            config,
            backend,
            listener: Some(listener),
            cmd_tx,
            cmd_rx,
            state_tx,
            force_exit_tx,
            master_pid: std::process::id(),
            primary_attached,
            had_any_session: primary_attached,
            stopping: false,
            exiting: false,
            next_session_id: 1,
            next_forward_id: 1,
            active_sessions: HashSet::new(),
            active_forwards: HashMap::new(),
            pending_forwards: 0,
        };

        Ok((actor, handle))
    }

    /// Bind the control socket and spawn the actor onto the current Tokio runtime.
    ///
    /// Because binding completes before spawning, the returned handle's socket is
    /// immediately connectable as soon as this future resolves.
    pub async fn spawn(
        config: ControlMasterConfig,
        backend: B,
    ) -> Result<(ControlMasterHandle, tokio::task::JoinHandle<MasterExitReason>)> {
        let (actor, handle) = Self::bind(config, backend).await?;
        let join = tokio::spawn(actor.run());
        Ok((handle, join))
    }

    /// Run the single-owner actor event loop until shutdown.
    pub async fn run(mut self) -> MasterExitReason {
        let idle_sleep = tokio::time::sleep(Duration::from_secs(3600));
        tokio::pin!(idle_sleep);
        let mut idle_armed = false;

        let backend_for_close = self.backend.clone();
        let backend_closed = backend_for_close.closed();
        tokio::pin!(backend_closed);

        self.sync_idle_timer(&mut idle_sleep, &mut idle_armed);

        let mut pending_ack: Option<oneshot::Receiver<()>> = None;

        let reason = loop {
            if let Some(reason) = self.check_immediate_exit() {
                break reason;
            }

            tokio::select! {
                () = &mut backend_closed => {
                    tracing::info!(
                        control_path = %self.config.control_path.display(),
                        "mux backend closed; terminating control master"
                    );
                    break MasterExitReason::BackendClosed;
                }
                () = &mut idle_sleep, if idle_armed => {
                    tracing::info!(
                        control_path = %self.config.control_path.display(),
                        "ControlPersist idle timeout expired; terminating control master"
                    );
                    break MasterExitReason::PersistTimeout;
                }
                accept_res = accept_if_open(&mut self.listener) => {
                    match accept_res {
                        Ok(stream) => {
                            let actor_tx = self.cmd_tx.clone();
                            let backend = self.backend.clone();
                            let force_exit_rx = self.force_exit_tx.subscribe();
                            tokio::spawn(handle_ipc_client(
                                stream,
                                actor_tx,
                                backend,
                                force_exit_rx,
                            ));
                        }
                        Err(err) => {
                            tracing::warn!(
                                error = %err,
                                control_path = %self.config.control_path.display(),
                                "error accepting control socket client"
                            );
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
                maybe_cmd = self.cmd_rx.recv() => {
                    let Some(cmd) = maybe_cmd else {
                        break MasterExitReason::BackendClosed;
                    };

                    if let Some((reason, ack_rx)) = self.handle_cmd(cmd) {
                        pending_ack = ack_rx;
                        break reason;
                    }

                    self.sync_idle_timer(&mut idle_sleep, &mut idle_armed);
                }
            }
        };

        self.shutdown_cleanup(reason, pending_ack).await;
        reason
    }

    fn is_idle_for_persist(&self) -> bool {
        !self.primary_attached
            && self.active_sessions.is_empty()
            && self.active_forwards.is_empty()
            && self.pending_forwards == 0
    }

    fn sync_idle_timer(
        &self,
        idle_sleep: &mut std::pin::Pin<&mut tokio::time::Sleep>,
        idle_armed: &mut bool,
    ) {
        if let ControlPersist::Seconds(secs) = self.config.persist {
            if self.is_idle_for_persist() && !self.stopping && !self.exiting {
                if !*idle_armed {
                    idle_sleep
                        .as_mut()
                        .reset(tokio::time::Instant::now() + Duration::from_secs(secs));
                    *idle_armed = true;
                }
            } else if *idle_armed {
                *idle_armed = false;
            }
        }
    }

    fn check_immediate_exit(&self) -> Option<MasterExitReason> {
        if self.exiting {
            return Some(MasterExitReason::ExitCommand);
        }
        if self.stopping && !self.primary_attached && self.active_sessions.is_empty() {
            return Some(MasterExitReason::StopCommand);
        }
        if matches!(self.config.persist, ControlPersist::No)
            && self.had_any_session
            && !self.primary_attached
            && self.active_sessions.is_empty()
        {
            return Some(MasterExitReason::AllSessionsClosed);
        }
        None
    }

    fn handle_cmd(
        &mut self,
        cmd: MasterCmd,
    ) -> Option<(MasterExitReason, Option<oneshot::Receiver<()>>)> {
        match cmd {
            MasterCmd::Status { reply } => {
                let _ = reply.send(MasterStatus {
                    master_pid: self.master_pid,
                    control_path: self.config.control_path.clone(),
                    primary_attached: self.primary_attached,
                    active_sessions: self.active_sessions.len(),
                    active_forwards: self.active_forwards.len(),
                    stopping: self.stopping,
                });
            }
            MasterCmd::AttachPrimary { reply } => {
                if self.stopping || self.exiting {
                    let _ = reply.send(Err(OxError::Transport(
                        "control master is stopping".into(),
                    )));
                } else {
                    self.primary_attached = true;
                    self.had_any_session = true;
                    let _ = reply.send(Ok(()));
                }
            }
            MasterCmd::DetachPrimary { reply } => {
                self.primary_attached = false;
                let _ = reply.send(());
            }
            MasterCmd::RegisterSession { reply } => {
                if self.stopping || self.exiting {
                    let _ = reply.send(Err(OxError::Transport(
                        "control master is no longer accepting new sessions".into(),
                    )));
                } else {
                    let id = self.next_session_id;
                    self.next_session_id += 1;
                    self.active_sessions.insert(id);
                    self.had_any_session = true;
                    let _ = reply.send(Ok((id, self.force_exit_tx.subscribe())));
                }
            }
            MasterCmd::SessionClosed { session_id } => {
                self.active_sessions.remove(&session_id);
            }
            MasterCmd::AddForward { spec, reply } => {
                if self.stopping || self.exiting {
                    let _ = reply.send(Err(OxError::Transport(
                        "control master is stopping".into(),
                    )));
                } else {
                    let id = self.next_forward_id;
                    self.next_forward_id += 1;
                    self.pending_forwards += 1;

                    let backend = self.backend.clone();
                    let cmd_tx = self.cmd_tx.clone();
                    tokio::spawn(async move {
                        let res = backend.add_forward(id, spec.clone()).await;
                        let _ = cmd_tx
                            .send(MasterCmd::AddForwardCompleted {
                                id,
                                spec,
                                res,
                                reply,
                            })
                            .await;
                    });
                }
            }
            MasterCmd::AddForwardCompleted {
                id,
                spec,
                res,
                reply,
            } => {
                self.pending_forwards = self.pending_forwards.saturating_sub(1);
                match res {
                    Ok(bound_addr) if !self.exiting => {
                        let info = ActiveForwardInfo {
                            id,
                            spec,
                            bound_addr,
                        };
                        self.active_forwards.insert(id, info.clone());
                        let _ = reply.send(Ok(info));
                    }
                    Ok(_) => {
                        let backend = self.backend.clone();
                        tokio::spawn(async move {
                            let _ = backend.cancel_forward(id, spec).await;
                        });
                        let _ = reply.send(Err(OxError::ActorClosed(
                            "control master exited before forward completed".into(),
                        )));
                    }
                    Err(err) => {
                        let _ = reply.send(Err(err));
                    }
                }
            }
            MasterCmd::CancelForward { spec, reply } => {
                let matching_id = self
                    .active_forwards
                    .iter()
                    .find_map(|(&id, info)| (info.spec == spec).then_some(id));

                let Some(id) = matching_id else {
                    let _ = reply.send(Err(OxError::SessionNotFound(
                        "no matching active forward found".into(),
                    )));
                    return None;
                };

                let info = self.active_forwards.remove(&id).unwrap();
                self.pending_forwards += 1;

                let backend = self.backend.clone();
                let cmd_tx = self.cmd_tx.clone();
                tokio::spawn(async move {
                    let res = backend.cancel_forward(info.id, info.spec.clone()).await;
                    let _ = cmd_tx
                        .send(MasterCmd::CancelForwardCompleted { info, res, reply })
                        .await;
                });
            }
            MasterCmd::CancelForwardCompleted { info, res, reply } => {
                self.pending_forwards = self.pending_forwards.saturating_sub(1);
                match res {
                    Ok(()) => {
                        let _ = reply.send(Ok(()));
                    }
                    Err(err) => {
                        if !self.exiting {
                            self.active_forwards.insert(info.id, info);
                        }
                        let _ = reply.send(Err(err));
                    }
                }
            }
            MasterCmd::ListForwards { reply } => {
                let mut list: Vec<ActiveForwardInfo> =
                    self.active_forwards.values().cloned().collect();
                list.sort_by_key(|f| f.id);
                let _ = reply.send(list);
            }
            MasterCmd::Stop { ack_rx, reply } => {
                self.stopping = true;
                // Stop accepting new clients immediately and unlink the socket.
                self.listener = None;
                let _ = reply.send(Ok(()));
                if !self.primary_attached && self.active_sessions.is_empty() {
                    return Some((MasterExitReason::StopCommand, ack_rx));
                }
            }
            MasterCmd::Exit { ack_rx, reply } => {
                self.exiting = true;
                self.stopping = true;
                self.listener = None;
                let _ = self.force_exit_tx.send(true);
                let _ = reply.send(Ok(()));
                return Some((MasterExitReason::ExitCommand, ack_rx));
            }
        }

        None
    }

    async fn shutdown_cleanup(
        &mut self,
        reason: MasterExitReason,
        pending_ack: Option<oneshot::Receiver<()>>,
    ) {
        self.exiting = true;
        self.stopping = true;
        self.listener = None;
        let _ = self.force_exit_tx.send(true);

        // Give the `-O exit`/`-O stop` handler a short window to flush `MuxResponse::Ack`.
        if let Some(ack_rx) = pending_ack {
            let _ = tokio::time::timeout(ACK_FLUSH_TIMEOUT, ack_rx).await;
        }

        // Best-effort cancel of any remaining forwards + backend shutdown notice.
        let forwards: Vec<ActiveForwardInfo> = self.active_forwards.drain().map(|(_, v)| v).collect();
        let backend = self.backend.clone();
        let _ = tokio::time::timeout(SHUTDOWN_CLEANUP_TIMEOUT, async move {
            for fwd in forwards {
                let _ = backend.cancel_forward(fwd.id, fwd.spec).await;
            }
            backend.shutdown().await;
        })
        .await;

        let _ = self.state_tx.send(MasterLifecycleState::Exited(reason));
    }
}

async fn accept_if_open(listener: &mut Option<IpcListener>) -> Result<IpcServerStream> {
    match listener {
        Some(l) => l.accept().await,
        None => std::future::pending().await,
    }
}

// ---------------------------------------------------------------------------
// Per-client IPC request & multiplexed session bridge
// ---------------------------------------------------------------------------

struct SessionGuard {
    session_id: u64,
    actor_tx: mpsc::Sender<MasterCmd>,
    disarmed: bool,
}

impl SessionGuard {
    fn new(session_id: u64, actor_tx: mpsc::Sender<MasterCmd>) -> Self {
        Self {
            session_id,
            actor_tx,
            disarmed: false,
        }
    }

    async fn finish(mut self) {
        self.disarmed = true;
        let _ = self
            .actor_tx
            .send(MasterCmd::SessionClosed {
                session_id: self.session_id,
            })
            .await;
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        if !self.disarmed {
            let tx = self.actor_tx.clone();
            let id = self.session_id;
            if tx.try_send(MasterCmd::SessionClosed { session_id: id }).is_err() {
                tokio::spawn(async move {
                    let _ = tx.send(MasterCmd::SessionClosed { session_id: id }).await;
                });
            }
        }
    }
}

async fn wait_watch_true(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

async fn handle_ipc_client<B: MuxBackend>(
    mut stream: IpcServerStream,
    actor_tx: mpsc::Sender<MasterCmd>,
    backend: B,
    mut force_exit_rx: watch::Receiver<bool>,
) {
    let req = tokio::select! {
        biased;
        () = wait_watch_true(&mut force_exit_rx) => return,
        res = tokio::time::timeout(INITIAL_REQUEST_TIMEOUT, read_request_opt(&mut stream)) => {
            match res {
                Ok(Ok(Some(req))) => req,
                Ok(Ok(None)) => return, // clean probe/disconnect
                Ok(Err(err)) => {
                    let _ = write_response(&mut stream, &MuxResponse::Error {
                        message: err.to_string(),
                    }).await;
                    return;
                }
                Err(_) => return,
            }
        }
    };

    match req {
        MuxRequest::Check => {
            let resp = match ask(&actor_tx, |reply| MasterCmd::Status { reply }).await {
                Ok(status) => MuxResponse::Alive {
                    master_pid: status.master_pid,
                    active_sessions: status.active_sessions,
                    forwards: status.active_forwards,
                    supports_subsystems: true,
                },
                Err(err) => MuxResponse::Error {
                    message: err.to_string(),
                },
            };
            let _ = write_response(&mut stream, &resp).await;
        }
        MuxRequest::Exit => {
            let (ack_tx, ack_rx) = oneshot::channel();
            let resp = match ask(&actor_tx, |reply| MasterCmd::Exit {
                ack_rx: Some(ack_rx),
                reply,
            })
            .await
            {
                Ok(Ok(())) => MuxResponse::Ack,
                Ok(Err(err)) | Err(err) => MuxResponse::Error {
                    message: err.to_string(),
                },
            };
            let _ = write_response(&mut stream, &resp).await;
            let _ = ack_tx.send(());
        }
        MuxRequest::Stop => {
            let (ack_tx, ack_rx) = oneshot::channel();
            let resp = match ask(&actor_tx, |reply| MasterCmd::Stop {
                ack_rx: Some(ack_rx),
                reply,
            })
            .await
            {
                Ok(Ok(())) => MuxResponse::Ack,
                Ok(Err(err)) | Err(err) => MuxResponse::Error {
                    message: err.to_string(),
                },
            };
            let _ = write_response(&mut stream, &resp).await;
            let _ = ack_tx.send(());
        }
        MuxRequest::AddForward(spec) => {
            let resp = match ask(&actor_tx, |reply| MasterCmd::AddForward { spec, reply }).await {
                Ok(Ok(info)) => MuxResponse::ForwardAdded {
                    id: info.id,
                    bound_addr: info.bound_addr,
                },
                Ok(Err(err)) | Err(err) => MuxResponse::Error {
                    message: err.to_string(),
                },
            };
            let _ = write_response(&mut stream, &resp).await;
        }
        MuxRequest::CancelForward(spec) => {
            let resp = match ask(&actor_tx, |reply| MasterCmd::CancelForward { spec, reply }).await
            {
                Ok(Ok(())) => MuxResponse::ForwardCancelled,
                Ok(Err(err)) | Err(err) => MuxResponse::Error {
                    message: err.to_string(),
                },
            };
            let _ = write_response(&mut stream, &resp).await;
        }
        MuxRequest::ListForwards => {
            let resp = match ask(&actor_tx, |reply| MasterCmd::ListForwards { reply }).await {
                Ok(list) => MuxResponse::ForwardsList(list),
                Err(err) => MuxResponse::Error {
                    message: err.to_string(),
                },
            };
            let _ = write_response(&mut stream, &resp).await;
        }
        MuxRequest::OpenSession {
            command,
            pty,
            env,
            forward_agent,
            subsystem,
            app_transport_sock,
            sftp_bulk,
            sftp_bulk_auto,
        } => {
            handle_open_session(
                stream,
                actor_tx,
                backend,
                SessionOpenParams {
                    session_id: 0, // assigned by actor upon registration
                    command,
                    pty,
                    env,
                    forward_agent,
                    subsystem,
                    app_transport_sock,
                    sftp_bulk,
                    sftp_bulk_auto,
                },
            )
            .await;
        }
    }
}

async fn handle_open_session<B: MuxBackend>(
    mut stream: IpcServerStream,
    actor_tx: mpsc::Sender<MasterCmd>,
    backend: B,
    mut params: SessionOpenParams,
) {
    let (session_id, mut force_exit_rx) =
        match ask(&actor_tx, |reply| MasterCmd::RegisterSession { reply }).await {
            Ok(Ok(pair)) => pair,
            Ok(Err(err)) | Err(err) => {
                let _ = write_response(
                    &mut stream,
                    &MuxResponse::Error {
                        message: err.to_string(),
                    },
                )
                .await;
                return;
            }
        };

    params.session_id = session_id;
    let guard = SessionGuard::new(session_id, actor_tx);

    let session_io = tokio::select! {
        biased;
        () = wait_watch_true(&mut force_exit_rx) => {
            let _ = write_response(
                &mut stream,
                &MuxResponse::Error {
                    message: "control master exiting".into(),
                },
            )
            .await;
            guard.finish().await;
            return;
        }
        res = backend.open_session(params) => match res {
            Ok(io) => io,
            Err(err) => {
                let _ = write_response(
                    &mut stream,
                    &MuxResponse::Error {
                        message: err.to_string(),
                    },
                )
                .await;
                guard.finish().await;
                return;
            }
        }
    };

    if *force_exit_rx.borrow() {
        let _ = session_io.input_tx.try_send(SessionInputEvent::Close);
        let _ = write_response(
            &mut stream,
            &MuxResponse::Error {
                message: "control master exiting".into(),
            },
        )
        .await;
        guard.finish().await;
        return;
    }

    if write_response(
        &mut stream,
        &MuxResponse::SessionOpened {
            session_id,
            rich_accepted: session_io.rich_accepted,
        },
    )
    .await
    .is_err()
    {
        let _ = session_io.input_tx.try_send(SessionInputEvent::Close);
        guard.finish().await;
        return;
    }

    let (mut ipc_read, mut ipc_write) = ipc::split_server_stream(stream);
    let BackendSessionIo {
        input_tx,
        mut output_rx,
        rich_accepted: _,
    } = session_io;

    let (client_gone_tx, mut client_gone_rx) = watch::channel(false);
    let (backend_done_tx, mut backend_done_rx) = watch::channel(false);

    let mut force_exit_c2b = force_exit_rx.clone();
    let mut force_exit_b2c = force_exit_rx;
    let input_tx_for_b2c = input_tx.clone();

    let client_to_backend = async move {
        loop {
            tokio::select! {
                biased;
                () = wait_watch_true(&mut force_exit_c2b) => {
                    let _ = input_tx.try_send(SessionInputEvent::Close);
                    break;
                }
                () = wait_watch_true(&mut backend_done_rx) => {
                    break;
                }
                res = read_client_frame_opt(&mut ipc_read) => {
                    match res {
                        Ok(Some(MuxClientFrame::Stdin(data))) => {
                            if input_tx.send(SessionInputEvent::Stdin(data)).await.is_err() {
                                break;
                            }
                        }
                        Ok(Some(MuxClientFrame::StdinEof)) => {
                            if input_tx.send(SessionInputEvent::StdinEof).await.is_err() {
                                break;
                            }
                        }
                        Ok(Some(MuxClientFrame::Resize(size))) => {
                            if input_tx.send(SessionInputEvent::Resize(size)).await.is_err() {
                                break;
                            }
                        }
                        Ok(Some(MuxClientFrame::Signal(sig))) => {
                            if input_tx.send(SessionInputEvent::Signal(sig)).await.is_err() {
                                break;
                            }
                        }
                        Ok(Some(MuxClientFrame::Close)) | Ok(None) | Err(_) => {
                            let _ = input_tx.send(SessionInputEvent::Close).await;
                            let _ = client_gone_tx.send(true);
                            break;
                        }
                    }
                }
            }
        }
    };

    let backend_to_client = async move {
        loop {
            tokio::select! {
                biased;
                () = wait_watch_true(&mut force_exit_b2c) => {
                    let _ = write_server_frame(
                        &mut ipc_write,
                        &MuxServerFrame::Error {
                            message: "control master exiting".into(),
                        },
                    )
                    .await;
                    break;
                }
                () = wait_watch_true(&mut client_gone_rx) => {
                    break;
                }
                ev = output_rx.recv() => {
                    let (frame, terminal) = match ev {
                        Some(SessionOutputEvent::Stdout(data)) => (MuxServerFrame::Stdout(data), false),
                        Some(SessionOutputEvent::Stderr(data)) => (MuxServerFrame::Stderr(data), false),
                        Some(SessionOutputEvent::ExitStatus(code)) => {
                            (MuxServerFrame::ExitStatus { code }, false)
                        }
                        Some(SessionOutputEvent::ExitSignal {
                            signal,
                            core_dumped,
                            message,
                        }) => (
                            MuxServerFrame::ExitSignal {
                                signal,
                                core_dumped,
                                message,
                            },
                            false,
                        ),
                        Some(SessionOutputEvent::Eof) | None => (MuxServerFrame::Eof, true),
                        Some(SessionOutputEvent::Error(message)) => {
                            (MuxServerFrame::Error { message }, true)
                        }
                    };

                    if write_server_frame(&mut ipc_write, &frame).await.is_err() {
                        let _ = input_tx_for_b2c.try_send(SessionInputEvent::Close);
                        break;
                    }
                    if terminal {
                        break;
                    }
                }
            }
        }

        let _ = backend_done_tx.send(true);
        let _ = ipc_write.shutdown().await;
    };

    tokio::join!(client_to_backend, backend_to_client);
    guard.finish().await;
}
