use super::*;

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
