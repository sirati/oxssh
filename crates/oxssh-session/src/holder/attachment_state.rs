use super::*;

pub(super) enum HolderCmd {
    GetInfo {
        reply: oneshot::Sender<SessionInfo>,
    },
    SetDirectEndpoint {
        endpoint: Option<DirectSurvivalEndpoint>,
        reply: oneshot::Sender<()>,
    },
    VerifySecret {
        resume_secret: ResumeSecret,
        reply: oneshot::Sender<bool>,
    },
    Attach {
        auth: AttachAuth,
        last_acked_offset: u64,
        reply: oneshot::Sender<Result<LocalAttachSuccess>>,
    },
    Detach {
        client_id: u64,
        reply: Option<oneshot::Sender<()>>,
    },
    Input {
        client_id: u64,
        seq: u64,
        payload: Vec<u8>,
        reply: oneshot::Sender<Result<bool>>,
    },
    RawInput {
        client_id: u64,
        payload: Vec<u8>,
        reply: oneshot::Sender<Result<()>>,
    },
    SetScreenDiff {
        client_id: u64,
        enabled: bool,
        request_full_resync: bool,
        reply: oneshot::Sender<Result<()>>,
    },
    SetProbeSuppression {
        client_id: u64,
        active: bool,
        reply: oneshot::Sender<Result<()>>,
    },
    ForegroundProcessInfo {
        reply: oneshot::Sender<Option<ForegroundProcessInfo>>,
    },
    SnapshotTerminal {
        reply: oneshot::Sender<Option<ScreenSnapshot>>,
    },
    Ack {
        client_id: u64,
        acked_offset: u64,
        reply: oneshot::Sender<Result<()>>,
    },
    Resize {
        client_id: u64,
        size: WindowSize,
        reply: oneshot::Sender<Result<()>>,
    },
    Signal {
        client_id: u64,
        signal: String,
        reply: oneshot::Sender<Result<()>>,
    },
    Terminate {
        reply: oneshot::Sender<Result<()>>,
    },
    NestedConnOpened {
        conn_id: u64,
        reply_tx: mpsc::Sender<Vec<u8>>,
    },
    NestedConnMsg {
        conn_id: u64,
        payload: Vec<u8>,
    },
    NestedConnClosed {
        conn_id: u64,
    },
    GetNestedState {
        reply: oneshot::Sender<Vec<NestedHopEntry>>,
    },
    SetNestedState {
        hops: Vec<NestedHopEntry>,
        reply: oneshot::Sender<()>,
    },
    SendNestedReply {
        conn_id: u64,
        payload: Vec<u8>,
        reply: oneshot::Sender<Result<()>>,
    },
    ReplayUnackedNestedBeacons {
        client_id: u64,
        reply: oneshot::Sender<()>,
    },
}

pub(super) struct LocalAttachSuccess {
    pub(super) session_id: SessionId,
    pub(super) client_id: u64,
    pub(super) replay_from_offset: u64,
    pub(super) truncated: bool,
    pub(super) last_input_seq: Option<u64>,
    pub(super) replay_chunks: Vec<SessionDataChunk>,
    pub(super) already_exited: Option<i32>,
    pub(super) events_rx: mpsc::Receiver<SessionEvent>,
    pub(super) nested_sock_bound: bool,
}

pub(super) struct AttachedClient {
    pub(super) client_id: u64,
    pub(super) events_tx: mpsc::Sender<SessionEvent>,
    pub(super) acked_offset: u64,
    pub(super) exit_delivered: bool,
    /// Strictly `false` by default — client must opt in via `set_screen_diff(true, ..)`.
    pub(super) screen_diff: bool,
    /// When `true`, suppress forwarding `Data`/`ScreenDiff` while an opt-in server-side
    /// `PtyShellProber` step is in flight, delivering raw PTY bytes via `ProbePtyBytes`.
    pub(super) probe_suppressed: bool,
    /// `true` for `AttachAuth::ResumeSecret` (shares session-wide reconnect dedup watermark);
    /// `false` for independent named attachments (`AttachAuth::AuthenticatedTakeover`),
    /// which dedup per client so concurrent multi-client typing never drops keystrokes.
    pub(super) uses_session_input_seq: bool,
    /// Per-client monotonic input sequence floor (used when `!uses_session_input_seq`).
    pub(super) last_input_seq: Option<u64>,
}

/// Single-owner persistent detached session actor supporting concurrent multi-client attachments.
///
/// Use [`SessionHolder::spawn`] or [`SessionHolder::spawn_with_process`] to
/// start the actor and obtain a cloneable, lock-free [`SessionHolderHandle`].
pub struct SessionHolder {
    pub(super) config: SessionConfig,
    pub(super) ipc_path: Option<PathBuf>,
    pub(super) direct_endpoint: Option<DirectSurvivalEndpoint>,
    pub(super) ring: OutputRingBuffer,
    /// Non-overlapping half-open `[start, end)` byte intervals in `ring` originating from stderr.
    pub(super) stderr_spans: VecDeque<(u64, u64)>,
    /// Always-on server-side virtual terminal mirror & 2D motion diff engine for PTY sessions
    /// (`None` for piped/non-PTY sessions).
    pub(super) screen_engine: Option<ScreenDiffEngine>,
    /// Adaptive 4-tier PTY frame coalescer (`None` for piped/non-PTY sessions).
    pub(super) frame_coalescer: Option<FrameCoalescer>,
    /// Monotonic generation counter for emitted [`ScreenDiffChunk`] frames.
    pub(super) screen_diff_generation: u64,
    /// Coalescer hold deadline for opt-in `screen_diff` frames.
    pub(super) pending_frame_deadline: Option<tokio::time::Instant>,
    pub(super) last_input_seq: Option<u64>,
    pub(super) next_client_id: u64,
    pub(super) attached: HashMap<u64, AttachedClient>,
    pub(super) detached_since: Option<Instant>,
    pub(super) child_exit_code: Option<i32>,
    pub(super) output_eof: bool,
    pub(super) exit_announced: bool,
    pub(super) nested_conns: HashMap<u64, NestedConnState>,
    pub(super) nested_hops: Vec<NestedHopEntry>,
    pub(super) nested_sock_bound: bool,
}

/// Cloneable, lock-free handle to an in-process [`SessionHolder`] actor.
#[derive(Clone)]
pub struct SessionHolderHandle {
    pub(super) session_id: SessionId,
    pub(super) tx: mpsc::Sender<HolderCmd>,
    pub(super) ipc_path: Option<PathBuf>,
}

// ---------------------------------------------------------------------------
// Unified SessionAttachment (works identically for local AND IPC sessions!)
// ---------------------------------------------------------------------------

pub(super) enum AttachmentBackend {
    Local {
        client_id: u64,
        tx: mpsc::Sender<HolderCmd>,
    },
    Ipc {
        cmd_tx: mpsc::Sender<IpcAttachmentCmd>,
    },
}

/// Active client attachment to a [`SessionHolder`] (either in-process or over
/// local IPC after a daemon restart).
///
/// Dropping a `SessionAttachment` automatically notifies the holder to detach
/// without blocking and arms the holder's idle watchdog.
pub struct SessionAttachment {
    pub(super) session_id: SessionId,
    pub(super) replay_from_offset: u64,
    pub(super) truncated: bool,
    pub(super) last_input_seq: Option<u64>,
    pub(super) replay_queue: VecDeque<SessionDataChunk>,
    pub(super) pending_already_exited: Option<i32>,
    pub(super) already_exited: Option<i32>,
    pub(super) events_rx: mpsc::Receiver<SessionEvent>,
    pub(super) backend: AttachmentBackend,
    pub(super) detached: bool,
    pub(super) nested_sock_bound: bool,
}

impl SessionHolder {
    pub(super) fn attach_client(
        &mut self,
        auth: AttachAuth,
        last_acked_offset: u64,
    ) -> Result<LocalAttachSuccess> {
        let uses_session_input_seq = match auth {
            AttachAuth::ResumeSecret(secret) => {
                if secret != self.config.resume_secret {
                    return Err(OxError::AuthFailed(
                        "invalid session resume secret".to_owned(),
                    ));
                }
                true
            }
            AttachAuth::AuthenticatedTakeover => false,
        };

        // Concurrent multi-client attachment: never displace or terminate existing
        // attached clients. Reconnects, transport upgrades, and multi-terminal attaches
        // coexist seamlessly until each client closes its own stream cleanly.
        let client_id = self.next_client_id;
        self.next_client_id = self.next_client_id.saturating_add(1);

        let (replay_from_offset, truncated, replay_chunks) =
            self.build_replay_chunks(last_acked_offset);
        let (events_tx, events_rx) = mpsc::channel::<SessionEvent>(512);
        let already_exited = if self.exit_announced {
            self.child_exit_code
        } else {
            None
        };

        self.attached.insert(
            client_id,
            AttachedClient {
                client_id,
                events_tx,
                acked_offset: last_acked_offset,
                exit_delivered: already_exited.is_some(),
                screen_diff: false,
                probe_suppressed: false,
                uses_session_input_seq,
                last_input_seq: None,
            },
        );
        self.detached_since = None;

        Ok(LocalAttachSuccess {
            session_id: self.config.session_id,
            client_id,
            replay_from_offset,
            truncated,
            last_input_seq: self.last_input_seq,
            replay_chunks,
            already_exited,
            events_rx,
            nested_sock_bound: self.nested_sock_bound,
        })
    }
}
