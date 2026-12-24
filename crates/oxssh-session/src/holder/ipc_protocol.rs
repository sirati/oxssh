use super::*;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) enum IpcClientMsg {
    QuerySummary,
    QuerySnapshot,
    VerifySecret {
        resume_secret: ResumeSecret,
    },
    Attach {
        auth: AttachAuth,
        last_acked_offset: u64,
    },
    Input {
        request_id: u64,
        seq: u64,
        payload: Vec<u8>,
    },
    RawInput {
        request_id: u64,
        payload: Vec<u8>,
    },
    SetScreenDiff {
        request_id: u64,
        enabled: bool,
        request_full_resync: bool,
    },
    SetProbeSuppression {
        request_id: u64,
        active: bool,
    },
    ForegroundProcessInfo {
        request_id: u64,
    },
    SnapshotTerminal {
        request_id: u64,
    },
    Ack {
        request_id: u64,
        acked_offset: u64,
    },
    Resize {
        request_id: u64,
        size: WindowSize,
    },
    Signal {
        request_id: u64,
        signal: String,
    },
    Detach {
        request_id: u64,
    },
    Terminate {
        request_id: u64,
    },
    GetNestedState {
        request_id: u64,
    },
    SetNestedState {
        request_id: u64,
        hops: Vec<NestedHopEntry>,
    },
    SendNestedReply {
        request_id: u64,
        conn_id: u64,
        payload: Vec<u8>,
    },
    ReplayUnackedNestedBeacons {
        request_id: u64,
    },
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub(super) enum IpcErrorKind {
    AuthFailed,
    SessionNotFound,
    PermissionDenied,
    Unsupported,
    Io,
    Protocol,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) enum IpcReplyPayload {
    Ok,
    InputAccepted(bool),
    Snapshot(Option<ScreenSnapshot>),
    ForegroundProcess(Option<ForegroundProcessInfo>),
    NestedState(Vec<NestedHopEntry>),
    Err { kind: IpcErrorKind, message: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) enum IpcServerMsg {
    Summary(SessionInfo),
    Snapshot(Option<ScreenSnapshot>),
    SecretVerified(bool),
    AttachedHeader {
        session_id: SessionId,
        replay_from_offset: u64,
        truncated: bool,
        last_input_seq: Option<u64>,
        replay_chunk_count: u32,
        already_exited: Option<i32>,
        #[serde(default)]
        nested_sock_bound: bool,
    },
    ReplayChunk(SessionDataChunk),
    Event(SessionEvent),
    Reply {
        request_id: u64,
        result: IpcReplyPayload,
    },
    Error {
        kind: IpcErrorKind,
        message: String,
    },
    OwnedSummary(SessionInfo, String),
}

/// Cancel-safe length-prefixed frame buffer allowing full bidirectional
/// `tokio::select!` on a single `LocalIpcStream` without `tokio::io::split`
/// (zero locks, cross-platform Unix + Windows).
pub(super) struct CancelSafeFrameBuf {
    pub(super) buf: BytesMut,
}

// ---------------------------------------------------------------------------
// IPC Client Bridge (connects a new oxsshd / SessionRegistry to surviving holder)
// ---------------------------------------------------------------------------

pub(super) enum IpcAttachmentCmd {
    Input {
        seq: u64,
        payload: Vec<u8>,
        reply: oneshot::Sender<Result<bool>>,
    },
    RawInput {
        payload: Vec<u8>,
        reply: oneshot::Sender<Result<()>>,
    },
    SetScreenDiff {
        enabled: bool,
        request_full_resync: bool,
        reply: oneshot::Sender<Result<()>>,
    },
    SetProbeSuppression {
        active: bool,
        reply: oneshot::Sender<Result<()>>,
    },
    ForegroundProcessInfo {
        reply: oneshot::Sender<Result<Option<ForegroundProcessInfo>>>,
    },
    SnapshotTerminal {
        reply: oneshot::Sender<Result<Option<ScreenSnapshot>>>,
    },
    Ack {
        acked_offset: u64,
        reply: oneshot::Sender<Result<()>>,
    },
    Resize {
        size: WindowSize,
        reply: oneshot::Sender<Result<()>>,
    },
    Signal {
        signal: String,
        reply: oneshot::Sender<Result<()>>,
    },
    Detach {
        reply: oneshot::Sender<Result<()>>,
    },
    Terminate {
        reply: oneshot::Sender<Result<()>>,
    },
    GetNestedState {
        reply: oneshot::Sender<Result<Vec<NestedHopEntry>>>,
    },
    SetNestedState {
        hops: Vec<NestedHopEntry>,
        reply: oneshot::Sender<Result<()>>,
    },
    SendNestedReply {
        conn_id: u64,
        payload: Vec<u8>,
        reply: oneshot::Sender<Result<()>>,
    },
    ReplayUnackedNestedBeacons {
        reply: oneshot::Sender<Result<()>>,
    },
    DropDetach,
}

pub(super) enum PendingIpcReply {
    Unit(oneshot::Sender<Result<()>>),
    Bool(oneshot::Sender<Result<bool>>),
    Snapshot(oneshot::Sender<Result<Option<ScreenSnapshot>>>),
    ForegroundProcess(oneshot::Sender<Result<Option<ForegroundProcessInfo>>>),
    NestedState(oneshot::Sender<Result<Vec<NestedHopEntry>>>),
}

pub(super) async fn send_replay(
    stream: &mut LocalIpcStream,
    attachment: &mut SessionAttachment,
) -> Result<()> {
    // Send AttachedHeader + individual ReplayChunk frames (bounded under MAX_FRAME_BYTES).
    let replay_chunks = attachment.take_replay_chunks();
    write_ipc_msg(
        stream,
        &IpcServerMsg::AttachedHeader {
            session_id: attachment.session_id(),
            replay_from_offset: attachment.replay_from_offset(),
            truncated: attachment.truncated(),
            last_input_seq: attachment.last_input_seq(),
            replay_chunk_count: replay_chunks.len() as u32,
            already_exited: attachment.already_exited(),
            nested_sock_bound: attachment.has_nested_socket(),
        },
    )
    .await?;

    for chunk in replay_chunks {
        write_ipc_msg(stream, &IpcServerMsg::ReplayChunk(chunk)).await?;
    }

    Ok(())
}
