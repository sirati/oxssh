use super::*;

impl ControlClient {
    /// Create a `ControlClient` targeting the given resolved `ControlPath`.
    pub fn new(control_path: impl Into<PathBuf>) -> Self {
        Self {
            control_path: control_path.into(),
        }
    }

    pub fn control_path(&self) -> &Path {
        &self.control_path
    }

    pub(super) async fn rpc(&self, req: &MuxRequest) -> Result<MuxResponse> {
        let mut stream = ipc::connect(&self.control_path).await?;
        write_request(&mut stream, req).await?;
        read_response(&mut stream).await
    }

    /// Execute `-O check`: verify the master is running and return PID + active counts.
    pub async fn check(&self) -> Result<MasterCheckInfo> {
        match self.rpc(&MuxRequest::Check).await? {
            MuxResponse::Alive {
                master_pid,
                active_sessions,
                forwards,
                supports_subsystems,
            } => Ok(MasterCheckInfo {
                master_pid,
                active_sessions,
                forwards,
                supports_subsystems,
            }),
            MuxResponse::Error { message } => Err(OxError::Transport(message)),
            other => Err(OxError::Protocol(format!(
                "unexpected response to Check: {other:?}"
            ))),
        }
    }

    /// Execute `-O exit`: immediately terminate the master and all active sessions.
    pub async fn exit(&self) -> Result<()> {
        match self.rpc(&MuxRequest::Exit).await? {
            MuxResponse::Ack => Ok(()),
            MuxResponse::Error { message } => Err(OxError::Transport(message)),
            other => Err(OxError::Protocol(format!(
                "unexpected response to Exit: {other:?}"
            ))),
        }
    }

    /// Execute `-O stop`: stop accepting new clients; exit once active sessions finish.
    pub async fn stop(&self) -> Result<()> {
        match self.rpc(&MuxRequest::Stop).await? {
            MuxResponse::Ack => Ok(()),
            MuxResponse::Error { message } => Err(OxError::Transport(message)),
            other => Err(OxError::Protocol(format!(
                "unexpected response to Stop: {other:?}"
            ))),
        }
    }

    /// Execute `-O forward` (or `~C -L/-R/-D`): establish a new forward on the master.
    pub async fn add_forward(&self, spec: ForwardSpec) -> Result<ActiveForwardInfo> {
        match self.rpc(&MuxRequest::AddForward(spec.clone())).await? {
            MuxResponse::ForwardAdded { id, bound_addr } => Ok(ActiveForwardInfo {
                id,
                spec,
                bound_addr,
            }),
            MuxResponse::Error { message } => Err(OxError::Transport(message)),
            other => Err(OxError::Protocol(format!(
                "unexpected response to AddForward: {other:?}"
            ))),
        }
    }

    /// Execute `-O cancel` (or `~C -KL/-KR/-KD`): cancel an active forward on the master.
    pub async fn cancel_forward(&self, spec: ForwardSpec) -> Result<()> {
        match self.rpc(&MuxRequest::CancelForward(spec)).await? {
            MuxResponse::ForwardCancelled => Ok(()),
            MuxResponse::Error { message } => Err(OxError::Transport(message)),
            other => Err(OxError::Protocol(format!(
                "unexpected response to CancelForward: {other:?}"
            ))),
        }
    }

    /// Execute `~#`: list all active forwards managed by the master.
    pub async fn list_forwards(&self) -> Result<Vec<ActiveForwardInfo>> {
        match self.rpc(&MuxRequest::ListForwards).await? {
            MuxResponse::ForwardsList(list) => Ok(list),
            MuxResponse::Error { message } => Err(OxError::Transport(message)),
            other => Err(OxError::Protocol(format!(
                "unexpected response to ListForwards: {other:?}"
            ))),
        }
    }

    /// Open a multiplexed interactive shell or command session over a dedicated
    /// IPC stream to the master.
    pub async fn open_session(&self, req: OpenSessionRequest) -> Result<MuxSessionStream> {
        let mut stream = ipc::connect(&self.control_path).await?;
        let wire_req = MuxRequest::OpenSession {
            command: req.command,
            pty: req.pty,
            env: req.env,
            forward_agent: req.forward_agent,
            subsystem: req.subsystem,
            app_transport_sock: req.app_transport_sock,
            sftp_bulk: req.sftp_bulk,
            sftp_bulk_auto: req.sftp_bulk_auto,
        };
        write_request(&mut stream, &wire_req).await?;

        match read_response(&mut stream).await? {
            MuxResponse::SessionOpened {
                session_id,
                rich_accepted,
            } => {
                let (read_half, write_half) = ipc::split_client_stream(stream);
                Ok(MuxSessionStream {
                    session_id,
                    rich_accepted,
                    writer: MuxSessionWriter { write_half },
                    reader: MuxSessionReader { read_half },
                })
            }
            MuxResponse::Error { message } => Err(OxError::Transport(message)),
            other => Err(OxError::Protocol(format!(
                "unexpected response to OpenSession: {other:?}"
            ))),
        }
    }
}
