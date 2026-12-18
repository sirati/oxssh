use super::*;

impl RegistryEntry {
    pub(super) fn owner(&self) -> Option<&str> {
        match self {
            Self::Local { owner, .. } | Self::RemoteIpc { owner, .. } => owner.as_deref(),
        }
    }

    pub(super) fn permits(&self, required_owner: Option<&str>) -> bool {
        required_owner.is_none_or(|user| !user.is_empty() && self.owner() == Some(user))
    }

    pub(super) fn session_id(&self) -> SessionId {
        match self {
            Self::Local { handle, .. } => handle.session_id(),
            Self::RemoteIpc { session_id, .. } => *session_id,
        }
    }

    pub(super) fn name(&self) -> Option<&str> {
        match self {
            Self::Local { name, .. } | Self::RemoteIpc { name, .. } => name.as_deref(),
        }
    }

    pub(super) async fn info(&self) -> Result<SessionInfo> {
        match self {
            Self::Local { handle, .. } => handle.info().await,
            Self::RemoteIpc { socket_path, .. } => {
                let info = query_ipc_summary(socket_path).await?;
                if info.session_id != self.session_id() || info.owner.as_deref() != self.owner() {
                    return Err(OxError::PermissionDenied("session identity changed".into()));
                }
                Ok(info)
            }
        }
    }

    pub(super) async fn verify_resume_secret(&self, resume_secret: ResumeSecret) -> Result<bool> {
        match self {
            Self::Local { handle, .. } => handle.verify_resume_secret(resume_secret).await,
            Self::RemoteIpc { socket_path, .. } => {
                verify_secret_via_ipc(socket_path, resume_secret).await
            }
        }
    }

    pub(super) async fn attach(
        &self,
        auth: AttachAuth,
        last_acked_offset: u64,
    ) -> Result<SessionAttachment> {
        match self {
            Self::Local { handle, .. } => handle.attach(auth, last_acked_offset).await,
            Self::RemoteIpc { socket_path, .. } => {
                attach_via_ipc(socket_path, auth, last_acked_offset).await
            }
        }
    }

    pub(super) async fn terminate(&self) -> Result<()> {
        match self {
            Self::Local { handle, .. } => handle.terminate().await,
            Self::RemoteIpc { socket_path, .. } => terminate_via_ipc(socket_path).await,
        }
    }

    pub(super) async fn snapshot_terminal(&self) -> Result<Option<ScreenSnapshot>> {
        match self {
            Self::Local { handle, .. } => handle.snapshot_terminal().await,
            Self::RemoteIpc { socket_path, .. } => query_ipc_snapshot(socket_path).await,
        }
    }
}
