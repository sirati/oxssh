use super::*;

impl SessionHolderHandle {
    pub fn session_id(&self) -> SessionId {
        self.session_id
    }

    pub fn ipc_path(&self) -> Option<&Path> {
        self.ipc_path.as_deref()
    }

    pub async fn info(&self) -> Result<SessionInfo> {
        actor::ask(&self.tx, |reply| HolderCmd::GetInfo { reply }).await
    }

    pub async fn set_direct_endpoint(
        &self,
        endpoint: Option<DirectSurvivalEndpoint>,
    ) -> Result<()> {
        actor::ask(&self.tx, |reply| HolderCmd::SetDirectEndpoint {
            endpoint,
            reply,
        })
        .await
    }

    /// Constant-time check of `resume_secret` without detaching any currently attached client.
    pub async fn verify_resume_secret(&self, resume_secret: ResumeSecret) -> Result<bool> {
        actor::ask(&self.tx, |reply| HolderCmd::VerifySecret {
            resume_secret,
            reply,
        })
        .await
    }

    pub async fn attach(
        &self,
        auth: AttachAuth,
        last_acked_offset: u64,
    ) -> Result<SessionAttachment> {
        let ok = actor::ask(&self.tx, |reply| HolderCmd::Attach {
            auth,
            last_acked_offset,
            reply,
        })
        .await??;

        Ok(SessionAttachment::from_local(ok, self.tx.clone()))
    }

    pub async fn resume(
        &self,
        resume_secret: ResumeSecret,
        last_acked_offset: u64,
    ) -> Result<SessionAttachment> {
        self.attach(AttachAuth::ResumeSecret(resume_secret), last_acked_offset)
            .await
    }

    pub async fn terminate(&self) -> Result<()> {
        actor::ask(&self.tx, |reply| HolderCmd::Terminate { reply }).await?
    }

    /// Capture a live immutable [`ScreenSnapshot`] of this session's server-side
    /// terminal mirror (`None` for non-PTY piped sessions).
    pub async fn snapshot_terminal(&self) -> Result<Option<ScreenSnapshot>> {
        actor::ask(&self.tx, |reply| HolderCmd::SnapshotTerminal { reply }).await
    }
}
