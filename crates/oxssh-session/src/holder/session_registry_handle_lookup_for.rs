use super::*;

impl SessionRegistryHandle {
    pub(super) async fn lookup_for(
        &self,
        session_id: SessionId,
        required_owner: Option<&str>,
    ) -> Result<RegistryEntry> {
        let entry = actor::ask(&self.tx, |reply| RegistryCmd::Lookup { session_id, reply })
            .await?
            .ok_or_else(|| OxError::SessionNotFound(session_id.to_string()))?;

        if !entry.permits(required_owner) {
            return Err(OxError::PermissionDenied("session owner mismatch".into()));
        }
        Ok(entry)
    }

    /// Resume only the entry whose ownership was checked, including after rediscovery.
    pub async fn resume_for(
        &self,
        session_id: SessionId,
        resume_secret: ResumeSecret,
        last_acked_offset: u64,
        required_owner: Option<&str>,
    ) -> Result<SessionAttachment> {
        let entry = self.lookup_for(session_id, required_owner).await?;
        let auth = AttachAuth::ResumeSecret(resume_secret);
        entry.attach(auth, last_acked_offset).await
    }

    /// Take over a named session (`--attach NAME`) after authenticated ownership verification.
    pub async fn attach_by_name(
        &self,
        name: &str,
        last_acked_offset: u64,
    ) -> Result<SessionAttachment> {
        let entry = actor::ask(&self.tx, |reply| RegistryCmd::LookupByName {
            name: name.to_owned(),
            reply,
        })
        .await?
        .ok_or_else(|| OxError::SessionNotFound(format!("session named '{name}' not found")))?;

        entry
            .attach(AttachAuth::AuthenticatedTakeover, last_acked_offset)
            .await
    }

    /// Terminate and unregister a session (both local and IPC-backed).
    pub async fn terminate(&self, session_id: SessionId) -> Result<()> {
        self.terminate_for(session_id, None).await
    }

    /// Check ownership and remove the entry in one registry operation.
    pub async fn terminate_for(
        &self,
        session_id: SessionId,
        required_owner: Option<&str>,
    ) -> Result<()> {
        let entry = actor::ask(&self.tx, |reply| RegistryCmd::Remove {
            required_owner: required_owner.map(str::to_owned),
            session_id,
            reply,
        })
        .await?
        .ok_or_else(|| OxError::SessionNotFound(session_id.to_string()))?;

        entry.terminate().await
    }

    /// Inspect the live server-side [`ScreenSnapshot`] of a registered session
    /// (`None` for non-PTY piped sessions).
    pub async fn snapshot_terminal(&self, session_id: SessionId) -> Result<Option<ScreenSnapshot>> {
        let entry = actor::ask(&self.tx, |reply| RegistryCmd::Lookup { session_id, reply })
            .await?
            .ok_or_else(|| OxError::SessionNotFound(session_id.to_string()))?;

        entry.snapshot_terminal().await
    }

    /// Number of currently registered sessions in the actor map.
    pub async fn session_count(&self) -> Result<usize> {
        actor::ask(&self.tx, |reply| RegistryCmd::Count { reply }).await
    }
}
