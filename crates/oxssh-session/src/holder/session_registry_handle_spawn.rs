use super::*;

impl SessionRegistryHandle {
    /// Convenience alias for [`SessionRegistryActor::spawn`].
    pub fn spawn() -> Self {
        SessionRegistryActor::spawn()
    }

    /// Spawn a new persistent [`SessionHolder`] and register it in this registry.
    pub async fn create_session(
        &self,
        config: SessionConfig,
        command: SessionCommand,
    ) -> Result<(SessionInfo, SessionHolderHandle)> {
        let name = config.name.clone();
        let handle = SessionHolder::spawn(config, command)?;
        let info = handle.info().await?;
        actor::ask(&self.tx, |reply| RegistryCmd::Register {
            entry: RegistryEntry::Local {
                owner: info.owner.clone(),
                handle: handle.clone(),
                name,
            },
            reply,
        })
        .await?;
        Ok((info, handle))
    }

    /// Register an already-spawned local [`SessionHolderHandle`].
    pub async fn register_local(&self, handle: SessionHolderHandle) -> Result<SessionInfo> {
        let info = handle.info().await?;
        actor::ask(&self.tx, |reply| RegistryCmd::Register {
            entry: RegistryEntry::Local {
                owner: info.owner.clone(),
                handle,
                name: info.name.clone(),
            },
            reply,
        })
        .await?;
        Ok(info)
    }

    /// Scan `dir` (typically `<runtime_dir>/sessions`) for surviving external
    /// session-holder IPC sockets after an `oxsshd` restart, verify each socket
    /// is alive via `QuerySummary`, prune stale dead sockets, and register all
    /// live sessions for seamless client reattachment.
    pub async fn discover_surviving_sessions(&self, dir: &Path) -> Result<Vec<SessionInfo>> {
        if !dir.exists() {
            return Ok(Vec::new());
        }

        let mut candidates: Vec<(SessionId, PathBuf, PathBuf)> = Vec::new();
        let read_dir = std::fs::read_dir(dir)?;
        for entry in read_dir.flatten() {
            let entry_path = entry.path();
            let Some(file_name) = entry_path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };

            #[cfg(unix)]
            {
                if let Some(stem) = file_name.strip_suffix(".sock")
                    && let Some(sid) = parse_session_id_hex(stem)
                {
                    candidates.push((sid, entry_path.clone(), entry_path));
                }
            }
            #[cfg(windows)]
            {
                if let Some(stem) = file_name.strip_suffix(".ipc")
                    && let Some(sid) = parse_session_id_hex(stem)
                    && entry.file_type().is_ok_and(|kind| kind.is_file())
                {
                    // Never let marker contents redirect credentials to a different pipe.
                    let pipe_path = session_ipc_path(dir, sid);
                    candidates.push((sid, pipe_path, entry_path));
                }
            }
        }

        let mut discovered_infos = Vec::new();
        let mut to_register = Vec::new();

        for (parsed_sid, sock_path, cleanup_path) in candidates {
            let probe =
                tokio::time::timeout(Duration::from_secs(2), query_ipc_summary(&sock_path)).await;
            match probe {
                Ok(Ok(info)) if info.session_id == parsed_sid => {
                    to_register.push(RegistryEntry::RemoteIpc {
                        owner: info.owner.clone(),
                        session_id: parsed_sid,
                        socket_path: sock_path,
                        name: info.name.clone(),
                    });
                    discovered_infos.push(info);
                }
                Ok(Ok(info)) => {
                    tracing::warn!(
                        expected = %parsed_sid,
                        actual = %info.session_id,
                        "ignoring session IPC socket with mismatched SessionId"
                    );
                }
                Ok(Err(OxError::Io(ref err)))
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
                    ) =>
                {
                    // Stale socket file from a crashed holder process; clean it up.
                    let _ = std::fs::remove_file(&cleanup_path);
                }
                Ok(Err(err)) => {
                    tracing::debug!(
                        path = %sock_path.display(),
                        error = %err,
                        "skipping unreachable session IPC socket during discovery"
                    );
                }
                Err(_) => {
                    tracing::warn!(
                        path = %sock_path.display(),
                        "timed out probing session IPC socket during discovery"
                    );
                }
            }
        }

        if !to_register.is_empty() {
            let _ = actor::ask(&self.tx, |reply| RegistryCmd::RegisterMany {
                entries: to_register,
                reply,
            })
            .await?;
        }

        Ok(discovered_infos)
    }

    /// List live summaries of all active local and discovered IPC sessions,
    /// pruning any entries whose holder has exited.
    pub async fn list_sessions(&self) -> Result<Vec<SessionSummary>> {
        self.list_sessions_for(None).await
    }

    /// Restrict listing to an authenticated login in multi-user mode.
    pub async fn list_sessions_for(
        &self,
        required_owner: Option<&str>,
    ) -> Result<Vec<SessionSummary>> {
        let entries = actor::ask(&self.tx, |reply| RegistryCmd::Snapshot { reply }).await?;
        let mut summaries = Vec::with_capacity(entries.len());
        let mut dead = Vec::new();

        for entry in entries {
            if !entry.permits(required_owner) {
                continue;
            }
            match entry.info().await {
                Ok(info) => summaries.push(info.to_summary()),
                Err(_) => dead.push(entry.session_id()),
            }
        }

        if !dead.is_empty() {
            let _ = self.tx.send(RegistryCmd::Prune { session_ids: dead }).await;
        }
        Ok(summaries)
    }

    /// Fetch live detailed [`SessionInfo`] for `session_id`.
    pub async fn get_info(&self, session_id: SessionId) -> Result<SessionInfo> {
        let entry = actor::ask(&self.tx, |reply| RegistryCmd::Lookup { session_id, reply })
            .await?
            .ok_or_else(|| OxError::SessionNotFound(session_id.to_string()))?;

        match entry.info().await {
            Ok(info) => Ok(info),
            Err(err) => {
                let _ = self
                    .tx
                    .send(RegistryCmd::Prune {
                        session_ids: vec![session_id],
                    })
                    .await;
                Err(err)
            }
        }
    }

    /// Look up a live session by human-assigned name (`--attach NAME`).
    pub async fn find_by_name(&self, name: &str) -> Result<Option<SessionInfo>> {
        let entry = actor::ask(&self.tx, |reply| RegistryCmd::LookupByName {
            name: name.to_owned(),
            reply,
        })
        .await?;
        let Some(entry) = entry else {
            return Ok(None);
        };
        match entry.info().await {
            Ok(info) => Ok(Some(info)),
            Err(_) => {
                let _ = self
                    .tx
                    .send(RegistryCmd::Prune {
                        session_ids: vec![entry.session_id()],
                    })
                    .await;
                Ok(None)
            }
        }
    }

    /// Verify a 256-bit `resume_secret` for `session_id` without displacing any active attachment.
    pub async fn verify_resume_secret(
        &self,
        session_id: SessionId,
        resume_secret: ResumeSecret,
    ) -> Result<bool> {
        self.verify_resume_secret_for(session_id, resume_secret, None)
            .await
    }

    /// Check ownership before forwarding a resume secret to the holder.
    pub async fn verify_resume_secret_for(
        &self,
        session_id: SessionId,
        resume_secret: ResumeSecret,
        required_owner: Option<&str>,
    ) -> Result<bool> {
        let entry = self.lookup_for(session_id, required_owner).await?;
        entry.verify_resume_secret(resume_secret).await
    }

    /// Resume a session using its 256-bit `resume_secret` and `last_acked_offset`.
    pub async fn resume(
        &self,
        session_id: SessionId,
        resume_secret: ResumeSecret,
        last_acked_offset: u64,
    ) -> Result<SessionAttachment> {
        self.attach(
            session_id,
            AttachAuth::ResumeSecret(resume_secret),
            last_acked_offset,
        )
        .await
    }

    /// Attach or take over a session by `session_id`.
    pub async fn attach(
        &self,
        session_id: SessionId,
        auth: AttachAuth,
        last_acked_offset: u64,
    ) -> Result<SessionAttachment> {
        let entry = self.lookup_for(session_id, None).await?;
        entry.attach(auth, last_acked_offset).await
    }
}
