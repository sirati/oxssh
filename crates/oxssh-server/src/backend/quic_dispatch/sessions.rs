use super::*;

impl OxServerRuntime {
    pub(super) async fn quic_session_open(
        &mut self,
        conn: OxServerConnectionHandle,
        name: Option<String>,
        persist: bool,
        send: quinn::SendStream,
        recv: quinn::RecvStream,
    ) {
        if conn.scoped_session_id.is_some() {
            debug!(
                user = %conn.username,
                scoped = ?conn.scoped_session_id,
                "session open rejected: session-scoped reconnect connection"
            );
            let mut s = send;
            let _ = write_message(
                &mut s,
                &OxMessage::ErrorNotice {
                    code: 403,
                    message: "session-scoped reconnect connection cannot open a new session".into(),
                },
            )
            .await;
            let _ = s.finish();
            return;
        }

        let Some(entry) = self.ox_conns.get_mut(&conn.conn_id) else {
            let mut s = send;
            let _ = write_message(
                &mut s,
                &OxMessage::ErrorNotice {
                    code: 403,
                    message: "connection not authenticated".into(),
                },
            )
            .await;
            let _ = s.finish();
            return;
        };

        let mut rich_driver = None;
        let mut sftp_driver = None;
        if !persist
            && let Some(binding) = name
                .as_deref()
                .and_then(|n| n.strip_prefix(oxssh_core::BULK_SESSION_PREFIX))
        {
            let Some((kind, token)) = binding.split_once('/') else {
                return;
            };
            let rich = kind == "app";
            let ext = match kind {
                "app" => oxssh_core::EXT_APP_TRANSPORT_V1,
                "sftp" => oxssh_core::EXT_SFTP_BULK_V1,
                _ => return,
            };
            let mut group_id = [0; 16];
            if !entry.permits_extension(ext) || hex::decode_to_slice(token, &mut group_id).is_err()
            {
                return;
            }
            let Some(group) = entry.bulk_groups.remove(&group_id) else {
                return;
            };
            let config = quinn_bulk::BulkConfig {
                budget: quinn_bulk::MemoryBudget::new(group.bytes, group.bytes),
                rtt_hint: conn.connection().rtt(),
                ..Default::default()
            };
            let driver =
                oxssh_transport::BulkSidecarServerHandle::multipath_driver(group.paths, config);
            if rich {
                rich_driver = Some(driver);
            } else {
                sftp_driver = Some(driver);
            }
        }

        let session_id = match generate_session_id() {
            Ok(id) => id,
            Err(_) => return,
        };
        let resume_secret = match generate_resume_secret() {
            Ok(sec) => sec,
            Err(_) => return,
        };
        let require_post_quantum = self.config_rx.borrow().require_post_quantum;
        let ctx = OxSessionLaunchContext {
            degraded_config: self.degraded_config,
            rich_driver,
            sftp_driver,
            conn,
            effective: entry.effective.clone(),
            account: entry.account.clone(),
            agent_sock: entry.forwards.agent_socket_path().map(Path::to_path_buf),
            x11_display: entry.forwards.x11_display().map(ToOwned::to_owned),
            server_addr: self.primary_server_addr(),
            require_post_quantum,
            privsep: self.privsep.clone(),
            sessions: self.sessions.clone(),
            sessions_dir: self.sessions_dir.clone(),
            runtime_ctrl_tx: self.runtime_ctrl_tx.clone(),
            challenge_pool: self.challenge_pool.clone(),
            session_id,
            resume_secret,
            name,
            persist,
        };
        tokio::spawn(drive_ox_session_open(ctx, send, recv));
    }

    pub(super) fn quic_session_list(
        &mut self,
        conn: OxServerConnectionHandle,
        reply: oneshot::Sender<Vec<SessionSummary>>,
    ) {
        let sessions = self.sessions.clone();
        let sessions_dir = self.sessions_dir.clone();
        let user = conn.username.clone();
        let scoped_sid = conn.scoped_session_id;
        let single_user = self.single_user;
        tokio::spawn(async move {
            let _ = sessions.discover_surviving_sessions(&sessions_dir).await;
            let owner = (!single_user).then_some(user.as_str());
            let list = sessions.list_sessions_for(owner).await.unwrap_or_default();
            let filtered: Vec<SessionSummary> = list
                .into_iter()
                .filter(|s| scoped_sid.is_none_or(|sid| sid == s.session_id))
                .collect();
            let _ = reply.send(filtered);
        });
    }

    pub(super) fn quic_session_end(
        &mut self,
        conn: OxServerConnectionHandle,
        session_id: SessionId,
    ) {
        if conn.scoped_session_id.is_some_and(|sid| sid != session_id) {
            return;
        }
        let owner = (!self.single_user).then(|| conn.username.clone());
        let sessions = self.sessions.clone();
        let challenge_pool = self.challenge_pool.clone();
        let runtime_ctrl_tx = self.runtime_ctrl_tx.clone();
        tokio::spawn(async move {
            if sessions
                .terminate_for(session_id, owner.as_deref())
                .await
                .is_err()
            {
                return;
            }
            if let Some(pool) = challenge_pool {
                let _ = pool.revoke_session(session_id).await;
            }
            let _ = runtime_ctrl_tx
                .send(RuntimeControlCmd::SessionEnded { session_id })
                .await;
        });
    }
}
