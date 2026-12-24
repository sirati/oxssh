use super::*;

impl OxServerRuntime {
    pub(super) async fn quic_session_resume(
        &mut self,
        conn: OxServerConnectionHandle,
        session_id: SessionId,
        resume_secret: ResumeSecret,
        last_acked_offset: u64,
        mut send: quinn::SendStream,
        recv: quinn::RecvStream,
    ) {
        // Enforce strict session scope: a session-scoped reconnect connection may ONLY
        // resume its own authorized session_id.
        if conn.scoped_session_id.is_some_and(|sid| sid != session_id) {
            debug!(
                user = %conn.username,
                scoped = ?conn.scoped_session_id,
                requested = %session_id,
                "session resume rejected: session-scoped connection targeting different session"
            );
            let _ = write_message(
                &mut send,
                &OxMessage::ErrorNotice {
                    code: 403,
                    message: "session-scoped reconnect connection cannot access another session"
                        .into(),
                },
            )
            .await;
            let _ = send.finish();
            return;
        }

        let single_user = self.single_user;
        let sessions = self.sessions.clone();
        let sessions_dir = self.sessions_dir.clone();
        let runtime_ctrl_tx = self.runtime_ctrl_tx.clone();
        let challenge_pool = self.challenge_pool.clone();
        let account_opt = self.ox_conns.get(&conn.conn_id).map(|e| e.account.clone());
        let bw_tier = connection_bandwidth_tier(&conn);
        let caps = conn.capabilities;

        tokio::spawn(async move {
            let owner = (!single_user).then_some(conn.username.as_str());
            let attachment = match sessions
                .resume_for(session_id, resume_secret.clone(), last_acked_offset, owner)
                .await
            {
                Ok(att) => Ok(att),
                Err(OxError::SessionNotFound(_)) => {
                    let _ = sessions.discover_surviving_sessions(&sessions_dir).await;
                    sessions
                        .resume_for(session_id, resume_secret, last_acked_offset, owner)
                        .await
                }
                Err(e) => Err(e),
            };

            let att = match attachment {
                Ok(a) => a,
                Err(err) => {
                    debug!(
                        user = %conn.username,
                        %session_id,
                        error = %err,
                        "session resume rejected"
                    );
                    let _ = write_message(
                        &mut send,
                        &OxMessage::ErrorNotice {
                            code: 403,
                            message: "session resume rejected".into(),
                        },
                    )
                    .await;
                    let _ = send.finish();
                    return;
                }
            };

            let _ = runtime_ctrl_tx
                .send(RuntimeControlCmd::RegisterAttachedSession(
                    conn.conn_id,
                    session_id,
                ))
                .await;

            if write_message(
                &mut send,
                &OxMessage::SessionResumed {
                    session_id,
                    replay_from_offset: att.replay_from_offset(),
                    truncated: att.truncated(),
                    last_input_seq: att.last_input_seq().unwrap_or(0),
                },
            )
            .await
            .is_err()
            {
                if conn.connection().close_reason().is_none() {
                    let _ = runtime_ctrl_tx
                        .send(RuntimeControlCmd::UnregisterAttachedSession(
                            conn.conn_id,
                            session_id,
                        ))
                        .await;
                }
                return;
            }

            // Advertise the detached `--session-holder`'s direct survival endpoint over the
            // authenticated `oxssh/1` control stream right after reattaching!
            if let Ok(info) = sessions.get_info(session_id).await
                && let Some(ep) = info.direct_endpoint
            {
                let _ = conn
                    .send_session_handoff(
                        session_id,
                        ep.direct_udp_port,
                        ep.direct_tcp_port,
                        ep.holder_cert_sha256,
                    )
                    .await;
                let _ = runtime_ctrl_tx.try_send(RuntimeControlCmd::RegisterSessionHandoff {
                    conn_id: conn.conn_id,
                    session_id,
                    endpoint: ep,
                });
            }

            // Do NOT auto-activate ScreenDiff or ShellAssist purely from negotiated
            // capabilities; wait for explicit `ScreenDiffControl(true)` /
            // `ShellAssistConfig(true)` so default-off clients keep raw byte-exact replay.
            let initial_snap = att.snapshot_terminal().await.ok().flatten();
            let is_pty = initial_snap.is_some();
            let initial_size = initial_snap
                .as_ref()
                .map(|s| WindowSize {
                    cols: u32::from(s.cols),
                    rows: u32::from(s.rows),
                    pixel_width: 0,
                    pixel_height: 0,
                })
                .unwrap_or_default();

            let screen_diff_enabled = false;

            let assist_cfg = ShellAssistSessionConfig {
                is_pty,
                initial_size,
                shell_assist_enabled: false,
                nested_passthrough_enabled: false,
                max_history: 1000,
                default_cwd: account_opt.as_ref().and_then(default_cwd),
                user_home_dir: account_opt.as_ref().map(|a| a.home_dir.clone()),
                user_uid: account_opt.as_ref().map(|a| a.uid),
                user_gid: account_opt.as_ref().map(|a| a.gid),
                enable_zstd: caps.zstd_compression,
                bandwidth_tier: bw_tier,
            };

            let mut assist = ShellAssistController::new(assist_cfg);
            assist.set_allow_screen_diff(caps.screen_diff);
            let _ = assist.set_allow_local_shell_assist(caps.shell_assist);
            let _ = assist.set_local_screen_diff_active(screen_diff_enabled);

            let ended = bridge_ox_session_attachment_shifted(
                att,
                send,
                recv,
                caps.zstd_compression,
                true,
                0,
                assist,
                true,
                screen_diff_enabled,
            )
            .await;
            if ended {
                let _ = sessions.terminate(session_id).await;
                if let Some(pool) = challenge_pool {
                    let _ = pool.revoke_session(session_id).await;
                }
                let _ = runtime_ctrl_tx
                    .send(RuntimeControlCmd::SessionEnded { session_id })
                    .await;
            } else if conn.connection().close_reason().is_none() {
                let _ = runtime_ctrl_tx
                    .send(RuntimeControlCmd::UnregisterAttachedSession(
                        conn.conn_id,
                        session_id,
                    ))
                    .await;
            }
        });
    }

    /// Read-only verification of `(session_id, resume_secret)` during 0-RTT/1-RTT pre-auth.
    ///
    /// Never attaches or modifies live session attachments during pre-auth: the actual attachment
    /// is created exclusively when the authenticated client opens its `OxMessage::SessionResume`
    /// stream.
    pub(super) async fn verify_session_resume(
        &mut self,
        username: &str,
        peer_ip: IpAddr,
        session_id: SessionId,
        resume_secret: ResumeSecret,
    ) -> Option<AuthorizedPermissions> {
        let policy = self
            .privsep
            .get_effective_policy(username, peer_ip)
            .await
            .ok()?;
        if !policy.effective.login_allowed {
            return None;
        }
        let owner = (!self.single_user).then_some(username);
        let valid = match self
            .sessions
            .verify_resume_secret_for(session_id, resume_secret.clone(), owner)
            .await
        {
            Ok(v) => v,
            Err(OxError::SessionNotFound(_)) => {
                let _ = self
                    .sessions
                    .discover_surviving_sessions(&self.sessions_dir)
                    .await;
                match self
                    .sessions
                    .verify_resume_secret_for(session_id, resume_secret, owner)
                    .await
                {
                    Ok(v) => v,
                    Err(OxError::SessionNotFound(_)) => {
                        // Session is gone: proactively burn any remaining in-memory session challenges.
                        if let Some(ref pool) = self.challenge_pool {
                            let _ = pool.revoke_session(session_id).await;
                        }
                        return None;
                    }
                    Err(_) => return None,
                }
            }
            Err(_) => return None,
        };
        if !valid {
            return None;
        }
        Some(default_authorized_permissions())
    }
}
