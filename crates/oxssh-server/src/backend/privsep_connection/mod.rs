use super::*;

mod early;
mod interactive;

struct AuthContext<'a> {
    conn: &'a quinn::Connection,
    privsep: &'a PrivsepAuthHandle,
    ddos: &'a DdosHandle,
    peer_addr: SocketAddr,
    host_info: &'a crate::privsep_ipc::HostPublicInfo,
    config_rx: &'a watch::Receiver<Arc<ServerConfig>>,
}

struct Login {
    username: String,
    perms: AuthorizedPermissions,
    scoped_session_id: Option<SessionId>,
    exec_grant: Option<ResumeSecret>,
}

// Release even if a policy rejection, a failed response write, or task
// cancellation prevents the connection handler from reaching its normal exit.
struct ExecGrantGuard {
    parent: PrivsepAuthHandle,
    token: Option<ResumeSecret>,
}

impl Drop for ExecGrantGuard {
    fn drop(&mut self) {
        if let Some(grant) = self.token.take()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let parent = self.parent.clone();
            runtime.spawn(async move {
                parent.release_exec_grant(grant).await;
            });
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_privsep_ox_connection(
    _conn_id: OxConnectionId,
    conn: quinn::Connection,
    ddos: DdosHandle,
    permit: StartupPermit,
    privsep: PrivsepAuthHandle,
    sessions: SessionRegistryHandle,
    host_info: crate::privsep_ipc::HostPublicInfo,
    banner: Option<String>,
    max_auth_tries: usize,
    login_grace: Duration,
    config_rx: watch::Receiver<Arc<ServerConfig>>,
    event_tx: mpsc::Sender<OxServerEvent>,
) -> Result<()> {
    let peer_addr = conn.remote_address();
    let peer_ip = peer_addr.ip();

    let mut guard = ExecGrantGuard {
        parent: privsep.clone(),
        token: None,
    };
    let auth_fut = async {
        let (mut ctrl_send, mut ctrl_recv) = conn
            .accept_bi()
            .await
            .map_err(|e| OxError::Transport(e.to_string()))?;
        let _ = ctrl_send.set_priority(StreamPriority::Control.as_i32());

        let OxMessage::ClientHello {
            version,
            handshake_id,
            attempt_idx,
            username,
            capabilities: client_caps,
            zero_rtt,
        } = read_message(&mut ctrl_recv).await?
        else {
            let _ = ddos.record_no_auth(peer_ip).await;
            return Err(OxError::Protocol("expected ClientHello".into()));
        };

        if version != OXSSH_PROTO_VERSION {
            return Err(OxError::Protocol("unsupported version".into()));
        }

        let now_ms = now_unix_ms();
        let negotiated_caps = client_caps.intersect(Capabilities::all());

        let auth = AuthContext {
            conn: &conn,
            privsep: &privsep,
            ddos: &ddos,
            peer_addr,
            host_info: &host_info,
            config_rx: &config_rx,
        };
        if let Some(env) = zero_rtt {
            let hello = early::Hello {
                handshake_id,
                attempt_idx,
                now_ms,
                negotiated_caps,
                banner: &banner,
            };
            if let Some((perms, exec_grant)) = auth
                .early_login(hello, env, &username, &mut ctrl_send, &mut guard)
                .await?
            {
                let login = Login {
                    username,
                    perms,
                    scoped_session_id: None,
                    exec_grant,
                };
                return Ok((login, ctrl_send, ctrl_recv));
            }
        } else {
            let dedup = ddos
                .check_and_record_handshake(handshake_id, attempt_idx, now_ms, now_ms)
                .await?;
            if !matches!(dedup, DedupOutcome::AcceptFirst) {
                conn.close(
                    quinn::VarInt::from_u32(OXSSH_APP_ERR_DUPLICATE),
                    b"duplicate",
                );
                return Err(OxError::DuplicateHandshake);
            }
            write_message(
                &mut ctrl_send,
                &OxMessage::ServerHello {
                    version: OXSSH_PROTO_VERSION,
                    accepted: true,
                    duplicate_winner: false,
                    capabilities: negotiated_caps,
                    server_time_ms: now_ms,
                    banner: banner.clone(),
                    resumed_session: None,
                },
            )
            .await?;
        }

        let login = auth
            .interactive_login(
                username,
                &mut ctrl_send,
                &mut ctrl_recv,
                &event_tx,
                max_auth_tries,
                &mut guard,
            )
            .await?;
        Ok((login, ctrl_send, ctrl_recv))
    };

    let (
        Login {
            username,
            perms,
            scoped_session_id,
            exec_grant,
        },
        mut ctrl_send,
        mut ctrl_recv,
    ) = match tokio::time::timeout(login_grace, auth_fut).await {
        Ok(Ok(ok)) => ok,
        Ok(Err(e)) => return Err(e),
        Err(_) => {
            let _ = ddos.record_grace_timeout(peer_ip).await;
            return Err(OxError::Timeout("login grace expired".into()));
        }
    };

    permit.release();
    let _ = event_tx;

    let policy = privsep.get_effective_policy(&username, peer_ip).await?;
    if !policy.effective.login_allowed {
        return Err(OxError::AuthFailed(GENERIC_AUTH_FAILED_MSG.into()));
    }
    privsep_exec_policy(&username, &policy.effective, &perms)?;

    // Minimal post-auth control + session loop for privsep child (`Ping`, `SessionOpen` -> parent `SpawnSession`).
    let (ctrl_in_tx, mut ctrl_in_rx) = mpsc::channel::<Result<OxMessage>>(64);
    let ctrl_reader_task = tokio::spawn(async move {
        loop {
            let res = read_message(&mut ctrl_recv).await;
            let stop = res.is_err();
            if ctrl_in_tx.send(res).await.is_err() || stop {
                break;
            }
        }
    });
    loop {
        tokio::select! {
            maybe_msg = ctrl_in_rx.recv() => {
                let Some(msg) = maybe_msg else { break; };
                match msg {
                    Ok(OxMessage::Ping { id, sent_ms }) => {
                        let _ = write_message(&mut ctrl_send, &OxMessage::Pong { id, sent_ms }).await;
                    }
                    Ok(_) => {}
                    Err(_) => break,
                }
            }
            bi = conn.accept_bi() => {
                let Ok((mut send, mut recv)) = bi else { break; };
                let privsep_c = privsep.clone();
                let sessions_c = sessions.clone();
                let user_c = username.clone();
                let exec_grant = exec_grant.clone();
                tokio::spawn(async move {
                    if let Ok(OxMessage::SessionOpen { name, persist }) = read_message(&mut recv).await {
                        if scoped_session_id.is_some() {
                            let _ = write_message(
                                &mut send,
                                &OxMessage::ErrorNotice {
                                    code: 403,
                                    message: "session-scoped reconnect connection cannot open a new session".into(),
                                },
                            )
                            .await;
                            let _ = send.finish();
                            return;
                        }
                        let Some(token) = exec_grant.as_ref() else { return; };
                        let Ok((sid, secret)) = privsep_c.reserve_exec(token).await else { return; };
                        if write_message(&mut send, &OxMessage::SessionOpened {
                            session_id: sid,
                            resume_secret: secret.clone(),
                        }).await.is_err() {
                            return;
                        }
                        if let Ok(OxMessage::ExecRequest { command }) = read_message(&mut recv).await {
                            let res = privsep_c
                                .spawn_session(SpawnSessionRequest {
                                    exec_grant,
                                    username: user_c,
                                    name,
                                    command: SpawnCommandSpec::Command(command),
                                    pty: None,
                                    env: Vec::new(),
                                    cwd: None,
                                    persist,
                                    require_ipc: true,
                                    session_id: Some(sid),
                                    resume_secret: Some(secret.clone()),
                                    idle_timeout_secs: oxssh_core::limits::DEFAULT_SESSION_TIMEOUT_SECS,
                                    ring_capacity: DEFAULT_SESSION_RING_BYTES,
                                    survival_bind_ip: None,
                                    require_post_quantum: false,
                                    nested_sock_path: None,
                                    nested_sock_dir: None,
                                })
                                .await;
                            if let Ok(spawned) = res {
                                if let Some(relay) = spawned.relay {
                                    privsep_c.bridge_exec(relay, send, recv).await;
                                    return;
                                }
                                if let Some(h) = spawned.local_handle {
                                    let _ = sessions_c.register_local(h).await;
                                } else if let Some(dir) = spawned.ipc_path.as_ref().and_then(|p| p.parent()) {
                                    let _ = sessions_c.discover_surviving_sessions(dir).await;
                                }
                                if let Ok(att) = sessions_c.resume(spawned.session_id, spawned.resume_secret, 0).await {
                                    bridge_ox_session_attachment(att, send, recv, false, persist).await;
                                }
                            }
                        }
                    }
                });
            }
        }
    }

    ctrl_reader_task.abort();
    if let Some(grant) = guard.token.take() {
        privsep.release_exec_grant(grant).await;
    }
    Ok(())
}
