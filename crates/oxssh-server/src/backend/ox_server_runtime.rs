use super::*;

impl OxServerRuntime {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        config_rx: watch::Receiver<Arc<ServerConfig>>,
        privsep: PrivsepAuthHandle,
        sessions: SessionRegistryHandle,
        sessions_dir: PathBuf,
        server_addrs: Vec<SocketAddr>,
        single_user: bool,
        nologin_paths: Vec<PathBuf>,
        runtime_ctrl_tx: mpsc::Sender<RuntimeControlCmd>,
        challenge_pool: Option<ServerChallengePoolHandle>,
    ) -> Self {
        let host_label = hostname::get()
            .ok()
            .and_then(|s| s.into_string().ok())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "localhost".to_owned());
        Self {
            config_rx,
            privsep,
            sessions,
            sessions_dir,
            server_addrs,
            single_user,
            nologin_paths,
            host_label,
            runtime_ctrl_tx,
            challenge_pool,
            degraded_config: false,
            leases: crate::forwarding::leases::Hub::spawn(),
            lease_events: mpsc::channel(128),
            forward_grants: crate::forwarding::grants::ForwardGrantStore::spawn(),
            grant_events: mpsc::channel(128),
            ox_conns: HashMap::new(),
            next_attach_gen: 0,
            pending_clean_detach_revocations: HashMap::new(),
            ssh2_conns: HashMap::new(),
            ssh3_conns: HashMap::new(),
        }
    }

    pub(super) fn register_forward_grant_handlers(&self, hub: &OxMultipathHub) {
        hub.set_forward_grant_handler(self.grant_events.0.clone());
        hub.set_forward_resume_handler(crate::forwarding::grants::spawn_forward_resume_verifier(
            self.forward_grants.clone(),
            self.privsep.clone(),
            self.nologin_paths.clone(),
        ));
    }

    pub(super) async fn run(
        mut self,
        mut ox_rx: mpsc::Receiver<OxServerEvent>,
        mut ssh3_rx: mpsc::Receiver<Ssh3ServerEvent>,
        mut ssh2_rx: mpsc::Receiver<Ssh2ServerEvent>,
        mut ctrl_rx: mpsc::Receiver<RuntimeControlCmd>,
        mut sys_notice_rx: mpsc::Receiver<SystemNoticeEvent>,
    ) {
        let mut ox_closed = false;
        let mut ssh3_closed = false;
        let mut ssh2_closed = false;
        let mut notice_closed = false;

        loop {
            if ox_closed && ssh3_closed && ssh2_closed {
                break;
            }

            tokio::select! {
                biased;

                maybe_ctrl = ctrl_rx.recv() => {
                    match maybe_ctrl {
                        Some(RuntimeControlCmd::BroadcastGracefulRestart { retry_after_ms, reply }) => {
                            let mut sent = 0usize;
                            for entry in self.ox_conns.values() {
                                for (&sid, state) in &entry.attached_sessions {
                                    if state.active_streams == 0 {
                                        continue;
                                    }
                                    let Some(ep) = state.handoff else {
                                        continue;
                                    };
                                    let _ = entry
                                        .conn
                                        .send_session_handoff(
                                            sid,
                                            ep.direct_udp_port,
                                            ep.direct_tcp_port,
                                            ep.holder_cert_sha256,
                                        )
                                        .await;
                                }
                                if entry.conn.send_graceful_restart(retry_after_ms).await.is_ok() {
                                    sent += 1;
                                }
                            }
                            let _ = reply.send(sent);
                        }
                        Some(RuntimeControlCmd::BroadcastSystemNotice { notice, reply }) => {
                            let delivered = self.broadcast_notice(&notice).await;
                            let _ = reply.send(delivered);
                        }
                        Some(RuntimeControlCmd::RegisterSessionHandoff {
                            conn_id,
                            session_id,
                            endpoint,
                        }) => {
                            if let Some(entry) = self.ox_conns.get_mut(&conn_id)
                                && let Some(state) = entry.attached_sessions.get_mut(&session_id)
                                && state.active_streams > 0
                            {
                                state.handoff = Some(endpoint);
                            }
                        }
                        Some(RuntimeControlCmd::RegisterAttachedSession(conn_id, session_id)) => {
                            self.handle_register_attached_session(conn_id, session_id)
                                .await;
                        }
                        Some(RuntimeControlCmd::UnregisterAttachedSession(conn_id, session_id)) => {
                            self.handle_unregister_attached_session(conn_id, session_id)
                                .await;
                        }
                        Some(RuntimeControlCmd::SessionEnded { session_id }) => {
                            self.pending_clean_detach_revocations.remove(&session_id);
                            for entry in self.ox_conns.values_mut() {
                                entry.attached_sessions.remove(&session_id);
                            }
                            if let Some(pool) = self.challenge_pool.clone() {
                                tokio::spawn(async move {
                                    let _ = pool.revoke_session(session_id).await;
                                });
                            }
                            let revoked = self.forward_grants.on_session_ended(session_id).await;
                            for grant_id in revoked {
                                self.revoke_active_grant_connections(grant_id, None);
                            }
                        }
                        Some(RuntimeControlCmd::ActiveOxConnCount { reply }) => {
                            let _ = reply.send(self.ox_conns.len());
                        }
                        Some(RuntimeControlCmd::Shutdown) | None => break,
                    }
                }

                maybe_notice = sys_notice_rx.recv(), if !notice_closed => {
                    match maybe_notice {
                        Some(notice) => {
                            let delivered = self.broadcast_notice(&notice).await;
                            info!(
                                kind = %notice.kind,
                                delivered,
                                message = %notice.message,
                                "broadcasted OS system notice to connected clients"
                            );
                        }
                        None => notice_closed = true,
                    }
                }

                ev = ox_rx.recv(), if !ox_closed => {
                    match ev {
                        Some(event) => self.handle_ox_event(event).await,
                        None => ox_closed = true,
                    }
                }

                Some(open) = self.lease_events.1.recv() => self.handle_lease(open),
                Some(req) = self.grant_events.1.recv() => self.handle_forward_grant_request(req).await,
                ev = ssh2_rx.recv(), if !ssh2_closed => {
                    match ev {
                        Some(event) => self.handle_ssh2_event(event).await,
                        None => ssh2_closed = true,
                    }
                }

                ev = ssh3_rx.recv(), if !ssh3_closed => {
                    match ev {
                        Some(event) => self.handle_ssh3_event(event).await,
                        None => ssh3_closed = true,
                    }
                }
            }
        }

        // Release connection forwarders cleanly while leaving detached persistent sessions alive.
        self.ox_conns.clear();
        self.ssh2_conns.clear();
        self.ssh3_conns.clear();
    }

    pub(super) async fn broadcast_notice(&self, notice: &SystemNoticeEvent) -> usize {
        let mut delivered = 0usize;
        for entry in self.ox_conns.values() {
            if entry
                .conn
                .send_system_notice(
                    notice.kind,
                    notice.message.clone(),
                    notice.scheduled_unix_secs,
                )
                .await
                .is_ok()
            {
                delivered += 1;
            }
        }

        if !self.ssh2_conns.is_empty() {
            let formatted = format!(
                "\r\nBroadcast message from {} ({}): {}\r\n",
                self.host_label,
                notice.kind,
                notice.message.replace('\r', "").replace('\n', "\r\n"),
            );
            let payload = Bytes::from(formatted);
            for entry in self.ssh2_conns.values() {
                let mut conn_delivered = false;
                for (&channel_id, ch_state) in &entry.channels {
                    if ch_state.is_subsystem {
                        continue;
                    }
                    if entry
                        .session_handle
                        .extended_data(channel_id, 1, payload.clone())
                        .await
                        .is_ok()
                    {
                        conn_delivered = true;
                    }
                }
                if conn_delivered {
                    delivered += 1;
                }
            }
        }

        delivered
    }

    pub(super) fn nologin_denial_for(&self, username: &str, uid: u32) -> Option<String> {
        if username == "root" || uid == 0 {
            return None;
        }
        check_nologin_in_paths(&self.nologin_paths)
    }

    pub(super) fn primary_server_addr(&self) -> SocketAddr {
        self.server_addrs
            .first()
            .copied()
            .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 22))
    }
}
