use super::*;

impl OxServerRuntime {
    pub(super) async fn handle_ssh3_event(&mut self, event: Ssh3ServerEvent) {
        match event {
            Ssh3ServerEvent::ConversationEstablished(conv) => {
                let Ok(bundle) = self
                    .privsep
                    .get_effective_policy(&conv.username, conv.peer_addr.ip())
                    .await
                else {
                    return;
                };
                if !bundle.effective.login_allowed
                    || self
                        .nologin_denial_for(&conv.username, bundle.account.uid)
                        .is_some()
                {
                    return;
                }
                let perms = conv
                    .permissions
                    .clone()
                    .unwrap_or_else(default_authorized_permissions);
                if enforce_root_forced_command_policy(&conv.username, &bundle.effective, &perms)
                    .is_err()
                {
                    return;
                }
                self.ssh3_conns.insert(
                    ssh3_key(&conv),
                    Ssh3ConnEntry {
                        effective: bundle.effective,
                        account: bundle.account,
                        permissions: perms,
                        forwards: ConnectionForwardState::default(),
                    },
                );
            }
            Ssh3ServerEvent::ConversationClosed {
                conversation_id,
                conversation_control_stream_id,
                ..
            } => {
                self.ssh3_conns
                    .remove(&(conversation_id, conversation_control_stream_id));
            }
            Ssh3ServerEvent::SessionOpened {
                conversation,
                session,
            } => {
                let Some(entry) = self.ssh3_conns.get(&ssh3_key(&conversation)) else {
                    return;
                };
                let effective = entry.effective.clone();
                let account = entry.account.clone();
                let permissions = entry.permissions.clone();
                let agent_sock = entry.forwards.agent_socket_path().map(Path::to_path_buf);
                let x11_display = entry.forwards.x11_display().map(ToOwned::to_owned);
                let server_addr = self.primary_server_addr();
                tokio::spawn(drive_ssh3_session(
                    self.degraded_config,
                    conversation,
                    session,
                    effective,
                    account,
                    permissions,
                    agent_sock,
                    x11_display,
                    server_addr,
                ));
            }
            Ssh3ServerEvent::DirectTcpOpened {
                conversation,
                target_host,
                target_port,
                stream,
                ..
            } => {
                if let Some(entry) = self.ssh3_conns.get(&ssh3_key(&conversation)) {
                    let pol = ForwardingPolicy::new(&entry.effective, &entry.permissions);
                    spawn_ssh3_direct_tcp_owned(
                        Some(entry.account.uid),
                        pol,
                        target_host,
                        target_port,
                        stream,
                    );
                }
            }
            Ssh3ServerEvent::DirectUdpOpened {
                conversation,
                target_host,
                target_port,
                channel,
                ..
            } => {
                if let Some(entry) = self.ssh3_conns.get(&ssh3_key(&conversation)) {
                    let pol = ForwardingPolicy::new(&entry.effective, &entry.permissions);
                    spawn_ssh3_direct_udp_owned(
                        Some(entry.account.uid),
                        pol,
                        target_host,
                        target_port,
                        channel,
                    );
                }
            }
            Ssh3ServerEvent::AuthAgentOpened {
                conversation,
                stream: _,
            } => {
                if let Some(entry) = self.ssh3_conns.get_mut(&ssh3_key(&conversation)) {
                    let pol = ForwardingPolicy::new(&entry.effective, &entry.permissions);
                    let uid = entry.account.uid;
                    let _ = handle_ssh3_agent_forward(pol, &mut entry.forwards, conversation, uid);
                }
            }
        }
    }
}
