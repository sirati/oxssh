use super::*;

impl OxServerRuntime {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn ssh2_authenticated(
        &mut self,
        conn_id: ConnectionId,
        user: String,
        peer_addr: Option<SocketAddr>,
        permissions: AuthorizedPermissions,
        effective_policy: Option<Box<EffectiveServerConfig>>,
        auth_key_algorithm: Option<String>,
        session_handle: oxssh_ssh2::russh::server::Handle,
    ) {
        let peer_ip = peer_addr
            .map(|a| a.ip())
            .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
        let Ok(bundle) = self.privsep.get_effective_policy(&user, peer_ip).await else {
            return;
        };
        let effective = effective_policy.map(|b| *b).unwrap_or(bundle.effective);
        if !effective.login_allowed
            || enforce_root_forced_command_policy(&user, &effective, &permissions).is_err()
        {
            let _ = session_handle
                .disconnect(
                    oxssh_ssh2::russh::Disconnect::NoMoreAuthMethodsAvailable,
                    "login denied by server policy".into(),
                    "en".into(),
                )
                .await;
            return;
        }
        if let Some(nologin_msg) = self.nologin_denial_for(&user, bundle.account.uid) {
            let _ = session_handle
                .disconnect(
                    oxssh_ssh2::russh::Disconnect::NoMoreAuthMethodsAvailable,
                    nologin_msg,
                    "en".into(),
                )
                .await;
            return;
        }
        self.ssh2_conns.insert(
            conn_id,
            Ssh2ConnEntry {
                user,
                peer_addr,
                permissions,
                effective,
                account: bundle.account,
                auth_key_algorithm,
                session_handle,
                forwards: ConnectionForwardState::default(),
                channels: HashMap::new(),
            },
        );
    }

    pub(super) fn ssh2_session_opened(
        &mut self,
        conn_id: ConnectionId,
        channel_id: oxssh_ssh2::ChannelId,
        reply: oneshot::Sender<std::result::Result<(), oxssh_ssh2::ChannelOpenFailure>>,
    ) {
        if let Some(entry) = self.ssh2_conns.get_mut(&conn_id) {
            if entry.channels.len() >= entry.effective.max_sessions.max(1) {
                let _ = reply.send(Err(oxssh_ssh2::ChannelOpenFailure::ResourceShortage));
                return;
            }
            entry
                .channels
                .insert(channel_id, Ssh2ChannelState::default());
            let _ = reply.send(Ok(()));
        } else {
            let _ = reply.send(Err(
                oxssh_ssh2::ChannelOpenFailure::AdministrativelyProhibited,
            ));
        }
    }
}
