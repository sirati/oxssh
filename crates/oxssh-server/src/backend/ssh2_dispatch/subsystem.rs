use super::*;

impl OxServerRuntime {
    pub(super) fn ssh2_subsystem_request(
        &mut self,
        conn_id: ConnectionId,
        channel_id: oxssh_ssh2::ChannelId,
        name: String,
        channel: Option<oxssh_ssh2::russh::Channel<oxssh_ssh2::russh::server::Msg>>,
        reply: oneshot::Sender<SessionRequestReply>,
    ) {
        let server_addr = self.primary_server_addr();
        let Some(entry) = self.ssh2_conns.get_mut(&conn_id) else {
            let _ = reply.send(SessionRequestReply::Reject);
            return;
        };
        if let Some(ch_state) = entry.channels.get_mut(&channel_id) {
            ch_state.is_subsystem = true;
        }
        let Some(ch) = channel else {
            let _ = reply.send(SessionRequestReply::Reject);
            return;
        };
        let forced = effective_force_command(&entry.effective, &entry.permissions);
        let target_cmd = if let Some(fc) = forced {
            fc.to_owned()
        } else if let Some(sub_cmd) = entry.effective.subsystems.get(&name) {
            sub_cmd.clone()
        } else {
            let _ = reply.send(SessionRequestReply::Reject);
            return;
        };

        let login =
            crate::pam_exec::Login::for_user(&entry.effective, &entry.account, entry.peer_addr);
        if is_internal_sftp_command(&target_cmd) {
            match SftpEndpoint::new(&target_cmd, &entry.effective, &entry.account, login) {
                Ok(sftp) => sftp.start_ssh2(ch, reply),
                Err(err) => {
                    warn!(error = %err, "failed initializing internal-sftp for SSH2");
                    let _ = reply.send(SessionRequestReply::Reject);
                }
            }
        } else {
            let env = build_session_env(
                &entry.effective,
                &entry.permissions,
                &entry.account,
                entry.peer_addr,
                server_addr,
                entry.forwards.agent_socket_path(),
                entry.forwards.x11_display(),
                None,
                entry
                    .channels
                    .get(&channel_id)
                    .map(|c| c.env.as_slice())
                    .unwrap_or(&[]),
                Some(&name),
                None,
            );
            let cwd = default_cwd(&entry.account);
            let user_drop = piped_user_drop(&entry.account);
            let stream = ch.into_stream();
            tokio::spawn(async move {
                let _ = run_external_subsystem_stream(
                    login,
                    &target_cmd,
                    env,
                    cwd,
                    user_drop,
                    stream,
                    Some(reply),
                )
                .await;
            });
        }
    }
}
