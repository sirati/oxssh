use super::*;

pub(crate) fn privsep_exec_policy(
    username: &str,
    eff: &EffectiveServerConfig,
    perms: &AuthorizedPermissions,
) -> Result<Option<String>> {
    enforce_root_forced_command_policy(username, eff, perms)?;
    let forced = effective_force_command(eff, perms);
    // This minimal driver has no in-process subsystem handler.
    if forced.is_some_and(is_internal_sftp_command) {
        return Err(OxError::PermissionDenied(
            "internal-sftp requires subsystem support".into(),
        ));
    }
    Ok(forced.map(str::to_owned))
}

pub(super) fn effective_force_command<'a>(
    eff: &'a EffectiveServerConfig,
    perms: &'a AuthorizedPermissions,
) -> Option<&'a str> {
    eff.force_command
        .as_deref()
        .filter(|s| !s.trim().is_empty() && !s.trim().eq_ignore_ascii_case("none"))
        // Only server configuration recognizes the "none" sentinel. A key's
        // literal command must never fall back to a client-selected command.
        .or(perms.force_command.as_deref())
}

pub(super) fn is_internal_sftp_command(cmd: &str) -> bool {
    cmd.split_whitespace()
        .next()
        .is_some_and(|first| first == "internal-sftp")
}

// In-process filesystem handlers cannot switch credentials per async task.
pub(super) fn can_access_user_files(uid: u32) -> bool {
    oxssh_platform::current_euid() == uid
}

impl SftpEndpoint {
    pub(super) fn new(
        cmd: &str,
        eff: &EffectiveServerConfig,
        account: &UserAccountSummary,
        login: Option<crate::pam_exec::Login>,
    ) -> Result<Self> {
        if !eff.use_pam && can_access_user_files(account.uid) {
            Ok(Self::Local(Box::new(build_internal_sftp_server(
                cmd, eff, account,
            )?)))
        } else {
            Ok(Self::Worker(Box::new(
                crate::sftp_worker::SftpWorker::spawn(cmd, eff, account, login)?,
            )))
        }
    }

    pub(super) fn start_ssh2(
        mut self,
        channel: oxssh_ssh2::russh::Channel<oxssh_ssh2::russh::server::Msg>,
        reply: oneshot::Sender<SessionRequestReply>,
    ) {
        // Keep the backend actor responsive while the worker verifies its
        // credentials and initializes the jail. Never accept on setup failure.
        tokio::spawn(async move {
            if let Self::Worker(worker) = &mut self
                && worker.prepare().await.is_err()
            {
                let _ = reply.send(SessionRequestReply::Reject);
                return;
            }
            if reply.send(SessionRequestReply::AcceptStream).is_err() {
                return;
            }
            // ChannelStream closes its channel on drop. Retain the sending
            // half until OpenSSH has received the worker's exit status.
            let (mut input, output) = channel.split();
            let reader = input.make_reader();
            let writer = output.make_writer();
            let result = match self {
                Self::Local(server) => server.serve_split(reader, writer).await,
                Self::Worker(worker) => worker.serve_split(reader, writer).await,
            };
            let status = u32::from(result.is_err());
            if let Err(err) = result {
                debug!(error = %err, "SSH2 internal-sftp ended");
            }
            let _ = output.exit_status(status).await;
            let _ = output.close().await;
        });
    }

    pub(super) async fn serve<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
        self,
        stream: S,
    ) -> Result<()> {
        match self {
            Self::Local(server) => server.serve(stream).await,
            Self::Worker(worker) => worker.serve(stream).await,
        }
    }

    pub(super) async fn serve_quic(
        self,
        recv: quinn::RecvStream,
        send: quinn::SendStream,
        driver: Option<quinn_bulk::BulkSidecarDriver>,
    ) -> Result<()> {
        match (self, driver) {
            (Self::Local(server), Some(driver)) => {
                crate::sftp_bulk::serve(*server, recv, send, driver).await
            }
            (Self::Local(server), None) => server.serve_split(recv, send).await,
            (Self::Worker(worker), None) => worker.serve_split(recv, send).await,
            (Self::Worker(_), Some(_)) => Err(OxError::PermissionDenied(
                "cross-user SFTP requires an isolated, ordered stream".into(),
            )),
        }
    }
}
