use super::*;

impl Ssh2Client {
    /// Open a new interactive / exec / subsystem `"session"` channel.
    pub async fn open_session(&self) -> Result<Ssh2SessionChannel> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(ClientCmd::OpenSession { reply })
            .await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor closed".into()))?;
        let inner = rx
            .await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor dropped reply".into()))??;
        Ok(Ssh2SessionChannel { inner })
    }

    /// Convenience helper: execute a command on a fresh session channel and capture
    /// stdout, stderr, and exit status.
    pub async fn exec_capture(&self, command: &str) -> Result<ExecOutput> {
        let mut session = self.open_session().await?;
        session.exec(command.as_bytes().to_vec(), true).await?;

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut exit_status = None;
        let mut exit_signal = None;

        while let Some(ev) = session.next_event().await {
            match ev {
                SessionChannelEvent::Stdout(data) => stdout.extend_from_slice(&data),
                SessionChannelEvent::Stderr(data) => stderr.extend_from_slice(&data),
                SessionChannelEvent::ExitStatus(code) => exit_status = Some(code),
                SessionChannelEvent::ExitSignal { signal, .. } => {
                    exit_signal = Some(format!("{signal:?}"));
                }
                SessionChannelEvent::Failure => {
                    return Err(OxError::PermissionDenied(format!(
                        "remote server rejected exec request for {command:?}"
                    )));
                }
                SessionChannelEvent::Closed => break,
                _ => {}
            }
        }

        Ok(ExecOutput {
            stdout,
            stderr,
            exit_status,
            exit_signal,
        })
    }

    /// Open a high-level SFTP session (`russh_sftp::client::SftpSession`) over the `"sftp"` subsystem.
    pub async fn open_sftp(&self) -> Result<SftpSession> {
        self.open_sftp_with_config(russh_sftp::client::Config::default())
            .await
    }

    /// Open a high-level SFTP session with custom `russh_sftp::client::Config`.
    pub async fn open_sftp_with_config(
        &self,
        cfg: russh_sftp::client::Config,
    ) -> Result<SftpSession> {
        let mut session = self.open_session().await?;
        session.request_subsystem("sftp", true).await?;

        // Wait for CHANNEL_SUCCESS / CHANNEL_FAILURE before starting SFTP init.
        while let Some(ev) = session.next_event().await {
            match ev {
                SessionChannelEvent::Success => break,
                SessionChannelEvent::Failure => {
                    return Err(OxError::Unsupported(
                        "remote server rejected 'sftp' subsystem request".into(),
                    ));
                }
                SessionChannelEvent::Closed => {
                    return Err(OxError::Transport(
                        "session channel closed before 'sftp' subsystem started".into(),
                    ));
                }
                _ => {}
            }
        }

        SftpSession::new_with_config(session.into_stream(), cfg)
            .await
            .map_err(|e| OxError::Protocol(format!("SFTP session initialization failed: {e}")))
    }

    /// Send an SSH keepalive request.
    pub async fn send_keepalive(&self, want_reply: bool) -> Result<()> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(ClientCmd::SendKeepalive { want_reply, reply })
            .await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor dropped reply".into()))?
    }

    /// Send an SSH keepalive ping and wait for the server's reply.
    pub async fn send_ping(&self) -> Result<()> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(ClientCmd::SendPing { reply })
            .await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor dropped reply".into()))?
    }

    /// Request an immediate key re-exchange.
    pub async fn rekey_soon(&self) -> Result<()> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(ClientCmd::RekeySoon { reply })
            .await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor dropped reply".into()))?
    }

    /// Gracefully disconnect the SSHv2 session.
    pub async fn disconnect(&self) -> Result<()> {
        let (reply, rx) = oneshot::channel();
        if self
            .cmd_tx
            .send(ClientCmd::Disconnect {
                reason: Disconnect::ByApplication,
                description: "client disconnect".into(),
                reply: Some(reply),
            })
            .await
            .is_err()
        {
            return Ok(());
        }
        let _ = rx.await;
        Ok(())
    }

    /// Best-effort non-blocking disconnect (safe to call from `Drop`).
    pub fn try_disconnect(&self) {
        let cmd = ClientCmd::Disconnect {
            reason: Disconnect::ByApplication,
            description: "client closed".into(),
            reply: None,
        };
        if let Err(mpsc::error::TrySendError::Full(cmd)) = self.cmd_tx.try_send(cmd) {
            let tx = self.cmd_tx.clone();
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn(async move {
                    let _ = tx.send(cmd).await;
                });
            }
        }
    }
}
