use super::*;

pub(super) async fn try_forward_resume_auth(
    send: &mut quinn::SendStream,
    recv: &mut quinn::RecvStream,
    auth: &OxAuthConfig,
    grant_id: SessionId,
    grant_secret: &ResumeSecret,
    io_timeout: Duration,
) -> Result<Option<OxAuthOutcome>> {
    debug!(
        target: "oxssh_diag::d1",
        "Authenticating forwarding connection with RAM-only forward grant ({})",
        grant_id
    );
    tokio::time::timeout(
        io_timeout,
        write_forward_resume_auth(send, &auth.username, grant_id, grant_secret),
    )
    .await
    .map_err(|_| OxError::Timeout("timed out writing oxssh/1 forward resume auth".into()))??;
    let reply = tokio::time::timeout(io_timeout, read_message(recv))
        .await
        .map_err(|_| OxError::Timeout("timed out reading oxssh/1 auth response".into()))??;
    match reply {
        OxMessage::AuthResult {
            ok: true,
            key_accepted_probe: false,
            server_x25519_pub,
            ..
        } => Ok(Some(OxAuthOutcome {
            server_x25519_pub,
            method: "forward-resume".into(),
            key_fingerprint: None,
        })),
        OxMessage::AuthResult {
            ok: false, message, ..
        } if !auth.pubkey_auth
            && !auth.password_auth
            && !auth.kbd_interactive_auth
            && auth.session_resume.is_none() =>
        {
            Err(OxError::AuthFailed(message))
        }
        OxMessage::AuthResult { ok: false, .. } => Ok(None),
        other => Err(OxError::Protocol(format!(
            "expected AuthResult after forward resume auth, got {other:?}"
        ))),
    }
}

impl OxQuicClient {
    /// Mint a RAM-only forwarding grant on an authenticated full-account connection (tag 79).
    pub async fn mint_forward_grant(&self) -> Result<(SessionId, ResumeSecret)> {
        const RPC_TIMEOUT: Duration = Duration::from_secs(5);
        let (mut send, mut recv) = tokio::time::timeout(RPC_TIMEOUT, self.conn.open_bi())
            .await
            .map_err(|_| OxError::Timeout("timed out opening forward grant stream".into()))?
            .map_err(|e| OxError::Transport(format!("failed to open forward grant stream: {e}")))?;
        set_stream_priority(&send, StreamPriority::Control);
        tokio::time::timeout(
            RPC_TIMEOUT,
            write_forward_grant_ctrl(&mut send, &ForwardGrantCtrl::Mint),
        )
        .await
        .map_err(|_| OxError::Timeout("timed out writing ForwardGrantCtrl::Mint".into()))??;
        let _ = send.finish();
        let reply = tokio::time::timeout(RPC_TIMEOUT, read_forward_grant_reply(&mut recv))
            .await
            .map_err(|_| OxError::Timeout("timed out reading ForwardGrantReply".into()))??;
        match reply {
            ForwardGrantReply {
                ok: true,
                grant_id: Some(id),
                grant_secret: Some(secret),
                ..
            } => Ok((id, secret)),
            ForwardGrantReply {
                ok: false, message, ..
            } => Err(OxError::PermissionDenied(message)),
            _ => Err(OxError::Protocol("incomplete ForwardGrantReply".into())),
        }
    }

    /// Revoke a RAM-only forwarding grant cleanly on exit (tag 79).
    pub async fn revoke_forward_grant(
        &self,
        grant_id: SessionId,
        grant_secret: ResumeSecret,
    ) -> Result<()> {
        const RPC_TIMEOUT: Duration = Duration::from_secs(5);
        let (mut send, mut recv) = tokio::time::timeout(RPC_TIMEOUT, self.conn.open_bi())
            .await
            .map_err(|_| OxError::Timeout("timed out opening forward revoke stream".into()))?
            .map_err(|e| {
                OxError::Transport(format!("failed to open forward revoke stream: {e}"))
            })?;
        set_stream_priority(&send, StreamPriority::Control);
        tokio::time::timeout(
            RPC_TIMEOUT,
            write_forward_grant_ctrl(
                &mut send,
                &ForwardGrantCtrl::Revoke {
                    grant_id,
                    grant_secret,
                },
            ),
        )
        .await
        .map_err(|_| OxError::Timeout("timed out writing ForwardGrantCtrl::Revoke".into()))??;
        let _ = send.finish();
        let reply = tokio::time::timeout(RPC_TIMEOUT, read_forward_grant_reply(&mut recv))
            .await
            .map_err(|_| OxError::Timeout("timed out reading ForwardGrantReply".into()))??;
        if reply.ok {
            Ok(())
        } else {
            Err(OxError::PermissionDenied(reply.message))
        }
    }

    /// Bind an existing RAM-only forwarding grant onto this `SessionResume`-scoped connection
    /// (tag 80), restoring forwarding authority on the same QUIC connection.
    pub async fn bind_forward_grant(
        &self,
        grant_id: SessionId,
        grant_secret: &ResumeSecret,
    ) -> Result<()> {
        const RPC_TIMEOUT: Duration = Duration::from_secs(5);
        let (mut send, mut recv) = tokio::time::timeout(RPC_TIMEOUT, self.conn.open_bi())
            .await
            .map_err(|_| OxError::Timeout("timed out opening forward bind stream".into()))?
            .map_err(|e| OxError::Transport(format!("failed to open forward bind stream: {e}")))?;
        set_stream_priority(&send, StreamPriority::Control);
        let req = ForwardGrantBind {
            grant_id,
            grant_secret: grant_secret.clone(),
        };
        tokio::time::timeout(RPC_TIMEOUT, write_forward_grant_bind(&mut send, &req))
            .await
            .map_err(|_| OxError::Timeout("timed out writing ForwardGrantBind".into()))??;
        let _ = send.finish();
        match tokio::time::timeout(RPC_TIMEOUT, read_message(&mut recv))
            .await
            .map_err(|_| OxError::Timeout("timed out reading ForwardGrantBind reply".into()))??
        {
            OxMessage::ChannelResponse { ok: true, .. } => Ok(()),
            OxMessage::ChannelResponse {
                ok: false, message, ..
            } => Err(OxError::PermissionDenied(message)),
            other => Err(OxError::Protocol(format!(
                "expected ChannelResponse for ForwardGrantBind, got {other:?}"
            ))),
        }
    }
}
