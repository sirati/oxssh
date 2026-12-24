//! Server-side pre-auth `ForwardResume`, method query, and scope-enforcement helpers.

use super::*;

impl OxQuicServer {
    pub(super) async fn reject_nologin(
        conn: &quinn::Connection,
        ctrl_send: &mut quinn::SendStream,
        nologin_msg: String,
    ) -> OxError {
        let _ = write_message(
            ctrl_send,
            &OxMessage::AuthResult {
                ok: false,
                key_accepted_probe: false,
                message: nologin_msg.clone(),
                server_x25519_pub: None,
            },
        )
        .await;
        let _ = ctrl_send.finish();
        tokio::time::sleep(Duration::from_millis(25)).await;
        conn.close(
            quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
            b"nologin active",
        );
        OxError::AuthFailed(nologin_msg)
    }

    pub(super) async fn handle_auth_methods_query(
        &self,
        conn: &quinn::Connection,
        peer_ip: IpAddr,
        default_username: &str,
        q: AuthMethodsQuery,
        query_count: &mut usize,
        ctrl_send: &mut quinn::SendStream,
    ) -> Result<()> {
        *query_count = query_count.saturating_add(1);
        if *query_count > MAX_PUBKEY_PROBES_PER_CONN {
            conn.close(
                quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL),
                b"too many auth method queries",
            );
            return Err(OxError::Protocol("too many auth method queries".into()));
        }
        let effective_user = if q.username.is_empty() {
            default_username
        } else {
            q.username.as_str()
        };
        let methods = self.allowed_auth_methods(effective_user, peer_ip).await;
        write_auth_methods_reply(ctrl_send, &AuthMethodsReply { methods }).await
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn handle_forward_resume_frame(
        &self,
        conn: &quinn::Connection,
        peer_addr: SocketAddr,
        ddos: &DdosHandle,
        handshake_id: HandshakeId,
        attempt_idx: u8,
        default_username: &str,
        req_user: String,
        grant_id: SessionId,
        grant_secret: ResumeSecret,
        negotiated_caps: Capabilities,
        ctrl_send: quinn::SendStream,
        ctrl_recv: quinn::RecvStream,
        failed_tries: &mut usize,
    ) -> Result<std::result::Result<PreAuthOutcome, (quinn::SendStream, quinn::RecvStream)>> {
        let mut ctrl_send = ctrl_send;
        let peer_ip = peer_addr.ip();
        let started = tokio::time::Instant::now();
        let effective_user = if req_user.is_empty() {
            default_username.to_owned()
        } else {
            req_user
        };
        if let Some(nologin_msg) = self.check_nologin(&effective_user) {
            return Err(Self::reject_nologin(conn, &mut ctrl_send, nologin_msg).await);
        }
        if let Some(permissions) = self
            .verify_forward_resume(&effective_user, peer_addr, grant_id, grant_secret)
            .await
        {
            write_message(
                &mut ctrl_send,
                &OxMessage::AuthResult {
                    ok: true,
                    key_accepted_probe: false,
                    message: "forward grant authenticated".into(),
                    server_x25519_pub: Some(self.config.host_key.x25519_public_bytes()),
                },
            )
            .await?;
            return Ok(Ok(PreAuthOutcome::Primary(Box::new(PreAuthSuccess {
                handshake_id,
                attempt_idx,
                username: effective_user,
                capabilities: negotiated_caps,
                permissions,
                ctrl_send,
                ctrl_recv,
                zero_rtt_fresh: None,
                resumed_session: None,
                scoped_session_id: None,
                forward_grant_id: Some(grant_id),
                authed_pubkey_openssh: None,
                authed_pubkey_fingerprint: None,
            }))));
        }
        *failed_tries += 1;
        let _ = ddos.record_auth_fail(peer_ip).await;
        tokio::time::sleep_until(auth_failure_deadline(
            started,
            self.config.auth_failure_floor,
        ))
        .await;
        write_message(
            &mut ctrl_send,
            &OxMessage::AuthResult {
                ok: false,
                key_accepted_probe: false,
                message: GENERIC_AUTH_FAILED_MSG.into(),
                server_x25519_pub: None,
            },
        )
        .await?;
        if *failed_tries >= self.config.max_auth_tries {
            conn.close(
                quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                GENERIC_AUTH_FAILED_MSG.as_bytes(),
            );
            return Err(OxError::AuthFailed(GENERIC_AUTH_FAILED_MSG.into()));
        }
        Ok(Err((ctrl_send, ctrl_recv)))
    }
}

/// Reject stream types forbidden on `ConnectionScope::ForwardGrant` connections.
/// Returns `true` if `hdr` was rejected and `send` consumed.
pub(super) async fn reject_if_forward_grant_forbidden(
    conn_handle: &OxServerConnectionHandle,
    hdr: &OxMessage,
    send: &mut quinn::SendStream,
) -> bool {
    if !conn_handle.is_forward_grant_only() {
        return false;
    }
    let reply = match hdr {
        OxMessage::SessionOpen { .. } | OxMessage::SessionResume { .. } => OxMessage::ErrorNotice {
            code: 403,
            message: "forward-grant connection cannot open or resume sessions".into(),
        },
        OxMessage::RichTransportOpen { .. } => OxMessage::RichTransportAck {
            accepted: false,
            max_rx_ram: 0,
            message: "forward-grant connection cannot open rich transport".into(),
        },
        OxMessage::TrustedRelayOpen { .. } => OxMessage::TrustedRelayAck {
            accepted: false,
            custody_ram_bytes: 0,
            message: "forward-grant connection cannot open trusted relay".into(),
        },
        _ => return false,
    };
    let _ = write_message(send, &reply).await;
    let _ = send.finish();
    true
}
