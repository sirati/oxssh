use super::*;

impl OxQuicServer {
    pub(super) async fn reconnect_challenge(
        &self,
        exchange: EarlyExchange<'_>,
        ctrl_send: &mut quinn::SendStream,
        body: oxssh_crypto::ForwardSecretZeroRttBody,
        username: String,
        session_id: SessionId,
    ) -> Result<FsZeroRttStep> {
        let EarlyExchange {
            conn,
            peer_addr,
            ddos,
            event_tx,
            negotiated_caps,
            now_ms,
            started,
        } = exchange;
        let peer_ip = peer_addr.ip();
        if !ct_eq_sha256(body.username.as_bytes(), username.as_bytes()) {
            debug!(%peer_addr, "forward-secret 0-RTT session reconnect username mismatch");
            let _ = ddos.record_auth_fail(peer_ip).await;
            tokio::time::sleep_until(auth_failure_deadline(
                started,
                self.config
                    .auth_failure_floor
                    .max(ZERO_RTT_CHALLENGE_REJECT_FLOOR),
            ))
            .await;
            let _ = send_reject_hello(ctrl_send, false, GENERIC_ZERO_RTT_REJECTED_MSG).await;
            let _ = ctrl_send.finish();
            tokio::time::sleep(Duration::from_millis(25)).await;
            conn.close(
                quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                GENERIC_ZERO_RTT_REJECTED_MSG.as_bytes(),
            );
            return Err(OxError::AuthFailed(GENERIC_ZERO_RTT_REJECTED_MSG.into()));
        }

        // Enforce `/run/nologin` for non-root users before accepting 0-RTT reconnect.
        if let Some(nologin_msg) = self.check_nologin(&username) {
            let _ = send_reject_hello(ctrl_send, false, &nologin_msg).await;
            let _ = ctrl_send.finish();
            tokio::time::sleep(Duration::from_millis(25)).await;
            conn.close(
                quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                b"nologin active",
            );
            return Err(OxError::AuthFailed(nologin_msg));
        }

        // Defense in depth: strictly require `ZeroRttIntent::ResumeSession` matching `session_id`.
        let ZeroRttIntent::ResumeSession {
            session_id: intent_sid,
            resume_secret,
            ..
        } = body.intent
        else {
            debug!(%peer_addr, "session-scoped 0-RTT challenge carried non-ResumeSession intent");
            let _ = ddos.record_auth_fail(peer_ip).await;
            tokio::time::sleep_until(auth_failure_deadline(
                started,
                self.config
                    .auth_failure_floor
                    .max(ZERO_RTT_CHALLENGE_REJECT_FLOOR),
            ))
            .await;
            let _ = send_reject_hello(ctrl_send, false, GENERIC_ZERO_RTT_REJECTED_MSG).await;
            let _ = ctrl_send.finish();
            tokio::time::sleep(Duration::from_millis(25)).await;
            conn.close(
                quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                GENERIC_ZERO_RTT_REJECTED_MSG.as_bytes(),
            );
            return Err(OxError::AuthFailed(GENERIC_ZERO_RTT_REJECTED_MSG.into()));
        };

        if intent_sid != session_id {
            debug!(%peer_addr, "session-scoped 0-RTT challenge session_id mismatch");
            let _ = ddos.record_auth_fail(peer_ip).await;
            tokio::time::sleep_until(auth_failure_deadline(
                started,
                self.config
                    .auth_failure_floor
                    .max(ZERO_RTT_CHALLENGE_REJECT_FLOOR),
            ))
            .await;
            let _ = send_reject_hello(ctrl_send, false, GENERIC_ZERO_RTT_REJECTED_MSG).await;
            let _ = ctrl_send.finish();
            tokio::time::sleep(Duration::from_millis(25)).await;
            conn.close(
                quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                GENERIC_ZERO_RTT_REJECTED_MSG.as_bytes(),
            );
            return Err(OxError::AuthFailed(GENERIC_ZERO_RTT_REJECTED_MSG.into()));
        }

        // Non-destructively verify live session ownership (`last_acked_offset: None`) so
        // the live session's exact offset is preserved without stale-offset mismatch.
        let maybe_perms = self
            .verify_session_resume(
                &username,
                session_id,
                resume_secret,
                None,
                peer_addr,
                event_tx,
            )
            .await?;

        if let Some(resume_perms) = maybe_perms
            && self
                .config
                .auth
                .permits_login(&username, peer_ip, OxLoginMethod::Resume(session_id))
                .await
        {
            write_message(
                ctrl_send,
                &OxMessage::ServerHello {
                    version: OXSSH_PROTO_VERSION,
                    accepted: true,
                    duplicate_winner: false,
                    capabilities: negotiated_caps,
                    server_time_ms: now_ms,
                    banner: self.config.banner.clone(),
                    resumed_session: Some(session_id),
                },
            )
            .await?;
            write_message(
                ctrl_send,
                &OxMessage::AuthResult {
                    ok: true,
                    key_accepted_probe: false,
                    message: "0-RTT session reconnect authenticated".into(),
                    server_x25519_pub: Some(self.config.host_key.x25519_public_bytes()),
                },
            )
            .await?;
            Ok(FsZeroRttStep::Authenticated(Box::new(FsZeroRttAuth {
                handshake_id: body.handshake_id,
                attempt_idx: body.attempt_idx,
                username,
                capabilities: negotiated_caps,
                permissions: resume_perms,
                zero_rtt_fresh: None,
                resumed_session: Some(session_id),
                scoped_session_id: Some(session_id),
                authed_pubkey_openssh: None,
                authed_pubkey_fingerprint: None,
            })))
        } else {
            debug!(%peer_addr, user = %username, %session_id, "0-RTT session reconnect rejected");
            let _ = ddos.record_auth_fail(peer_ip).await;
            tokio::time::sleep_until(auth_failure_deadline(
                started,
                self.config.auth_failure_floor,
            ))
            .await;
            write_message(
                ctrl_send,
                &OxMessage::ServerHello {
                    version: OXSSH_PROTO_VERSION,
                    accepted: true,
                    duplicate_winner: false,
                    capabilities: negotiated_caps,
                    server_time_ms: now_ms,
                    banner: self.config.banner.clone(),
                    resumed_session: None,
                },
            )
            .await?;
            write_message(
                ctrl_send,
                &OxMessage::AuthResult {
                    ok: false,
                    key_accepted_probe: false,
                    message: GENERIC_ZERO_RTT_REJECTED_MSG.into(),
                    server_x25519_pub: Some(self.config.host_key.x25519_public_bytes()),
                },
            )
            .await?;
            Ok(FsZeroRttStep::ContinueAuthLoop {
                handshake_id: body.handshake_id,
                attempt_idx: body.attempt_idx,
                username,
                capabilities: negotiated_caps,
            })
        }
    }
}
