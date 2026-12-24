use super::*;

impl OxQuicServer {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn primary_challenge(
        &self,
        exchange: EarlyExchange<'_>,
        ctrl_send: &mut quinn::SendStream,
        body: oxssh_crypto::ForwardSecretZeroRttBody,
        username: String,
        client_ssh_pubkey_openssh: String,
        ssh_pubkey_fingerprint: String,
        challenge_id: [u8; 16],
        tls_auth_secret: [u8; 32],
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
            debug!(%peer_addr, "forward-secret 0-RTT username mismatch");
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

        // Enforce `/run/nologin` for non-root users before accepting 0-RTT login.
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

        // Re-verify the bound SSH public key / certificate against live `authorized_keys`,
        // `RevokedKeys`, `from=`, `expiry-time`, and login policy so revoked keys can never
        // authenticate with unused challenges.
        let (presented_key, permissions) = match self
            .authorize_presented_pubkey(&username, peer_ip, &client_ssh_pubkey_openssh, None)
            .await
        {
            Ok(pair)
                if (!matches!(
                    pair.0.algorithm(),
                    ssh_key::Algorithm::SkEd25519 | ssh_key::Algorithm::SkEcdsaSha2NistP256
                ) || pair.1.accepts_security_key_flags(
                    AuthorizedPermissions::authenticator_flags(&body.ssh_signature),
                )) && self
                    .permits_challenge_key(&pair.0, &body, &challenge_id, &tls_auth_secret, peer_ip)
                    .await =>
            {
                pair
            }
            _ => {
                debug!(%peer_addr, user = %username, "0-RTT public key no longer authorized");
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
        };

        match body.intent {
            ZeroRttIntent::FreshConnect {
                initial_command,
                pty,
                ..
            } => {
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
                        ok: true,
                        key_accepted_probe: false,
                        message: "0-RTT forward-secret fresh connect authenticated".into(),
                        server_x25519_pub: Some(self.config.host_key.x25519_public_bytes()),
                    },
                )
                .await?;
                Ok(FsZeroRttStep::Authenticated(Box::new(FsZeroRttAuth {
                    handshake_id: body.handshake_id,
                    attempt_idx: body.attempt_idx,
                    username,
                    capabilities: negotiated_caps,
                    permissions,
                    zero_rtt_fresh: Some(ZeroRttFreshInfo {
                        public_key: presented_key,
                        initial_command,
                        pty,
                    }),
                    resumed_session: None,
                    scoped_session_id: None,
                    authed_pubkey_openssh: Some(client_ssh_pubkey_openssh),
                    authed_pubkey_fingerprint: Some(ssh_pubkey_fingerprint),
                })))
            }
            ZeroRttIntent::ResumeSession {
                session_id,
                resume_secret,
                last_acked_offset,
            } => {
                let maybe_perms = self
                    .verify_session_resume(
                        &username,
                        session_id,
                        resume_secret,
                        Some(last_acked_offset),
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
                            message: "0-RTT forward-secret session resumed".into(),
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
                        // A resume cannot mint a general-purpose login challenge.
                        scoped_session_id: Some(session_id),
                        authed_pubkey_openssh: None,
                        authed_pubkey_fingerprint: None,
                    })))
                } else {
                    debug!(%peer_addr, user = %username, "forward-secret 0-RTT session resume rejected");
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
    }
}
