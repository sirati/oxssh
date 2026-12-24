use super::*;

impl OxQuicServer {
    pub(super) async fn legacy_early_login(
        &self,
        exchange: EarlyExchange<'_>,
        login: LegacyHello,
        env: ZeroRttEnvelope,
        mut ctrl_send: quinn::SendStream,
        ctrl_recv: quinn::RecvStream,
    ) -> Result<PreAuthOutcome> {
        let pt = self
            .open_legacy_envelope(&exchange, &login, env, &mut ctrl_send)
            .await?;
        let EarlyExchange {
            conn,
            peer_addr,
            ddos,
            event_tx,
            negotiated_caps,
            now_ms,
            started: z_started,
        } = exchange;
        let LegacyHello {
            handshake_id,
            attempt_idx,
            username,
        } = login;
        let peer_ip = peer_addr.ip();
        // Evaluate the decrypted 0-RTT intent.
        match pt.intent {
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

                if let Some(permissions) = maybe_perms
                    && self
                        .config
                        .auth
                        .permits_login(&username, peer_ip, OxLoginMethod::Resume(session_id))
                        .await
                {
                    write_message(
                        &mut ctrl_send,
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
                        &mut ctrl_send,
                        &OxMessage::AuthResult {
                            ok: true,
                            key_accepted_probe: false,
                            message: "0-RTT session resumed".into(),
                            server_x25519_pub: Some(self.config.host_key.x25519_public_bytes()),
                        },
                    )
                    .await?;
                    return Ok(PreAuthOutcome::Primary(Box::new(PreAuthSuccess {
                        handshake_id,
                        attempt_idx,
                        username,
                        capabilities: negotiated_caps,
                        permissions,
                        ctrl_send,
                        ctrl_recv,
                        zero_rtt_fresh: None,
                        resumed_session: Some(session_id),
                        scoped_session_id: Some(session_id),
                        forward_grant_id: None,
                        authed_pubkey_openssh: None,
                        authed_pubkey_fingerprint: None,
                    })));
                }

                // Resume secret invalid/expired: allow fallback to standard 1-RTT auth.
                debug!(%peer_addr, user = %username, "0-RTT session resume rejected");
                let _ = ddos.record_auth_fail(peer_ip).await;
                tokio::time::sleep_until(auth_failure_deadline(
                    z_started,
                    self.config.auth_failure_floor,
                ))
                .await;
                write_message(
                    &mut ctrl_send,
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
                    &mut ctrl_send,
                    &OxMessage::AuthResult {
                        ok: false,
                        key_accepted_probe: false,
                        message: GENERIC_ZERO_RTT_REJECTED_MSG.into(),
                        server_x25519_pub: Some(self.config.host_key.x25519_public_bytes()),
                    },
                )
                .await?;
            }
            ZeroRttIntent::FreshConnect {
                public_key_openssh,
                signature_blob,
                initial_command,
                pty,
            } => {
                let tls_auth_secret = export_oxssh_auth_secret(conn)?;
                let verified = self
                    .verify_zero_rtt_fresh_intent(
                        &username,
                        peer_ip,
                        pt.handshake_id,
                        pt.attempt_idx,
                        pt.timestamp_ms,
                        &pt.client_nonce,
                        &tls_auth_secret,
                        &public_key_openssh,
                        &signature_blob,
                    )
                    .await;

                match verified {
                    Ok((public_key, permissions)) => {
                        write_message(
                            &mut ctrl_send,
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
                            &mut ctrl_send,
                            &OxMessage::AuthResult {
                                ok: true,
                                key_accepted_probe: false,
                                message: "0-RTT fresh connect authenticated".into(),
                                server_x25519_pub: Some(self.config.host_key.x25519_public_bytes()),
                            },
                        )
                        .await?;
                        let pk_str =
                            format_openssh_pubkey(&public_key).unwrap_or(public_key_openssh);
                        let pk_fp = ssh_fingerprint_sha256(&public_key);
                        return Ok(PreAuthOutcome::Primary(Box::new(PreAuthSuccess {
                            handshake_id,
                            attempt_idx,
                            username,
                            capabilities: negotiated_caps,
                            permissions,
                            ctrl_send,
                            ctrl_recv,
                            zero_rtt_fresh: Some(ZeroRttFreshInfo {
                                public_key,
                                initial_command,
                                pty,
                            }),
                            resumed_session: None,
                            scoped_session_id: None,
                            forward_grant_id: None,
                            authed_pubkey_openssh: Some(pk_str),
                            authed_pubkey_fingerprint: Some(pk_fp),
                        })));
                    }
                    Err(e) => {
                        debug!(%peer_addr, user = %username, error = %e, "0-RTT fresh connect rejected");
                        let _ = ddos.record_auth_fail(peer_ip).await;
                        tokio::time::sleep_until(auth_failure_deadline(
                            z_started,
                            self.config.auth_failure_floor,
                        ))
                        .await;
                        write_message(
                            &mut ctrl_send,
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
                            &mut ctrl_send,
                            &OxMessage::AuthResult {
                                ok: false,
                                key_accepted_probe: false,
                                message: GENERIC_ZERO_RTT_REJECTED_MSG.into(),
                                server_x25519_pub: Some(self.config.host_key.x25519_public_bytes()),
                            },
                        )
                        .await?;
                    }
                }
            }
        }

        self.run_standard_auth_loop(
            conn,
            peer_addr,
            ddos,
            event_tx,
            handshake_id,
            attempt_idx,
            username,
            negotiated_caps,
            ctrl_send,
            ctrl_recv,
        )
        .await
    }
}
