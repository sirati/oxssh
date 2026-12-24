use super::*;

impl OxQuicServer {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn handle_forward_secret_zero_rtt_hello(
        &self,
        conn: &quinn::Connection,
        peer_addr: SocketAddr,
        ddos: &DdosHandle,
        event_tx: &mpsc::Sender<OxServerEvent>,
        version: u16,
        client_caps: Capabilities,
        envelope: Vec<u8>,
        ctrl_send: &mut quinn::SendStream,
    ) -> Result<FsZeroRttStep> {
        let started = tokio::time::Instant::now();
        let peer_ip = peer_addr.ip();
        if version != OXSSH_PROTO_VERSION {
            let _ = ddos.record_no_auth(peer_ip).await;
            let _ = write_message(
                ctrl_send,
                &OxMessage::ServerHello {
                    version: OXSSH_PROTO_VERSION,
                    accepted: false,
                    duplicate_winner: false,
                    capabilities: Capabilities::default(),
                    server_time_ms: now_unix_ms(),
                    banner: Some(format!("unsupported oxssh protocol version {version}")),
                    resumed_session: None,
                },
            )
            .await;
            let _ = ctrl_send.finish();
            return Err(OxError::Protocol(format!("unsupported version {version}")));
        }

        let now_ms = now_unix_ms();
        let negotiated_caps = intersect_capabilities(self.config.capabilities, client_caps);

        // Under UDP flood load (> 50% MaxStartups), skip X25519 / vault work completely so the
        // server stays DoS-resistant and legitimate clients cleanly fall back to 1-RTT.
        if ddos.should_require_quic_retry() {
            debug!(%peer_addr, "0-RTT disabled under flood load; requesting 1-RTT fallback");
            write_message(
                ctrl_send,
                &OxMessage::ServerHello {
                    version: OXSSH_PROTO_VERSION,
                    accepted: false,
                    duplicate_winner: false,
                    capabilities: negotiated_caps,
                    server_time_ms: now_ms,
                    banner: Some(GENERIC_ZERO_RTT_REJECTED_MSG.into()),
                    resumed_session: None,
                },
            )
            .await?;
            return Ok(FsZeroRttStep::FallbackToClientHello);
        }

        let Some(pool) = &self.config.challenge_pool else {
            debug!(%peer_addr, "0-RTT challenge pool disabled; requesting 1-RTT fallback");
            tokio::time::sleep_until(started + ZERO_RTT_CHALLENGE_REJECT_FLOOR).await;
            write_message(
                ctrl_send,
                &OxMessage::ServerHello {
                    version: OXSSH_PROTO_VERSION,
                    accepted: false,
                    duplicate_winner: false,
                    capabilities: negotiated_caps,
                    server_time_ms: now_ms,
                    banner: Some(GENERIC_ZERO_RTT_REJECTED_MSG.into()),
                    resumed_session: None,
                },
            )
            .await?;
            return Ok(FsZeroRttStep::FallbackToClientHello);
        };

        let tls_auth_secret = export_oxssh_auth_secret(conn)?;
        let outcome = pool
            .verify_envelope_bound(envelope, Some(tls_auth_secret))
            .await?;
        let exchange = EarlyExchange {
            conn,
            peer_addr,
            ddos,
            event_tx,
            negotiated_caps,
            now_ms,
            started,
        };
        match outcome {
            ChallengeVerifyOutcome::AcceptPrimary {
                body,
                client_ssh_pubkey_openssh,
                ssh_pubkey_fingerprint,
                username,
                challenge_id,
            } => {
                self.primary_challenge(
                    exchange,
                    ctrl_send,
                    body,
                    username,
                    client_ssh_pubkey_openssh,
                    ssh_pubkey_fingerprint,
                    challenge_id,
                    tls_auth_secret,
                )
                .await
            }
            ChallengeVerifyOutcome::AcceptSessionReconnectPrimary {
                body,
                username,
                session_id,
                ..
            } => {
                self.reconnect_challenge(exchange, ctrl_send, body, username, session_id)
                    .await
            }
            ChallengeVerifyOutcome::AcceptSibling { .. }
            | ChallengeVerifyOutcome::AcceptSessionReconnectSibling { .. } => {
                // Benign parallel spearhead within `sibling_window` (same `handshake_id`, unseen
                // `attempt_idx`): cleanly deduplicate with ZERO DDoS penalty!
                let _ = send_reject_hello(ctrl_send, true, "duplicate winner").await;
                let _ = ctrl_send.finish();
                tokio::time::sleep(Duration::from_millis(25)).await;
                conn.close(
                    quinn::VarInt::from_u32(OXSSH_APP_ERR_DUPLICATE),
                    b"benign duplicate",
                );
                Err(OxError::DuplicateHandshake)
            }
            ChallengeVerifyOutcome::InvalidClientSignature => {
                // Unbound (legacy 0.5.2), pre-signed, or wrong-connection GeneralLogin proof:
                // record auth fail, pace to uniform floor, reject with generic message, and keep
                // the control stream open for seamless same-stream 1-RTT ClientHello fallback.
                debug!(%peer_addr, "forward-secret 0-RTT signature rejected; allowing 1-RTT fallback");
                let _ = ddos.record_auth_fail(peer_ip).await;
                tokio::time::sleep_until(auth_failure_deadline(
                    started,
                    self.config
                        .auth_failure_floor
                        .max(ZERO_RTT_CHALLENGE_REJECT_FLOOR),
                ))
                .await;
                write_message(
                    ctrl_send,
                    &OxMessage::ServerHello {
                        version: OXSSH_PROTO_VERSION,
                        accepted: false,
                        duplicate_winner: false,
                        capabilities: negotiated_caps,
                        server_time_ms: now_ms,
                        banner: Some(GENERIC_ZERO_RTT_REJECTED_MSG.into()),
                        resumed_session: None,
                    },
                )
                .await?;
                Ok(FsZeroRttStep::FallbackToClientHello)
            }
            ChallengeVerifyOutcome::ReplayRejected | ChallengeVerifyOutcome::InvalidEnvelope => {
                debug!(%peer_addr, ?outcome, "forward-secret 0-RTT challenge rejected");
                let _ = ddos.record_auth_fail(peer_ip).await;
                tokio::time::sleep_until(started + ZERO_RTT_CHALLENGE_REJECT_FLOOR).await;
                let _ = send_reject_hello(ctrl_send, false, GENERIC_ZERO_RTT_REJECTED_MSG).await;
                let _ = ctrl_send.finish();
                tokio::time::sleep(Duration::from_millis(25)).await;
                conn.close(
                    quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                    GENERIC_ZERO_RTT_REJECTED_MSG.as_bytes(),
                );
                Err(OxError::AuthFailed(GENERIC_ZERO_RTT_REJECTED_MSG.into()))
            }
            ChallengeVerifyOutcome::UnknownOrBurned => {
                // Do NOT penalize (could be host key rotation or cleared ephemeral server vault):
                // reply with generic rejected ServerHello after uniform floor and allow seamless
                // 1-RTT ClientHello fallback!
                debug!(%peer_addr, "forward-secret 0-RTT challenge unknown or burned; falling back to 1-RTT");
                tokio::time::sleep_until(started + ZERO_RTT_CHALLENGE_REJECT_FLOOR).await;
                write_message(
                    ctrl_send,
                    &OxMessage::ServerHello {
                        version: OXSSH_PROTO_VERSION,
                        accepted: false,
                        duplicate_winner: false,
                        capabilities: negotiated_caps,
                        server_time_ms: now_ms,
                        banner: Some(GENERIC_ZERO_RTT_REJECTED_MSG.into()),
                        resumed_session: None,
                    },
                )
                .await?;
                Ok(FsZeroRttStep::FallbackToClientHello)
            }
        }
    }
}

impl FsZeroRttAuth {
    pub(super) fn into_primary(
        self,
        ctrl_send: quinn::SendStream,
        ctrl_recv: quinn::RecvStream,
    ) -> PreAuthOutcome {
        let FsZeroRttAuth {
            handshake_id,
            attempt_idx,
            username,
            capabilities,
            permissions,
            zero_rtt_fresh,
            resumed_session,
            scoped_session_id,
            authed_pubkey_openssh,
            authed_pubkey_fingerprint,
        } = self;
        PreAuthOutcome::Primary(Box::new(PreAuthSuccess {
            handshake_id,
            attempt_idx,
            username,
            capabilities,
            permissions,
            ctrl_send,
            ctrl_recv,
            zero_rtt_fresh,
            resumed_session,
            scoped_session_id,
            forward_grant_id: None,
            authed_pubkey_openssh,
            authed_pubkey_fingerprint,
        }))
    }
}
