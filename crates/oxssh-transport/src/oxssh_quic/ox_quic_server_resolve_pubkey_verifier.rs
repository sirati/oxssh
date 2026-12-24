use super::*;

impl OxQuicServer {
    pub(super) async fn resolve_pubkey_verifier(
        &self,
        username: &str,
        peer_ip: IpAddr,
    ) -> Result<Arc<AuthorizedKeysVerifier>> {
        match &self.config.auth.pubkey {
            OxPubkeyAuthSource::Disabled => Err(OxError::AuthFailed(
                "public key authentication is disabled".into(),
            )),
            OxPubkeyAuthSource::Static(v) => Ok(Arc::clone(v)),
            OxPubkeyAuthSource::Dynamic(resolver) => resolver(username.to_owned(), peer_ip).await,
        }
    }

    pub(super) async fn authorize_presented_pubkey(
        &self,
        username: &str,
        peer_ip: IpAddr,
        public_key_openssh: &str,
        certificate_openssh: Option<&str>,
    ) -> Result<(PublicKey, AuthorizedPermissions)> {
        let verifier = self.resolve_pubkey_verifier(username, peer_ip).await?;
        let presented = if let Some(cert_str) = certificate_openssh {
            parse_openssh_pubkey(cert_str)?
        } else {
            parse_openssh_pubkey(public_key_openssh)?
        };
        let perms = verifier.authorize(username, &presented, peer_ip)?;
        Ok((presented, perms))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn verify_zero_rtt_fresh_intent(
        &self,
        username: &str,
        peer_ip: IpAddr,
        handshake_id: HandshakeId,
        attempt_idx: u8,
        timestamp_ms: u64,
        client_nonce: &[u8; 16],
        tls_auth_secret: &[u8; 32],
        public_key_openssh: &str,
        signature_blob: &[u8],
    ) -> Result<(PublicKey, AuthorizedPermissions)> {
        // Always resolve verifier, parse presented key, check authorization, AND execute
        // `verify_zero_rtt_fresh_bound` (using a fixed dummy Ed25519 key + dummy transcript if
        // parsing fails) regardless of whether user/policy/authorized_keys lookup succeeded.
        let verifier_res = self.resolve_pubkey_verifier(username, peer_ip).await;
        let parsed_res = parse_openssh_pubkey(public_key_openssh);
        let authz_res = match (&verifier_res, &parsed_res) {
            (Ok(verifier), Ok(pk)) => verifier.authorize(username, pk, peer_ip),
            (Err(e), _) => Err(OxError::AuthFailed(e.to_string())),
            (_, Err(e)) => Err(OxError::AuthFailed(e.to_string())),
        };
        let sig_res = match &parsed_res {
            Ok(pk) => verify_zero_rtt_fresh_bound(
                pk,
                handshake_id,
                attempt_idx,
                timestamp_ms,
                client_nonce,
                &self.config.host_key.x25519_public_bytes(),
                username,
                tls_auth_secret,
                signature_blob,
            ),
            Err(_) => {
                let dummy_pk = dummy_ed25519_public_key();
                let dummy_sig = dummy_zero_rtt_fresh_bound_signature();
                let _ = std::hint::black_box(verify_zero_rtt_fresh_bound(
                    &dummy_pk,
                    HandshakeId([0u8; 16]),
                    0,
                    0,
                    &[0u8; 16],
                    &[0u8; 32],
                    "dummy",
                    &[0u8; 32],
                    &dummy_sig,
                ));
                Err(OxError::AuthFailed("invalid public key".into()))
            }
        };

        let policy_ok = verifier_res.is_ok();
        let key_ok = parsed_res.is_ok();
        let authz_ok = authz_res.is_ok();
        let sig_ok = sig_res.is_ok();
        let all_ok = policy_ok & key_ok & authz_ok & sig_ok;

        if all_ok {
            let (Ok(pubkey), Ok(perms)) = (parsed_res, authz_res) else {
                unreachable!("all_ok implies parsed_res and authz_res are Ok");
            };
            if perms.accepts_verified_sshsig(&pubkey, signature_blob)
                && let Some(method) = OxLoginMethod::from_envelope(&pubkey, signature_blob)
                && self
                    .config
                    .auth
                    .permits_login(username, peer_ip, method)
                    .await
            {
                return Ok((pubkey, perms));
            }
            return Err(OxError::AuthFailed(GENERIC_AUTH_FAILED_MSG.into()));
        }

        Err(verifier_res
            .err()
            .or_else(|| parsed_res.err())
            .or_else(|| authz_res.err())
            .or_else(|| sig_res.err())
            .unwrap_or_else(|| OxError::AuthFailed(GENERIC_ZERO_RTT_REJECTED_MSG.into())))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn handle_session_zero_rtt_challenge_request(
        &self,
        conn_handle: &OxServerConnectionHandle,
        session_id: SessionId,
        resume_secret: ResumeSecret,
        client_device_binding: [u8; 32],
        requested_count: u8,
        mut send: quinn::SendStream,
        event_tx: &mpsc::Sender<OxServerEvent>,
    ) {
        set_stream_priority(&send, StreamPriority::Control);

        if conn_handle
            .scoped_session_id
            .is_some_and(|scoped| scoped != session_id)
        {
            let _ = write_message(
                &mut send,
                &OxMessage::ErrorNotice {
                    code: OXSSH_APP_ERR_AUTH_FAILED,
                    message:
                        "session-scoped connection cannot request challenges for another session"
                            .into(),
                },
            )
            .await;
            let _ = send.finish();
            return;
        }

        let Some(pool) = &self.config.challenge_pool else {
            let _ = write_message(
                &mut send,
                &OxMessage::ErrorNotice {
                    code: OXSSH_APP_ERR_AUTH_FAILED,
                    message: "0-RTT challenge pool is disabled on this server".into(),
                },
            )
            .await;
            let _ = send.finish();
            return;
        };

        let verified = matches!(
            self.verify_session_resume(
                &conn_handle.username,
                session_id,
                resume_secret.clone(),
                None,
                conn_handle.peer_addr,
                event_tx,
            )
            .await,
            Ok(Some(_))
        );
        if !verified {
            let _ = write_message(
                &mut send,
                &OxMessage::ErrorNotice {
                    code: OXSSH_APP_ERR_AUTH_FAILED,
                    message: "session verification failed for 0-RTT challenge request".into(),
                },
            )
            .await;
            let _ = send.finish();
            return;
        }

        let resume_secret_digest = Zeroizing::new(*blake3::hash(&resume_secret.0).as_bytes());
        let count = (requested_count as usize).clamp(1, 8);
        match pool
            .issue_session_challenges(
                conn_handle.username.clone(),
                session_id,
                *resume_secret_digest,
                client_device_binding,
                count,
            )
            .await
        {
            Ok(issued) => {
                let wire_list: Vec<IssuedChallengeWire> =
                    issued.into_iter().map(IssuedChallengeWire::from).collect();
                let _ = write_message(
                    &mut send,
                    &OxMessage::ZeroRttSessionChallengeReplenish {
                        session_id,
                        host_key_fingerprint: self.config.host_key.fingerprint_sha256().to_owned(),
                        server_x25519_pub: self.config.host_key.x25519_public_bytes(),
                        challenges: wire_list,
                    },
                )
                .await;
                let _ = send.finish();
            }
            Err(e) => {
                let _ = write_message(
                    &mut send,
                    &OxMessage::ErrorNotice {
                        code: OXSSH_APP_ERR_AUTH_FAILED,
                        message: format!("session 0-RTT challenge issuance failed: {e}"),
                    },
                )
                .await;
                let _ = send.finish();
            }
        }
    }

    pub(super) async fn verify_session_resume(
        &self,
        username: &str,
        session_id: SessionId,
        resume_secret: ResumeSecret,
        last_acked_offset: Option<u64>,
        peer_addr: SocketAddr,
        event_tx: &mpsc::Sender<OxServerEvent>,
    ) -> Result<Option<AuthorizedPermissions>> {
        if let Some(ref verifier) = self.config.auth.resume_verifier {
            return verifier(
                username.to_owned(),
                session_id,
                resume_secret,
                last_acked_offset.unwrap_or(0),
                peer_addr.ip(),
            )
            .await;
        }
        let (reply, rx) = oneshot::channel();
        if event_tx
            .send(OxServerEvent::ZeroRttResumeCheck {
                username: username.to_owned(),
                peer_addr,
                session_id,
                resume_secret,
                last_acked_offset,
                reply,
            })
            .await
            .is_err()
        {
            return Ok(None);
        }
        Ok(rx.await.unwrap_or(None))
    }
}
