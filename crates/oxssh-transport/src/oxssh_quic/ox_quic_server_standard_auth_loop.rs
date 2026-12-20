use super::*;

mod public_key;

impl OxQuicServer {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn run_standard_auth_loop(
        &self,
        conn: &quinn::Connection,
        peer_addr: SocketAddr,
        ddos: &DdosHandle,
        event_tx: &mpsc::Sender<OxServerEvent>,
        handshake_id: HandshakeId,
        attempt_idx: u8,
        username: String,
        negotiated_caps: Capabilities,
        mut ctrl_send: quinn::SendStream,
        mut ctrl_recv: quinn::RecvStream,
    ) -> Result<PreAuthOutcome> {
        let peer_ip = peer_addr.ip();
        // ---- Standard 1-RTT AuthRequest loop ----
        let exporter_secret = export_oxssh_auth_secret(conn)?;
        let host_fp = self.config.host_key.fingerprint_sha256();
        let mut failed_tries = 0usize;
        let mut probe_count = 0usize;
        let mut query_count = 0usize;
        let mut interactive = InteractiveLogin::default();

        loop {
            let frame = match read_auth_frame(&mut ctrl_recv).await {
                Ok(m) => m,
                Err(e) => {
                    if failed_tries == 0 {
                        let _ = ddos.record_no_auth(peer_ip).await;
                    }
                    return Err(e);
                }
            };

            let req = match frame {
                AuthFrame::MethodsQuery(q) => {
                    query_count = query_count.saturating_add(1);
                    if query_count > MAX_PUBKEY_PROBES_PER_CONN {
                        conn.close(
                            quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL),
                            b"too many auth method queries",
                        );
                        return Err(OxError::Protocol("too many auth method queries".into()));
                    }
                    let effective_user = if q.username.is_empty() {
                        username.as_str()
                    } else {
                        q.username.as_str()
                    };
                    let methods = self.allowed_auth_methods(effective_user, peer_ip).await;
                    write_auth_methods_reply(&mut ctrl_send, &AuthMethodsReply { methods }).await?;
                    continue;
                }
                AuthFrame::Message(m) => m,
                _ => {
                    let _ = ddos.record_no_auth(peer_ip).await;
                    return Err(OxError::Protocol("expected AuthRequest".into()));
                }
            };

            let started = tokio::time::Instant::now();
            let OxMessage::AuthRequest {
                username: req_user,
                method,
            } = req
            else {
                let _ = ddos.record_no_auth(peer_ip).await;
                return Err(OxError::Protocol("expected AuthRequest".into()));
            };

            let effective_user = if req_user.is_empty() {
                username.clone()
            } else {
                req_user
            };

            if let Some(nologin_msg) = self.check_nologin(&effective_user) {
                let _ = write_message(
                    &mut ctrl_send,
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
                return Err(OxError::AuthFailed(nologin_msg));
            }

            let mut authed_pubkey_openssh = None;
            let mut authed_pubkey_fingerprint = None;
            let mut resumed_session = None;
            let mut pending = false;
            if !matches!(
                &method,
                AuthMethodPayload::KeyboardInteractiveResponse { .. }
            ) {
                interactive = InteractiveLogin::default();
            }
            let accepted = match method {
                AuthMethodPayload::PublicKeyProbe {
                    public_key_openssh,
                    certificate_openssh,
                } => {
                    probe_count = probe_count.saturating_add(1);
                    self.answer_key_probe(
                        conn,
                        &mut ctrl_send,
                        peer_addr,
                        &effective_user,
                        &public_key_openssh,
                        certificate_openssh.as_deref(),
                        probe_count,
                        started,
                    )
                    .await?;
                    pending = true;
                    None
                }
                AuthMethodPayload::PublicKey {
                    public_key_openssh,
                    certificate_openssh,
                    signature_blob,
                } => {
                    let presented = certificate_openssh.unwrap_or(public_key_openssh);
                    self.verify_presented_key(
                        peer_addr,
                        &effective_user,
                        &presented,
                        &signature_blob,
                        &exporter_secret,
                        host_fp,
                    )
                    .await
                    .map(|(permissions, fingerprint, method)| {
                        authed_pubkey_openssh = Some(presented);
                        authed_pubkey_fingerprint = Some(fingerprint);
                        (permissions, "public key authenticated", method)
                    })
                }
                AuthMethodPayload::Password { password } => {
                    let verified = if let Some(ref verifier) = self.config.auth.password {
                        verifier(effective_user.clone(), Zeroizing::new(password), peer_ip).await?
                    } else {
                        None
                    };
                    if verified.is_none() {
                        debug!(%peer_addr, user = %effective_user, "password auth rejected");
                    }
                    verified.map(|permissions| {
                        (
                            permissions,
                            "password authenticated",
                            OxLoginMethod::Password,
                        )
                    })
                }
                AuthMethodPayload::KeyboardInteractiveResponse { responses } => {
                    let step = interactive
                        .step(&self.config.auth, &effective_user, peer_ip, responses)
                        .await;
                    match step {
                        OxKbdStep::Accept(permissions) => Some((
                            permissions,
                            "keyboard-interactive authenticated",
                            OxLoginMethod::KeyboardInteractive,
                        )),
                        OxKbdStep::Challenge {
                            name,
                            instruction,
                            prompts,
                        } => {
                            write_message(
                                &mut ctrl_send,
                                &OxMessage::AuthChallenge {
                                    name,
                                    instruction,
                                    prompts,
                                },
                            )
                            .await?;
                            pending = true;
                            None
                        }
                        OxKbdStep::Reject => {
                            debug!(%peer_addr, user = %effective_user, "keyboard-interactive auth rejected");
                            None
                        }
                    }
                }
                AuthMethodPayload::SessionResume {
                    session_id,
                    resume_secret,
                } => {
                    let verified = self
                        .verify_session_resume(
                            &effective_user,
                            session_id,
                            resume_secret,
                            None,
                            peer_addr,
                            event_tx,
                        )
                        .await?;
                    if verified.is_none() {
                        debug!(%peer_addr, user = %effective_user, "session resume auth rejected");
                    }
                    verified.map(|permissions| {
                        resumed_session = Some(session_id);
                        (
                            permissions,
                            "session resume authenticated",
                            OxLoginMethod::Resume(session_id),
                        )
                    })
                }
            };
            if let Some((permissions, message, method)) = accepted
                && self
                    .config
                    .auth
                    .permits_login(&effective_user, peer_ip, method)
                    .await
            {
                write_message(
                    &mut ctrl_send,
                    &OxMessage::AuthResult {
                        ok: true,
                        key_accepted_probe: false,
                        message: message.into(),
                        server_x25519_pub: Some(self.config.host_key.x25519_public_bytes()),
                    },
                )
                .await?;
                return Ok(PreAuthOutcome::Primary(Box::new(PreAuthSuccess {
                    handshake_id,
                    attempt_idx,
                    username: effective_user,
                    capabilities: negotiated_caps,
                    permissions,
                    ctrl_send,
                    ctrl_recv,
                    zero_rtt_fresh: None,
                    resumed_session,
                    scoped_session_id: resumed_session,
                    authed_pubkey_openssh,
                    authed_pubkey_fingerprint,
                })));
            }

            // A probe or interactive challenge has already sent its response.
            // Neither is a failed attempt or an authenticated login.
            if !pending {
                failed_tries += 1;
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
            }

            if failed_tries >= self.config.max_auth_tries {
                conn.close(
                    quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                    GENERIC_AUTH_FAILED_MSG.as_bytes(),
                );
                return Err(OxError::AuthFailed(GENERIC_AUTH_FAILED_MSG.into()));
            }
        }
    }
}
