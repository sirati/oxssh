use super::*;

impl AuthContext<'_> {
    pub(super) async fn interactive_login(
        &self,
        username: String,
        ctrl_send: &mut quinn::SendStream,
        ctrl_recv: &mut quinn::RecvStream,
        event_tx: &mpsc::Sender<OxServerEvent>,
        max_auth_tries: usize,
        guard: &mut ExecGrantGuard,
    ) -> Result<Login> {
        let Self {
            conn,
            privsep,
            ddos,
            peer_addr,
            host_info,
            config_rx,
        } = *self;
        let peer_ip = peer_addr.ip();
        let auth_failure_floor = DEFAULT_AUTH_FAILURE_FLOOR;
        let probe_reject_floor = auth_failure_floor.min(PUBKEY_PROBE_REJECT_FLOOR);
        let exporter_secret = export_oxssh_auth_secret(conn)?;
        let interactive_id = generate_resume_secret()?;
        let mut failed = 0usize;
        let mut probe_count = 0usize;
        let mut query_count = 0usize;
        loop {
            let (req_user, method) = match read_auth_frame(ctrl_recv).await? {
                AuthFrame::MethodsQuery(q) => {
                    query_count = query_count.saturating_add(1);
                    if query_count > MAX_PUBKEY_PROBES_PER_CONN {
                        conn.close(
                            quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL),
                            b"too many auth method queries",
                        );
                        return Err(OxError::Protocol("too many auth method queries".into()));
                    }
                    let q_user = if q.username.is_empty() {
                        username.as_str()
                    } else {
                        q.username.as_str()
                    };
                    let methods =
                        login_policy::allowed_ox_auth_methods(&config_rx.borrow(), q_user, peer_ip, false);
                    write_auth_methods_reply(ctrl_send, &AuthMethodsReply { methods }).await?;
                    continue;
                }
                AuthFrame::Message(OxMessage::AuthRequest { username, method }) => {
                    (username, method)
                }
                _ => return Err(OxError::Protocol("expected AuthRequest".into())),
            };
            let started = tokio::time::Instant::now();
            let user = if req_user.is_empty() {
                username.clone()
            } else {
                req_user
            };

            let is_probe = matches!(method, AuthMethodPayload::PublicKeyProbe { .. });
            if is_probe {
                probe_count = probe_count.saturating_add(1);
                if probe_count > MAX_PUBKEY_PROBES_PER_CONN {
                    debug!(
                        %peer_addr,
                        %user,
                        probe_count,
                        "privsep unsigned PublicKeyProbe cap exceeded"
                    );
                    if !probe_reject_floor.is_zero() {
                        tokio::time::sleep_until(started + probe_reject_floor).await;
                    }
                    let _ = write_message(
                        ctrl_send,
                        &OxMessage::AuthResult {
                            ok: false,
                            key_accepted_probe: false,
                            message: GENERIC_AUTH_FAILED_MSG.into(),
                            server_x25519_pub: None,
                        },
                    )
                    .await;
                    conn.close(
                        quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                        GENERIC_AUTH_FAILED_MSG.as_bytes(),
                    );
                    return Err(OxError::AuthFailed(GENERIC_AUTH_FAILED_MSG.into()));
                }
            }

            let privsep_method = match method {
                AuthMethodPayload::PublicKeyProbe {
                    public_key_openssh,
                    certificate_openssh,
                } => PrivsepAuthMethod::PublicKeyProbe {
                    public_key_openssh,
                    certificate_openssh,
                },
                AuthMethodPayload::PublicKey {
                    public_key_openssh,
                    certificate_openssh,
                    signature_blob,
                } => PrivsepAuthMethod::PublicKey {
                    public_key_openssh,
                    certificate_openssh,
                    signature_blob,
                    exporter_secret,
                },
                AuthMethodPayload::Password { password } => {
                    PrivsepAuthMethod::Password { password }
                }
                AuthMethodPayload::KeyboardInteractiveResponse { responses } => {
                    PrivsepAuthMethod::InteractiveExchange {
                        id: interactive_id.clone(),
                        responses,
                    }
                }
                AuthMethodPayload::SessionResume {
                    session_id,
                    resume_secret,
                } => {
                    let (reply_tx, reply_rx) = oneshot::channel();
                    let verified = if event_tx
                        .send(OxServerEvent::ZeroRttResumeCheck {
                            username: user.clone(),
                            peer_addr,
                            session_id,
                            resume_secret,
                            last_acked_offset: None,
                            reply: reply_tx,
                        })
                        .await
                        .is_ok()
                    {
                        reply_rx.await.ok().flatten()
                    } else {
                        None
                    };
                    if let Some(perms) = verified
                        && privsep.resume_account_allowed(&user, peer_ip).await
                    {
                        write_message(
                            ctrl_send,
                            &OxMessage::AuthResult {
                                ok: true,
                                key_accepted_probe: false,
                                message: "session resume authenticated".into(),
                                server_x25519_pub: Some(host_info.x25519_public_bytes),
                            },
                        )
                        .await?;
                        return Ok(Login {
                            username: user,
                            perms,
                            scoped_session_id: Some(session_id),
                            exec_grant: None,
                        });
                    }
                    debug!(%peer_addr, %user, "privsep SessionResume auth method rejected");
                    failed += 1;
                    let _ = ddos.record_auth_fail(peer_ip).await;
                    tokio::time::sleep_until(auth_failure_deadline(started, auth_failure_floor))
                        .await;
                    write_message(
                        ctrl_send,
                        &OxMessage::AuthResult {
                            ok: false,
                            key_accepted_probe: false,
                            message: GENERIC_AUTH_FAILED_MSG.into(),
                            server_x25519_pub: None,
                        },
                    )
                    .await?;
                    if failed >= max_auth_tries {
                        conn.close(
                            quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                            GENERIC_AUTH_FAILED_MSG.as_bytes(),
                        );
                        return Err(OxError::AuthFailed(GENERIC_AUTH_FAILED_MSG.into()));
                    }
                    continue;
                }
            };

            let out = privsep
                .verify_auth(&user, peer_addr, privsep_method)
                .await?;
            if out.accepted {
                guard.token.clone_from(&out.exec_grant);
                write_message(
                    ctrl_send,
                    &OxMessage::AuthResult {
                        ok: true,
                        key_accepted_probe: false,
                        message: out.message,
                        server_x25519_pub: Some(host_info.x25519_public_bytes),
                    },
                )
                .await?;
                let perms: AuthorizedPermissions = out
                    .permissions
                    .map(Into::into)
                    .unwrap_or_else(default_authorized_permissions);
                return Ok(Login {
                    username: user,
                    perms,
                    scoped_session_id: None,
                    exec_grant: out.exec_grant,
                });
            }
            if let Some(ch) = out.challenge {
                write_message(
                    ctrl_send,
                    &OxMessage::AuthChallenge {
                        name: ch.name,
                        instruction: ch.instruction,
                        prompts: ch.prompts,
                    },
                )
                .await?;
                continue;
            }
            if is_probe {
                // Unsigned PublicKeyProbe rejections NEVER burn `failed` tries!
                if !out.probe_ok && !probe_reject_floor.is_zero() {
                    tokio::time::sleep_until(started + probe_reject_floor).await;
                }
                write_message(
                    ctrl_send,
                    &OxMessage::AuthResult {
                        ok: false,
                        key_accepted_probe: out.probe_ok,
                        message: if out.probe_ok {
                            "public key probe accepted".into()
                        } else {
                            GENERIC_AUTH_FAILED_MSG.into()
                        },
                        server_x25519_pub: None,
                    },
                )
                .await?;
                continue;
            }

            debug!(%peer_addr, %user, reason = %out.message, "privsep auth rejected");
            failed += 1;
            let _ = ddos.record_auth_fail(peer_ip).await;
            tokio::time::sleep_until(auth_failure_deadline(started, auth_failure_floor)).await;
            write_message(
                ctrl_send,
                &OxMessage::AuthResult {
                    ok: false,
                    key_accepted_probe: false,
                    message: GENERIC_AUTH_FAILED_MSG.into(),
                    server_x25519_pub: None,
                },
            )
            .await?;

            if failed >= max_auth_tries {
                conn.close(
                    quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                    GENERIC_AUTH_FAILED_MSG.as_bytes(),
                );
                return Err(OxError::AuthFailed(GENERIC_AUTH_FAILED_MSG.into()));
            }
        }
    }
}
