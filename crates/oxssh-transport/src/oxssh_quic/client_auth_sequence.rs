use super::*;

mod identities;

pub(super) async fn run_client_auth_sequence(
    conn: &quinn::Connection,
    send: &mut quinn::SendStream,
    recv: &mut quinn::RecvStream,
    auth: &OxAuthConfig,
) -> Result<OxAuthOutcome> {
    let user = &auth.username;

    let mut advertised_methods = Vec::new();
    if auth.session_resume.is_some() {
        advertised_methods.push("session-resume");
    }
    if auth.pubkey_auth {
        advertised_methods.push("publickey");
    }
    if auth.kbd_interactive_auth && !auth.batch_mode {
        advertised_methods.push("keyboard-interactive");
    }
    if auth.password_auth {
        advertised_methods.push("password");
    }
    if !advertised_methods.is_empty() {
        debug!(
            target: "oxssh_diag::d1",
            "Authentications that can continue: {}",
            advertised_methods.join(",")
        );
    }

    // Optional non-0-RTT session resume auth.
    if let Some((session_id, ref resume_secret)) = auth.session_resume {
        debug!(
            target: "oxssh_diag::d1",
            "Authenticating with persistent session resume token ({})",
            session_id
        );
        write_message(
            send,
            &OxMessage::AuthRequest {
                username: user.clone(),
                method: AuthMethodPayload::SessionResume {
                    session_id,
                    resume_secret: resume_secret.clone(),
                },
            },
        )
        .await?;
        if let OxMessage::AuthResult {
            ok: true,
            key_accepted_probe: false,
            server_x25519_pub,
            ..
        } = read_message(recv).await?
        {
            return Ok(OxAuthOutcome {
                server_x25519_pub,
                method: "session-resume".into(),
                key_fingerprint: None,
            });
        }
    }

    if auth.pubkey_auth
        && let Some(result) = identities::authenticate(conn, send, recv, auth).await?
    {
        return Ok(result);
    }

    // Keyboard-interactive authentication.
    if auth.kbd_interactive_auth
        && !auth.batch_mode
        && let Some(ref handler) = auth.kbd_interactive_handler
    {
        debug!(
            target: "oxssh_diag::d1",
            "Next authentication method: keyboard-interactive"
        );
        write_message(
            send,
            &OxMessage::AuthRequest {
                username: user.clone(),
                method: AuthMethodPayload::KeyboardInteractiveResponse {
                    responses: Vec::new(),
                },
            },
        )
        .await?;

        loop {
            match read_message(recv).await? {
                OxMessage::AuthResult {
                    ok: true,
                    key_accepted_probe: false,
                    server_x25519_pub,
                    ..
                } => {
                    return Ok(OxAuthOutcome {
                        server_x25519_pub,
                        method: "keyboard-interactive".into(),
                        key_fingerprint: None,
                    });
                }
                OxMessage::AuthResult { ok: false, .. } => break,
                OxMessage::AuthChallenge {
                    name,
                    instruction,
                    prompts,
                } => {
                    let challenge = KbdInteractiveChallenge {
                        name,
                        instructions: instruction,
                        prompts: prompts
                            .into_iter()
                            .map(|(prompt, echo)| KbdInteractivePrompt { prompt, echo })
                            .collect(),
                    };
                    let Some(responses) = handler(challenge).await else {
                        return Err(OxError::AuthFailed(
                            "keyboard-interactive authentication cancelled".into(),
                        ));
                    };
                    write_message(
                        send,
                        &OxMessage::AuthRequest {
                            username: user.clone(),
                            method: AuthMethodPayload::KeyboardInteractiveResponse { responses },
                        },
                    )
                    .await?;
                }
                other => {
                    return Err(OxError::Protocol(format!(
                        "unexpected message during keyboard-interactive auth: {other:?}"
                    )));
                }
            }
        }
    }

    // Password authentication.
    if auth.password_auth {
        debug!(
            target: "oxssh_diag::d1",
            "Next authentication method: password"
        );
        let password = if let Some(ref pw) = auth.password {
            Some(pw.clone())
        } else if !auth.batch_mode {
            if let Some(ref provider) = auth.password_provider {
                provider(user.clone(), String::new()).await
            } else {
                None
            }
        } else {
            None
        };

        if let Some(pw) = password {
            write_message(
                send,
                &OxMessage::AuthRequest {
                    username: user.clone(),
                    method: AuthMethodPayload::Password {
                        password: (*pw).clone(),
                    },
                },
            )
            .await?;
            match read_message(recv).await? {
                OxMessage::AuthResult {
                    ok: true,
                    key_accepted_probe: false,
                    server_x25519_pub,
                    ..
                } => {
                    return Ok(OxAuthOutcome {
                        server_x25519_pub,
                        method: "password".into(),
                        key_fingerprint: None,
                    });
                }
                OxMessage::AuthResult {
                    ok: false, message, ..
                } => {
                    return Err(OxError::AuthFailed(message));
                }
                other => {
                    return Err(OxError::Protocol(format!(
                        "expected AuthResult after password auth, got {other:?}"
                    )));
                }
            }
        }
    }

    Err(OxError::AuthFailed(format!(
        "all oxssh/1 authentication methods failed for user '{user}'"
    )))
}
