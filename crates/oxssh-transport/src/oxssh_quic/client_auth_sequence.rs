use super::*;

mod identities;

async fn write_msg_timeout(
    send: &mut quinn::SendStream,
    msg: &OxMessage,
    io_timeout: Duration,
) -> Result<()> {
    tokio::time::timeout(io_timeout, write_message(send, msg))
        .await
        .map_err(|_| OxError::Timeout("timed out writing oxssh/1 auth message".into()))?
}

async fn read_msg_timeout(recv: &mut quinn::RecvStream, io_timeout: Duration) -> Result<OxMessage> {
    tokio::time::timeout(io_timeout, read_message(recv))
        .await
        .map_err(|_| OxError::Timeout("timed out reading oxssh/1 auth response".into()))?
}

/// Ask the server which authentication methods are enabled for `user` on `oxssh/1`.
/// Returns `Ok(None)` when talking to a legacy server that closes/rejects wire tag 77
/// so callers fail closed instead of blindly prompting for passwords.
async fn query_allowed_auth_methods(
    send: &mut quinn::SendStream,
    recv: &mut quinn::RecvStream,
    user: &str,
    io_timeout: Duration,
) -> Result<Option<Vec<String>>> {
    let query = AuthMethodsQuery {
        username: user.to_owned(),
    };
    let write_res = tokio::time::timeout(io_timeout, write_auth_methods_query(send, &query))
        .await
        .map_err(|_| OxError::Timeout("timed out sending oxssh/1 auth method query".into()))?;
    if write_res.is_err() {
        return Ok(None);
    }
    let read_res = tokio::time::timeout(io_timeout, read_auth_frame(recv))
        .await
        .map_err(|_| OxError::Timeout("timed out reading oxssh/1 auth methods".into()))?;
    match read_res {
        Ok(AuthFrame::MethodsReply(reply)) => Ok(Some(reply.methods)),
        Ok(_) | Err(_) => Ok(None),
    }
}

fn permission_denied_message(methods: &[String]) -> String {
    if methods.is_empty() {
        "Permission denied (no supported authentication methods).".to_owned()
    } else {
        format!("Permission denied ({}).", methods.join(","))
    }
}

pub(super) async fn run_client_auth_sequence(
    conn: &quinn::Connection,
    send: &mut quinn::SendStream,
    recv: &mut quinn::RecvStream,
    auth: &OxAuthConfig,
    io_timeout: Duration,
) -> Result<OxAuthOutcome> {
    let user = &auth.username;

    // Optional RAM-only forwarding-grant resume auth (`AuthFrame::ForwardResume`, tag 81).
    if let Some((grant_id, ref grant_secret)) = auth.forward_grant
        && let Some(outcome) =
            ox_quic_client_forward_grant::try_forward_resume_auth(
                send, recv, auth, grant_id, grant_secret, io_timeout,
            )
            .await?
    {
        return Ok(outcome);
    }

    // Optional non-0-RTT session resume auth.
    if let Some((session_id, ref resume_secret)) = auth.session_resume {
        debug!(
            target: "oxssh_diag::d1",
            "Authenticating with persistent session resume token ({})",
            session_id
        );
        write_msg_timeout(
            send,
            &OxMessage::AuthRequest {
                username: user.clone(),
                method: AuthMethodPayload::SessionResume {
                    session_id,
                    resume_secret: resume_secret.clone(),
                },
            },
            io_timeout,
        )
        .await?;
        if let OxMessage::AuthResult {
            ok: true,
            key_accepted_probe: false,
            server_x25519_pub,
            ..
        } = read_msg_timeout(recv, io_timeout).await?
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

    // Never prompt for keyboard-interactive or password credentials unless the server
    // explicitly advertises that method as permitted for this account/peer.
    let Some(allowed_methods) = query_allowed_auth_methods(send, recv, user, io_timeout).await?
    else {
        return Err(OxError::AuthFailed(format!(
            "all oxssh/1 authentication methods failed for user '{user}' \
             (server did not advertise interactive authentication methods)"
        )));
    };
    debug!(
        target: "oxssh_diag::d1",
        "Authentications that can continue: {}",
        allowed_methods.join(",")
    );

    let server_allows_kbd = allowed_methods
        .iter()
        .any(|m| m == "keyboard-interactive");
    let server_allows_password = allowed_methods.iter().any(|m| m == "password");

    // Keyboard-interactive authentication.
    if server_allows_kbd
        && auth.kbd_interactive_auth
        && !auth.batch_mode
        && let Some(ref handler) = auth.kbd_interactive_handler
    {
        debug!(
            target: "oxssh_diag::d1",
            "Next authentication method: keyboard-interactive"
        );
        write_msg_timeout(
            send,
            &OxMessage::AuthRequest {
                username: user.clone(),
                method: AuthMethodPayload::KeyboardInteractiveResponse {
                    responses: Vec::new(),
                },
            },
            io_timeout,
        )
        .await?;

        loop {
            match read_msg_timeout(recv, io_timeout).await? {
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
                    write_msg_timeout(
                        send,
                        &OxMessage::AuthRequest {
                            username: user.clone(),
                            method: AuthMethodPayload::KeyboardInteractiveResponse { responses },
                        },
                        io_timeout,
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
    if server_allows_password && auth.password_auth {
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
            write_msg_timeout(
                send,
                &OxMessage::AuthRequest {
                    username: user.clone(),
                    method: AuthMethodPayload::Password {
                        password: (*pw).clone(),
                    },
                },
                io_timeout,
            )
            .await?;
            match read_msg_timeout(recv, io_timeout).await? {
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

    Err(OxError::AuthFailed(permission_denied_message(
        &allowed_methods,
    )))
}
