//! Negotiate the direct control channel and authenticate its single resume capability.
use super::*;

pub(super) async fn authenticate(
    conn: &quinn::Connection,
    ddos: &DdosHandle,
    cfg: &DirectSurvivalConfig,
) -> Result<(Capabilities, quinn::SendStream, quinn::RecvStream)> {
    let (mut ctrl_send, mut ctrl_recv) = conn
        .accept_bi()
        .await
        .map_err(|e| OxError::Transport(format!("accept direct control stream failed: {e}")))?;
    let _ = ctrl_send.set_priority(StreamPriority::Control.as_i32());

    let OxMessage::ClientHello {
        version,
        handshake_id,
        attempt_idx,
        capabilities: client_caps,
        ..
    } = read_message(&mut ctrl_recv).await?
    else {
        conn.close(
            quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL),
            b"expected ClientHello",
        );
        return Err(OxError::Protocol(
            "direct survival endpoint expects ClientHello".into(),
        ));
    };

    if version != OXSSH_PROTO_VERSION {
        let _ = write_message(
            &mut ctrl_send,
            &OxMessage::ServerHello {
                version: OXSSH_PROTO_VERSION,
                accepted: false,
                duplicate_winner: false,
                capabilities: Capabilities::default(),
                server_time_ms: now_unix_ms(),
                banner: Some(format!("unsupported version {version}")),
                resumed_session: None,
            },
        )
        .await;
        let _ = ctrl_send.finish();
        return Err(OxError::Protocol(format!("unsupported version {version}")));
    }

    let now_ms = now_unix_ms();
    match ddos
        .check_and_record_handshake(handshake_id, attempt_idx, now_ms, now_ms)
        .await?
    {
        DedupOutcome::AcceptFirst => {}
        DedupOutcome::BenignDuplicate { .. } => {
            let _ = write_message(
                &mut ctrl_send,
                &OxMessage::ServerHello {
                    version: OXSSH_PROTO_VERSION,
                    accepted: false,
                    duplicate_winner: true,
                    capabilities: Capabilities::default(),
                    server_time_ms: now_ms,
                    banner: Some("duplicate winner".into()),
                    resumed_session: None,
                },
            )
            .await;
            let _ = ctrl_send.finish();
            tokio::time::sleep(Duration::from_millis(25)).await;
            conn.close(
                quinn::VarInt::from_u32(OXSSH_APP_ERR_DUPLICATE),
                b"benign duplicate",
            );
            return Err(OxError::DuplicateHandshake);
        }
        DedupOutcome::ReplayAttack | DedupOutcome::ExpiredTimestamp => {
            let _ = write_message(
                &mut ctrl_send,
                &OxMessage::ServerHello {
                    version: OXSSH_PROTO_VERSION,
                    accepted: false,
                    duplicate_winner: false,
                    capabilities: Capabilities::default(),
                    server_time_ms: now_ms,
                    banner: Some("handshake replay rejected".into()),
                    resumed_session: None,
                },
            )
            .await;
            let _ = ctrl_send.finish();
            tokio::time::sleep(Duration::from_millis(25)).await;
            conn.close(
                quinn::VarInt::from_u32(OXSSH_APP_ERR_REPLAY),
                b"replay rejected",
            );
            return Err(OxError::ReplayRejected(
                "direct survival handshake replay rejected".into(),
            ));
        }
    }

    let mut holder_caps = Capabilities::all();
    holder_caps.multipath = false;
    let negotiated_caps = client_caps.intersect(holder_caps);

    write_message(
        &mut ctrl_send,
        &OxMessage::ServerHello {
            version: OXSSH_PROTO_VERSION,
            accepted: true,
            duplicate_winner: false,
            capabilities: negotiated_caps,
            server_time_ms: now_ms,
            banner: None,
            resumed_session: None,
        },
    )
    .await?;

    let mut failed = 0usize;
    let mut query_count = 0usize;
    loop {
        let method = match oxssh_proto::read_auth_frame(&mut ctrl_recv).await? {
            oxssh_proto::AuthFrame::MethodsQuery(_) => {
                query_count = query_count.saturating_add(1);
                if query_count > oxssh_transport::MAX_PUBKEY_PROBES_PER_CONN {
                    conn.close(
                        quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL),
                        b"too many auth method queries",
                    );
                    return Err(OxError::Protocol("too many auth method queries".into()));
                }
                oxssh_proto::write_auth_methods_reply(
                    &mut ctrl_send,
                    &oxssh_proto::AuthMethodsReply {
                        methods: Vec::new(),
                    },
                )
                .await?;
                continue;
            }
            oxssh_proto::AuthFrame::Message(OxMessage::AuthRequest { method, .. }) => method,
            _ => {
                conn.close(
                    quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL),
                    b"expected AuthRequest",
                );
                return Err(OxError::Protocol("expected AuthRequest".into()));
            }
        };

        let accepted = match method {
            AuthMethodPayload::SessionResume {
                session_id,
                resume_secret,
            } => session_id == cfg.session_id && resume_secret == cfg.resume_secret,
            _ => false,
        };

        if accepted {
            write_message(
                &mut ctrl_send,
                &OxMessage::AuthResult {
                    ok: true,
                    key_accepted_probe: false,
                    message: "direct session-holder resume authenticated".into(),
                    server_x25519_pub: None,
                },
            )
            .await?;
            return Ok((negotiated_caps, ctrl_send, ctrl_recv));
        }

        failed += 1;
        write_message(
            &mut ctrl_send,
            &OxMessage::AuthResult {
                ok: false,
                key_accepted_probe: false,
                message: "direct session-holder requires valid SessionResume credentials".into(),
                server_x25519_pub: None,
            },
        )
        .await?;

        if failed >= DIRECT_MAX_AUTH_TRIES {
            conn.close(
                quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                b"auth failed",
            );
            return Err(OxError::AuthFailed(
                "direct session-holder authentication failed".into(),
            ));
        }
    }
}
