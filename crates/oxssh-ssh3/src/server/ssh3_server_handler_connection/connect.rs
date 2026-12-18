//! Validate and register one Extended CONNECT before accepting its channels.
use super::*;

#[derive(Clone, Copy)]
pub(super) struct Incoming<'a> {
    pub(super) handler: &'a Ssh3ServerHandler,
    pub(super) conn: &'a quinn::Connection,
    pub(super) peer_addr: SocketAddr,
    pub(super) conversation_id: [u8; SSH3_CONVERSATION_ID_LEN],
    pub(super) expected_path: &'a str,
    pub(super) datagram_router: &'a DatagramRouterHandle,
    pub(super) conv_closed_tx: &'a mpsc::Sender<u64>,
    pub(super) shutdown_tx: &'a watch::Sender<bool>,
}

impl Incoming<'_> {
    pub(super) async fn run_pre_auth(
        self,
        conversations: &mut HashMap<u64, AuthenticatedConversation>,
        event_tx: &mpsc::Sender<Ssh3ServerEvent>,
    ) -> Result<Option<crate::h3_connect::H3ControlHandle>> {
        let pre_auth = async {
            let h3_control = start_h3_control(self.conn, LocalH3Settings::default()).await?;
            loop {
                let (mut send, mut recv) = match self.conn.accept_bi().await {
                    Ok(pair) => pair,
                    Err(err) => {
                        tracing::debug!(peer = %self.peer_addr, error = %err, "SSH3 QUIC connection closed");
                        return Ok(None);
                    }
                };
                let first_varint = match read_first_non_grease_varint(&mut recv).await {
                    Ok(Some(v)) => v,
                    Ok(None) => continue,
                    Err(err) => {
                        tracing::debug!(peer = %self.peer_addr, error = %err, "malformed incoming h3 stream");
                        let _ = send.reset(quinn::VarInt::from_u32(H3_REQUEST_REJECTED));
                        continue;
                    }
                };
                if first_varint == H3_FRAME_HEADERS {
                    let Some(conv) = self.establish(send, recv, conversations).await else {
                        continue;
                    };
                    if event_tx
                        .send(Ssh3ServerEvent::ConversationEstablished(conv))
                        .await
                        .is_err()
                    {
                        return Ok(None);
                    }
                    return Ok(Some(h3_control));
                }
                if first_varint == SSH3_CHANNEL_SIGNAL_VALUE {
                    tracing::warn!(
                        peer = %self.peer_addr,
                        "rejecting SSH3 channel before conversation establishment"
                    );
                    let _ = send.reset(quinn::VarInt::from_u32(H3_REQUEST_REJECTED));
                    let _ = recv.stop(quinn::VarInt::from_u32(H3_REQUEST_REJECTED));
                } else {
                    tracing::debug!(
                        peer = %self.peer_addr,
                        first_varint = format_args!("0x{first_varint:x}"),
                        "unexpected first varint on HTTP/3 bidirectional stream"
                    );
                    let _ = send.reset(quinn::VarInt::from_u32(H3_REQUEST_REJECTED));
                }
            }
        };

        match tokio::time::timeout(self.handler.config.login_grace_time, pre_auth).await {
            Ok(res) => res,
            Err(_) => {
                self.conn.close(
                    quinn::VarInt::from_u32(H3_NO_ERROR),
                    b"login grace time expired",
                );
                Err(OxError::Timeout("SSH3 login grace time expired".into()))
            }
        }
    }

    pub(super) async fn establish(
        self,
        mut send: quinn::SendStream,
        mut recv: quinn::RecvStream,
        conversations: &mut HashMap<u64, AuthenticatedConversation>,
    ) -> Option<AuthenticatedConversation> {
        let stream_id = u64::from(recv.id());
        let Self {
            handler,
            conn,
            peer_addr,
            conversation_id,
            expected_path,
            datagram_router,
            conv_closed_tx,
            shutdown_tx,
        } = self;
        let req_fields = match tokio::time::timeout(
            HEADER_READ_TIMEOUT,
            read_h3_headers_frame_after_type(&mut recv, handler.config.max_field_section_size),
        )
        .await
        {
            Ok(Ok(fields)) => fields,
            Ok(Err(err)) => {
                tracing::debug!(peer = %peer_addr, error = %err, "bad HTTP/3 HEADERS");
                let _ = send_simple_status(&mut send, StatusCode::BAD_REQUEST, None).await;
                return None;
            }
            Err(_) => {
                let _ = send.reset(quinn::VarInt::from_u32(H3_REQUEST_REJECTED));
                return None;
            }
        };

        let req = match ExtendedConnectRequest::from_header_fields(req_fields) {
            Ok(r) => r,
            Err(err) => {
                tracing::debug!(peer = %peer_addr, error = %err, "invalid HTTP/3 request");
                let _ = send_simple_status(&mut send, StatusCode::BAD_REQUEST, None).await;
                return None;
            }
        };

        // 1. Secret URL path check MUST run before auth (hidden endpoint returns 404).
        if !ct_eq_bytes(req.path.as_bytes(), expected_path.as_bytes()) {
            tracing::debug!(peer = %peer_addr, "SSH3 secret path mismatch -> 404");
            let _ = send_simple_status(&mut send, StatusCode::NOT_FOUND, None).await;
            return None;
        }

        // 2. Verify HTTP/3 Extended CONNECT `:method=CONNECT` & `:protocol=ssh3`.
        if req.method != "CONNECT" {
            let _ = send_simple_status(&mut send, StatusCode::METHOD_NOT_ALLOWED, None).await;
            return None;
        }
        if req.protocol.as_deref() != Some(SSH3_PROTOCOL) {
            let _ = send_simple_status(&mut send, StatusCode::BAD_REQUEST, None).await;
            return None;
        }

        // 3. Authenticate request (conversation-bound JWT, Basic password, or OIDC).
        let auth_started = tokio::time::Instant::now();
        // Account lookup, authorized key commands and PAM can block. Do not
        // stall the async runtime or acknowledge CONNECT before they finish.
        let verifier = handler.clone();
        let auth_result = tokio::task::spawn_blocking(move || {
            let login = verifier.authenticate_request(&req, &conversation_id, peer_addr)?;
            if let Some(check) = &verifier.config.login_verifier
                && !check(&login.0, peer_addr.ip(), &login.1)
            {
                return Err(OxError::AuthFailed("account denied".into()));
            }
            Ok(login)
        })
        .await
        .ok()?;

        let (username, auth_method, permissions) = match auth_result {
            Ok(ok) => ok,
            Err(_) => {
                // External verifier errors can contain credentials.
                tracing::debug!(peer = %peer_addr, "SSH3 auth rejected");
                if !handler.config.auth_failure_floor.is_zero() {
                    let jitter_ms = rand::rng().next_u64() % 21;
                    tokio::time::sleep_until(
                        auth_started
                            + handler.config.auth_failure_floor
                            + Duration::from_millis(jitter_ms),
                    )
                    .await;
                }
                let _ = send_simple_status(
                    &mut send,
                    StatusCode::UNAUTHORIZED,
                    Some(("www-authenticate", "Bearer realm=\"ssh3\"")),
                )
                .await;
                return None;
            }
        };

        // 4. Register conversation BEFORE sending 200 OK so immediate client channels
        //    never race with registration!
        let conv = AuthenticatedConversation {
            conversation_control_stream_id: stream_id,
            quarter_stream_id: stream_id / 4,
            conversation_id,
            username: username.clone(),
            peer_addr,
            auth_method,
            permissions,
            conn: conn.clone(),
            datagram_router: datagram_router.clone(),
        };
        conversations.insert(stream_id, conv.clone());

        // 5. Send HTTP/3 200 OK (leaving stream open for conversation lifetime).
        let ok_resp = ExtendedConnectResponse::new(StatusCode::OK);
        if let Err(err) = write_h3_headers_frame(&mut send, &ok_resp.to_header_fields()).await {
            conversations.remove(&stream_id);
            tracing::debug!(peer = %peer_addr, error = %err, "failed to send 200 OK");
            return None;
        }

        // Keep CONNECT stream open until peer ends it, then notify main loop.
        let closed_tx = conv_closed_tx.clone();
        let mut stop_rx = shutdown_tx.subscribe();
        tokio::spawn(async move {
            let mut send = send;
            let mut recv = recv;
            let mut scratch = [0u8; 256];
            tokio::select! {
                _ = stop_rx.changed() => {
                    let _ = send.finish();
                }
                _ = async {
                    while let Ok(Some(_)) = recv.read(&mut scratch).await {}
                } => {
                    let _ = send.finish();
                }
            }
            let _ = closed_tx.send(stream_id).await;
        });

        Some(conv)
    }
}
