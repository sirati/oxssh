use super::*;

mod challenge;
mod legacy_envelope;
mod legacy_login;
mod primary_challenge;
mod reconnect_challenge;
mod sibling;

struct EarlyExchange<'a> {
    conn: &'a quinn::Connection,
    peer_addr: SocketAddr,
    ddos: &'a DdosHandle,
    event_tx: &'a mpsc::Sender<OxServerEvent>,
    negotiated_caps: Capabilities,
    now_ms: u64,
    started: tokio::time::Instant,
}

struct LegacyHello {
    handshake_id: HandshakeId,
    attempt_idx: u8,
    username: String,
}

impl OxQuicServer {
    pub(super) async fn run_pre_auth(
        &self,
        conn: &quinn::Connection,
        peer_addr: SocketAddr,
        ddos: &DdosHandle,
        event_tx: &mpsc::Sender<OxServerEvent>,
    ) -> Result<PreAuthOutcome> {
        let peer_ip = peer_addr.ip();
        let (mut ctrl_send, mut ctrl_recv) = conn
            .accept_bi()
            .await
            .map_err(|e| OxError::Transport(format!("failed accepting control stream: {e}")))?;
        set_stream_priority(&ctrl_send, StreamPriority::Control);

        let mut used_zero_rtt_fallback = false;
        let (version, handshake_id, attempt_idx, username, client_caps, zero_rtt) = loop {
            let first_msg = match read_message(&mut ctrl_recv).await {
                Ok(msg) => msg,
                Err(e) => {
                    if !used_zero_rtt_fallback {
                        let _ = ddos.record_no_auth(peer_ip).await;
                    }
                    return Err(e);
                }
            };

            // Fast path 1: authenticated sibling joining an existing multipath group!
            if !used_zero_rtt_fallback
                && let OxMessage::MultipathJoin {
                    handshake_id,
                    group_id,
                    path_id,
                    attempt_idx,
                    timestamp_ms,
                    join_mac,
                } = first_msg
            {
                let gid = MultipathGroupId(group_id);
                let pid = PathId(path_id);
                let packet = MultipathJoinPacket {
                    handshake_id,
                    group_id: gid,
                    path_id: pid,
                    attempt_idx,
                    timestamp_ms,
                    join_mac,
                };
                return self
                    .admit_multipath_sibling(conn, peer_addr, ddos, packet, ctrl_send, ctrl_recv)
                    .await;
            }

            // Fast path 2: single-use forward-secret challenge-pool 0-RTT hello!
            if !used_zero_rtt_fallback
                && let OxMessage::ZeroRttChallengeHello {
                    version,
                    capabilities: client_caps,
                    envelope,
                } = first_msg
            {
                match self
                    .handle_forward_secret_zero_rtt_hello(
                        conn,
                        peer_addr,
                        ddos,
                        event_tx,
                        version,
                        client_caps,
                        envelope,
                        &mut ctrl_send,
                    )
                    .await?
                {
                    FsZeroRttStep::Authenticated(auth) => {
                        return Ok(auth.into_primary(ctrl_send, ctrl_recv));
                    }
                    FsZeroRttStep::ContinueAuthLoop {
                        handshake_id,
                        attempt_idx,
                        username,
                        capabilities,
                    } => {
                        return self
                            .run_standard_auth_loop(
                                conn,
                                peer_addr,
                                ddos,
                                event_tx,
                                handshake_id,
                                attempt_idx,
                                username,
                                capabilities,
                                ctrl_send,
                                ctrl_recv,
                            )
                            .await;
                    }
                    FsZeroRttStep::FallbackToClientHello => {
                        used_zero_rtt_fallback = true;
                        continue;
                    }
                }
            }

            match first_msg {
                OxMessage::ClientHello {
                    version,
                    handshake_id,
                    attempt_idx,
                    username,
                    capabilities: client_caps,
                    zero_rtt,
                } => {
                    break (
                        version,
                        handshake_id,
                        attempt_idx,
                        username,
                        client_caps,
                        zero_rtt,
                    );
                }
                _ => {
                    let _ = ddos.record_no_auth(peer_ip).await;
                    conn.close(
                        quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL),
                        b"expected ClientHello, ZeroRttChallengeHello, or MultipathJoin",
                    );
                    return Err(OxError::Protocol(
                        "first message must be ClientHello, ZeroRttChallengeHello, or MultipathJoin"
                            .into(),
                    ));
                }
            }
        };

        if version != OXSSH_PROTO_VERSION {
            let _ = ddos.record_no_auth(peer_ip).await;
            let _ = write_message(
                &mut ctrl_send,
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

        // Enforce `/run/nologin` for non-root users, returning the nologin message before denying.
        if let Some(nologin_msg) = self.check_nologin(&username) {
            let _ = send_reject_hello(&mut ctrl_send, false, &nologin_msg).await;
            let _ = ctrl_send.finish();
            tokio::time::sleep(Duration::from_millis(25)).await;
            conn.close(
                quinn::VarInt::from_u32(OXSSH_APP_ERR_AUTH_FAILED),
                b"nologin active",
            );
            return Err(OxError::AuthFailed(nologin_msg));
        }

        let now_ms = now_unix_ms();
        let negotiated_caps = intersect_capabilities(self.config.capabilities, client_caps);

        // ---- Case 1: 0-RTT envelope attached inside ClientHello ----
        if let Some(env) = zero_rtt {
            if used_zero_rtt_fallback {
                let _ = ddos.record_auth_fail(peer_ip).await;
                let _ = send_reject_hello(&mut ctrl_send, false, GENERIC_ZERO_RTT_REJECTED_MSG).await;
                let _ = ctrl_send.finish();
                conn.close(
                    quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL),
                    b"repeated 0-RTT attempt on fallback stream",
                );
                return Err(OxError::Protocol("0-RTT envelope disallowed after fallback".into()));
            }
            let login = LegacyHello {
                handshake_id,
                attempt_idx,
                username,
            };
            let exchange = EarlyExchange {
                conn,
                peer_addr,
                ddos,
                event_tx,
                negotiated_caps,
                now_ms,
                started: tokio::time::Instant::now(),
            };
            return self
                .legacy_early_login(exchange, login, env, ctrl_send, ctrl_recv)
                .await;
        } else {
            // ---- Case 2: No 0-RTT envelope -> still validate dual-UDP (handshake_id, attempt_idx) ----
            let outcome = ddos
                .check_and_record_handshake(handshake_id, attempt_idx, now_ms, now_ms)
                .await?;
            match outcome {
                DedupOutcome::AcceptFirst => {}
                DedupOutcome::BenignDuplicate { .. } => {
                    let _ = send_reject_hello(&mut ctrl_send, true, "duplicate winner").await;
                    let _ = ctrl_send.finish();
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    conn.close(
                        quinn::VarInt::from_u32(OXSSH_APP_ERR_DUPLICATE),
                        b"benign duplicate",
                    );
                    return Err(OxError::DuplicateHandshake);
                }
                DedupOutcome::ReplayAttack | DedupOutcome::ExpiredTimestamp => {
                    let _ = ddos.record_auth_fail(peer_ip).await;
                    let _ =
                        send_reject_hello(&mut ctrl_send, false, "handshake replay rejected").await;
                    let _ = ctrl_send.finish();
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    conn.close(
                        quinn::VarInt::from_u32(OXSSH_APP_ERR_REPLAY),
                        b"replay rejected",
                    );
                    return Err(OxError::ReplayRejected("handshake replay rejected".into()));
                }
            }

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
