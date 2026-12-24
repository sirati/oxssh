use super::*;

mod multipath;

impl OxQuicServer {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn dispatch_control_msg(
        &self,
        msg: OxMessage,
        conn_handle: &OxServerConnectionHandle,
        primary_handshake_id: HandshakeId,
        primary_attempt_idx: u8,
        authed_pubkey_openssh: Option<&str>,
        primary_mp: &mut Option<PrimaryServerMultipath>,
        shutdown_tx: &watch::Sender<bool>,
        ctrl_out_tx: &mpsc::Sender<OxMessage>,
        event_tx: &mpsc::Sender<OxServerEvent>,
    ) {
        match msg {
            OxMessage::Ping { id, sent_ms } => {
                let _ = ctrl_out_tx.send(OxMessage::Pong { id, sent_ms }).await;
            }
            OxMessage::Pong { .. } | OxMessage::KeystrokeChaff { .. } => {}
            OxMessage::RedundancyFeedback { .. } => {}
            OxMessage::ZeroRttDeviceRegister {
                client_device_binding,
                requested_count,
            } => {
                if conn_handle.is_forward_grant_only() {
                    let _ = ctrl_out_tx
                        .send(OxMessage::ErrorNotice {
                            code: OXSSH_APP_ERR_AUTH_FAILED,
                            message: "forward-grant connection cannot register 0-RTT challenges"
                                .into(),
                        })
                        .await;
                    return;
                }
                let Some(pool) = &self.config.challenge_pool else {
                    let _ = ctrl_out_tx
                        .send(OxMessage::ErrorNotice {
                            code: OXSSH_APP_ERR_PROTOCOL,
                            message: "0-RTT challenge pool is disabled on this server".into(),
                        })
                        .await;
                    return;
                };
                if conn_handle.scoped_session_id.is_some() || authed_pubkey_openssh.is_none() {
                    let _ = ctrl_out_tx
                        .send(OxMessage::ErrorNotice {
                            code: OXSSH_APP_ERR_AUTH_FAILED,
                            message: "0-RTT challenge issuance requires public key authentication"
                                .into(),
                        })
                        .await;
                    return;
                }
                let pubkey_openssh = authed_pubkey_openssh.expect("checked above");
                let pool_cap = self
                    .config
                    .zero_rtt_challenge_pool_size
                    .clamp(1, u8::MAX as usize);
                let count = (requested_count as usize).clamp(1, pool_cap);
                match pool
                    .issue_challenges(
                        conn_handle.username.clone(),
                        pubkey_openssh.to_owned(),
                        client_device_binding,
                        count,
                    )
                    .await
                {
                    Ok(issued) => {
                        let wire_list: Vec<IssuedChallengeWire> =
                            issued.into_iter().map(IssuedChallengeWire::from).collect();
                        let _ = ctrl_out_tx
                            .send(OxMessage::ZeroRttChallengeReplenish {
                                host_key_fingerprint: self
                                    .config
                                    .host_key
                                    .fingerprint_sha256()
                                    .to_owned(),
                                challenges: wire_list,
                            })
                            .await;
                    }
                    Err(e) => {
                        let _ = ctrl_out_tx
                            .send(OxMessage::ErrorNotice {
                                code: OXSSH_APP_ERR_AUTH_FAILED,
                                message: format!("0-RTT challenge issuance failed: {e}"),
                            })
                            .await;
                    }
                }
            }
            OxMessage::MultipathGroupRequest { handshake_id } => {
                self.grant_multipath_group(
                    handshake_id,
                    conn_handle,
                    primary_handshake_id,
                    primary_attempt_idx,
                    primary_mp,
                    shutdown_tx,
                    ctrl_out_tx,
                )
                .await;
            }
            OxMessage::MultipathStripe {
                group_id,
                stripe_seq,
                stream_id,
                flags,
                payload,
            } => {
                if let Some(mp) = primary_mp.as_ref()
                    && mp.group_id.0 == group_id
                {
                    let _ = mp.inbound_tx.try_send((
                        mp.path_id,
                        StripeFrame {
                            stripe_seq,
                            stream_id,
                            flags,
                            payload: Bytes::from(payload),
                        },
                    ));
                }
            }
            OxMessage::MultipathStripeAck {
                group_id,
                acked_seq,
                missing_seqs,
                ..
            } => {
                if let Some(mp) = primary_mp.as_ref()
                    && mp.group_id.0 == group_id
                {
                    let frame = stripe_control_frame_from_wire_ack(acked_seq, missing_seqs);
                    let _ = mp.inbound_tx.try_send((mp.path_id, frame));
                }
            }
            OxMessage::SessionListRequest => {
                if conn_handle.is_forward_grant_only() {
                    let _ = ctrl_out_tx
                        .send(OxMessage::ErrorNotice {
                            code: 403,
                            message: "forward-grant connection cannot list sessions".into(),
                        })
                        .await;
                    return;
                }
                let (reply, rx) = oneshot::channel();
                let _ = event_tx
                    .send(OxServerEvent::SessionList {
                        conn: conn_handle.clone(),
                        reply,
                    })
                    .await;
                let sessions = rx.await.unwrap_or_default();
                let _ = ctrl_out_tx
                    .send(OxMessage::SessionListResponse { sessions })
                    .await;
            }
            OxMessage::SessionEnd { session_id } => {
                if conn_handle.is_forward_grant_only() {
                    return;
                }
                let _ = event_tx
                    .send(OxServerEvent::SessionEnd {
                        conn: conn_handle.clone(),
                        session_id,
                    })
                    .await;
            }
            OxMessage::ReverseTcpListen {
                bind_host,
                bind_port,
            } => {
                let (reply, rx) = oneshot::channel();
                let _ = event_tx
                    .send(OxServerEvent::ReverseTcpListen {
                        conn: conn_handle.clone(),
                        bind_host,
                        bind_port,
                        reply,
                    })
                    .await;
                send_control_reply(ctrl_out_tx, rx.await).await;
            }
            OxMessage::ReverseTcpCancel {
                bind_host,
                bind_port,
            } => {
                let (reply, rx) = oneshot::channel();
                let _ = event_tx
                    .send(OxServerEvent::ReverseTcpCancel {
                        conn: conn_handle.clone(),
                        bind_host,
                        bind_port,
                        reply,
                    })
                    .await;
                send_control_reply(ctrl_out_tx, rx.await).await;
            }
            OxMessage::ReverseUdpCancel { channel_id } => {
                let (reply, rx) = oneshot::channel();
                let _ = event_tx
                    .send(OxServerEvent::ReverseUdpCancel {
                        conn: conn_handle.clone(),
                        channel_id,
                        reply,
                    })
                    .await;
                send_control_reply(ctrl_out_tx, rx.await).await;
            }
            OxMessage::StreamLocalListen {
                socket_path,
                bind_mask,
                unlink,
            } => {
                let (reply, rx) = oneshot::channel();
                let _ = event_tx
                    .send(OxServerEvent::StreamLocalListen {
                        conn: conn_handle.clone(),
                        socket_path,
                        bind_mask,
                        unlink,
                        reply,
                    })
                    .await;
                send_control_reply(ctrl_out_tx, rx.await).await;
            }
            OxMessage::StreamLocalCancel { socket_path } => {
                let (reply, rx) = oneshot::channel();
                let _ = event_tx
                    .send(OxServerEvent::StreamLocalCancel {
                        conn: conn_handle.clone(),
                        socket_path,
                        reply,
                    })
                    .await;
                send_control_reply(ctrl_out_tx, rx.await).await;
            }
            OxMessage::AgentForwardRequest => {
                if conn_handle.is_forward_grant_only() {
                    send_control_reply(
                        ctrl_out_tx,
                        Ok(OxControlReply::reject("forward-grant connection cannot request agent forwarding")),
                    )
                    .await;
                    return;
                }
                let (reply, rx) = oneshot::channel();
                let _ = event_tx.send(OxServerEvent::AgentForwardRequest { conn: conn_handle.clone(), reply }).await;
                send_control_reply(ctrl_out_tx, rx.await).await;
            }
            OxMessage::X11ForwardRequest {
                single_connection,
                auth_protocol,
                auth_cookie,
                screen_number,
            } => {
                if conn_handle.is_forward_grant_only() {
                    send_control_reply(
                        ctrl_out_tx,
                        Ok(OxControlReply::reject("forward-grant connection cannot request X11 forwarding")),
                    )
                    .await;
                    return;
                }
                let (reply, rx) = oneshot::channel();
                let _ = event_tx
                    .send(OxServerEvent::X11ForwardRequest {
                        conn: conn_handle.clone(),
                        single_connection,
                        auth_protocol,
                        auth_cookie,
                        screen_number,
                        reply,
                    })
                    .await;
                send_control_reply(ctrl_out_tx, rx.await).await;
            }
            other => {
                debug!(
                    ?other,
                    "ignoring unexpected control message on oxssh/1 server"
                );
            }
        }
    }
}
