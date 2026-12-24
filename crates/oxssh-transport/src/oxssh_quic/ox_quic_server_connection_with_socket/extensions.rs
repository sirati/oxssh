use super::*;

impl OxQuicServer {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn negotiate_stream_extensions(
        &self,
        conn_h: &OxServerConnectionHandle,
        conn_c: &quinn::Connection,
        primary_handshake_id: HandshakeId,
        bulk_shutdown: watch::Receiver<bool>,
        ev_tx: &mpsc::Sender<OxServerEvent>,
        extensions: Vec<String>,
        mut send: quinn::SendStream,
    ) {
        let (reply_tx, reply_rx) = oneshot::channel();
        let answer = if ev_tx
            .send(OxServerEvent::ExtensionNegotiate {
                conn: conn_h.clone(),
                extensions,
                reply: reply_tx,
            })
            .await
            .is_ok()
        {
            tokio::time::timeout(Duration::from_secs(5), reply_rx)
                .await
                .ok()
                .and_then(|r| r.ok())
                .unwrap_or_else(ExtensionNegotiateAnswer::empty)
        } else {
            ExtensionNegotiateAnswer::empty()
        };

        let bulk_grant = if answer
            .supported
            .iter()
            .any(|ext| ext == EXT_BULK_TRANSPORT_V1)
        {
            match export_oxssh_auth_secret(conn_c) {
                Ok(exporter_main) => self
                    .bulk_registry
                    .issue_grant(
                        conn_c.rtt(),
                        bulk_shutdown,
                        conn_h.conn_id,
                        primary_handshake_id.0,
                        exporter_main,
                        conn_h.username.clone(),
                        conn_h.peer_addr,
                        answer.max_rx_ram_bytes,
                        answer.max_datagram_bytes,
                    )
                    .await
                    .ok(),
                Err(_) => None,
            }
        } else {
            None
        };

        let _ = write_message(
            &mut send,
            &OxMessage::ExtensionNegotiateReply {
                supported: answer.supported,
                bulk_grant,
            },
        )
        .await;
        let _ = send.finish();
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn handle_accepted_bi_stream(
        &self,
        conn_h: OxServerConnectionHandle,
        conn_c: quinn::Connection,
        primary_handshake_id: HandshakeId,
        bulk_shutdown: watch::Receiver<bool>,
        ev_tx: mpsc::Sender<OxServerEvent>,
        demux_c: DatagramDemuxHandle,
        sock_rx_c: Option<watch::Receiver<Option<Arc<AdaptiveRedundancySocket>>>>,
        ddos: DdosHandle,
        grant_failures: Arc<GrantFailureBudget>,
        mut send: quinn::SendStream,
        mut recv: quinn::RecvStream,
    ) {
        use oxssh_proto::StreamHeader::{ForwardGrantBind, ForwardGrantCtrl, Lease, Message};
        let res = tokio::time::timeout(
            Duration::from_secs(10),
            oxssh_proto::read_stream_header(&mut recv),
        )
        .await;
        match res {
            Ok(Ok(Message(OxMessage::ZeroRttSessionChallengeRequest {
                session_id,
                resume_secret,
                client_device_binding,
                requested_count,
            }))) => {
                if conn_h.is_forward_grant_only() {
                    let _ = write_message(
                        &mut send,
                        &OxMessage::ErrorNotice {
                            code: OXSSH_APP_ERR_AUTH_FAILED,
                            message: "forward-grant connection cannot request session challenges"
                                .into(),
                        },
                    )
                    .await;
                    let _ = send.finish();
                    return;
                }
                self.handle_session_zero_rtt_challenge_request(
                    &conn_h,
                    session_id,
                    resume_secret,
                    client_device_binding,
                    requested_count,
                    send,
                    &ev_tx,
                )
                .await;
            }
            Ok(Ok(Message(OxMessage::ExtensionNegotiate { extensions }))) => {
                self.negotiate_stream_extensions(
                    &conn_h,
                    &conn_c,
                    primary_handshake_id,
                    bulk_shutdown,
                    &ev_tx,
                    extensions,
                    send,
                )
                .await;
            }
            Ok(Ok(ForwardGrantCtrl(ctrl))) => {
                self.handle_forward_grant_ctrl(&conn_h, &ddos, &grant_failures, ctrl, send)
                    .await;
            }
            Ok(Ok(ForwardGrantBind(bind))) => {
                self.handle_forward_grant_bind(&conn_h, &ddos, &grant_failures, bind, send)
                    .await;
            }
            Ok(Ok(Lease(request))) => {
                set_stream_priority(&send, StreamPriority::Forward);
                conn_h
                    .dispatch_lease(request, OxByteStream::new(send, recv))
                    .await;
            }
            Ok(Ok(Message(hdr))) => {
                dispatch_stream_open(
                    hdr, conn_h, conn_c, demux_c, send, recv, ev_tx, sock_rx_c,
                )
                .await;
            }
            _ => {
                let _ = send.reset(quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL));
            }
        }
    }
}
