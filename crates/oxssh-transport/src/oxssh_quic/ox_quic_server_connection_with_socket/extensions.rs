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
}
