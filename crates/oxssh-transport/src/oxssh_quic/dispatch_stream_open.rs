use super::*;

pub(super) async fn send_reject_hello(
    send: &mut quinn::SendStream,
    duplicate_winner: bool,
    reason: &str,
) -> Result<()> {
    write_message(
        send,
        &OxMessage::ServerHello {
            version: OXSSH_PROTO_VERSION,
            accepted: false,
            duplicate_winner,
            capabilities: Capabilities::default(),
            server_time_ms: now_unix_ms(),
            banner: Some(reason.to_owned()),
            resumed_session: None,
        },
    )
    .await
}

pub(super) async fn send_control_reply(
    ctrl_out_tx: &mpsc::Sender<OxMessage>,
    reply: std::result::Result<OxControlReply, oneshot::error::RecvError>,
) {
    let r = reply.unwrap_or_else(|_| OxControlReply::reject("backend dropped reply"));
    let _ = ctrl_out_tx
        .send(OxMessage::ChannelResponse {
            ok: r.ok,
            bound_port: r.bound_port,
            message: r.message,
        })
        .await;
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn dispatch_stream_open(
    hdr: OxMessage,
    conn_handle: OxServerConnectionHandle,
    conn: quinn::Connection,
    demux: DatagramDemuxHandle,
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    event_tx: mpsc::Sender<OxServerEvent>,
    adaptive_socket: Option<watch::Receiver<Option<Arc<AdaptiveRedundancySocket>>>>,
) {
    let ev = match hdr {
        OxMessage::ForwardLease { request } => {
            set_stream_priority(&send, StreamPriority::Forward);
            OxServerEvent::ForwardLease {
                conn: conn_handle,
                request,
                stream: OxByteStream::new(send, recv),
            }
        }
        OxMessage::SessionOpen { name, persist } => {
            set_stream_priority(&send, StreamPriority::Shell);
            OxServerEvent::SessionOpen {
                conn: conn_handle,
                name,
                persist,
                send,
                recv,
            }
        }
        OxMessage::SessionResume {
            session_id,
            resume_secret,
            last_acked_offset,
        } => {
            set_stream_priority(&send, StreamPriority::Shell);
            OxServerEvent::SessionResume {
                conn: conn_handle,
                session_id,
                resume_secret,
                last_acked_offset,
                send,
                recv,
            }
        }
        OxMessage::DirectTcpOpen {
            target_host,
            target_port,
            origin_host,
            origin_port,
        } => {
            set_stream_priority(&send, StreamPriority::Forward);
            OxServerEvent::DirectTcpOpen {
                conn: conn_handle,
                target_host,
                target_port,
                origin_host,
                origin_port,
                recv,
                responder: OxChannelResponder::new(send),
            }
        }
        OxMessage::StdioForwardOpen {
            target_host,
            target_port,
        } => {
            set_stream_priority(&send, StreamPriority::Forward);
            OxServerEvent::StdioForwardOpen {
                conn: conn_handle,
                target_host,
                target_port,
                recv,
                responder: OxChannelResponder::new(send),
            }
        }
        OxMessage::DirectUdpOpen {
            channel_id,
            target_host,
            target_port,
        } => {
            set_stream_priority(&send, StreamPriority::Forward);
            OxServerEvent::DirectUdpOpen {
                conn: conn_handle,
                channel_id,
                target_host,
                target_port,
                responder: OxUdpChannelResponder {
                    channel_id,
                    conn,
                    demux,
                    send: Some(send),
                    recv: Some(recv),
                    adaptive_socket,
                },
            }
        }
        OxMessage::ReverseUdpListen {
            channel_id,
            bind_host,
            bind_port,
        } => {
            set_stream_priority(&send, StreamPriority::Forward);
            OxServerEvent::ReverseUdpListen {
                conn: conn_handle,
                channel_id,
                bind_host,
                bind_port,
                responder: OxUdpChannelResponder {
                    channel_id,
                    conn,
                    demux,
                    send: Some(send),
                    recv: Some(recv),
                    adaptive_socket,
                },
            }
        }
        OxMessage::StreamLocalOpen { socket_path } => {
            set_stream_priority(&send, StreamPriority::Forward);
            OxServerEvent::StreamLocalOpen {
                conn: conn_handle,
                socket_path,
                recv,
                responder: OxChannelResponder::new(send),
            }
        }
        OxMessage::TunnelOpen { mode, unit } => {
            set_stream_priority(&send, StreamPriority::Tunnel);
            OxServerEvent::TunnelOpen {
                conn: conn_handle,
                mode,
                unit,
                recv,
                responder: OxChannelResponder::new(send),
            }
        }
        OxMessage::ProxyJumpUdpOpen {
            channel_id,
            target_host,
            target_port,
        } => {
            set_stream_priority(&send, StreamPriority::Forward);
            OxServerEvent::ProxyJumpUdpOpen {
                conn: conn_handle,
                channel_id,
                target_host,
                target_port,
                responder: OxUdpChannelResponder {
                    channel_id,
                    conn,
                    demux,
                    send: Some(send),
                    recv: Some(recv),
                    adaptive_socket,
                },
            }
        }
        OxMessage::RichTransportOpen { mode, max_rx_ram } => {
            set_stream_priority(&send, StreamPriority::Shell);
            OxServerEvent::RichTransportOpen {
                conn: conn_handle,
                mode,
                max_rx_ram,
                send,
                recv,
            }
        }
        OxMessage::TrustedRelayOpen {
            transfer_id,
            target_host,
            target_port,
            ticket,
            custody_ram_bytes,
        } => {
            set_stream_priority(&send, StreamPriority::Bulk);
            OxServerEvent::TrustedRelayOpen {
                conn: conn_handle,
                transfer_id,
                target_host,
                target_port,
                ticket,
                custody_ram_bytes,
                send,
                recv,
            }
        }
        _ => {
            let mut s = send;
            let _ = write_message(
                &mut s,
                &OxMessage::ChannelResponse {
                    ok: false,
                    bound_port: None,
                    message: "unexpected stream header".into(),
                },
            )
            .await;
            let _ = s.finish();
            return;
        }
    };

    let _ = event_tx.send(ev).await;
}

pub(super) fn intersect_capabilities(a: Capabilities, b: Capabilities) -> Capabilities {
    a.intersect(b)
}

// ============================================================================
// Reusable Server-Side Bastion Forwarding Helpers (TCP & UDP ProxyJump)
// ============================================================================

/// Helper for `oxssh-server` and bastion handlers: dial `(target_host, target_port)` over TCP,
/// accept the `OxChannelResponder`, and bridge bidirectionally until EOF.
pub async fn serve_direct_tcp_relay(
    target_host: &str,
    target_port: u16,
    recv: quinn::RecvStream,
    responder: OxChannelResponder,
) -> Result<()> {
    let mut tcp = match TcpStream::connect((target_host, target_port)).await {
        Ok(s) => s,
        Err(e) => {
            responder
                .reject(format!(
                    "TCP connect to {target_host}:{target_port} failed: {e}"
                ))
                .await;
            return Err(OxError::Io(e));
        }
    };
    let _ = tcp.set_nodelay(true);
    let send = responder.accept(None, "direct-tcp connected").await?;
    let mut quic_stream = OxByteStream::new(send, recv);
    let _ = tokio::io::copy_bidirectional_with_sizes(
        &mut quic_stream,
        &mut tcp,
        256 * 1024,
        256 * 1024,
    )
    .await;
    let _ = quic_stream.finish();
    Ok(())
}
