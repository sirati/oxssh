use super::*;

pub(super) fn spawn_client_inbound_dispatcher(
    conn: quinn::Connection,
    expected_conv_stream_id: u64,
    quarter_stream_id: u64,
    datagram_router: DatagramRouterHandle,
    mut cmd_rx: mpsc::Receiver<InboundDispatcherCmd>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        let mut agent_sink: Option<mpsc::Sender<Ssh3TcpStream>> = None;
        let mut forward_sink: Option<mpsc::Sender<Ssh3ForwardedChannel>> = None;

        loop {
            tokio::select! {
                biased;
                _ = shutdown_rx.changed() => break,
                cmd = cmd_rx.recv() => {
                    let Some(cmd) = cmd else { break; };
                    match cmd {
                        InboundDispatcherCmd::SetAgentSink { tx, ack } => {
                            agent_sink = Some(tx);
                            let _ = ack.send(());
                        }
                        InboundDispatcherCmd::SetForwardSink { tx, ack } => {
                            forward_sink = Some(tx);
                            let _ = ack.send(());
                        }
                    }
                }
                bi = conn.accept_bi() => {
                    let (mut send, mut recv) = match bi {
                        Ok(pair) => pair,
                        Err(_) => break,
                    };
                    let channel_id = u64::from(recv.id());
                    let Ok(Some(signal)) = read_varint_async(&mut recv).await else {
                        let _ = send.reset(quinn::VarInt::from_u32(H3_NO_ERROR));
                        continue;
                    };
                    if signal != SSH3_CHANNEL_SIGNAL_VALUE {
                        let _ = send.reset(quinn::VarInt::from_u32(H3_NO_ERROR));
                        continue;
                    }
                    let Ok(header) = Ssh3ChannelHeader::read_after_signal_async(&mut recv).await else {
                        let _ = send.reset(quinn::VarInt::from_u32(H3_NO_ERROR));
                        continue;
                    };
                    if header.conversation_control_stream_id != expected_conv_stream_id {
                        let _ = send.reset(quinn::VarInt::from_u32(H3_NO_ERROR));
                        continue;
                    }

                    match header.channel_type {
                        Ssh3ChannelType::AuthAgent => {
                            if let Some(ref tx) = agent_sink {
                                let stream = Ssh3TcpStream::new(channel_id, send, recv);
                                let _ = tx.send(stream).await;
                            } else {
                                let _ = send.reset(quinn::VarInt::from_u32(H3_NO_ERROR));
                            }
                        }
                        Ssh3ChannelType::ForwardedTcpIp {
                            connected_host,
                            connected_port,
                            originator_host,
                            originator_port,
                        } => {
                            if let Some(ref tx) = forward_sink {
                                let stream = Ssh3TcpStream::new(channel_id, send, recv);
                                let _ = tx.send(Ssh3ForwardedChannel::Tcp {
                                    connected_host,
                                    connected_port,
                                    originator_host,
                                    originator_port,
                                    stream,
                                }).await;
                            } else {
                                let _ = send.reset(quinn::VarInt::from_u32(H3_NO_ERROR));
                            }
                        }
                        Ssh3ChannelType::ForwardedUdp {
                            connected_host,
                            connected_port,
                            originator_host,
                            originator_port,
                        } => {
                            if let Some(ref tx) = forward_sink {
                                if let Ok(channel) = Ssh3UdpChannel::new(
                                    conn.clone(),
                                    quarter_stream_id,
                                    channel_id,
                                    send,
                                    recv,
                                    datagram_router.clone(),
                                ).await {
                                    let _ = tx.send(Ssh3ForwardedChannel::Udp {
                                        connected_host,
                                        connected_port,
                                        originator_host,
                                        originator_port,
                                        channel,
                                    }).await;
                                }
                            } else {
                                let _ = send.reset(quinn::VarInt::from_u32(H3_NO_ERROR));
                            }
                        }
                        _ => {
                            let _ = send.reset(quinn::VarInt::from_u32(H3_NO_ERROR));
                        }
                    }
                }
            }
        }
    });
}
