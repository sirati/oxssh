use super::*;

mod connect;

impl Ssh3ServerHandler {
    /// Drive a single incoming `quinn::Connection` that negotiated ALPN `"h3"`, dispatching
    /// authenticated conversations and channels through `event_tx`.
    ///
    /// Runs until the QUIC connection closes or `event_tx` is dropped.
    pub async fn handle_connection(
        &self,
        conn: quinn::Connection,
        event_tx: mpsc::Sender<Ssh3ServerEvent>,
    ) -> Result<()> {
        let peer_addr = conn.remote_address();
        let conversation_id = export_ssh3_conversation_id(&conn)?;
        let expected_path = self.config.normalized_path();

        let _h3_control = start_h3_control(&conn, LocalH3Settings::default()).await?;
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let datagram_router = DatagramRouterHandle::spawn(conn.clone(), shutdown_rx);

        // Single-owner local state: NO Mutex, NO RwLock!
        let mut conversations: HashMap<u64, AuthenticatedConversation> = HashMap::new();
        let mut active_channels: usize = 0;
        let (conv_closed_tx, mut conv_closed_rx) = mpsc::channel::<u64>(32);
        let (chan_closed_tx, mut chan_closed_rx) = mpsc::unbounded_channel::<()>();

        loop {
            tokio::select! {
                biased;
                Some(()) = chan_closed_rx.recv() => {
                    active_channels = active_channels.saturating_sub(1);
                }
                Some(closed_conv_id) = conv_closed_rx.recv() => {
                    if let Some(conv) = conversations.remove(&closed_conv_id) {
                        let _ = event_tx
                            .send(Ssh3ServerEvent::ConversationClosed {
                                conversation_id,
                                conversation_control_stream_id: closed_conv_id,
                                username: conv.username,
                            })
                            .await;
                    }
                }
                bi = conn.accept_bi() => {
                    let (mut send, mut recv) = match bi {
                        Ok(pair) => pair,
                        Err(err) => {
                            tracing::debug!(peer = %peer_addr, error = %err, "SSH3 QUIC connection closed");
                            break;
                        }
                    };

                    let stream_id = u64::from(recv.id());
                    let first_varint = match read_first_non_grease_varint(&mut recv).await {
                        Ok(Some(v)) => v,
                        Ok(None) => continue,
                        Err(err) => {
                            tracing::debug!(peer = %peer_addr, error = %err, "malformed incoming h3 stream");
                            let _ = send.reset(quinn::VarInt::from_u32(H3_REQUEST_REJECTED));
                            continue;
                        }
                    };

                    if first_varint == H3_FRAME_HEADERS {
                        let request = connect::Incoming {
                            handler: self,
                            conn: &conn,
                            peer_addr,
                            conversation_id,
                            expected_path: &expected_path,
                            datagram_router: &datagram_router,
                            conv_closed_tx: &conv_closed_tx,
                            shutdown_tx: &shutdown_tx,
                        };
                        let Some(conv) = request.establish(send, recv, &mut conversations).await else {
                            continue;
                        };

                        if event_tx
                            .send(Ssh3ServerEvent::ConversationEstablished(conv))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    } else if first_varint == SSH3_CHANNEL_SIGNAL_VALUE {
                        let header = match tokio::time::timeout(
                            HEADER_READ_TIMEOUT,
                            Ssh3ChannelHeader::read_after_signal_async(&mut recv),
                        )
                        .await
                        {
                            Ok(Ok(h)) => h,
                            Ok(Err(err)) => {
                                tracing::debug!(peer = %peer_addr, error = %err, "bad SSH3 channel header");
                                let _ = send.reset(quinn::VarInt::from_u32(H3_REQUEST_REJECTED));
                                continue;
                            }
                            Err(_) => {
                                let _ = send.reset(quinn::VarInt::from_u32(H3_REQUEST_REJECTED));
                                continue;
                            }
                        };

                        let Some(conv) = conversations
                            .get(&header.conversation_control_stream_id)
                            .cloned()
                        else {
                            tracing::warn!(
                                peer = %peer_addr,
                                conv_stream_id = header.conversation_control_stream_id,
                                "rejecting SSH3 channel for unauthenticated/unknown conversation"
                            );
                            let _ = send.reset(quinn::VarInt::from_u32(H3_REQUEST_REJECTED));
                            let _ = recv.stop(quinn::VarInt::from_u32(H3_REQUEST_REJECTED));
                            continue;
                        };

                        // Drain any completed channel leases before checking concurrency cap.
                        while chan_closed_rx.try_recv().is_ok() {
                            active_channels = active_channels.saturating_sub(1);
                        }
                        if active_channels >= self.config.max_channels_per_conn {
                            tracing::warn!(
                                peer = %peer_addr,
                                max = self.config.max_channels_per_conn,
                                "SSH3 max_channels_per_conn reached"
                            );
                            let _ = send.reset(quinn::VarInt::from_u32(H3_REQUEST_REJECTED));
                            continue;
                        }

                        match header.channel_type {
                            Ssh3ChannelType::Session => {
                                active_channels += 1;
                                let lease = Some(ChannelLease::new(chan_closed_tx.clone()));
                                let session = Ssh3ServerSession::new(stream_id, send, recv, lease);
                                if event_tx
                                    .send(Ssh3ServerEvent::SessionOpened {
                                        conversation: conv,
                                        session,
                                    })
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            Ssh3ChannelType::DirectTcpIp {
                                target_host,
                                target_port,
                                originator_host,
                                originator_port,
                            } => {
                                if let Some(ref perms) = conv.permissions
                                    && !perms.is_open_permitted(&target_host, target_port)
                                {
                                    tracing::warn!(
                                        user = %conv.username,
                                        target_host = %target_host,
                                        target_port,
                                        "direct-tcpip denied by authorized_keys permissions"
                                    );
                                    let _ = send.reset(quinn::VarInt::from_u32(H3_REQUEST_REJECTED));
                                    continue;
                                }
                                active_channels += 1;
                                let lease = Some(ChannelLease::new(chan_closed_tx.clone()));
                                let stream = Ssh3TcpStream::with_lease(stream_id, send, recv, lease);
                                if event_tx
                                    .send(Ssh3ServerEvent::DirectTcpOpened {
                                        conversation: conv,
                                        target_host,
                                        target_port,
                                        originator_host,
                                        originator_port,
                                        stream,
                                    })
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            Ssh3ChannelType::DirectUdp {
                                target_host,
                                target_port,
                                originator_host,
                                originator_port,
                            } => {
                                if let Some(ref perms) = conv.permissions
                                    && !perms.is_open_permitted(&target_host, target_port)
                                {
                                    tracing::warn!(
                                        user = %conv.username,
                                        target_host = %target_host,
                                        target_port,
                                        "direct-udp denied by authorized_keys permissions"
                                    );
                                    let _ = send.reset(quinn::VarInt::from_u32(H3_REQUEST_REJECTED));
                                    continue;
                                }
                                active_channels += 1;
                                let lease = Some(ChannelLease::new(chan_closed_tx.clone()));
                                match Ssh3UdpChannel::with_lease(
                                    conn.clone(),
                                    conv.quarter_stream_id,
                                    stream_id,
                                    send,
                                    recv,
                                    datagram_router.clone(),
                                    lease,
                                )
                                .await
                                {
                                    Ok(channel) => {
                                        if event_tx
                                            .send(Ssh3ServerEvent::DirectUdpOpened {
                                                conversation: conv,
                                                target_host,
                                                target_port,
                                                originator_host,
                                                originator_port,
                                                channel,
                                            })
                                            .await
                                            .is_err()
                                        {
                                            break;
                                        }
                                    }
                                    Err(err) => {
                                        tracing::debug!(error = %err, "failed to set up direct-udp channel");
                                    }
                                }
                            }
                            Ssh3ChannelType::AuthAgent => {
                                active_channels += 1;
                                let lease = Some(ChannelLease::new(chan_closed_tx.clone()));
                                let stream = Ssh3TcpStream::with_lease(stream_id, send, recv, lease);
                                if event_tx
                                    .send(Ssh3ServerEvent::AuthAgentOpened {
                                        conversation: conv,
                                        stream,
                                    })
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                            other => {
                                tracing::debug!(
                                    peer = %peer_addr,
                                    channel_type = %other.as_str(),
                                    "unsupported client-initiated SSH3 channel type"
                                );
                                let _ = send.reset(quinn::VarInt::from_u32(H3_NO_ERROR));
                            }
                        }
                    } else {
                        tracing::debug!(
                            peer = %peer_addr,
                            first_varint = format_args!("0x{first_varint:x}"),
                            "unexpected first varint on HTTP/3 bidirectional stream"
                        );
                        let _ = send.reset(quinn::VarInt::from_u32(H3_REQUEST_REJECTED));
                    }
                }
            }
        }

        let _ = shutdown_tx.send(true);
        // Connection loss can win the race with a per-stream close notice.
        // Retire each remaining conversation under its original exporter ID.
        for (conversation_control_stream_id, conv) in conversations {
            if event_tx
                .send(Ssh3ServerEvent::ConversationClosed {
                    conversation_id,
                    conversation_control_stream_id,
                    username: conv.username,
                })
                .await
                .is_err()
            {
                break;
            }
        }
        Ok(())
    }
}
