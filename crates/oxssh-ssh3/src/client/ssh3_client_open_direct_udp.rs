use super::*;

impl Ssh3Client {
    /// Open a `"direct-udp"` forwarding channel to `(target_host, target_port)` over
    /// QUIC datagrams tagged with `(quarter_stream_id, channel_id)`.
    pub async fn open_direct_udp(
        &self,
        target_host: &str,
        target_port: u16,
    ) -> Result<Ssh3UdpChannel> {
        let channel_type = Ssh3ChannelType::DirectUdp {
            target_host: target_host.to_owned(),
            target_port,
            originator_host: "127.0.0.1".to_owned(),
            originator_port: 0,
        };
        let (send, recv, channel_id) = self.open_channel_stream(channel_type).await?;
        Ssh3UdpChannel::new(
            self.conn.clone(),
            self.quarter_stream_id,
            channel_id,
            send,
            recv,
            self.datagram_router.clone(),
        )
        .await
    }

    /// Register a receiver for incoming server-opened `"auth-agent@openssh.com"` channels.
    ///
    /// Pair this with [`Ssh3Session::request_agent_forwarding`] on any session where the
    /// remote process should have access to the forwarded SSH agent.
    pub async fn request_agent_forwarding(&self) -> Result<mpsc::Receiver<Ssh3TcpStream>> {
        let (tx, rx) = mpsc::channel(32);
        let (ack_tx, ack_rx) = oneshot::channel();
        self.inbound_cmd_tx
            .send(InboundDispatcherCmd::SetAgentSink { tx, ack: ack_tx })
            .await
            .map_err(|_| OxError::ActorClosed("SSH3 client inbound dispatcher closed".into()))?;
        ack_rx.await.map_err(|_| {
            OxError::ActorClosed("SSH3 client inbound dispatcher dropped ack".into())
        })?;
        Ok(rx)
    }

    /// Register a receiver for incoming server-opened `"forwarded-tcpip"` and
    /// `"forwarded-udp"` reverse forwarding channels.
    pub async fn accept_forwarded_channels(&self) -> Result<mpsc::Receiver<Ssh3ForwardedChannel>> {
        let (tx, rx) = mpsc::channel(64);
        let (ack_tx, ack_rx) = oneshot::channel();
        self.inbound_cmd_tx
            .send(InboundDispatcherCmd::SetForwardSink { tx, ack: ack_tx })
            .await
            .map_err(|_| OxError::ActorClosed("SSH3 client inbound dispatcher closed".into()))?;
        ack_rx.await.map_err(|_| {
            OxError::ActorClosed("SSH3 client inbound dispatcher dropped ack".into())
        })?;
        Ok(rx)
    }

    /// Start a local loopback UDP ProxyJump bridge tunneling UDP datagrams to
    /// `(target_host, target_port)` over this SSH3 connection's QUIC datagrams (`direct-udp`).
    ///
    /// A downstream QUIC / SSH3 / OxSSH client can dial [`Ssh3UdpProxy::local_addr`] directly
    /// to hop through this bastion without TCP-over-TCP encapsulation.
    pub async fn proxy_jump_udp(
        &self,
        target_host: &str,
        target_port: u16,
    ) -> Result<Ssh3UdpProxy> {
        let udp_channel = self.open_direct_udp(target_host, target_port).await?;
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        let local_addr = socket.local_addr()?;
        let channel_id = udp_channel.channel_id();

        let (stop_tx, mut stop_rx) = watch::channel(false);
        let (udp_sender, mut udp_receiver) = udp_channel.split();

        tokio::spawn(async move {
            let mut buf = vec![0u8; 65_535];
            let mut active_peer: Option<SocketAddr> = None;

            loop {
                tokio::select! {
                    _ = stop_rx.changed() => break,
                    res = socket.recv_from(&mut buf) => {
                        match res {
                            Ok((n, peer)) => {
                                active_peer = Some(peer);
                                if let Err(err) = udp_sender.send(&buf[..n]) {
                                    tracing::debug!(error = %err, "proxy_jump_udp upstream send failed");
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    maybe_dgram = udp_receiver.recv() => {
                        let Some(dgram) = maybe_dgram else { break; };
                        if let Some(peer) = active_peer {
                            let _ = socket.send_to(&dgram, peer).await;
                        }
                    }
                }
            }
            udp_receiver.close();
        });

        Ok(Ssh3UdpProxy {
            local_addr,
            channel_id,
            stop_tx,
        })
    }

    pub(super) async fn open_channel_stream(
        &self,
        channel_type: Ssh3ChannelType,
    ) -> Result<(quinn::SendStream, quinn::RecvStream, u64)> {
        let (mut send, recv) =
            self.conn.open_bi().await.map_err(|e| {
                OxError::Transport(format!("failed to open SSH3 channel stream: {e}"))
            })?;
        let channel_id = u64::from(send.id());
        let header = Ssh3ChannelHeader {
            conversation_control_stream_id: self.conversation_control_stream_id,
            channel_type,
            max_packet_size: self.max_packet_size,
        };
        let encoded = header.encode_to_bytes()?;
        send.write_all(&encoded)
            .await
            .map_err(|e| OxError::Transport(format!("failed to write SSH3 channel header: {e}")))?;
        Ok((send, recv, channel_id))
    }
}

impl Drop for Ssh3Client {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
    }
}
