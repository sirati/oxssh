use super::*;

impl OxQuicClient {
    /// Open a direct UDP forwarding channel (`-L udp:...`) over QUIC datagrams + stream fallback.
    pub async fn open_direct_udp(
        &self,
        target_host: &str,
        target_port: u16,
    ) -> Result<OxUdpChannel> {
        let channel_id = self.next_udp_channel_id.fetch_add(1, Ordering::Relaxed);
        let (send, recv, bound_port) = self
            .open_stream_with_response(
                StreamPriority::Forward,
                OxMessage::DirectUdpOpen {
                    channel_id,
                    target_host: target_host.to_owned(),
                    target_port,
                },
            )
            .await?;
        OxUdpChannel::spawn(
            channel_id,
            bound_port,
            self.conn.clone(),
            self.demux.clone(),
            send,
            recv,
            Some(self.socket_rx.clone()),
        )
        .await
    }

    /// Request remote UDP port forwarding (`-R udp:...`) over QUIC datagrams + stream fallback.
    pub async fn listen_reverse_udp(
        &self,
        bind_host: &str,
        bind_port: u16,
    ) -> Result<OxUdpChannel> {
        let channel_id = self.next_udp_channel_id.fetch_add(1, Ordering::Relaxed);
        let (send, recv, bound_port) = self
            .open_stream_with_response(
                StreamPriority::Forward,
                OxMessage::ReverseUdpListen {
                    channel_id,
                    bind_host: bind_host.to_owned(),
                    bind_port,
                },
            )
            .await?;
        OxUdpChannel::spawn(
            channel_id,
            bound_port.or(if bind_port != 0 {
                Some(bind_port)
            } else {
                None
            }),
            self.conn.clone(),
            self.demux.clone(),
            send,
            recv,
            Some(self.socket_rx.clone()),
        )
        .await
    }

    /// Cancel a previously registered remote UDP listener.
    pub async fn cancel_reverse_udp(&self, channel_id: u32) -> Result<()> {
        self.demux.unregister_nonblocking(channel_id);
        let (ok, _, message) = ask(&self.ctrl_tx, |reply| ClientControlCmd::ChannelRpc {
            msg: OxMessage::ReverseUdpCancel { channel_id },
            reply,
        })
        .await??;
        if ok {
            Ok(())
        } else {
            Err(OxError::Protocol(message))
        }
    }

    /// Open a direct Unix domain socket forwarding stream (`StreamLocalOpen`).
    pub async fn open_streamlocal(&self, socket_path: &str) -> Result<OxByteStream> {
        let (send, recv, _) = self
            .open_stream_with_response(
                StreamPriority::Forward,
                OxMessage::StreamLocalOpen {
                    socket_path: socket_path.to_owned(),
                },
            )
            .await?;
        Ok(OxByteStream::new(send, recv))
    }

    /// Request remote Unix domain socket forwarding (`StreamLocalListen`).
    pub async fn listen_streamlocal(
        &self,
        socket_path: &str,
        bind_mask: u32,
        unlink: bool,
    ) -> Result<OxReverseStreamLocalListener> {
        let (tx, rx) = mpsc::channel(128);
        let (ack, ack_rx) = oneshot::channel();
        self.inbound_tx
            .send(ClientInboundCmd::RegisterStreamLocal {
                socket_path: socket_path.to_owned(),
                tx,
                ack,
            })
            .await
            .map_err(|_| OxError::ActorClosed("inbound stream dispatcher closed".into()))?;
        let _ = ack_rx.await;

        let (ok, _, message) = ask(&self.ctrl_tx, |reply| ClientControlCmd::ChannelRpc {
            msg: OxMessage::StreamLocalListen {
                socket_path: socket_path.to_owned(),
                bind_mask,
                unlink,
            },
            reply,
        })
        .await??;
        if !ok {
            let _ = self
                .inbound_tx
                .send(ClientInboundCmd::UnregisterStreamLocal {
                    socket_path: socket_path.to_owned(),
                })
                .await;
            return Err(OxError::PermissionDenied(message));
        }

        Ok(OxReverseStreamLocalListener {
            client: self.clone(),
            socket_path: socket_path.to_owned(),
            rx,
        })
    }

    /// Cancel a previously registered remote Unix domain socket listener.
    pub async fn cancel_streamlocal(&self, socket_path: &str) -> Result<()> {
        let _ = self
            .inbound_tx
            .send(ClientInboundCmd::UnregisterStreamLocal {
                socket_path: socket_path.to_owned(),
            })
            .await;
        let (ok, _, message) = ask(&self.ctrl_tx, |reply| ClientControlCmd::ChannelRpc {
            msg: OxMessage::StreamLocalCancel {
                socket_path: socket_path.to_owned(),
            },
            reply,
        })
        .await??;
        if ok {
            Ok(())
        } else {
            Err(OxError::Protocol(message))
        }
    }

    /// Request SSH agent forwarding (`StreamPriority::Agent`) and return receiver for server-opened
    /// agent channels.
    pub async fn request_agent_forwarding(&self) -> Result<mpsc::Receiver<OxByteStream>> {
        let (tx, rx) = mpsc::channel(64);
        let (ack, ack_rx) = oneshot::channel();
        self.inbound_tx
            .send(ClientInboundCmd::SetAgentSink { tx, ack })
            .await
            .map_err(|_| OxError::ActorClosed("inbound stream dispatcher closed".into()))?;
        let _ = ack_rx.await;

        let (ok, _, message) = ask(&self.ctrl_tx, |reply| ClientControlCmd::ChannelRpc {
            msg: OxMessage::AgentForwardRequest,
            reply,
        })
        .await??;
        if !ok {
            return Err(OxError::PermissionDenied(message));
        }
        Ok(rx)
    }

    /// Request X11 forwarding (`StreamPriority::X11`) and return receiver for server-opened X11
    /// channels.
    pub async fn request_x11_forwarding(
        &self,
        single_connection: bool,
        auth_protocol: &str,
        auth_cookie: &str,
        screen_number: u32,
    ) -> Result<mpsc::Receiver<OxX11Channel>> {
        let (tx, rx) = mpsc::channel(64);
        let (ack, ack_rx) = oneshot::channel();
        self.inbound_tx
            .send(ClientInboundCmd::SetX11Sink { tx, ack })
            .await
            .map_err(|_| OxError::ActorClosed("inbound stream dispatcher closed".into()))?;
        let _ = ack_rx.await;

        let (ok, _, message) = ask(&self.ctrl_tx, |reply| ClientControlCmd::ChannelRpc {
            msg: OxMessage::X11ForwardRequest {
                single_connection,
                auth_protocol: auth_protocol.to_owned(),
                auth_cookie: auth_cookie.to_owned(),
                screen_number,
            },
            reply,
        })
        .await??;
        if !ok {
            return Err(OxError::PermissionDenied(message));
        }
        Ok(rx)
    }

    /// Open a TUN/TAP Layer 3/2 tunnel channel (`-w`, `StreamPriority::Tunnel`).
    pub async fn open_tunnel(
        &self,
        mode: TunnelMode,
        unit: Option<u32>,
    ) -> Result<OxTunnelChannel> {
        let (send, recv, _) = self
            .open_stream_with_response(StreamPriority::Tunnel, OxMessage::TunnelOpen { mode, unit })
            .await?;
        Ok(OxTunnelChannel::new(send, recv))
    }
}
