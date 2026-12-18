use super::*;
mod tcp;

/// Inbound server-opened `forwarded-tcpip` channel (from `-R`).
pub struct InboundForwardedTcpip {
    pub connected_address: String,
    pub connected_port: u16,
    pub originator_address: String,
    pub originator_port: u16,
    pub stream: ChannelStream<client::Msg>,
}

impl fmt::Debug for InboundForwardedTcpip {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InboundForwardedTcpip")
            .field("connected_address", &self.connected_address)
            .field("connected_port", &self.connected_port)
            .field("originator_address", &self.originator_address)
            .field("originator_port", &self.originator_port)
            .finish()
    }
}

/// Inbound server-opened `forwarded-streamlocal@openssh.com` channel (from `-R` Unix socket).
pub struct InboundForwardedStreamLocal {
    pub socket_path: String,
    pub stream: ChannelStream<client::Msg>,
}

impl fmt::Debug for InboundForwardedStreamLocal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InboundForwardedStreamLocal")
            .field("socket_path", &self.socket_path)
            .finish()
    }
}

/// Inbound server-opened `auth-agent@openssh.com` channel (when manually handled).
pub struct InboundAgentChannel {
    pub stream: ChannelStream<client::Msg>,
    pub session_binding: Option<AgentSessionBinding>,
}

/// Inbound server-opened `x11` channel.
pub struct InboundX11Channel {
    pub originator_address: String,
    pub originator_port: u16,
    pub stream: ChannelStream<client::Msg>,
}

/// Active remote TCP port forward (`-R`) registered with the server.
pub struct RemoteTcpipForward {
    client: Ssh2Client,
    bind_host: String,
    bound_port: u16,
    inbound_rx: mpsc::Receiver<InboundForwardedTcpip>,
}

impl RemoteTcpipForward {
    pub fn bind_host(&self) -> &str {
        &self.bind_host
    }

    pub fn bound_port(&self) -> u16 {
        self.bound_port
    }

    /// Receive the next inbound forwarded TCP connection from the server.
    pub async fn accept(&mut self) -> Option<InboundForwardedTcpip> {
        self.inbound_rx.recv().await
    }

    /// Consume this handle and yield the underlying `mpsc::Receiver`.
    pub fn into_receiver(self) -> mpsc::Receiver<InboundForwardedTcpip> {
        self.inbound_rx
    }

    /// Cancel the remote forwarding listener on the server.
    pub async fn cancel(self) -> Result<()> {
        self.client
            .cancel_remote_tcpip(&self.bind_host, self.bound_port)
            .await
    }
}

/// Active remote Unix domain socket forward (`-R`) registered with the server.
pub struct RemoteStreamLocalForward {
    client: Ssh2Client,
    socket_path: String,
    inbound_rx: mpsc::Receiver<InboundForwardedStreamLocal>,
}

impl RemoteStreamLocalForward {
    pub fn socket_path(&self) -> &str {
        &self.socket_path
    }

    pub async fn accept(&mut self) -> Option<InboundForwardedStreamLocal> {
        self.inbound_rx.recv().await
    }

    pub fn into_receiver(self) -> mpsc::Receiver<InboundForwardedStreamLocal> {
        self.inbound_rx
    }

    pub async fn cancel(self) -> Result<()> {
        self.client
            .cancel_remote_streamlocal(&self.socket_path)
            .await
    }
}

impl Ssh2Client {
    /// Open a `"direct-tcpip"` forwarding channel and return it as a bidirectional `ChannelStream`
    /// (used for `-L`, `-D`, `-W`, ProxyJump, and `oxssh-udpmux`).
    pub async fn open_direct_tcpip(
        &self,
        target_host: &str,
        target_port: u16,
        origin_host: &str,
        origin_port: u16,
    ) -> Result<ChannelStream<client::Msg>> {
        let ch = self
            .open_direct_tcpip_channel(target_host, target_port, origin_host, origin_port)
            .await?;
        Ok(ch.into_stream())
    }

    /// Open a raw `"direct-tcpip"` `russh::Channel` (useful when splitting lock-free into
    /// `(BoxRead, BoxWrite)`).
    pub async fn open_direct_tcpip_channel(
        &self,
        target_host: &str,
        target_port: u16,
        origin_host: &str,
        origin_port: u16,
    ) -> Result<Channel<client::Msg>> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(ClientCmd::OpenDirectTcpip {
                target_host: target_host.to_owned(),
                target_port,
                origin_host: origin_host.to_owned(),
                origin_port,
                reply,
            })
            .await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor dropped reply".into()))?
    }

    /// Open a `"direct-streamlocal@openssh.com"` Unix domain socket forwarding channel (`-L`).
    pub async fn open_direct_streamlocal(
        &self,
        socket_path: &str,
    ) -> Result<ChannelStream<client::Msg>> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(ClientCmd::OpenDirectStreamLocal {
                socket_path: socket_path.to_owned(),
                reply,
            })
            .await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor closed".into()))?;
        let ch = rx
            .await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor dropped reply".into()))??;
        Ok(ch.into_stream())
    }

    /// Request remote Unix domain socket forwarding (`-R` streamlocal).
    pub async fn listen_remote_streamlocal(
        &self,
        socket_path: &str,
    ) -> Result<RemoteStreamLocalForward> {
        let (tx, rx) = mpsc::channel(128);
        let (ack_tx, ack_rx) = oneshot::channel();
        self.router_tx
            .send(RouterCmd::RegisterStreamLocal {
                socket_path: socket_path.to_owned(),
                tx,
                ack: ack_tx,
            })
            .await
            .map_err(|_| OxError::ActorClosed("inbound router closed".into()))?;
        let _ = ack_rx.await;

        let (reply, reply_rx) = oneshot::channel();
        if self
            .cmd_tx
            .send(ClientCmd::StreamLocalForward {
                socket_path: socket_path.to_owned(),
                reply,
            })
            .await
            .is_err()
        {
            let (u_tx, u_rx) = oneshot::channel();
            let _ = self
                .router_tx
                .send(RouterCmd::UnregisterStreamLocal {
                    socket_path: socket_path.to_owned(),
                    ack: u_tx,
                })
                .await;
            let _ = u_rx.await;
            return Err(OxError::ActorClosed("SSH2 client actor closed".into()));
        }

        match reply_rx.await {
            Ok(Ok(())) => Ok(RemoteStreamLocalForward {
                client: self.clone(),
                socket_path: socket_path.to_owned(),
                inbound_rx: rx,
            }),
            Ok(Err(e)) => {
                let (u_tx, u_rx) = oneshot::channel();
                let _ = self
                    .router_tx
                    .send(RouterCmd::UnregisterStreamLocal {
                        socket_path: socket_path.to_owned(),
                        ack: u_tx,
                    })
                    .await;
                let _ = u_rx.await;
                Err(e)
            }
            Err(_) => Err(OxError::ActorClosed(
                "SSH2 client actor dropped streamlocal reply".into(),
            )),
        }
    }

    /// Cancel a previously registered remote Unix domain socket forward.
    pub async fn cancel_remote_streamlocal(&self, socket_path: &str) -> Result<()> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(ClientCmd::CancelStreamLocalForward {
                socket_path: socket_path.to_owned(),
                reply,
            })
            .await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor closed".into()))?;
        let res = rx
            .await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor dropped reply".into()))?;

        let (ack_tx, ack_rx) = oneshot::channel();
        let _ = self
            .router_tx
            .send(RouterCmd::UnregisterStreamLocal {
                socket_path: socket_path.to_owned(),
                ack: ack_tx,
            })
            .await;
        let _ = ack_rx.await;
        res
    }

    /// Install a manual receiver for server-opened `auth-agent@openssh.com` channels
    /// (overrides automatic agent relay).
    pub async fn register_agent_receiver(&self) -> Result<mpsc::Receiver<InboundAgentChannel>> {
        let (tx, rx) = mpsc::channel(64);
        let (ack, ack_rx) = oneshot::channel();
        self.router_tx
            .send(RouterCmd::SetAgentReceiver { tx, ack })
            .await
            .map_err(|_| OxError::ActorClosed("inbound router closed".into()))?;
        let _ = ack_rx.await;
        Ok(rx)
    }

    /// Install a receiver for server-opened `x11` channels.
    pub async fn register_x11_receiver(&self) -> Result<mpsc::Receiver<InboundX11Channel>> {
        let (tx, rx) = mpsc::channel(64);
        let (ack, ack_rx) = oneshot::channel();
        self.router_tx
            .send(RouterCmd::SetX11Receiver { tx, ack })
            .await
            .map_err(|_| OxError::ActorClosed("inbound router closed".into()))?;
        let _ = ack_rx.await;
        Ok(rx)
    }
}
