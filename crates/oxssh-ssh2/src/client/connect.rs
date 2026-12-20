use super::*;

impl Ssh2Client {
    /// Connect to an SSHv2 server over TCP and complete the post-quantum KEX and
    /// `known_hosts` host key verification.
    pub async fn connect_tcp<A: ToSocketAddrs>(addr: A, config: Ssh2ClientConfig) -> Result<Self> {
        let stream = tokio::time::timeout(config.connect_timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| {
                OxError::Timeout(format!(
                    "SSH2 TCP connect timed out for {}:{}",
                    config.host, config.port
                ))
            })??;
        let peer_addr = stream.peer_addr().ok();
        if config.nodelay
            && let Err(e) = stream.set_nodelay(true)
        {
            warn!(error = %e, "failed to set TCP_NODELAY on SSH2 client socket");
        }
        let mut client = Self::connect_stream(stream, config).await?;
        client.peer_addr = peer_addr;
        Ok(client)
    }

    /// Connect to an SSHv2 server over any pre-connected bidirectional async stream
    /// (TCP, ProxyJump `direct-tcpip` / QUIC stream, `ProxyCommand` pipe, or duplex stream).
    pub async fn connect_stream<S>(stream: S, config: Ssh2ClientConfig) -> Result<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        tracing::trace!(
            target: "oxssh_diag::d3",
            "SSHv2 connect_stream ({}:{}): client_id={}, timeout={}s, require_pq={}, known_hosts_entries={}",
            config.host,
            config.port,
            config.client_id,
            config.connect_timeout.as_secs(),
            config.require_post_quantum,
            config.known_hosts.entries().len()
        );
        let russh_cfg = config.to_russh_config()?;
        let (host_key_err_tx, mut host_key_err_rx) = oneshot::channel();
        let (handshake_tx, handshake_rx) = watch::channel(None);
        let (banner_tx, banner_rx) = watch::channel(None);
        let (disconnect_tx, disconnect_rx) = watch::channel(None);
        let (auth_summary_tx, auth_summary_rx) = watch::channel(None);
        let (inbound_tx, inbound_rx) = mpsc::channel(128);

        let router_tx = InboundRouterActor::spawn(
            config.forward_agent.clone(),
            config.require_agent_session_bind,
            inbound_rx,
        );

        let handler = OxClientHandler {
            host: config.host.clone(),
            port: config.port,
            host_key_policy: config.host_key_policy,
            known_hosts: config.known_hosts.clone(),
            known_hosts_write_path: config.known_hosts_write_path.clone(),
            hash_known_hosts: config.hash_known_hosts,
            host_key_prompt: config.host_key_prompt.clone(),
            require_post_quantum: config.require_post_quantum,
            allow_agent_forward: config.forward_agent.is_some()
                || config.allow_manual_agent_channels,
            allow_x11_forward: config.allow_x11_forwarding,
            verified_host_key: None,
            host_key_status: None,
            host_key_error_tx: Some(host_key_err_tx),
            handshake_tx,
            banner_tx,
            disconnect_tx,
            inbound_tx,
        };

        let handle = match tokio::time::timeout(
            config.connect_timeout,
            client::connect_stream(russh_cfg, stream, handler),
        )
        .await
        {
            Ok(Ok(h)) => h,
            Ok(Err(e)) => {
                if let Ok(detailed) = host_key_err_rx.try_recv() {
                    return Err(detailed);
                }
                return Err(map_russh_error(e));
            }
            Err(_) => {
                return Err(OxError::Timeout(format!(
                    "SSH2 handshake timed out for {}:{}",
                    config.host, config.port
                )));
            }
        };

        let binding = handle.agent_session_binding().cloned();
        let has_agent_session_binding = binding.is_some();
        let _ = router_tx.send(RouterCmd::SetSessionBinding(binding)).await;

        let cmd_tx = ClientActor::spawn(handle, config.host, auth_summary_tx, &config.known_hosts);

        Ok(Self {
            cmd_tx,
            router_tx,
            handshake_rx,
            banner_rx,
            disconnect_rx,
            auth_summary_rx,
            peer_addr: None,
            has_agent_session_binding,
        })
    }

    /// Attach the resolved remote socket address when connecting over a pre-connected `TcpStream`.
    pub fn with_peer_addr(mut self, addr: SocketAddr) -> Self {
        self.peer_addr = Some(addr);
        self
    }

    /// Remote TCP peer address if connected over TCP.
    pub fn peer_addr(&self) -> Option<SocketAddr> {
        self.peer_addr
    }

    /// Return the completed authentication summary if `authenticate` succeeded.
    pub fn auth_summary(&self) -> Option<AuthSummary> {
        self.auth_summary_rx.borrow().clone()
    }

    /// Connect over TCP and run the full OpenSSH authentication sequence.
    pub async fn connect_tcp_and_authenticate<A: ToSocketAddrs>(
        addr: A,
        config: Ssh2ClientConfig,
        auth: &Ssh2AuthConfig,
    ) -> Result<(Self, AuthSummary)> {
        let client = Self::connect_tcp(addr, config).await?;
        let summary = client.authenticate(auth).await?;
        Ok((client, summary))
    }

    /// Connect over a pre-connected stream and run the full OpenSSH authentication sequence.
    pub async fn connect_stream_and_authenticate<S>(
        stream: S,
        config: Ssh2ClientConfig,
        auth: &Ssh2AuthConfig,
    ) -> Result<(Self, AuthSummary)>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let client = Self::connect_stream(stream, config).await?;
        let summary = client.authenticate(auth).await?;
        Ok((client, summary))
    }

    /// Return the negotiated algorithms and verified server host key from KEX.
    pub fn connection_info(&self) -> Option<Ssh2ConnectionInfo> {
        self.handshake_rx
            .borrow()
            .as_ref()
            .map(|h| Ssh2ConnectionInfo {
                negotiated: h.negotiated.clone(),
                server_host_key: h.server_host_key.clone(),
                has_agent_session_binding: self.has_agent_session_binding,
                remote_sshid: h.remote_sshid.clone(),
                host_key_status: h.host_key_status.clone(),
            })
    }

    /// Return the authentication banner sent by the server, if any.
    pub fn auth_banner(&self) -> Option<String> {
        self.banner_rx.borrow().clone()
    }

    /// Return the disconnect reason once the connection has terminated.
    pub fn disconnect_reason(&self) -> Option<String> {
        self.disconnect_rx.borrow().clone()
    }

    /// True if the underlying client actor or SSH connection has closed.
    pub fn is_closed(&self) -> bool {
        self.cmd_tx.is_closed() || self.disconnect_rx.borrow().is_some()
    }
}
