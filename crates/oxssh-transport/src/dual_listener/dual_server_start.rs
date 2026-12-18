use super::*;

impl DualServer {
    /// Start a [`DualServer`] and return its handle plus [`DualServerBackends`] receivers.
    pub async fn start(config: DualServerConfig) -> Result<(Self, DualServerBackends)> {
        let depth = config.event_queue_depth.max(32);
        let (ox_quic_tx, ox_quic_rx) = mpsc::channel(depth);
        let (ssh3_tx, ssh3_rx) = mpsc::channel(depth);
        let (ssh2_tx, ssh2_rx) = mpsc::channel(depth);

        let server = Self::start_with_senders(
            config,
            DualServerSenders {
                ox_quic_tx,
                ssh3_tx,
                ssh2_tx,
            },
        )
        .await?;

        Ok((
            server,
            DualServerBackends {
                ox_quic_rx,
                ssh3_rx,
                ssh2_rx,
            },
        ))
    }

    /// Start a [`DualServer`] delivering protocol events into caller-provided `mpsc::Sender`s.
    pub async fn start_with_senders(
        config: DualServerConfig,
        senders: DualServerSenders,
    ) -> Result<Self> {
        if !config.udp_enabled && !config.tcp_enabled {
            return Err(OxError::Config(
                "DualServer requires at least one of udp_enabled or tcp_enabled".into(),
            ));
        }

        let ddos = DdosHandle::spawn(config.ddos.clone());
        let (stop_accept_tx, _) = watch::channel(false);
        let (force_disconnect_tx, _) = watch::channel(false);
        let active_ssh2_count = Arc::new(AtomicUsize::new(0));
        let (active_ssh2_tx, active_ssh2_rx) = watch::channel(0usize);
        let mut accept_tasks = Vec::new();
        let mut aux_tasks = Vec::new();

        // Bind TCP and UDP onto the EXACT same port (even when listen_addr.port() == 0).
        let policy = config
            .ssh2
            .as_ref()
            .and_then(|ssh| ssh.server_policy.as_ref());
        let ipv6_only = policy.is_some_and(|p| p.ipv6_only);
        let (tcp_listener, udp_socket, local_addr) = bind_shared_tcp_udp(
            config.listen_addr,
            config.tcp_enabled,
            config.udp_enabled,
            ipv6_only,
        )?;

        let tcp_addr = tcp_listener.as_ref().and_then(|l| l.local_addr().ok());
        let udp_addr = udp_socket.as_ref().and_then(|s| s.local_addr().ok());

        // ---- 1. UDP QUIC Endpoint + AdaptiveRedundancySocket + Persistent Stateless Reset Key ----
        let (quic_endpoint, ox_quic_server, mux_bridge) = if let Some(ref udp_sock) = udp_socket {
            let reset_key = match &config.stateless_reset_key_dir {
                Some(dir) => load_or_create_stateless_reset_key(dir)?,
                None => {
                    let mut key = [0u8; 64];
                    rand::rng().fill_bytes(&mut key);
                    key
                }
            };

            let mut ep_cfg = flaky_endpoint_config();
            ep_cfg.reset_key(Arc::new(hmac::Key::new(hmac::HMAC_SHA256, &reset_key)));

            let server_tls = build_server_tls_config_with_pq(
                &config.host_key,
                &ServerTlsOptions {
                    alpn_protocols: config.alpn_protocols.clone(),
                    server_names: config.tls_server_names.clone(),
                    enable_zero_rtt: true,
                },
                config.require_post_quantum,
            )?;
            let mut transport_cfg = crate::oxssh_transport_config(
                config.enable_bbr,
                config.quic_idle_timeout_secs,
                config.quic_keepalive_secs,
            );
            // Provide full bulk-sidecar datagram buffering (allocated lazily per connection).
            transport_cfg
                .datagram_receive_buffer_size(Some(quinn_bulk::BULK_DATAGRAM_BUFFER_BYTES));
            transport_cfg.datagram_send_buffer_size(quinn_bulk::BULK_DATAGRAM_BUFFER_BYTES);
            let transport = Arc::new(transport_cfg);
            let quic_server_cfg = build_server_config(server_tls, transport)?;

            let endpoint = quinn::Endpoint::new_with_abstract_socket(
                ep_cfg,
                Some(quic_server_cfg.clone()),
                Arc::clone(udp_sock) as Arc<dyn quinn::AsyncUdpSocket>,
                Arc::new(quinn::TokioRuntime),
            )?;

            let ox_server = config.ox_quic.clone().map(OxQuicServer::new);
            let ssh3_handler = config.ssh3.clone().map(Ssh3ServerHandler::new);

            let udp_task = spawn_udp_accept_loop(
                endpoint.clone(),
                quic_server_cfg,
                Arc::clone(udp_sock),
                ddos.clone(),
                ox_server.clone(),
                ssh3_handler,
                senders.ox_quic_tx.clone(),
                senders.ssh3_tx.clone(),
                config.quic_handshake_timeout,
                stop_accept_tx.subscribe(),
            );
            accept_tasks.push(udp_task);

            let bridge = if config.tcp_enabled {
                let target_udp = normalize_loopback_target(udp_addr.unwrap_or(local_addr));
                Some(MuxServerBridge::spawn(MuxServerConfig::new(target_udp)))
            } else {
                None
            };

            (Some(endpoint), ox_server, bridge)
        } else {
            (None, None, None)
        };

        // ---- 2. TCP Demultiplexing Listener ("SSH-" vs "QMUX" vs garbage) ----
        if let Some(listener) = tcp_listener {
            let peek_timeout = policy
                .map(|p| p.login_grace_time_secs)
                .filter(|&secs| secs != 0)
                .map_or(config.tcp_peek_timeout, |secs| {
                    config.tcp_peek_timeout.min(Duration::from_secs(secs))
                });
            let (ssh2_server, permit_reg_tx) = if let Some(ssh2_cfg) = config.ssh2.clone() {
                let (internal_tx, internal_rx) = mpsc::channel(config.event_queue_depth.max(32));
                let (reg_tx, reg_rx) = mpsc::channel::<(ConnectionId, StartupPermit)>(256);
                let server = Ssh2Server::with_event_sender(ssh2_cfg, internal_tx)?;
                aux_tasks.push(spawn_ssh2_permit_tracker(
                    internal_rx,
                    reg_rx,
                    senders.ssh2_tx.clone(),
                    ddos.clone(),
                ));
                (Some(server), Some(reg_tx))
            } else {
                (None, None)
            };

            let tcp_task = spawn_tcp_accept_loop(
                listener,
                ddos.clone(),
                ssh2_server,
                permit_reg_tx,
                mux_bridge.clone(),
                peek_timeout,
                stop_accept_tx.subscribe(),
                force_disconnect_tx.subscribe(),
                Arc::clone(&active_ssh2_count),
                active_ssh2_tx.clone(),
            );
            accept_tasks.push(tcp_task);
        }

        info!(
            %local_addr,
            udp = ?udp_addr,
            tcp = ?tcp_addr,
            "DualServer listening"
        );

        Ok(Self {
            local_addr,
            udp_addr,
            tcp_addr,
            ddos,
            adaptive_socket: udp_socket,
            quic_endpoint,
            ox_quic_server,
            mux_bridge,
            stop_accept_tx,
            force_disconnect_tx,
            active_ssh2_count,
            active_ssh2_rx,
            accept_tasks,
            aux_tasks,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn udp_addr(&self) -> Option<SocketAddr> {
        self.udp_addr
    }

    pub fn tcp_addr(&self) -> Option<SocketAddr> {
        self.tcp_addr
    }

    pub fn ddos(&self) -> &DdosHandle {
        &self.ddos
    }

    pub fn adaptive_socket(&self) -> Option<&Arc<AdaptiveRedundancySocket>> {
        self.adaptive_socket.as_ref()
    }

    pub fn quic_endpoint(&self) -> Option<&quinn::Endpoint> {
        self.quic_endpoint.as_ref()
    }

    pub fn ox_quic_server(&self) -> Option<&OxQuicServer> {
        self.ox_quic_server.as_ref()
    }

    pub fn mux_bridge(&self) -> Option<&MuxServerBridgeHandle> {
        self.mux_bridge.as_ref()
    }

    /// Number of currently active TCP SSHv2 sessions owned by this listener.
    pub fn active_ssh2_connections(&self) -> usize {
        self.active_ssh2_count.load(Ordering::Acquire)
    }

    /// Lock-free watch receiver notified whenever the active SSHv2 session count changes.
    pub fn active_ssh2_rx(&self) -> watch::Receiver<usize> {
        self.active_ssh2_rx.clone()
    }

    /// Immediately stop accepting new TCP and UDP connections and release listening sockets so a
    /// successor `oxsshd` can bind the exact same port right away, WITHOUT disconnecting already
    /// active SSHv2 sessions.
    pub async fn stop_accepting(&mut self) {
        let _ = self.stop_accept_tx.send(true);
        if let Some(ep) = self.quic_endpoint.take() {
            ep.close(0u32.into(), b"server stopping listeners");
        }
        self.adaptive_socket = None;
        if let Some(bridge) = self.mux_bridge.take() {
            let _ = bridge.shutdown().await;
        }
        for t in self.accept_tasks.drain(..) {
            let _ = tokio::time::timeout(Duration::from_secs(2), t).await;
        }
    }

    /// Stop accepting new connections immediately (freeing listening ports), allow active SSHv2
    /// sessions up to `ssh2_drain_timeout` to finish cleanly without resetting their TCP streams,
    /// and then cleanly disconnect any remaining sessions and shut down.
    pub async fn shutdown_with_ssh2_drain(mut self, ssh2_drain_timeout: Duration) {
        self.stop_accepting().await;

        if !ssh2_drain_timeout.is_zero() && self.active_ssh2_connections() > 0 {
            let mut rx = self.active_ssh2_rx.clone();
            let _ = tokio::time::timeout(ssh2_drain_timeout, async {
                while *rx.borrow() > 0 {
                    if rx.changed().await.is_err() {
                        break;
                    }
                }
            })
            .await;
        }

        let _ = self.force_disconnect_tx.send(true);
        for t in self.aux_tasks.drain(..) {
            let _ = tokio::time::timeout(Duration::from_secs(2), t).await;
        }
        self.ddos.shutdown().await;
    }

    /// Gracefully shut down UDP/TCP listeners, QUIC endpoint, `MuxServerBridge`, and `DdosActor`.
    pub async fn shutdown(self) {
        self.shutdown_with_ssh2_drain(Duration::ZERO).await;
    }
}

impl Drop for DualServer {
    fn drop(&mut self) {
        let _ = self.stop_accept_tx.send(true);
        let _ = self.force_disconnect_tx.send(true);
        if let Some(ref ep) = self.quic_endpoint {
            ep.close(0u32.into(), b"server dropped");
        }
    }
}
