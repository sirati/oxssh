use super::*;

impl DirectSurvivalServer {
    /// Bind ephemeral UDP + TCP sockets, generate an ephemeral self-signed TLS 1.3 cert,
    /// and start accepting authenticated `SessionResume` connections for `cfg.handle`.
    pub async fn start(cfg: DirectSurvivalConfig) -> Result<Self> {
        let (tcp_listener, udp_sock) = bind_ephemeral_survival_sockets(cfg.bind_ip)?;
        let tcp_addr = tcp_listener.local_addr()?;
        let udp_addr = udp_sock.local_addr()?;

        let (server_tls, holder_cert_sha256) = build_pinned_server_tls_config_with_pq(
            vec![ALPN_OXSSH_V1.to_vec()],
            &["localhost".to_owned()],
            cfg.require_post_quantum,
        )?;

        let transport = Arc::new(oxssh_transport::oxssh_transport_config(true, 300, 15));
        let quic_srv_cfg = build_server_config(server_tls, transport)?;
        let quic_endpoint = quinn::Endpoint::new_with_abstract_socket(
            flaky_endpoint_config(),
            Some(quic_srv_cfg),
            Arc::clone(&udp_sock) as Arc<dyn quinn::AsyncUdpSocket>,
            Arc::new(quinn::TokioRuntime),
        )?;

        let target_udp = normalize_loopback_target(udp_addr);
        let mux_bridge = MuxServerBridge::spawn(MuxServerConfig::new(target_udp));

        let mut ddos_cfg = DdosConfig::default();
        ddos_cfg.penalties.enabled = false;
        let ddos = DdosHandle::spawn(ddos_cfg);

        let (shutdown_tx, _) = watch::channel(false);
        let endpoint_info = DirectSurvivalEndpoint {
            direct_udp_port: udp_addr.port(),
            direct_tcp_port: tcp_addr.port(),
            holder_cert_sha256,
        };

        let tasks = vec![
            spawn_direct_tcp_qmux_loop(tcp_listener, mux_bridge.clone(), shutdown_tx.subscribe()),
            spawn_direct_udp_quic_loop(
                quic_endpoint.clone(),
                ddos.clone(),
                cfg,
                endpoint_info,
                shutdown_tx.subscribe(),
            ),
        ];

        Ok(Self {
            endpoint_info,
            udp_addr,
            tcp_addr,
            quic_endpoint,
            mux_bridge,
            ddos,
            shutdown_tx,
            tasks,
        })
    }

    pub fn endpoint_info(&self) -> DirectSurvivalEndpoint {
        self.endpoint_info
    }

    pub fn udp_addr(&self) -> SocketAddr {
        self.udp_addr
    }

    pub fn tcp_addr(&self) -> SocketAddr {
        self.tcp_addr
    }

    /// Gracefully shut down the direct survival listener and free its ephemeral ports.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        self.quic_endpoint
            .close(quinn::VarInt::from_u32(OXSSH_APP_ERR_OK), b"session ended");
        let _ = self.mux_bridge.shutdown().await;
        for t in self.tasks.drain(..) {
            let _ = tokio::time::timeout(Duration::from_secs(2), t).await;
        }
        self.ddos.shutdown().await;
    }
}

impl Drop for DirectSurvivalServer {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        self.quic_endpoint
            .close(quinn::VarInt::from_u32(OXSSH_APP_ERR_OK), b"holder dropped");
    }
}

pub(super) fn bind_tcp_ephemeral(addr: SocketAddr) -> Result<TcpListener> {
    let sock = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    let _ = sock.set_reuse_address(true);
    if addr.is_ipv6() && addr.ip().is_unspecified() {
        let _ = sock.set_only_v6(false);
    }
    sock.bind(&addr.into())?;
    sock.listen(64)?;
    sock.set_nonblocking(true)?;
    let std_listener: std::net::TcpListener = sock.into();
    Ok(TcpListener::from_std(std_listener)?)
}

pub(super) fn bind_ephemeral_survival_sockets(
    preferred_ip: Option<IpAddr>,
) -> Result<(TcpListener, Arc<AdaptiveRedundancySocket>)> {
    let candidate_ips: Vec<IpAddr> = match preferred_ip {
        Some(ip) => vec![ip],
        None => vec![
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        ],
    };

    let mut last_err: Option<OxError> = None;
    for ip in candidate_ips {
        let tcp = match bind_tcp_ephemeral(SocketAddr::new(ip, 0)) {
            Ok(l) => l,
            Err(e) => {
                last_err = Some(e);
                continue;
            }
        };
        let bound_tcp = tcp.local_addr()?;
        // Try matching the same ephemeral port on UDP first, then fall back to any ephemeral UDP port.
        match AdaptiveRedundancySocket::bind(bound_tcp, RedundancyConfig::server()).or_else(|_| {
            AdaptiveRedundancySocket::bind(SocketAddr::new(ip, 0), RedundancyConfig::server())
        }) {
            Ok(udp) => return Ok((tcp, udp)),
            Err(e) => {
                last_err = Some(OxError::Io(e));
            }
        }
    }

    Err(last_err.unwrap_or_else(|| {
        OxError::Transport("failed to bind ephemeral direct survival sockets".into())
    }))
}

pub(super) fn normalize_loopback_target(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(v4) if v4.ip().is_unspecified() => {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), v4.port())
        }
        SocketAddr::V6(v6) if v6.ip().is_unspecified() => {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), v6.port())
        }
        other => other,
    }
}

pub(super) fn spawn_direct_tcp_qmux_loop(
    listener: TcpListener,
    mux_bridge: MuxServerBridgeHandle,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let (mut stream, peer_addr) = match accepted {
                        Ok(pair) => pair,
                        Err(e) => {
                            debug!(error = %e, "direct survival TCP accept failed");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            continue;
                        }
                    };
                    let _ = stream.set_nodelay(true);
                    let bridge = mux_bridge.clone();
                    tokio::spawn(async move {
                        let mut magic = [0u8; 4];
                        if tokio::time::timeout(DIRECT_TCP_PEEK_TIMEOUT, stream.read_exact(&mut magic))
                            .await
                            .ok()
                            .and_then(|r| r.ok())
                            .is_none()
                        {
                            return;
                        }
                        if &magic == TCP_MAGIC_QMUX
                            && let Err(e) = bridge.accept_after_magic(stream).await
                        {
                            debug!(%peer_addr, error = %e, "direct survival QMUX link failed");
                        }
                    });
                }
            }
        }
    })
}

pub(super) fn spawn_direct_udp_quic_loop(
    endpoint: quinn::Endpoint,
    ddos: DdosHandle,
    cfg: DirectSurvivalConfig,
    endpoint_info: DirectSurvivalEndpoint,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                maybe_incoming = endpoint.accept() => {
                    let Some(incoming) = maybe_incoming else {
                        break;
                    };
                    let peer_addr = incoming.remote_address();
                    let ddos_c = ddos.clone();
                    let cfg_c = cfg.clone();
                    let conn_shutdown = shutdown_rx.clone();

                    tokio::spawn(async move {
                        let Ok(connecting) = incoming.accept() else {
                            return;
                        };
                        let Ok(Ok(conn)) =
                            tokio::time::timeout(DIRECT_LOGIN_GRACE, connecting).await
                        else {
                            return;
                        };
                        if negotiated_alpn(&conn).as_deref() != Some(ALPN_OXSSH_V1) {
                            conn.close(
                                quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL),
                                b"unsupported ALPN",
                            );
                            return;
                        }
                        if let Err(e) = handle_direct_holder_connection(
                            conn,
                            ddos_c,
                            cfg_c,
                            endpoint_info,
                            conn_shutdown,
                        )
                        .await
                        {
                            debug!(%peer_addr, error = %e, "direct survival connection ended");
                        }
                    });
                }
            }
        }
    })
}
