use super::*;

pub(super) async fn dial_quic_over_mux_tls_only(
    tcp_addr: SocketAddr,
    params: ConnectParams,
    alpn_protocols: Vec<Vec<u8>>,
    num_links: usize,
) -> Result<RawMuxQuicHandshake> {
    let num_links = num_links.max(1);
    let token = random_session_token();
    let (pool, inbound_rx) = MuxPool::spawn(MuxPoolConfig {
        num_links,
        ..MuxPoolConfig::default()
    })?;

    let (probe_confirmed_tx, probe_confirmed_rx) = watch::channel(false);
    let (qmux_rejected_tx, mut qmux_rejected_rx) = watch::channel(false);

    let connector = Arc::new(ProbeGatedTcpMuxConnector {
        addr: tcp_addr,
        session_token: token,
        total_slots: num_links as u16,
        connect_timeout: params.connect_timeout,
        probe_confirmed_rx,
        qmux_rejected_tx,
    });
    let supervisors = spawn_link_supervisors_with_config(
        pool.clone(),
        connector,
        num_links,
        SupervisorConfig {
            max_concurrent_connects: Some(8),
            ..SupervisorConfig::default()
        },
    );

    let link_ready = tokio::select! {
        biased;
        res = qmux_rejected_rx.changed() => {
            if res.is_ok() && *qmux_rejected_rx.borrow() {
                false
            } else {
                pool.wait_for_links(1, params.connect_timeout).await >= 1
            }
        }
        up = pool.wait_for_links(1, params.connect_timeout) => up >= 1,
    };
    if !link_ready || *qmux_rejected_rx.borrow() {
        supervisors.shutdown().await;
        let _ = pool.shutdown().await;
        return Err(OxError::Protocol(format!(
            "peer at {tcp_addr} did not accept QMUX"
        )));
    }

    let tls_res: Result<(quinn::Connection, quinn::Endpoint, Option<String>)> = async {
        let (client_tls, mut verified_rx) = build_client_tls_config_with_pq(
            ClientTlsOptions {
                target_host: params.host.clone(),
                target_port: params.effective_quic_port(),
                known_hosts: params.known_hosts.clone(),
                policy: params.host_key_policy,
                prompt_callback: params.quic_host_key_prompt.clone(),
                alpn_protocols,
                enable_zero_rtt: true,
            },
            params.require_post_quantum,
        )?;

        let transport = Arc::new(crate::oxssh_transport_config(
            params.enable_bbr,
            params.idle_timeout_secs,
            params.keepalive_secs,
        ));
        let quic_client_cfg = build_client_config(client_tls, transport)?;

        let v_udp = Arc::new(VirtualUdpSocket::new(pool.clone(), inbound_rx, tcp_addr).await?);
        let mut endpoint = v_udp.into_quinn_endpoint(flaky_endpoint_config(), None)?;
        endpoint.set_default_client_config(quic_client_cfg);

        let sni = if params.host.is_empty() {
            "localhost"
        } else {
            params.host.as_str()
        };
        let connecting = endpoint
            .connect(tcp_addr, sni)
            .map_err(|e| OxError::Transport(format!("QMUX QUIC connect setup failed: {e}")))?;

        let conn = tokio::select! {
            biased;
            () = async {
                loop {
                    if *qmux_rejected_rx.borrow() {
                        return;
                    }
                    if qmux_rejected_rx.changed().await.is_err() {
                        std::future::pending::<()>().await;
                    }
                }
            } => {
                return Err(OxError::Protocol(format!(
                    "peer at {tcp_addr} rejected QMUX during QUIC handshake"
                )));
            }
            r = tokio::time::timeout(params.connect_timeout, connecting) => {
                r.map_err(|_| OxError::Timeout(format!("QMUX QUIC handshake to {tcp_addr} timed out")))?
                    .map_err(map_quinn_connect_err)?
            }
        };

        let host_key_status = persist_verified_host_if_needed(&mut verified_rx, &params);
        Ok((conn, endpoint, host_key_status))
    }
    .await;

    match tls_res {
        Ok((conn, endpoint, host_key_status)) => {
            // Keep extra slots 1..N gated (only 1 TCP link open on slot 0) until promoted to
            // primary (`complete_mux_quic_primary`) or ~2s UDP failover activates!
            let expand_links_tx = Arc::new(probe_confirmed_tx);
            let guard = Arc::new(UdpMuxGuard {
                pool: pool.clone(),
                supervisors,
                _upstream: Some(Arc::clone(&expand_links_tx) as Arc<dyn Any + Send + Sync>),
            });
            Ok(RawMuxQuicHandshake {
                conn,
                endpoint,
                pool,
                expand_links_tx,
                guard,
                host_key_status,
                qmux_links: num_links,
            })
        }
        Err(e) => {
            supervisors.shutdown().await;
            let _ = pool.shutdown().await;
            Err(e)
        }
    }
}

pub(super) async fn resolve_direct_holder_addrs(
    params: &DirectHolderConnectParams,
    port: u16,
) -> Result<Vec<SocketAddr>> {
    let mut specs = Vec::with_capacity(1 + params.alt_targets.len());
    specs.push(parse_target_spec(params.effective_dial_host(), port)?);
    for raw in &params.alt_targets {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(mut spec) = parse_target_spec(trimmed, port) {
            // Direct survival ports live on the holder's ephemeral high port, not alt_target's SSH port.
            spec.port = Some(port);
            specs.push(spec);
        }
    }
    let family = address_family_filter(params.address_family);
    let resolved = resolve_all_targets(&specs, port, family).await?;
    let mut addrs = Vec::with_capacity(resolved.len().min(MAX_CONCURRENT_DIAL_ENDPOINTS));
    for item in resolved {
        if !addrs.contains(&item.addr) {
            addrs.push(item.addr);
            if addrs.len() >= MAX_CONCURRENT_DIAL_ENDPOINTS {
                break;
            }
        }
    }
    if addrs.is_empty() {
        return Err(OxError::Transport(format!(
            "DNS lookup returned no addresses for direct holder {}:{port}",
            params.effective_dial_host()
        )));
    }
    Ok(addrs)
}

pub(super) fn direct_holder_auth_config(params: &DirectHolderConnectParams) -> OxAuthConfig {
    let mut auth = OxAuthConfig::new(params.username.clone());
    auth.pubkey_auth = false;
    auth.password_auth = false;
    auth.kbd_interactive_auth = false;
    auth.session_resume = Some((params.session_id, params.resume_secret.clone()));
    auth
}

pub(super) async fn dial_pinned_udp_holder(
    udp_addr: SocketAddr,
    params: &DirectHolderConnectParams,
    handshake_id: HandshakeId,
    attempt_idx: u8,
) -> Result<OxQuicClient> {
    let local_bind = match params.local_bind_addr {
        Some(bind) if bind.is_ipv6() == udp_addr.is_ipv6() => bind,
        _ if udp_addr.is_ipv6() => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        _ => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
    };
    let mut red_cfg = RedundancyConfig::client();
    if let RedundancyMode::Fixed(n) = params.redundancy_mode
        && n >= 1
    {
        red_cfg.initial_factor = n;
    }
    let sock = AdaptiveRedundancySocket::bind(local_bind, red_cfg)?;
    apply_redundancy_mode(&sock, params.redundancy_mode);

    let client_tls = build_pinned_client_tls_config_with_pq(
        params.holder_cert_sha256,
        vec![ALPN_OXSSH_V1.to_vec()],
        params.require_post_quantum,
    )?;
    let transport = Arc::new(crate::oxssh_transport_config(
        params.enable_bbr,
        params.idle_timeout_secs,
        params.keepalive_secs,
    ));
    let quic_client_cfg = build_client_config(client_tls, transport)?;

    let mut endpoint = quinn::Endpoint::new_with_abstract_socket(
        flaky_endpoint_config(),
        None,
        Arc::clone(&sock) as Arc<dyn quinn::AsyncUdpSocket>,
        Arc::new(quinn::TokioRuntime),
    )?;
    endpoint.set_default_client_config(quic_client_cfg);

    let sni = if params.host.is_empty() {
        "localhost"
    } else {
        params.host.as_str()
    };
    let connecting = endpoint
        .connect(udp_addr, sni)
        .map_err(|e| OxError::Transport(format!("direct holder UDP connect setup failed: {e}")))?;

    let conn = tokio::time::timeout(params.connect_timeout, connecting)
        .await
        .map_err(|_| {
            OxError::Timeout(format!(
                "direct holder UDP handshake to {udp_addr} timed out"
            ))
        })?
        .map_err(map_quinn_connect_err)?;

    let opts = OxHandshakeOptions {
        handshake_id,
        attempt_idx,
        capabilities: params.capabilities,
        multipath_policy: SplitPolicy::Auto,
        auth: direct_holder_auth_config(params),
        zero_rtt: None,
        prebuilt_zero_rtt_envelope: None,
        forward_secret_zero_rtt_envelopes: None,
        forward_secret_zero_rtt_builder: None,
        timeout: params.connect_timeout,
    };
    OxQuicClient::handshake_and_auth(conn, Some(endpoint), Some(sock), opts).await
}
