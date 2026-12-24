use super::*;

pub(super) async fn dial_pinned_tcp_qmux_holder(
    tcp_addr: SocketAddr,
    params: &DirectHolderConnectParams,
    handshake_id: HandshakeId,
    attempt_idx: u8,
) -> Result<(OxQuicClient, Arc<watch::Sender<bool>>)> {
    let num_links = params.tcp_companion_links.max(1);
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
        return Err(OxError::Transport(format!(
            "failed establishing QMUX TCP links to direct holder {tcp_addr}"
        )));
    }

    let connect_res: Result<OxQuicClient> = async {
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

        let v_udp = Arc::new(VirtualUdpSocket::new(pool.clone(), inbound_rx, tcp_addr).await?);
        let mut endpoint = v_udp.into_quinn_endpoint(flaky_endpoint_config(), None)?;
        endpoint.set_default_client_config(quic_client_cfg);

        let sni = if params.host.is_empty() {
            "localhost"
        } else {
            params.host.as_str()
        };
        let connecting = endpoint.connect(tcp_addr, sni).map_err(|e| {
            OxError::Transport(format!("direct holder QMUX connect setup failed: {e}"))
        })?;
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
                    "direct holder at {tcp_addr} rejected QMUX during QUIC handshake"
                )));
            }
            r = tokio::time::timeout(params.connect_timeout, connecting) => {
                r.map_err(|_| {
                    OxError::Timeout(format!(
                        "direct holder QMUX handshake to {tcp_addr} timed out"
                    ))
                })?
                .map_err(map_quinn_connect_err)?
            }
        };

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
        OxQuicClient::handshake_and_auth(conn, Some(endpoint), None, opts).await
    }
    .await;

    match connect_res {
        Ok(client) => {
            let expand_links_tx = Arc::new(probe_confirmed_tx);
            let guard: Arc<dyn Any + Send + Sync> = Arc::new(UdpMuxGuard {
                pool,
                supervisors,
                _upstream: Some(Arc::clone(&expand_links_tx) as Arc<dyn Any + Send + Sync>),
            });
            client.attach_keep_alive(guard).await;
            Ok((client, expand_links_tx))
        }
        Err(e) => {
            supervisors.shutdown().await;
            let _ = pool.shutdown().await;
            Err(e)
        }
    }
}
