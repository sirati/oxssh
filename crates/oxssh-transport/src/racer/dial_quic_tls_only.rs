use super::*;

/// Complete UDP socket binding, QUIC TLS 1.3 handshake, and SSH host-key verification to
/// `quic_addr`, stopping BEFORE sending `ClientHello` or invoking any user auth prompts.
pub(super) async fn dial_quic_tls_only(
    quic_addr: SocketAddr,
    params: ConnectParams,
    alpn_protocols: Vec<Vec<u8>>,
    enable_early_redundancy: bool,
) -> Result<RawQuicHandshake> {
    let local_bind = match params.local_bind_addr {
        Some(bind) if bind.is_ipv6() == quic_addr.is_ipv6() => bind,
        _ if quic_addr.is_ipv6() => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        _ => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
    };

    let mut red_cfg = if enable_early_redundancy {
        RedundancyConfig::client()
    } else {
        RedundancyConfig::disabled()
    };
    if let RedundancyMode::Fixed(n) = params.redundancy_mode
        && n >= 1
    {
        red_cfg.initial_factor = n;
    }

    let sock = AdaptiveRedundancySocket::bind(local_bind, red_cfg)?;
    if let RedundancyMode::Fixed(n) = params.redundancy_mode
        && n >= 1
    {
        sock.pin_redundancy_factor(Some(n));
    }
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
    tracing::trace!(
        target: "oxssh_diag::d3",
        "QUIC transport config ({}): bbr={}, idle_timeout={}s, keepalive={}s, redundancy={:?}, require_pq={}",
        quic_addr,
        params.enable_bbr,
        params.idle_timeout_secs,
        params.keepalive_secs,
        params.redundancy_mode,
        params.require_post_quantum
    );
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
        .connect(quic_addr, sni)
        .map_err(|e| OxError::Transport(format!("QUIC connect setup failed: {e}")))?;

    let conn = tokio::time::timeout(params.connect_timeout, connecting)
        .await
        .map_err(|_| OxError::Timeout(format!("QUIC handshake to {quic_addr} timed out")))?
        .map_err(map_quinn_connect_err)?;

    let host_key_status = persist_verified_host_if_needed(&mut verified_rx, &params);

    Ok(RawQuicHandshake {
        conn,
        endpoint,
        sock,
        host_key_status,
    })
}

pub(super) async fn complete_quic_primary(
    raw: RawQuicHandshake,
    params: &mut ConnectParams,
    handshake_id: HandshakeId,
    attempt_idx: u8,
) -> Result<RacedConnection> {
    let RawQuicHandshake {
        conn,
        endpoint,
        sock,
        host_key_status,
    } = raw;
    let alpn = negotiated_alpn(&conn);
    match alpn.as_deref() {
        Some(a) if a == ALPN_OXSSH_V1 => {
            apply_redundancy_mode(&sock, params.redundancy_mode);
            let opts = OxHandshakeOptions {
                handshake_id,
                attempt_idx,
                capabilities: params.effective_capabilities(),
                multipath_policy: split_policy_from_multipath_mode(params.multipath_mode),
                auth: params.ox_auth_config(),
                zero_rtt: params.zero_rtt.clone(),
                prebuilt_zero_rtt_envelope: params.prebuilt_zero_rtt_envelope.clone(),
                forward_secret_zero_rtt_envelopes: params.forward_secret_zero_rtt_envelopes.clone(),
                forward_secret_zero_rtt_builder: params.forward_secret_zero_rtt_builder.take(),
                timeout: params.connect_timeout,
            };
            let mut client =
                OxQuicClient::handshake_and_auth(conn, Some(endpoint), Some(sock), opts).await?;
            if let Some(status) = host_key_status {
                client = client.with_host_key_status(status);
            }
            Ok(RacedConnection::OxQuic(client))
        }
        Some(a) if a == ALPN_HTTP3 => {
            if matches!(params.redundancy_mode, RedundancyMode::Auto) {
                sock.set_enabled(false);
            } else {
                apply_redundancy_mode(&sock, params.redundancy_mode);
            }
            let ssh3 = connect_ssh3_with_fallback(conn.clone(), params).await?;
            keep_alive_until_quic_closed(conn, Arc::new((endpoint, sock)));
            Ok(RacedConnection::Ssh3(ssh3))
        }
        other => {
            conn.close(0u32.into(), b"unexpected ALPN");
            Err(OxError::Protocol(format!(
                "server negotiated unsupported ALPN: {:?}",
                other.map(|b| String::from_utf8_lossy(b).into_owned())
            )))
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_sibling_bonding_task(
    client: OxQuicClient,
    primary_addr: SocketAddr,
    group_id: oxssh_multipath::MultipathGroupId,
    group_secret: [u8; 32],
    primary_path_id: PathId,
    redundancy_mode: RedundancyMode,
    bond_window: Duration,
    mut quic_rx: mpsc::Receiver<(SocketAddr, Result<RawQuicHandshake>)>,
    cancel_tls_tx: watch::Sender<bool>,
) {
    tokio::spawn(async move {
        let _ = primary_path_id;
        let mut attempt_counter: u8 = 1;
        let mut seen_addrs = HashSet::new();
        seen_addrs.insert(primary_addr);
        let mut shutdown_rx = client.shutdown_rx();
        let deadline = tokio::time::Instant::now() + bond_window;

        loop {
            tokio::select! {
                biased;
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = tokio::time::sleep_until(deadline) => {
                    break;
                }
                maybe_sib = quic_rx.recv() => {
                    let Some((sib_addr, sib_res)) = maybe_sib else {
                        break;
                    };
                    let Ok(sib) = sib_res else {
                        continue;
                    };
                    if !seen_addrs.insert(sib_addr) {
                        sib.conn.close(0u32.into(), b"duplicate multipath remote addr");
                        continue;
                    }
                    if negotiated_alpn(&sib.conn).as_deref() != Some(ALPN_OXSSH_V1) {
                        sib.conn.close(0u32.into(), b"non-oxssh sibling");
                        continue;
                    }
                    apply_redundancy_mode(&sib.sock, redundancy_mode);
                    let pid = client.allocate_sibling_path_id();
                    let attempt_idx = attempt_counter;
                    attempt_counter = attempt_counter.saturating_add(1);

                    match client
                        .attach_sibling_path(
                            sib.conn,
                            Some(sib.endpoint),
                            Some(sib.sock),
                            pid,
                            group_id,
                            group_secret,
                            attempt_idx,
                        )
                        .await
                    {
                        Ok(active_paths) => {
                            debug!(
                                target: "oxssh_diag::d1",
                                "Bonded sibling multipath QUIC endpoint ({}, active_paths={}).",
                                sib_addr,
                                active_paths
                            );
                        }
                        Err(e) => {
                            debug!(
                                target: "oxssh_diag::d2",
                                "Sibling multipath QUIC bonding skipped ({}): {}",
                                sib_addr,
                                e
                            );
                        }
                    }
                }
            }
        }
        let _ = cancel_tls_tx.send(true);
    });
}
