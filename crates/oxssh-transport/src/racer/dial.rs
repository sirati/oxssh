use super::*;

pub(super) async fn dial_quic_attempt(
    quic_addr: SocketAddr,
    params: ConnectParams,
    handshake_id: HandshakeId,
    attempt_idx: u8,
    alpn_protocols: Vec<Vec<u8>>,
    enable_early_redundancy: bool,
) -> Result<RacedConnection> {
    let RawQuicHandshake {
        conn,
        endpoint,
        sock,
        host_key_status,
    } = dial_quic_tls_only(
        quic_addr,
        params.clone(),
        alpn_protocols,
        enable_early_redundancy,
    )
    .await?;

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
                forward_secret_zero_rtt_builder: params.forward_secret_zero_rtt_builder.clone(),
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
            // Keep vanilla QUIC framing for HTTP/3 / SSH3 servers unless Fixed redundancy requested.
            if matches!(params.redundancy_mode, RedundancyMode::Auto) {
                sock.set_enabled(false);
            } else {
                apply_redundancy_mode(&sock, params.redundancy_mode);
            }
            let ssh3 = connect_ssh3_with_fallback(conn.clone(), &params).await?;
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

pub(super) async fn dial_ssh2_tcp(
    tcp_addr: SocketAddr,
    params: &ConnectParams,
) -> Result<Ssh2Client> {
    let ssh2_cfg = params.build_ssh2_client_config();
    let ssh2_auth = params.auth.to_ssh2_auth_config();
    let (client, _summary) =
        Ssh2Client::connect_tcp_and_authenticate(tcp_addr, ssh2_cfg, &ssh2_auth).await?;
    Ok(client)
}

/// Race raw TCP connects across ALL resolved `tcp_addrs` in parallel, then authenticate SSHv2
/// ONLY once on the first reachable TCP socket (avoiding duplicate agent / FIDO2 prompts).
pub(super) async fn dial_ssh2_multi_tcp(
    tcp_addrs: Vec<SocketAddr>,
    params: ConnectParams,
    mut cancel_rx: watch::Receiver<bool>,
) -> Result<Ssh2Client> {
    let (tx, mut rx) = mpsc::channel::<Result<TcpStream>>(tcp_addrs.len().max(4));
    let (stop_connects_tx, stop_connects_rx) = watch::channel(false);

    for addr in tcp_addrs {
        let tx_c = tx.clone();
        let timeout = params.connect_timeout;
        let mut stop_rx = stop_connects_rx.clone();
        let mut outer_cancel = cancel_rx.clone();
        tokio::spawn(async move {
            let res = tokio::select! {
                biased;
                _ = stop_rx.changed() => return,
                _ = outer_cancel.changed() => return,
                r = tokio::time::timeout(timeout, TcpStream::connect(addr)) => {
                    match r {
                        Ok(Ok(stream)) => Ok(stream),
                        Ok(Err(e)) => Err(OxError::Io(e)),
                        Err(_) => Err(OxError::Timeout(format!("TCP connect to {addr} timed out"))),
                    }
                }
            };
            let _ = tx_c.send(res).await;
        });
    }
    drop(tx);

    let mut best_err: Option<OxError> = None;
    loop {
        let maybe_stream = tokio::select! {
            biased;
            changed = cancel_rx.changed() => {
                if changed.is_err() || *cancel_rx.borrow() {
                    let _ = stop_connects_tx.send(true);
                    return Err(OxError::Transport("TCP SSH2 race cancelled".into()));
                }
                continue;
            }
            s = rx.recv() => s,
        };
        let Some(stream_res) = maybe_stream else {
            let _ = stop_connects_tx.send(true);
            return Err(best_err.unwrap_or_else(|| {
                OxError::Transport("all multi-target TCP SSH2 connects failed".into())
            }));
        };
        match stream_res {
            Ok(stream) => {
                let peer_addr = stream.peer_addr().ok();
                let _ = stream.set_nodelay(true);
                match Ssh2Client::connect_stream_and_authenticate(
                    stream,
                    params.build_ssh2_client_config(),
                    &params.auth.to_ssh2_auth_config(),
                )
                .await
                {
                    Ok((mut client, _)) => {
                        if let Some(peer) = peer_addr {
                            client = client.with_peer_addr(peer);
                        }
                        let _ = stop_connects_tx.send(true);
                        return Ok(client);
                    }
                    Err(e) => {
                        let fatal = matches!(e, OxError::HostKeyMismatch(_));
                        best_err = merge_race_error(best_err, e);
                        if fatal {
                            let _ = stop_connects_tx.send(true);
                            return Err(best_err.unwrap());
                        }
                    }
                }
            }
            Err(e) => {
                best_err = merge_race_error(best_err, e);
            }
        }
    }
}

pub(super) async fn connect_quic_over_mux_pool(
    pool: MuxPoolHandle,
    inbound_rx: tokio::sync::mpsc::Receiver<oxssh_udpmux::Frame>,
    logical_remote: SocketAddr,
    params: &mut ConnectParams,
    num_links: usize,
) -> Result<RacedConnection> {
    let alpns = match params.transport_mode {
        TransportMode::Ssh3 => vec![ALPN_HTTP3.to_vec()],
        TransportMode::Quic | TransportMode::QuicOverUdpMux => vec![ALPN_OXSSH_V1.to_vec()],
        _ => vec![ALPN_OXSSH_V1.to_vec(), ALPN_HTTP3.to_vec()],
    };

    let (client_tls, mut verified_rx) = build_client_tls_config_with_pq(
        ClientTlsOptions {
            target_host: params.host.clone(),
            target_port: params.effective_quic_port(),
            known_hosts: params.known_hosts.clone(),
            policy: params.host_key_policy,
            prompt_callback: params.quic_host_key_prompt.clone(),
            alpn_protocols: alpns,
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
        "QUIC transport config (udpmux {}): bbr={}, idle_timeout={}s, keepalive={}s, redundancy={:?}, require_pq={}",
        logical_remote,
        params.enable_bbr,
        params.idle_timeout_secs,
        params.keepalive_secs,
        params.redundancy_mode,
        params.require_post_quantum
    );
    let quic_client_cfg = build_client_config(client_tls, transport)?;

    let v_udp = Arc::new(VirtualUdpSocket::new(pool, inbound_rx, logical_remote).await?);
    let mut endpoint = v_udp.into_quinn_endpoint(flaky_endpoint_config(), None)?;
    endpoint.set_default_client_config(quic_client_cfg);

    let sni = if params.host.is_empty() {
        "localhost"
    } else {
        params.host.as_str()
    };

    let connecting = endpoint
        .connect(logical_remote, sni)
        .map_err(|e| OxError::Transport(format!("virtual UDP QUIC connect setup failed: {e}")))?;

    let conn = tokio::time::timeout(params.connect_timeout, connecting)
        .await
        .map_err(|_| OxError::Timeout("QUIC handshake over udpmux timed out".into()))?
        .map_err(map_quinn_connect_err)?;

    let host_key_status = persist_verified_host_if_needed(&mut verified_rx, params);

    let alpn = negotiated_alpn(&conn);
    match alpn.as_deref() {
        Some(a) if a == ALPN_OXSSH_V1 => {
            let handshake_id = params.handshake_id.take().unwrap_or_else(random_handshake_id);
            let opts = OxHandshakeOptions {
                handshake_id,
                attempt_idx: 0,
                capabilities: params.effective_capabilities(),
                multipath_policy: split_policy_from_multipath_mode(params.multipath_mode),
                auth: params.ox_auth_config(),
                zero_rtt: params.zero_rtt.clone(),
                prebuilt_zero_rtt_envelope: params.prebuilt_zero_rtt_envelope.take(),
                forward_secret_zero_rtt_envelopes: params.forward_secret_zero_rtt_envelopes.take(),
                forward_secret_zero_rtt_builder: params.forward_secret_zero_rtt_builder.take(),
                timeout: params.connect_timeout,
            };
            let mut client = OxQuicClient::handshake_and_auth(conn, Some(endpoint), None, opts)
                .await?
                .with_qmux_links(num_links);
            if let Some(status) = host_key_status {
                client = client.with_host_key_status(status);
            }
            Ok(RacedConnection::OxQuic(client))
        }
        Some(a) if a == ALPN_HTTP3 => {
            let ssh3_cfg = params.build_ssh3_client_config()?;
            let ssh3 = Ssh3Client::connect_on_connection(conn.clone(), ssh3_cfg).await?;
            keep_alive_until_quic_closed(conn, Arc::new(endpoint));
            Ok(RacedConnection::Ssh3(ssh3))
        }
        other => {
            conn.close(0u32.into(), b"unexpected ALPN");
            Err(OxError::Protocol(format!(
                "udpmux target negotiated unsupported ALPN: {:?}",
                other.map(|b| String::from_utf8_lossy(b).into_owned())
            )))
        }
    }
}
