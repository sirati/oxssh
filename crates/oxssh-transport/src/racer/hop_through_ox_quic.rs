use super::*;

// ============================================================================
// 4-Topology ProxyJump Engine
// ============================================================================

pub(super) async fn hop_through_bastion(
    bastion: RacedConnection,
    bastion_spec: &JumpConnectSpec,
    bastion_is_direct_hop0: bool,
    target: ConnectParams,
) -> Result<RacedConnection> {
    match bastion {
        // ---- Topologies 1 & 2: QUIC (OxQuic) Bastion ----
        RacedConnection::OxQuic(bastion_quic) => {
            let route = bastion_spec.trusted_relay.then(|| {
                let mux = target.transport_mode == TransportMode::QuicOverUdpMux;
                crate::trusted_relay::Route {
                    bastion: bastion_quic.clone(),
                    host: target.effective_dial_host().to_owned(),
                    port: if mux {
                        target.port
                    } else {
                        target.effective_quic_port()
                    },
                    links: if mux {
                        target.udpmux_links.clamp(1, 20) as u8
                    } else {
                        0
                    },
                }
            });
            let mut session = hop_through_ox_quic(bastion_quic, target).await?;
            if let RacedConnection::OxQuic(ref mut client) = session {
                client.trusted_route = route.map(Arc::new);
            }
            Ok(session)
        }

        // ---- SSH3 Bastion (also supports both UDP relay and direct TCP!) ----
        RacedConnection::Ssh3(bastion_ssh3) => hop_through_ssh3(bastion_ssh3, target).await,

        // ---- Topologies 3 & 4: Plain SSH2 Bastion ----
        RacedConnection::Ssh2(bastion_ssh2) => {
            hop_through_ssh2(bastion_ssh2, bastion_spec, bastion_is_direct_hop0, target).await
        }
    }
}

/// Topologies 1 & 2 through an [`OxQuicClient`] bastion:
/// - Topology 1: `bastion.open_proxy_jump_udp` -> end-to-end QUIC/SSH3 through local UDP relay
/// - Topology 2: `bastion.open_direct_tcp` -> end-to-end SSH2 via `Ssh2Client::connect_stream`
/// - `Auto`: races Topology 1 and Topology 2 simultaneously with UDP preference grace!
pub(super) async fn hop_through_ox_quic(
    bastion: OxQuicClient,
    mut target: ConnectParams,
) -> Result<RacedConnection> {
    let target_host = target.effective_dial_host().to_owned();
    let target_tcp_port = target.port;
    let target_quic_port = target.effective_quic_port();

    match target.transport_mode {
        // Topology 2: QUIC bastion -> plain SSH2 target.
        TransportMode::Ssh2Tcp => {
            let stream = bastion
                .open_direct_tcp(&target_host, target_tcp_port, "127.0.0.1", 0)
                .await?;
            let guarded = GuardedStream::new(stream, bastion);
            let (ssh2, _) = Ssh2Client::connect_stream_and_authenticate(
                guarded,
                target.build_ssh2_client_config(),
                &target.auth.to_ssh2_auth_config(),
            )
            .await?;
            Ok(RacedConnection::Ssh2(ssh2))
        }

        // Topology 1: QUIC bastion -> QUIC / SSH3 target via UDP relay.
        TransportMode::Quic | TransportMode::Ssh3 => {
            let relay = bastion
                .open_proxy_jump_udp(&target_host, target_quic_port)
                .await?;
            let relay_addr = relay.local_addr();
            let alpns = if target.transport_mode == TransportMode::Ssh3 {
                vec![ALPN_HTTP3.to_vec()]
            } else {
                vec![ALPN_OXSSH_V1.to_vec()]
            };
            let hid = target.handshake_id.unwrap_or_else(random_handshake_id);
            let conn = dial_quic_attempt(relay_addr, target, hid, 0, alpns, false).await?;
            let guard: Arc<dyn Any + Send + Sync> = Arc::new((bastion, relay));
            attach_guard_to_raced(&conn, guard).await;
            Ok(conn)
        }

        // QUIC over udpmux streams through QUIC bastion.
        TransportMode::QuicOverUdpMux => {
            let num_links = target.udpmux_links.max(1);
            let token = random_session_token();
            let (pool, inbound_rx) = MuxPool::spawn(MuxPoolConfig {
                num_links,
                ..MuxPoolConfig::default()
            })?;
            let connector = Arc::new(OxQuicDirectTcpMuxConnector {
                bastion: bastion.clone(),
                target_host: target_host.clone(),
                target_port: target_tcp_port,
                session_token: token,
                total_slots: num_links as u16,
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
            if pool.wait_for_links(1, target.connect_timeout).await == 0 {
                supervisors.shutdown().await;
                let _ = pool.shutdown().await;
                return Err(OxError::Transport(
                    "failed to establish udpmux links over QUIC bastion".into(),
                ));
            }
            let logical_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), target_tcp_port);
            match connect_quic_over_mux_pool(
                pool.clone(),
                inbound_rx,
                logical_peer,
                &mut target,
                num_links,
            )
            .await
            {
                Ok(conn) => {
                    let guard = Arc::new(UdpMuxGuard {
                        pool,
                        supervisors,
                        _upstream: Some(Arc::new(bastion)),
                    });
                    attach_guard_to_raced(&conn, guard).await;
                    Ok(conn)
                }
                Err(e) => {
                    supervisors.shutdown().await;
                    let _ = pool.shutdown().await;
                    Err(e)
                }
            }
        }

        // Auto: Race Topology 1 (QUIC TLS over UDP relay) and Topology 2 (raw direct TCP open),
        // then authenticate ONLY ONCE on the single winning transport (zero concurrent ssh-agent).
        TransportMode::Auto => {
            let hid = target.handshake_id.unwrap_or_else(random_handshake_id);
            let b_udp = bastion.clone();
            let t_udp = target.clone();
            let host_udp = target_host.clone();
            let mut udp_tls_fut = Box::pin(async move {
                let relay = b_udp
                    .open_proxy_jump_udp(&host_udp, target_quic_port)
                    .await?;
                let relay_addr = relay.local_addr();
                let raw = dial_quic_tls_only(
                    relay_addr,
                    t_udp,
                    vec![ALPN_OXSSH_V1.to_vec(), ALPN_HTTP3.to_vec()],
                    false,
                )
                .await?;
                let guard: Arc<dyn Any + Send + Sync> = Arc::new((b_udp, relay));
                Ok::<(RawQuicHandshake, Arc<dyn Any + Send + Sync>), OxError>((raw, guard))
            });

            let b_tcp = bastion.clone();
            let host_tcp = target_host;
            let mut tcp_headstart = Some(Box::pin(tokio::time::sleep(AUTO_SSH2_HEADSTART)));
            let mut tcp_started = false;
            let mut tcp_stream_fut = Box::pin(async move {
                let stream = b_tcp
                    .open_direct_tcp(&host_tcp, target_tcp_port, "127.0.0.1", 0)
                    .await?;
                Ok::<_, OxError>(GuardedStream::new(stream, b_tcp))
            });

            let mut udp_done = false;
            let mut tcp_done = false;
            let mut tcp_raw_winner = None;
            let mut grace_sleep: Option<Pin<Box<tokio::time::Sleep>>> = None;
            let mut best_err: Option<OxError> = None;

            loop {
                if udp_done {
                    tcp_headstart = None;
                    if !tcp_started && !tcp_done {
                        tcp_started = true;
                    }
                    if let Some(guarded) = tcp_raw_winner.take() {
                        grace_sleep = None;
                        match Ssh2Client::connect_stream_and_authenticate(
                            guarded,
                            target.build_ssh2_client_config(),
                            &target.auth.to_ssh2_auth_config(),
                        )
                        .await
                        {
                            Ok((ssh2, _)) => return Ok(RacedConnection::Ssh2(ssh2)),
                            Err(e) => {
                                best_err = merge_race_error(best_err, e);
                                tcp_done = true;
                            }
                        }
                    }
                    if tcp_done {
                        return Err(best_err.unwrap_or_else(|| {
                            OxError::Transport("ProxyJump over QUIC bastion failed".into())
                        }));
                    }
                }

                tokio::select! {
                    res = &mut udp_tls_fut, if !udp_done => {
                        udp_done = true;
                        match res {
                            Ok((raw, guard)) => {
                                grace_sleep = None;
                                tcp_headstart = None;
                                match complete_quic_primary(raw, &mut target, hid, 0).await {
                                    Ok(conn) => {
                                        drop(tcp_raw_winner.take());
                                        attach_guard_to_raced(&conn, guard).await;
                                        return Ok(conn);
                                    }
                                    Err(e) => {
                                        let fatal = matches!(e, OxError::HostKeyMismatch(_) | OxError::ReplayRejected(_));
                                        best_err = merge_race_error(best_err, e);
                                        if fatal {
                                            drop(tcp_raw_winner.take());
                                            return Err(best_err.unwrap());
                                        }
                                    }
                                }
                            }
                            Err(e) => {
                                let fatal = matches!(e, OxError::HostKeyMismatch(_));
                                best_err = merge_race_error(best_err, e);
                                if fatal {
                                    drop(tcp_raw_winner.take());
                                    return Err(best_err.unwrap());
                                }
                            }
                        }
                    }
                    _ = handshake_racer_race_auto::await_opt_sleep(&mut tcp_headstart) => {
                        tcp_headstart = None;
                        tcp_started = true;
                    }
                    res = &mut tcp_stream_fut, if tcp_started && !tcp_done => {
                        tcp_done = true;
                        match res {
                            Ok(guarded) => {
                                tcp_raw_winner = Some(guarded);
                                if !udp_done {
                                    // Give QUIC-in-QUIC slightly more room than loopback raw UDP.
                                    let grace = target.udp_preference_grace.max(Duration::from_millis(120));
                                    grace_sleep = Some(Box::pin(tokio::time::sleep(grace)));
                                }
                            }
                            Err(e) => best_err = merge_race_error(best_err, e),
                        }
                    }
                    _ = handshake_racer_race_auto::await_opt_sleep(&mut grace_sleep) => {
                        grace_sleep = None;
                        if let Some(guarded) = tcp_raw_winner.take() {
                            match Ssh2Client::connect_stream_and_authenticate(
                                guarded,
                                target.build_ssh2_client_config(),
                                &target.auth.to_ssh2_auth_config(),
                            )
                            .await
                            {
                                Ok((ssh2, _)) => return Ok(RacedConnection::Ssh2(ssh2)),
                                Err(e) => {
                                    let fatal = matches!(e, OxError::HostKeyMismatch(_));
                                    best_err = merge_race_error(best_err, e);
                                    if fatal {
                                        return Err(best_err.unwrap());
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
