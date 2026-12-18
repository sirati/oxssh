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
    target: ConnectParams,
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
                &target,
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

        // Auto: Race Topology 1 (QUIC over UDP relay) and Topology 2 (SSH2 over direct TCP)!
        TransportMode::Auto => {
            let hid = target.handshake_id.unwrap_or_else(random_handshake_id);
            let b_udp = bastion.clone();
            let t_udp = target.clone();
            let host_udp = target_host.clone();
            let mut udp_fut = Box::pin(async move {
                let relay = b_udp
                    .open_proxy_jump_udp(&host_udp, target_quic_port)
                    .await?;
                let relay_addr = relay.local_addr();
                let conn = dial_quic_attempt(
                    relay_addr,
                    t_udp,
                    hid,
                    0,
                    vec![ALPN_OXSSH_V1.to_vec(), ALPN_HTTP3.to_vec()],
                    false,
                )
                .await?;
                let guard: Arc<dyn Any + Send + Sync> = Arc::new((b_udp, relay));
                attach_guard_to_raced(&conn, guard).await;
                Ok::<RacedConnection, OxError>(conn)
            });

            let b_tcp = bastion.clone();
            let t_tcp = target.clone();
            let host_tcp = target_host;
            let mut tcp_fut = Box::pin(async move {
                let stream = b_tcp
                    .open_direct_tcp(&host_tcp, target_tcp_port, "127.0.0.1", 0)
                    .await?;
                let guarded = GuardedStream::new(stream, b_tcp);
                let (ssh2, _) = Ssh2Client::connect_stream_and_authenticate(
                    guarded,
                    t_tcp.build_ssh2_client_config(),
                    &t_tcp.auth.to_ssh2_auth_config(),
                )
                .await?;
                Ok::<Ssh2Client, OxError>(ssh2)
            });

            let mut udp_done = false;
            let mut tcp_done = false;
            let mut tcp_winner: Option<Ssh2Client> = None;
            let mut grace_sleep: Option<Pin<Box<tokio::time::Sleep>>> = None;
            let mut best_err: Option<OxError> = None;

            loop {
                if udp_done {
                    if let Some(ssh2) = tcp_winner.take() {
                        return Ok(RacedConnection::Ssh2(ssh2));
                    }
                    if tcp_done {
                        return Err(best_err.unwrap_or_else(|| {
                            OxError::Transport("ProxyJump over QUIC bastion failed".into())
                        }));
                    }
                }

                tokio::select! {
                    res = &mut udp_fut, if !udp_done => {
                        udp_done = true;
                        match res {
                            Ok(conn) => {
                                if let Some(ssh2) = tcp_winner.take() {
                                    ssh2.try_disconnect();
                                }
                                return Ok(conn);
                            }
                            Err(e) => best_err = merge_race_error(best_err, e),
                        }
                    }
                    res = &mut tcp_fut, if !tcp_done => {
                        tcp_done = true;
                        match res {
                            Ok(ssh2) => {
                                if udp_done {
                                    return Ok(RacedConnection::Ssh2(ssh2));
                                }
                                tcp_winner = Some(ssh2);
                                // Give QUIC-in-QUIC slightly more room than loopback raw UDP.
                                let grace = target.udp_preference_grace.max(Duration::from_millis(120));
                                grace_sleep = Some(Box::pin(tokio::time::sleep(grace)));
                            }
                            Err(e) => best_err = merge_race_error(best_err, e),
                        }
                    }
                    _ = async {
                        match grace_sleep.as_mut() {
                            Some(s) => s.await,
                            None => std::future::pending::<()>().await,
                        }
                    } => {
                        grace_sleep = None;
                        if let Some(ssh2) = tcp_winner.take() {
                            return Ok(RacedConnection::Ssh2(ssh2));
                        }
                    }
                }
            }
        }
    }
}
