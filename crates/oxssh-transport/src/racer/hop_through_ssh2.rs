use super::*;

/// ProxyJump through an [`Ssh3Client`] bastion (UDP relay for QUIC/SSH3 or direct TCP for SSH2).
pub(super) async fn hop_through_ssh3(
    bastion: Ssh3Client,
    target: ConnectParams,
) -> Result<RacedConnection> {
    let target_host = target.effective_dial_host().to_owned();
    let target_tcp_port = target.port;
    let target_quic_port = target.effective_quic_port();

    if target.transport_mode == TransportMode::Ssh2Tcp {
        let stream = bastion
            .open_direct_tcp(&target_host, target_tcp_port)
            .await?;
        let duplex = bridge_ssh3_tcp_to_duplex(stream);
        let guarded = GuardedStream::new(duplex, bastion);
        let (ssh2, _) = Ssh2Client::connect_stream_and_authenticate(
            guarded,
            target.build_ssh2_client_config(),
            &target.auth.to_ssh2_auth_config(),
        )
        .await?;
        return Ok(RacedConnection::Ssh2(ssh2));
    }

    let relay = bastion
        .proxy_jump_udp(&target_host, target_quic_port)
        .await?;
    let relay_addr = relay.local_addr();
    let alpns = match target.transport_mode {
        TransportMode::Ssh3 => vec![ALPN_HTTP3.to_vec()],
        TransportMode::Quic => vec![ALPN_OXSSH_V1.to_vec()],
        _ => vec![ALPN_OXSSH_V1.to_vec(), ALPN_HTTP3.to_vec()],
    };
    let hid = target.handshake_id.unwrap_or_else(random_handshake_id);
    match dial_quic_attempt(relay_addr, target.clone(), hid, 0, alpns, false).await {
        Ok(conn) => {
            let guard: Arc<dyn Any + Send + Sync> = Arc::new((bastion, relay));
            attach_guard_to_raced(&conn, guard).await;
            Ok(conn)
        }
        Err(udp_err)
            if target.transport_mode == TransportMode::Auto
                && !matches!(
                    udp_err,
                    OxError::HostKeyMismatch(_) | OxError::ReplayRejected(_)
                ) =>
        {
            drop(relay);
            let stream = bastion
                .open_direct_tcp(&target_host, target_tcp_port)
                .await?;
            let duplex = bridge_ssh3_tcp_to_duplex(stream);
            let guarded = GuardedStream::new(duplex, bastion);
            let (ssh2, _) = Ssh2Client::connect_stream_and_authenticate(
                guarded,
                target.build_ssh2_client_config(),
                &target.auth.to_ssh2_auth_config(),
            )
            .await
            .map_err(|ssh2_err| merge_race_error(Some(udp_err), ssh2_err).unwrap())?;
            Ok(RacedConnection::Ssh2(ssh2))
        }
        Err(e) => Err(e),
    }
}

/// Topologies 3 & 4 through a plain [`Ssh2Client`] bastion:
/// - Topology 3: opens `N` (default 20) independent TCP SSH2 connections via
///   [`Ssh2ParallelTcpConnector`] carrying `"QMUX"` `Hello` -> [`VirtualUdpSocket`] -> full
///   end-to-end [`OxQuicClient`]!
/// - Topology 4: standard single-stream `bastion.open_direct_tcpip` -> [`Ssh2Client::connect_stream`]
///   (used directly for `Ssh2Tcp` or automatically as clean fallback when target refuses `"QMUX"`).
pub(super) async fn hop_through_ssh2(
    bastion: Ssh2Client,
    bastion_spec: &JumpConnectSpec,
    bastion_is_direct_hop0: bool,
    mut target: ConnectParams,
) -> Result<RacedConnection> {
    let target_host = target.effective_dial_host().to_owned();
    let target_port = target.port;

    // Topology 4 directly if caller requested plain SSH2.
    if target.transport_mode == TransportMode::Ssh2Tcp {
        return dial_ssh2_over_ssh2_bastion(bastion, &target_host, target_port, &target).await;
    }

    // Topology 3: N parallel independent TCP SSH2 connections -> QMUX -> VirtualUdpSocket -> QUIC!
    let num_links = bastion_spec
        .udpmux_links
        .unwrap_or(target.udpmux_links)
        .max(1);
    let session_token = random_session_token();
    let (ssh2_banner_tx, mut ssh2_banner_rx) = watch::channel(false);

    let (pool, inbound_rx) = MuxPool::spawn(MuxPoolConfig {
        num_links,
        ..MuxPoolConfig::default()
    })?;

    let supervisors = if bastion_is_direct_hop0 {
        let bastion_addr = format!(
            "{}:{}",
            bastion_spec.params.effective_dial_host(),
            bastion_spec.params.port
        );
        let parallel = Ssh2ParallelTcpConnector::new(
            bastion_addr,
            bastion_spec.params.build_ssh2_client_config(),
            bastion_spec.params.auth.to_ssh2_auth_config(),
            target_host.clone(),
            target_port,
        )
        .with_qmux_hello(session_token, num_links as u16);

        let sniffing = Arc::new(QmuxBannerSniffingConnector {
            inner: parallel,
            ssh2_banner_tx: ssh2_banner_tx.clone(),
        });
        spawn_link_supervisors_with_config(
            pool.clone(),
            sniffing,
            num_links,
            SupervisorConfig {
                max_concurrent_connects: Some(8),
                ..SupervisorConfig::default()
            },
        )
    } else {
        // Multi-hop SSH2 bastion (hop > 0): open parallel direct-tcpip channels over `bastion`.
        let nested = Arc::new(NestedSsh2MuxConnector {
            bastion: bastion.clone(),
            target_host: target_host.clone(),
            target_port,
            session_token,
            total_slots: num_links as u16,
            ssh2_banner_tx: ssh2_banner_tx.clone(),
        });
        spawn_link_supervisors_with_config(
            pool.clone(),
            nested,
            num_links,
            SupervisorConfig {
                max_concurrent_connects: Some(8),
                ..SupervisorConfig::default()
            },
        )
    };

    // Wait for at least 1 link up (or immediate detection that target speaks vanilla SSH2).
    let link_ready = tokio::select! {
        biased;
        _ = ssh2_banner_rx.changed() => false,
        up = pool.wait_for_links(1, target.connect_timeout) => up >= 1,
    };

    let quic_res = if !link_ready || *ssh2_banner_rx.borrow() {
        Err(OxError::Protocol(
            "target behind SSH2 bastion rejected QMUX (spoke SSH- banner)".into(),
        ))
    } else {
        let logical_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), target_port);
        let mut quic_fut = Box::pin(connect_quic_over_mux_pool(
            pool.clone(),
            inbound_rx,
            logical_peer,
            &mut target,
            num_links,
        ));
        tokio::select! {
            biased;
            res = &mut quic_fut => res,
            _ = async {
                loop {
                    if *ssh2_banner_rx.borrow() {
                        return;
                    }
                    if ssh2_banner_rx.changed().await.is_err() {
                        std::future::pending::<()>().await;
                    }
                }
            } => {
                Err(OxError::Protocol(
                    "target behind SSH2 bastion responded with SSH2 banner instead of QMUX".into(),
                ))
            }
        }
    };

    match quic_res {
        Ok(conn) => {
            let upstream_guard: Option<Arc<dyn Any + Send + Sync>> = if bastion_is_direct_hop0 {
                // Parallel connector opened its own independent TCP SSH2 connections; disconnect
                // the initial probe bastion handle cleanly.
                bastion.try_disconnect();
                None
            } else {
                Some(Arc::new(bastion))
            };
            let guard = Arc::new(UdpMuxGuard {
                pool,
                supervisors,
                _upstream: upstream_guard,
            });
            attach_guard_to_raced(&conn, guard).await;
            Ok(conn)
        }
        Err(quic_err) => {
            supervisors.shutdown().await;
            let _ = pool.shutdown().await;
            if target.transport_mode == TransportMode::Auto
                && !matches!(
                    quic_err,
                    OxError::HostKeyMismatch(_) | OxError::ReplayRejected(_)
                )
            {
                debug!(
                    error = %quic_err,
                    "target behind plain SSH2 bastion does not speak QMUX/QUIC; falling back to standard SSH2 ProxyJump"
                );
                dial_ssh2_over_ssh2_bastion(bastion, &target_host, target_port, &target).await
            } else {
                Err(quic_err)
            }
        }
    }
}

pub(super) async fn dial_ssh2_over_ssh2_bastion(
    bastion: Ssh2Client,
    target_host: &str,
    target_port: u16,
    target: &ConnectParams,
) -> Result<RacedConnection> {
    let stream = bastion
        .open_direct_tcpip(target_host, target_port, "127.0.0.1", 0)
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
