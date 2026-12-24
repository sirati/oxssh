use super::*;

impl HandshakeRacer {
    pub(super) async fn dial_ssh3_only(
        quic_addr: SocketAddr,
        params: ConnectParams,
    ) -> Result<RacedConnection> {
        let handshake_id = params.handshake_id.unwrap_or_else(random_handshake_id);
        dial_quic_attempt(
            quic_addr,
            params,
            handshake_id,
            0,
            vec![ALPN_HTTP3.to_vec()],
            false,
        )
        .await
    }

    pub(super) async fn dial_quic_over_direct_udpmux(
        tcp_addr: SocketAddr,
        params: &mut ConnectParams,
    ) -> Result<RacedConnection> {
        let num_links = params.udpmux_links.max(1);
        let token = random_session_token();
        let (pool, inbound_rx) = MuxPool::spawn(MuxPoolConfig {
            num_links,
            ..MuxPoolConfig::default()
        })?;
        let connector = Arc::new(
            TcpLinkConnector::new(tcp_addr, token, num_links as u16)
                .with_connect_timeout(params.connect_timeout),
        );
        let sup_cfg = SupervisorConfig {
            max_concurrent_connects: Some(8),
            ..SupervisorConfig::default()
        };
        let supervisors =
            spawn_link_supervisors_with_config(pool.clone(), connector, num_links, sup_cfg);

        let up = pool.wait_for_links(1, params.connect_timeout).await;
        if up == 0 {
            supervisors.shutdown().await;
            let _ = pool.shutdown().await;
            return Err(OxError::Transport(format!(
                "failed to establish any QMUX TCP links to {tcp_addr}"
            )));
        }

        let res =
            connect_quic_over_mux_pool(pool.clone(), inbound_rx, tcp_addr, params, num_links)
                .await;
        match res {
            Ok(conn) => {
                let guard = Arc::new(UdpMuxGuard {
                    pool,
                    supervisors,
                    _upstream: None,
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
}
