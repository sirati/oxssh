use super::*;

impl HandshakeRacer {
    pub(super) async fn race_dual_quic(
        quic_addr: SocketAddr,
        params: ConnectParams,
    ) -> Result<RacedConnection> {
        let race_started = Instant::now();
        let handshake_id = params.handshake_id.unwrap_or_else(random_handshake_id);
        let alpns = vec![ALPN_OXSSH_V1.to_vec()];
        let enable_early_redundancy = !matches!(params.redundancy_mode, RedundancyMode::Fixed(0));
        let run_second_udp = params
            .forward_secret_zero_rtt_envelopes
            .as_ref()
            .is_none_or(|v| v.is_empty() || v.len() >= 2);
        debug!(
            target: "oxssh_diag::d2",
            "Racing dual UDP/QUIC ({}x -> {}).",
            if run_second_udp { 2 } else { 1 },
            quic_addr
        );
        let companion_tcp_addr = SocketAddr::new(quic_addr.ip(), params.port);
        let companion_params = params.clone();

        let mut udp0 = Box::pin(dial_quic_attempt(
            quic_addr,
            params.clone(),
            handshake_id,
            0,
            alpns.clone(),
            enable_early_redundancy,
        ));
        let mut udp1 = Box::pin(dial_quic_attempt(
            quic_addr,
            params,
            handshake_id,
            1,
            alpns,
            enable_early_redundancy,
        ));

        let mut udp0_done = false;
        let mut udp1_done = !run_second_udp;
        let mut best_err: Option<OxError> = None;

        while !(udp0_done && udp1_done) {
            tokio::select! {
                res = &mut udp0, if !udp0_done => {
                    udp0_done = true;
                    let ms = race_started.elapsed().as_secs_f64() * 1000.0;
                    match res {
                        Ok(conn) => {
                            debug!(
                                target: "oxssh_diag::d2",
                                "Race winner: UDP/QUIC #0 ({}) succeeded in {:.1}ms.",
                                quic_addr,
                                ms
                            );
                            if let RacedConnection::OxQuic(ref client) = conn {
                                Self::spawn_tcp_companion(
                                    client.clone(),
                                    companion_tcp_addr,
                                    companion_params,
                                );
                            }
                            return Ok(conn);
                        }
                        Err(e) => {
                            debug!(
                                target: "oxssh_diag::d2",
                                "Race attempt UDP/QUIC #0 ({}) failed in {:.1}ms: {}",
                                quic_addr,
                                ms,
                                e
                            );
                            best_err = merge_race_error(best_err, e);
                        }
                    }
                }
                res = &mut udp1, if !udp1_done => {
                    udp1_done = true;
                    let ms = race_started.elapsed().as_secs_f64() * 1000.0;
                    match res {
                        Ok(conn) => {
                            debug!(
                                target: "oxssh_diag::d2",
                                "Race winner: UDP/QUIC #1 ({}) succeeded in {:.1}ms.",
                                quic_addr,
                                ms
                            );
                            if let RacedConnection::OxQuic(ref client) = conn {
                                Self::spawn_tcp_companion(
                                    client.clone(),
                                    companion_tcp_addr,
                                    companion_params,
                                );
                            }
                            return Ok(conn);
                        }
                        Err(e) => {
                            debug!(
                                target: "oxssh_diag::d2",
                                "Race attempt UDP/QUIC #1 ({}) failed in {:.1}ms: {}",
                                quic_addr,
                                ms,
                                e
                            );
                            best_err = merge_race_error(best_err, e);
                        }
                    }
                }
            }
        }

        Err(best_err.unwrap_or_else(|| OxError::Transport("both QUIC attempts failed".into())))
    }
}
