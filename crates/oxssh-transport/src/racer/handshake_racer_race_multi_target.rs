use super::*;

mod candidates;

impl HandshakeRacer {
    pub(super) async fn race_multi_target(
        quic_addrs: Vec<SocketAddr>,
        tcp_addrs: Option<Vec<SocketAddr>>,
        params: ConnectParams,
        alpn_protocols: Vec<Vec<u8>>,
        enable_early_redundancy: bool,
    ) -> Result<RacedConnection> {
        let race_started = tokio::time::Instant::now();
        let handshake_id = params.handshake_id.unwrap_or_else(random_handshake_id);
        let total_quic = quic_addrs.len();
        debug!(
            target: "oxssh_diag::d2",
            "Multi-target race: {} QUIC endpoint(s), {} TCP endpoint(s).",
            total_quic,
            tcp_addrs.as_ref().map_or(0, Vec::len)
        );

        let (quic_tx, mut quic_rx) =
            mpsc::channel::<(SocketAddr, Result<RawQuicHandshake>)>(total_quic.max(4) * 2);
        let (cancel_tls_tx, cancel_tls_rx) = watch::channel(false);

        candidates::start_tls(
            quic_addrs,
            &params,
            &alpn_protocols,
            enable_early_redundancy,
            &quic_tx,
            &cancel_tls_rx,
        );
        drop(quic_tx);

        // Optional parallel TCP QMUX + TCP SSH2 fallback racers in `TransportMode::Auto`.
        let enable_qmux = tcp_addrs.is_some() && params.tcp_companion != TcpCompanionMode::No;
        let first_tcp_addr = tcp_addrs.as_ref().and_then(|v| v.first().copied());
        let mut qmux_task = first_tcp_addr
            .filter(|_| enable_qmux)
            .map(|addr| handshake_racer_race_auto::start_auto_qmux(addr, &params));

        let (cancel_tcp_tx, cancel_tcp_rx) = watch::channel(false);
        let mut tcp_done = tcp_addrs.is_none();
        let params_tcp = params.clone();
        let mut tcp_fut = Box::pin(async move {
            match tcp_addrs {
                Some(addrs) => {
                    if enable_qmux {
                        tokio::time::sleep(AUTO_SSH2_HEADSTART).await;
                    }
                    dial_ssh2_multi_tcp(addrs, params_tcp, cancel_tcp_rx).await
                }
                None => std::future::pending().await,
            }
        });

        let mut quic_closed = false;
        let mut qmux_done = !enable_qmux;
        let mut qmux_raw_winner: Option<RawMuxQuicHandshake> = None;
        let mut qmux_grace_sleep: Option<Pin<Box<tokio::time::Sleep>>> = None;
        let mut tcp_winner: Option<Ssh2Client> = None;
        let mut grace_sleep: Option<Pin<Box<tokio::time::Sleep>>> = None;
        let mut best_err: Option<OxError> = None;

        loop {
            if quic_closed {
                if let Some(raw_mux) = qmux_raw_winner.take() {
                    qmux_grace_sleep = None;
                    match complete_mux_quic_primary(raw_mux, &params, handshake_id).await {
                        Ok(conn) => {
                            let _ = cancel_tcp_tx.send(true);
                            let _ = cancel_tls_tx.send(true);
                            if let Some(ssh2) = tcp_winner.take() {
                                ssh2.try_disconnect();
                            }
                            return Ok(conn);
                        }
                        Err(e) => {
                            best_err = merge_race_error(best_err, e);
                        }
                    }
                }
                if qmux_done {
                    if let Some(ssh2) = tcp_winner.take() {
                        let _ = cancel_tls_tx.send(true);
                        return Ok(RacedConnection::Ssh2(ssh2));
                    }
                    if tcp_done {
                        let _ = cancel_tls_tx.send(true);
                        return Err(best_err.unwrap_or_else(|| {
                            OxError::Transport(
                                "all concurrent multi-target handshake attempts failed".into(),
                            )
                        }));
                    }
                }
            }

            tokio::select! {
                maybe_quic = quic_rx.recv(), if !quic_closed => {
                    match maybe_quic {
                        None => {
                            quic_closed = true;
                        }
                        Some((addr, Err(e))) => {
                            debug!(
                                target: "oxssh_diag::d2",
                                "Multi-target QUIC TLS attempt ({}) failed in {:.1}ms: {}",
                                addr,
                                race_started.elapsed().as_secs_f64() * 1000.0,
                                e
                            );
                            best_err = merge_race_error(best_err, e);
                        }
                        Some((primary_addr, Ok(raw_primary))) => {
                            debug!(
                                target: "oxssh_diag::d2",
                                "Multi-target QUIC TLS winner: {} in {:.1}ms; authenticating primary.",
                                primary_addr,
                                race_started.elapsed().as_secs_f64() * 1000.0
                            );
                            match complete_quic_primary(raw_primary, &params, handshake_id).await {
                                Ok(RacedConnection::OxQuic(client)) => {
                                    let _ = cancel_tcp_tx.send(true);
                                    if let Some(ssh2) = tcp_winner.take() {
                                        ssh2.try_disconnect();
                                    }

                                    candidates::bond_siblings(
                                        &client, primary_addr, total_quic, &params, quic_rx,
                                        cancel_tls_tx,
                                    ).await;

                                    // Also bond warm TCP QMUX companion when enabled.
                                    let companion_addr = first_tcp_addr
                                        .unwrap_or_else(|| SocketAddr::new(primary_addr.ip(), params.port));
                                    attach_auto_tcp_companion(
                                        &RacedConnection::OxQuic(client.clone()),
                                        companion_addr,
                                        &params,
                                        qmux_raw_winner.take(),
                                        qmux_task.take(),
                                    );

                                    return Ok(RacedConnection::OxQuic(client));
                                }
                                Ok(other_quic) => {
                                    let _ = cancel_tcp_tx.send(true);
                                    let _ = cancel_tls_tx.send(true);
                                    if let Some(h) = qmux_task.take() {
                                        h.abort();
                                    }
                                    if let Some(ssh2) = tcp_winner.take() {
                                        ssh2.try_disconnect();
                                    }
                                    return Ok(other_quic);
                                }
                                Err(e) => {
                                    let fatal_host_key = matches!(e, OxError::HostKeyMismatch(_));
                                    best_err = merge_race_error(best_err, e);
                                    if fatal_host_key {
                                        let _ = cancel_tcp_tx.send(true);
                                        let _ = cancel_tls_tx.send(true);
                                        if let Some(h) = qmux_task.take() {
                                            h.abort();
                                        }
                                        if let Some(ssh2) = tcp_winner.take() {
                                            ssh2.try_disconnect();
                                        }
                                        return Err(best_err.unwrap());
                                    }
                                }
                            }
                        }
                    }
                }
                join_res = async {
                    match qmux_task.as_mut() {
                        Some(h) => h.await,
                        None => std::future::pending().await,
                    }
                }, if !qmux_done => {
                    qmux_task = None;
                    qmux_done = true;
                    match join_res {
                        Ok(Ok(raw_mux)) => {
                            if quic_closed {
                                match complete_mux_quic_primary(raw_mux, &params, handshake_id).await {
                                    Ok(conn) => {
                                        let _ = cancel_tcp_tx.send(true);
                                        let _ = cancel_tls_tx.send(true);
                                        if let Some(ssh2) = tcp_winner.take() {
                                            ssh2.try_disconnect();
                                        }
                                        return Ok(conn);
                                    }
                                    Err(e) => {
                                        best_err = merge_race_error(best_err, e);
                                    }
                                }
                            } else {
                                let qmux_grace = params
                                    .udp_preference_grace
                                    .max(race_started.elapsed().min(MAX_QMUX_UDP_GRACE));
                                qmux_raw_winner = Some(raw_mux);
                                qmux_grace_sleep = Some(Box::pin(tokio::time::sleep(qmux_grace)));
                                grace_sleep = None;
                            }
                        }
                        Ok(Err(e)) => {
                            best_err = merge_race_error(best_err, e);
                            if tcp_winner.is_some() {
                                grace_sleep = Some(Box::pin(tokio::time::sleep(
                                    params.udp_preference_grace,
                                )));
                            }
                        }
                        Err(_) => {}
                    }
                }
                res = &mut tcp_fut, if !tcp_done => {
                    tcp_done = true;
                    match res {
                        Ok(ssh2) => {
                            if quic_closed && qmux_done && qmux_raw_winner.is_none() {
                                let _ = cancel_tls_tx.send(true);
                                return Ok(RacedConnection::Ssh2(ssh2));
                            }
                            tcp_winner = Some(ssh2);
                            if qmux_raw_winner.is_none() {
                                let grace = if qmux_done {
                                    params.udp_preference_grace
                                } else {
                                    params
                                        .udp_preference_grace
                                        .max(QMUX_PREFERENCE_GRACE_OVER_SSH2)
                                };
                                grace_sleep = Some(Box::pin(tokio::time::sleep(grace)));
                            }
                        }
                        Err(e) => {
                            best_err = merge_race_error(best_err, e);
                        }
                    }
                }
                _ = async {
                    match qmux_grace_sleep.as_mut() {
                        Some(s) => s.await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    qmux_grace_sleep = None;
                    if let Some(raw_mux) = qmux_raw_winner.take() {
                        match complete_mux_quic_primary(raw_mux, &params, handshake_id).await {
                            Ok(conn) => {
                                let _ = cancel_tcp_tx.send(true);
                                let _ = cancel_tls_tx.send(true);
                                if let Some(ssh2) = tcp_winner.take() {
                                    ssh2.try_disconnect();
                                }
                                return Ok(conn);
                            }
                            Err(e) => {
                                best_err = merge_race_error(best_err, e);
                                if tcp_winner.is_some() {
                                    grace_sleep = Some(Box::pin(tokio::time::sleep(
                                        params.udp_preference_grace,
                                    )));
                                }
                            }
                        }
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
                        let _ = cancel_tls_tx.send(true);
                        if let Some(h) = qmux_task.take() {
                            h.abort();
                        }
                        return Ok(RacedConnection::Ssh2(ssh2));
                    }
                }
            }
        }
    }
}
