use super::*;

mod attempts;
pub(super) use attempts::start_auto_qmux;

impl HandshakeRacer {
    pub(super) async fn race_auto(
        tcp_addr: SocketAddr,
        quic_addr: SocketAddr,
        params: ConnectParams,
    ) -> Result<RacedConnection> {
        let race_started = tokio::time::Instant::now();
        let handshake_id = params.handshake_id.unwrap_or_else(random_handshake_id);
        let enable_qmux = params.tcp_companion != TcpCompanionMode::No;
        let run_second_udp = params
            .forward_secret_zero_rtt_envelopes
            .as_ref()
            .is_none_or(|v| v.is_empty() || v.len() >= 2);
        attempts::describe_routes(tcp_addr, quic_addr, &params, run_second_udp, enable_qmux);
        let mut udp0 = Box::pin(attempts::udp(quic_addr, params.clone(), handshake_id, 0));
        let mut udp1 = Box::pin(attempts::udp(quic_addr, params.clone(), handshake_id, 1));

        // A warm QMUX probe can either become primary or join the UDP winner.
        let mut qmux_task = enable_qmux.then(|| start_auto_qmux(tcp_addr, &params));

        let params_tcp = params.clone();
        let mut tcp = Box::pin(async move {
            if enable_qmux {
                tokio::time::sleep(AUTO_SSH2_HEADSTART).await;
            }
            dial_ssh2_tcp(tcp_addr, &params_tcp).await
        });

        let mut udp0_done = false;
        let mut udp1_done = !run_second_udp;
        let mut qmux_done = !enable_qmux;
        let mut tcp_done = false;

        let mut qmux_raw_winner: Option<RawMuxQuicHandshake> = None;
        let mut qmux_grace_sleep: Option<Pin<Box<tokio::time::Sleep>>> = None;
        let mut tcp_winner: Option<Ssh2Client> = None;
        let mut ssh2_grace_sleep: Option<Pin<Box<tokio::time::Sleep>>> = None;
        let mut best_err: Option<OxError> = None;

        loop {
            if udp0_done && udp1_done {
                if let Some(raw_mux) = qmux_raw_winner.take() {
                    qmux_grace_sleep = None;
                    match complete_mux_quic_primary(raw_mux, &params, handshake_id).await {
                        Ok(conn) => {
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
                        return Ok(RacedConnection::Ssh2(ssh2));
                    }
                    if tcp_done {
                        return Err(best_err.unwrap_or_else(|| {
                            OxError::Transport(
                                "all raced UDP, TCP QMUX, and TCP SSH2 handshake attempts failed"
                                    .into(),
                            )
                        }));
                    }
                }
            }

            tokio::select! {
                res = &mut udp0, if !udp0_done => {
                    udp0_done = true;
                    if let Some(conn) = attempts::udp_outcome(
                        res, 0, quic_addr, race_started, &mut best_err,
                    ) {
                        if let Some(ssh2) = tcp_winner.take() {
                            ssh2.try_disconnect();
                        }
                        attach_auto_tcp_companion(
                            &conn,
                            tcp_addr,
                            &params,
                            qmux_raw_winner.take(),
                            qmux_task.take(),
                        );
                        return Ok(conn);
                    }
                }
                res = &mut udp1, if !udp1_done => {
                    udp1_done = true;
                    if let Some(conn) = attempts::udp_outcome(
                        res, 1, quic_addr, race_started, &mut best_err,
                    ) {
                        if let Some(ssh2) = tcp_winner.take() {
                            ssh2.try_disconnect();
                        }
                        attach_auto_tcp_companion(
                            &conn,
                            tcp_addr,
                            &params,
                            qmux_raw_winner.take(),
                            qmux_task.take(),
                        );
                        return Ok(conn);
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
                    let elapsed_ms = race_started.elapsed().as_secs_f64() * 1000.0;
                    match join_res {
                        Ok(Ok(raw_mux)) => {
                            if udp0_done && udp1_done {
                                debug!(
                                    target: "oxssh_diag::d2",
                                    "Race attempt TCP QMUX ({}) TLS ready in {:.1}ms (UDP exhausted); promoting to primary.",
                                    tcp_addr,
                                    elapsed_ms
                                );
                                match complete_mux_quic_primary(raw_mux, &params, handshake_id).await {
                                    Ok(conn) => {
                                        if let Some(ssh2) = tcp_winner.take() {
                                            ssh2.try_disconnect();
                                        }
                                        return Ok(conn);
                                    }
                                    Err(e) => {
                                        debug!(
                                            target: "oxssh_diag::d2",
                                            "TCP QMUX primary auth failed: {}",
                                            e
                                        );
                                        best_err = merge_race_error(best_err, e);
                                    }
                                }
                            } else {
                                // `qmux_task` only runs TLS (~2 RTTs) while `udp0`/`udp1` also run
                                // `oxssh/1` Hello + pubkey probe + signed auth (~4-5 RTTs + local
                                // agent signing). Wait up to `2 * elapsed` (capped at 4s) so
                                // healthy high-RTT UDP wins cleanly and reuses `raw_mux` as its
                                // warm companion without promoting TCP QMUX or prompting the agent
                                // twice.
                                let qmux_grace = params
                                    .udp_preference_grace
                                    .max((race_started.elapsed() * 2).min(MAX_QMUX_UDP_GRACE));
                                debug!(
                                    target: "oxssh_diag::d2",
                                    "Race attempt TCP QMUX ({}) TLS ready in {:.1}ms; holding {}ms grace for UDP/QUIC.",
                                    tcp_addr,
                                    elapsed_ms,
                                    qmux_grace.as_millis()
                                );
                                qmux_raw_winner = Some(raw_mux);
                                qmux_grace_sleep = Some(Box::pin(tokio::time::sleep(qmux_grace)));
                                // Cancel SSH2 grace fallback — native `oxssh/1` over TCP QMUX is ready!
                                ssh2_grace_sleep = None;
                            }
                        }
                        Ok(Err(e)) => {
                            debug!(
                                target: "oxssh_diag::d2",
                                "Race attempt TCP QMUX ({}) failed in {:.1}ms: {}",
                                tcp_addr,
                                elapsed_ms,
                                e
                            );
                            best_err = merge_race_error(best_err, e);
                            // If SSH2 already finished waiting on QMUX, tighten its grace to pure UDP grace.
                            if tcp_winner.is_some() {
                                ssh2_grace_sleep = Some(Box::pin(tokio::time::sleep(
                                    params.udp_preference_grace,
                                )));
                            }
                        }
                        Err(_) => {}
                    }
                }
                res = &mut tcp, if !tcp_done => {
                    tcp_done = true;
                    let elapsed_ms = race_started.elapsed().as_secs_f64() * 1000.0;
                    match res {
                        Ok(ssh2) => {
                            if udp0_done && udp1_done && qmux_done && qmux_raw_winner.is_none() {
                                debug!(
                                    target: "oxssh_diag::d2",
                                    "Race winner: TCP SSHv2 ({}) succeeded in {:.1}ms (QUIC/QMUX exhausted).",
                                    tcp_addr,
                                    elapsed_ms
                                );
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
                                debug!(
                                    target: "oxssh_diag::d2",
                                    "Race attempt TCP SSHv2 ({}) ready in {:.1}ms; holding {}ms grace for UDP/QMUX.",
                                    tcp_addr,
                                    elapsed_ms,
                                    grace.as_millis()
                                );
                                ssh2_grace_sleep = Some(Box::pin(tokio::time::sleep(grace)));
                            }
                        }
                        Err(e) => {
                            debug!(
                                target: "oxssh_diag::d2",
                                "Race attempt TCP SSHv2 ({}) failed in {:.1}ms: {}",
                                tcp_addr,
                                elapsed_ms,
                                e
                            );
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
                        debug!(
                            target: "oxssh_diag::d2",
                            "UDP grace elapsed; promoting TCP QMUX ({}) to primary in {:.1}ms.",
                            tcp_addr,
                            race_started.elapsed().as_secs_f64() * 1000.0
                        );
                        match complete_mux_quic_primary(raw_mux, &params, handshake_id).await {
                            Ok(conn) => {
                                if let Some(ssh2) = tcp_winner.take() {
                                    ssh2.try_disconnect();
                                }
                                return Ok(conn);
                            }
                            Err(e) => {
                                best_err = merge_race_error(best_err, e);
                                if tcp_winner.is_some() {
                                    ssh2_grace_sleep = Some(Box::pin(tokio::time::sleep(
                                        params.udp_preference_grace,
                                    )));
                                }
                            }
                        }
                    }
                }
                _ = async {
                    match ssh2_grace_sleep.as_mut() {
                        Some(s) => s.await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    ssh2_grace_sleep = None;
                    if let Some(ssh2) = tcp_winner.take() {
                        debug!(
                            target: "oxssh_diag::d2",
                            "Race winner: TCP SSHv2 ({}) selected after QUIC grace in {:.1}ms.",
                            tcp_addr,
                            race_started.elapsed().as_secs_f64() * 1000.0
                        );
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
