use super::*;

mod attempts;
pub(super) use attempts::{
    await_opt_qmux, await_opt_sleep, await_opt_tcp, cancel_pending_tcp, complete_ssh2_primary,
    initial_auto_tcp_fallback_delay, silent_udp_qmux_delay, start_auto_qmux,
};

impl HandshakeRacer {
    pub(super) async fn race_auto(
        tcp_addr: SocketAddr,
        quic_addr: SocketAddr,
        mut params: ConnectParams,
    ) -> Result<RacedConnection> {
        let race_started = tokio::time::Instant::now();
        let handshake_id = params.handshake_id.unwrap_or_else(random_handshake_id);
        let allow_qmux = params.tcp_companion != TcpCompanionMode::No;
        let eager_qmux = params.tcp_companion == TcpCompanionMode::Yes;
        let run_second_udp = !params.uses_live_signed_zero_rtt()
            && params
                .forward_secret_zero_rtt_envelopes
                .as_ref()
                .is_none_or(|v| v.is_empty() || v.len() >= 2);
        attempts::describe_routes(tcp_addr, quic_addr, &params, run_second_udp, allow_qmux);
        // Phase 1: Dial UDP QUIC TLS-only (no ClientHello, no 0-RTT vault pop, no ssh-agent!).
        let mut udp0 = Box::pin(attempts::udp_tls(quic_addr, params.clone()));
        let mut udp1 = Box::pin(attempts::udp_tls(quic_addr, params.clone()));

        // Only `TcpCompanionMode::Yes` eagerly dials a 1-link warm standby QMUX TLS probe at T=0;
        // `Auto` opens ZERO TCP QMUX sockets while UDP is connecting cleanly and dials on demand
        // ONLY if UDP fails or stalls.
        let mut qmux_task = eager_qmux.then(|| start_auto_qmux(tcp_addr, &params));
        let mut qmux_started = eager_qmux;
        let mut qmux_started_at = eager_qmux.then_some(race_started);
        let mut silent_udp_fallback = (allow_qmux && !qmux_started).then(|| {
            Box::pin(tokio::time::sleep(initial_auto_tcp_fallback_delay(
                params.connect_timeout,
            )))
        });

        // TCP SSHv2 connects raw sockets only after QMUX is ruled out (or after a short head-start
        // when QMUX is disabled), and NEVER invokes SSHv2 userauth / ssh-agent concurrently with
        // QUIC or QMUX authentication.
        let mut tcp_headstart_sleep =
            (!allow_qmux).then(|| Box::pin(tokio::time::sleep(AUTO_SSH2_HEADSTART)));
        let mut tcp_task: Option<tokio::task::JoinHandle<Result<TcpStream>>> = None;
        let mut tcp_started = false;
        let mut tcp_done = false;
        let mut tcp_raw_winner: Option<TcpStream> = None;

        let mut udp0_done = false;
        let mut udp1_done = !run_second_udp;
        let mut next_quic_attempt_idx: u8 = 0;
        let mut qmux_done = !allow_qmux;

        let mut qmux_raw_winner: Option<RawMuxQuicHandshake> = None;
        let mut qmux_grace_sleep: Option<Pin<Box<tokio::time::Sleep>>> = None;
        let mut ssh2_grace_sleep: Option<Pin<Box<tokio::time::Sleep>>> = None;
        let mut best_err: Option<OxError> = None;

        loop {
            let udp_exhausted = udp0_done && udp1_done;
            if udp_exhausted {
                if allow_qmux && !qmux_started {
                    qmux_task = Some(start_auto_qmux(tcp_addr, &params));
                    qmux_started = true;
                    qmux_started_at = Some(tokio::time::Instant::now());
                    silent_udp_fallback = None;
                }
                if let Some(raw_mux) = qmux_raw_winner.take() {
                    qmux_grace_sleep = None;
                    ssh2_grace_sleep = None;
                    tcp_headstart_sleep = None;
                    cancel_pending_tcp(&mut tcp_task, &mut tcp_raw_winner, &mut tcp_started, &mut tcp_done);
                    if let Some(res) =
                        attempts::promote_qmux_primary(raw_mux, &mut params, handshake_id, &mut best_err).await
                    {
                        return res;
                    }
                }
            }

            if qmux_done
                && qmux_raw_winner.is_none()
                && !tcp_started
                && !tcp_done
                && (udp_exhausted || allow_qmux)
            {
                tcp_headstart_sleep = None;
                tcp_task = Some(attempts::start_raw_tcp_connect(tcp_addr, params.connect_timeout));
                tcp_started = true;
            }

            if udp_exhausted && qmux_done && qmux_raw_winner.is_none() {
                if let Some(stream) = tcp_raw_winner.take() {
                    ssh2_grace_sleep = None;
                    tcp_done = true;
                    if let Some(res) = attempts::promote_ssh2_primary(
                        stream, &params, &mut qmux_raw_winner, &mut qmux_task, &mut best_err,
                    )
                    .await
                    {
                        return res;
                    }
                }
                if tcp_done {
                    return Err(best_err.unwrap_or_else(|| {
                        OxError::Transport(
                            "all raced UDP, TCP QMUX, and TCP SSH2 handshake attempts failed".into(),
                        )
                    }));
                }
            }

            let udp_tls_winner = match tokio::select! {
                res = &mut udp0, if !udp0_done => {
                    udp0_done = true;
                    attempts::log_udp_tls_outcome(res, 0, quic_addr, race_started, &mut best_err)
                }
                res = &mut udp1, if !udp1_done => {
                    udp1_done = true;
                    attempts::log_udp_tls_outcome(res, 1, quic_addr, race_started, &mut best_err)
                }
                join_res = await_opt_qmux(&mut qmux_task), if qmux_started && !qmux_done => {
                    qmux_task = None;
                    qmux_done = true;
                    let elapsed_ms = race_started.elapsed().as_secs_f64() * 1000.0;
                    match join_res {
                        Ok(Ok(raw_mux)) => {
                            if !(udp0_done && udp1_done) {
                                let qmux_elapsed = qmux_started_at.map_or(Duration::ZERO, |t| t.elapsed());
                                let qmux_grace = params
                                    .udp_preference_grace
                                    .max((qmux_elapsed * 2).min(MAX_QMUX_UDP_GRACE));
                                debug!(
                                    target: "oxssh_diag::d2",
                                    "Race attempt TCP QMUX ({}) TLS ready in {:.1}ms; holding {}ms grace for UDP/QUIC.",
                                    tcp_addr, elapsed_ms, qmux_grace.as_millis()
                                );
                                qmux_grace_sleep = Some(Box::pin(tokio::time::sleep(qmux_grace)));
                                ssh2_grace_sleep = None;
                            }
                            qmux_raw_winner = Some(raw_mux);
                            Ok(None)
                        }
                        Ok(Err(e)) => {
                            debug!(target: "oxssh_diag::d2", "Race attempt TCP QMUX ({}) failed in {:.1}ms: {}", tcp_addr, elapsed_ms, e);
                            let fatal = matches!(e, OxError::HostKeyMismatch(_));
                            best_err = merge_race_error(best_err, e);
                            if fatal { Err(best_err.take().unwrap()) } else { Ok(None) }
                        }
                        Err(_) => Ok(None),
                    }
                }
                _ = await_opt_sleep(&mut tcp_headstart_sleep) => {
                    tcp_headstart_sleep = None;
                    if qmux_done && qmux_raw_winner.is_none() && !tcp_started && !tcp_done {
                        tcp_task = Some(attempts::start_raw_tcp_connect(tcp_addr, params.connect_timeout));
                        tcp_started = true;
                    }
                    Ok(None)
                }
                join_res = await_opt_tcp(&mut tcp_task), if tcp_started && !tcp_done => {
                    tcp_task = None;
                    tcp_done = true;
                    let elapsed_ms = race_started.elapsed().as_secs_f64() * 1000.0;
                    match join_res {
                        Ok(Ok(stream)) => {
                            tcp_raw_winner = Some(stream);
                            if !(udp0_done && udp1_done) && qmux_done && qmux_raw_winner.is_none() {
                                debug!(
                                    target: "oxssh_diag::d2",
                                    "Race TCP socket ({}) connected in {:.1}ms; holding {}ms grace for UDP/QUIC before SSHv2 auth.",
                                    tcp_addr, elapsed_ms, params.udp_preference_grace.as_millis()
                                );
                                ssh2_grace_sleep = Some(Box::pin(tokio::time::sleep(params.udp_preference_grace)));
                            }
                        }
                        Ok(Err(e)) => {
                            debug!(target: "oxssh_diag::d2", "Race attempt TCP connect ({}) failed in {:.1}ms: {}", tcp_addr, elapsed_ms, e);
                            best_err = merge_race_error(best_err, e);
                        }
                        Err(_) => {}
                    }
                    Ok(None)
                }
                _ = await_opt_sleep(&mut qmux_grace_sleep) => {
                    qmux_grace_sleep = None;
                    if let Some(raw_mux) = qmux_raw_winner.take() {
                        ssh2_grace_sleep = None;
                        tcp_headstart_sleep = None;
                        cancel_pending_tcp(&mut tcp_task, &mut tcp_raw_winner, &mut tcp_started, &mut tcp_done);
                        debug!(
                            target: "oxssh_diag::d2",
                            "UDP grace elapsed; promoting TCP QMUX ({}) to primary in {:.1}ms.",
                            tcp_addr, race_started.elapsed().as_secs_f64() * 1000.0
                        );
                        if let Some(res) =
                            attempts::promote_qmux_primary(raw_mux, &mut params, handshake_id, &mut best_err).await
                        {
                            return res;
                        }
                    }
                    Ok(None)
                }
                _ = await_opt_sleep(&mut ssh2_grace_sleep) => {
                    ssh2_grace_sleep = None;
                    if let Some(stream) = tcp_raw_winner.take() {
                        debug!(
                            target: "oxssh_diag::d2",
                            "Selecting TCP SSHv2 ({}) after QUIC grace in {:.1}ms; authenticating.",
                            tcp_addr, race_started.elapsed().as_secs_f64() * 1000.0
                        );
                        if let Some(res) = attempts::promote_ssh2_primary(
                            stream, &params, &mut qmux_raw_winner, &mut qmux_task, &mut best_err,
                        )
                        .await
                        {
                            return res;
                        }
                    }
                    Ok(None)
                }
                _ = await_opt_sleep(&mut silent_udp_fallback) => {
                    silent_udp_fallback = None;
                    if allow_qmux && !qmux_started {
                        qmux_task = Some(start_auto_qmux(tcp_addr, &params));
                        qmux_started = true;
                        qmux_started_at = Some(tokio::time::Instant::now());
                    }
                    Ok(None)
                }
            } {
                Ok(winner) => winner,
                Err(fatal) => {
                    cancel_pending_tcp(&mut tcp_task, &mut tcp_raw_winner, &mut tcp_started, &mut tcp_done);
                    attempts::abort_qmux_state(&mut qmux_raw_winner, &mut qmux_task);
                    return Err(fatal);
                }
            };

            if let Some(raw_quic) = udp_tls_winner {
                qmux_grace_sleep = None;
                silent_udp_fallback = None;
                ssh2_grace_sleep = None;
                tcp_headstart_sleep = None;
                cancel_pending_tcp(&mut tcp_task, &mut tcp_raw_winner, &mut tcp_started, &mut tcp_done);
                let attempt_idx = next_quic_attempt_idx;
                next_quic_attempt_idx = next_quic_attempt_idx.saturating_add(1);
                match complete_quic_primary(raw_quic, &mut params, handshake_id, attempt_idx).await {
                    Ok(conn) => {
                        debug!(
                            target: "oxssh_diag::d2",
                            "Race winner: UDP/QUIC #{} ({}) succeeded in {:.1}ms.",
                            attempt_idx,
                            quic_addr,
                            race_started.elapsed().as_secs_f64() * 1000.0
                        );
                        attach_auto_tcp_companion(
                            &conn, tcp_addr, &params, qmux_raw_winner.take(), qmux_task.take(),
                        );
                        return Ok(conn);
                    }
                    Err(e) => {
                        let fatal =
                            matches!(e, OxError::HostKeyMismatch(_) | OxError::ReplayRejected(_));
                        best_err = merge_race_error(best_err, e);
                        if fatal {
                            attempts::abort_qmux_state(&mut qmux_raw_winner, &mut qmux_task);
                            return Err(best_err.unwrap());
                        }
                        if !(udp0_done && udp1_done) {
                            if qmux_raw_winner.is_some() {
                                qmux_grace_sleep = Some(Box::pin(tokio::time::sleep(params.udp_preference_grace)));
                            } else if allow_qmux && !qmux_started {
                                silent_udp_fallback = Some(Box::pin(tokio::time::sleep(
                                    initial_auto_tcp_fallback_delay(params.connect_timeout),
                                )));
                            } else if !allow_qmux && !tcp_started && !tcp_done {
                                tcp_headstart_sleep = Some(Box::pin(tokio::time::sleep(AUTO_SSH2_HEADSTART)));
                            }
                        }
                    }
                }
            }
        }
    }
}
