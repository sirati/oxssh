use super::*;
use handshake_racer_race_auto::{
    await_opt_qmux, await_opt_sleep, await_opt_tcp, cancel_pending_tcp, complete_ssh2_primary,
    initial_auto_tcp_fallback_delay,
};

mod candidates;
mod promote;

impl HandshakeRacer {
    pub(super) async fn race_multi_target(
        quic_addrs: Vec<SocketAddr>,
        tcp_addrs: Option<Vec<SocketAddr>>,
        mut params: ConnectParams,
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
            quic_addrs, &params, &alpn_protocols, enable_early_redundancy, &quic_tx, &cancel_tls_rx,
        );
        drop(quic_tx);

        let tcp_addrs_snapshot = tcp_addrs.clone();
        let mut remaining_tcp_addrs = tcp_addrs.unwrap_or_default();
        let first_tcp_addr = tcp_addrs_snapshot.as_ref().and_then(|v| v.first().copied());
        let allow_qmux = first_tcp_addr.is_some() && params.tcp_companion != TcpCompanionMode::No;
        let eager_qmux = allow_qmux && params.tcp_companion == TcpCompanionMode::Yes;
        let mut qmux_task = tcp_addrs_snapshot
            .as_ref()
            .filter(|_| eager_qmux)
            .map(|addrs| candidates::start_auto_qmux_multi(addrs.clone(), &params));
        let mut qmux_started = eager_qmux;
        let mut qmux_started_at = eager_qmux.then_some(race_started);
        let mut silent_udp_fallback = (allow_qmux && !qmux_started).then(|| {
            Box::pin(tokio::time::sleep(initial_auto_tcp_fallback_delay(
                params.connect_timeout,
            )))
        });

        let mut tcp_headstart_sleep = (!allow_qmux && !remaining_tcp_addrs.is_empty())
            .then(|| Box::pin(tokio::time::sleep(AUTO_SSH2_HEADSTART)));
        let mut tcp_task: Option<tokio::task::JoinHandle<Result<(SocketAddr, TcpStream)>>> = None;
        let mut tcp_started = false;
        let mut tcp_done = remaining_tcp_addrs.is_empty();
        let mut tcp_raw_winner: Option<(SocketAddr, TcpStream)> = None;

        let mut quic_closed = false;
        let mut next_quic_attempt_idx: u8 = 0;
        let mut qmux_done = !allow_qmux;
        let mut qmux_raw_winner: Option<RawMuxQuicHandshake> = None;
        let mut qmux_grace_sleep: Option<Pin<Box<tokio::time::Sleep>>> = None;
        let mut grace_sleep: Option<Pin<Box<tokio::time::Sleep>>> = None;
        let mut best_err: Option<OxError> = None;

        loop {
            if quic_closed {
                if allow_qmux && !qmux_started && let Some(ref addrs) = tcp_addrs_snapshot {
                    qmux_task = Some(candidates::start_auto_qmux_multi(addrs.clone(), &params));
                    qmux_started = true;
                    qmux_started_at = Some(tokio::time::Instant::now());
                    silent_udp_fallback = None;
                }
                if let Some(raw_mux) = qmux_raw_winner.take() {
                    qmux_grace_sleep = None;
                    grace_sleep = None;
                    tcp_headstart_sleep = None;
                    cancel_pending_tcp(&mut tcp_task, &mut tcp_raw_winner, &mut tcp_started, &mut tcp_done);
                    if let Some(res) = promote::promote_qmux_primary(
                        raw_mux, &mut params, handshake_id, &cancel_tls_tx, &mut qmux_raw_winner,
                        &mut qmux_task, &mut tcp_task, &mut tcp_raw_winner, &mut best_err,
                    )
                    .await
                    {
                        return res;
                    }
                }
            }

            if qmux_done
                && qmux_raw_winner.is_none()
                && !tcp_started
                && !tcp_done
                && !remaining_tcp_addrs.is_empty()
                && (quic_closed || allow_qmux || tcp_headstart_sleep.is_none())
            {
                tcp_headstart_sleep = None;
                tcp_task = Some(candidates::start_raw_tcp_multi_connect(
                    remaining_tcp_addrs.clone(),
                    params.connect_timeout,
                ));
                tcp_started = true;
            }

            if quic_closed && qmux_done && qmux_raw_winner.is_none() {
                if let Some((dialed_addr, stream)) = tcp_raw_winner.take() {
                    grace_sleep = None;
                    if let Some(res) = promote::promote_ssh2_primary(
                        dialed_addr, stream, &params, &cancel_tls_tx, &mut qmux_raw_winner,
                        &mut qmux_task, &mut tcp_task, &mut tcp_raw_winner,
                        &mut remaining_tcp_addrs, &mut tcp_started, &mut tcp_done, &mut best_err,
                    )
                    .await
                    {
                        return res;
                    }
                    if !tcp_done {
                        continue;
                    }
                }
                if tcp_done {
                    let _ = cancel_tls_tx.send(true);
                    return Err(best_err.unwrap_or_else(|| {
                        OxError::Transport("all concurrent multi-target handshake attempts failed".into())
                    }));
                }
            }

            tokio::select! {
                maybe_quic = quic_rx.recv(), if !quic_closed => {
                    match maybe_quic {
                        None => quic_closed = true,
                        Some((addr, Err(e))) => {
                            debug!(
                                target: "oxssh_diag::d2",
                                "Multi-target QUIC TLS attempt ({}) failed in {:.1}ms: {}",
                                addr, race_started.elapsed().as_secs_f64() * 1000.0, e
                            );
                            if let Some(fatal) = promote::record_err(
                                e, false, &mut best_err, &cancel_tls_tx, &mut qmux_raw_winner,
                                &mut qmux_task, &mut tcp_task, &mut tcp_raw_winner,
                            ) {
                                return Err(fatal);
                            }
                        }
                        Some((primary_addr, Ok(raw_primary))) => {
                            qmux_grace_sleep = None;
                            silent_udp_fallback = None;
                            grace_sleep = None;
                            tcp_headstart_sleep = None;
                            cancel_pending_tcp(&mut tcp_task, &mut tcp_raw_winner, &mut tcp_started, &mut tcp_done);
                            debug!(
                                target: "oxssh_diag::d2",
                                "Multi-target QUIC TLS winner: {} in {:.1}ms; authenticating primary.",
                                primary_addr, race_started.elapsed().as_secs_f64() * 1000.0
                            );
                            let attempt_idx = next_quic_attempt_idx;
                            next_quic_attempt_idx = next_quic_attempt_idx.saturating_add(1);
                            match complete_quic_primary(raw_primary, &mut params, handshake_id, attempt_idx).await {
                                Ok(RacedConnection::OxQuic(client)) => {
                                    candidates::bond_siblings(
                                        &client, primary_addr, total_quic, &params, quic_rx, cancel_tls_tx,
                                    ).await;
                                    candidates::attach_companion_for_primary(
                                        &client, primary_addr, tcp_addrs_snapshot.as_deref(),
                                        first_tcp_addr, &params, &mut qmux_raw_winner, &mut qmux_task,
                                    );
                                    return Ok(RacedConnection::OxQuic(client));
                                }
                                Ok(other_quic) => {
                                    candidates::cleanup_losers(
                                        &cancel_tls_tx, &mut qmux_raw_winner, &mut qmux_task,
                                        &mut tcp_task, &mut tcp_raw_winner,
                                    );
                                    return Ok(other_quic);
                                }
                                Err(e) => {
                                    if let Some(fatal) = promote::record_err(
                                        e, true, &mut best_err, &cancel_tls_tx,
                                        &mut qmux_raw_winner, &mut qmux_task,
                                        &mut tcp_task, &mut tcp_raw_winner,
                                    ) {
                                        return Err(fatal);
                                    }
                                    if !quic_closed {
                                        if qmux_raw_winner.is_some() {
                                            qmux_grace_sleep = Some(Box::pin(tokio::time::sleep(params.udp_preference_grace)));
                                        } else if allow_qmux && !qmux_started {
                                            silent_udp_fallback = Some(Box::pin(tokio::time::sleep(
                                                initial_auto_tcp_fallback_delay(
                                                    params.connect_timeout,
                                                ),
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
                join_res = await_opt_qmux(&mut qmux_task), if qmux_started && !qmux_done => {
                    qmux_task = None;
                    qmux_done = true;
                    match join_res {
                        Ok(Ok(raw_mux)) => {
                            if !quic_closed {
                                let qmux_elapsed = qmux_started_at.map_or(Duration::ZERO, |t| t.elapsed());
                                let qmux_grace = params
                                    .udp_preference_grace
                                    .max(qmux_elapsed.min(MAX_QMUX_UDP_GRACE));
                                qmux_grace_sleep = Some(Box::pin(tokio::time::sleep(qmux_grace)));
                                grace_sleep = None;
                            }
                            qmux_raw_winner = Some(raw_mux);
                        }
                        Ok(Err(e)) => {
                            if let Some(fatal) = promote::record_err(
                                e, false, &mut best_err, &cancel_tls_tx, &mut qmux_raw_winner,
                                &mut qmux_task, &mut tcp_task, &mut tcp_raw_winner,
                            ) {
                                return Err(fatal);
                            }
                        }
                        Err(_) => {}
                    }
                }
                _ = await_opt_sleep(&mut tcp_headstart_sleep) => {
                    tcp_headstart_sleep = None;
                    if qmux_done && qmux_raw_winner.is_none() && !tcp_started && !tcp_done && !remaining_tcp_addrs.is_empty() {
                        tcp_task = Some(candidates::start_raw_tcp_multi_connect(
                            remaining_tcp_addrs.clone(), params.connect_timeout,
                        ));
                        tcp_started = true;
                    }
                }
                join_res = await_opt_tcp(&mut tcp_task), if tcp_started && !tcp_done => {
                    tcp_task = None;
                    tcp_done = true;
                    match join_res {
                        Ok(Ok(winner)) => {
                            tcp_raw_winner = Some(winner);
                            if !quic_closed && qmux_done && qmux_raw_winner.is_none() {
                                grace_sleep = Some(Box::pin(tokio::time::sleep(params.udp_preference_grace)));
                            }
                        }
                        Ok(Err(e)) => {
                            remaining_tcp_addrs.clear();
                            best_err = merge_race_error(best_err, e);
                        }
                        Err(_) => {}
                    }
                }
                _ = await_opt_sleep(&mut qmux_grace_sleep) => {
                    qmux_grace_sleep = None;
                    if let Some(raw_mux) = qmux_raw_winner.take() {
                        grace_sleep = None;
                        tcp_headstart_sleep = None;
                        cancel_pending_tcp(&mut tcp_task, &mut tcp_raw_winner, &mut tcp_started, &mut tcp_done);
                        if let Some(res) = promote::promote_qmux_primary(
                            raw_mux, &mut params, handshake_id, &cancel_tls_tx, &mut qmux_raw_winner,
                            &mut qmux_task, &mut tcp_task, &mut tcp_raw_winner, &mut best_err,
                        )
                        .await
                        {
                            return res;
                        }
                    }
                }
                _ = await_opt_sleep(&mut grace_sleep) => {
                    grace_sleep = None;
                    if let Some((dialed_addr, stream)) = tcp_raw_winner.take()
                        && let Some(res) = promote::promote_ssh2_primary(
                            dialed_addr, stream, &params, &cancel_tls_tx, &mut qmux_raw_winner,
                            &mut qmux_task, &mut tcp_task, &mut tcp_raw_winner,
                            &mut remaining_tcp_addrs, &mut tcp_started, &mut tcp_done, &mut best_err,
                        )
                        .await
                    {
                        return res;
                    }
                }
                _ = await_opt_sleep(&mut silent_udp_fallback) => {
                    silent_udp_fallback = None;
                    if allow_qmux && !qmux_started && let Some(ref addrs) = tcp_addrs_snapshot {
                        qmux_task = Some(candidates::start_auto_qmux_multi(addrs.clone(), &params));
                        qmux_started = true;
                        qmux_started_at = Some(tokio::time::Instant::now());
                    }
                }
            }
        }
    }
}
