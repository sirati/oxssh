use super::*;

impl HandshakeRacer {
    /// Connect directly to a detached `oxsshd --session-holder` survival endpoint, racing BOTH
    /// direct UDP QUIC (`direct_udp_port`) AND direct TCP `QMUX` (`direct_tcp_port`), strictly
    /// pinned to `holder_cert_sha256` and authenticated with `(session_id, resume_secret)`.
    pub async fn connect_direct_holder(params: DirectHolderConnectParams) -> Result<OxQuicClient> {
        let handshake_id = random_handshake_id();
        let udp_addrs = if params.direct_udp_port != 0 {
            resolve_direct_holder_addrs(&params, params.direct_udp_port)
                .await
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let allow_tcp = params.transport_mode != TransportMode::Quic
            && params.tcp_companion != TcpCompanionMode::No;
        let tcp_addrs = if allow_tcp && params.direct_tcp_port != 0 {
            resolve_direct_holder_addrs(&params, params.direct_tcp_port)
                .await
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        let mut udp_done = udp_addrs.is_empty();
        let mut tcp_done = tcp_addrs.is_empty();
        if udp_done && tcp_done {
            return Err(OxError::Transport(
                "direct session-holder has neither UDP nor TCP survival port".into(),
            ));
        }

        let p_udp = params.clone();
        let mut udp_fut = Box::pin(async move {
            let mut best_err = None;
            for addr in udp_addrs {
                match dial_pinned_udp_holder(addr, &p_udp, handshake_id, 0).await {
                    Ok(c) => return Ok(c),
                    Err(e) => best_err = merge_race_error(best_err, e),
                }
            }
            Err(best_err.unwrap_or_else(|| {
                OxError::Transport("direct holder UDP survival connect failed".into())
            }))
        });

        let p_tcp = params.clone();
        let defer_tcp = !udp_done && params.tcp_companion == TcpCompanionMode::Auto;
        let (udp_failed_tx, mut udp_failed_rx) = watch::channel(false);
        let mut tcp_fut = Box::pin(async move {
            if defer_tcp {
                let delay = handshake_racer_race_auto::silent_udp_qmux_delay(p_tcp.connect_timeout);
                tokio::select! {
                    biased;
                    _ = udp_failed_rx.changed() => {}
                    _ = tokio::time::sleep(delay) => {}
                }
            }
            let mut best_err = None;
            for addr in tcp_addrs {
                match dial_pinned_tcp_qmux_holder(addr, &p_tcp, handshake_id, 1).await {
                    Ok(pair) => return Ok(pair),
                    Err(e) => best_err = merge_race_error(best_err, e),
                }
            }
            Err(best_err.unwrap_or_else(|| {
                OxError::Transport("direct holder TCP QMUX survival connect failed".into())
            }))
        });

        let mut tcp_winner: Option<(OxQuicClient, Arc<watch::Sender<bool>>)> = None;
        let mut grace_sleep: Option<Pin<Box<tokio::time::Sleep>>> = None;
        let mut best_err: Option<OxError> = None;

        loop {
            if udp_done {
                if let Some((c, expand_tx)) = tcp_winner.take() {
                    expand_tx.send_replace(true);
                    return Ok(c);
                }
                if tcp_done {
                    return Err(best_err.unwrap_or_else(|| {
                        OxError::Transport("all direct holder survival attempts failed".into())
                    }));
                }
            }

            tokio::select! {
                res = &mut udp_fut, if !udp_done => {
                    udp_done = true;
                    match res {
                        Ok(c) => {
                            if let Some((tc, _)) = tcp_winner.take() {
                                tc.close();
                            }
                            return Ok(c);
                        }
                        Err(e) => {
                            let _ = udp_failed_tx.send(true);
                            best_err = merge_race_error(best_err, e);
                        }
                    }
                }
                res = &mut tcp_fut, if !tcp_done => {
                    tcp_done = true;
                    match res {
                        Ok((c, expand_tx)) => {
                            if udp_done {
                                expand_tx.send_replace(true);
                                return Ok(c);
                            }
                            tcp_winner = Some((c, expand_tx));
                            grace_sleep =
                                Some(Box::pin(tokio::time::sleep(params.udp_preference_grace)));
                        }
                        Err(e) => {
                            best_err = merge_race_error(best_err, e);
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
                    if let Some((c, expand_tx)) = tcp_winner.take() {
                        expand_tx.send_replace(true);
                        return Ok(c);
                    }
                }
            }
        }
    }

    /// Connect directly to a detached `--session-holder`'s ephemeral UDP port only (used for
    /// periodic UDP upgrade probing while running on TCP `QMUX`).
    pub async fn connect_direct_holder_udp_only(
        params: DirectHolderConnectParams,
    ) -> Result<OxQuicClient> {
        if params.direct_udp_port == 0 {
            return Err(OxError::Transport(
                "direct session-holder has no UDP survival port".into(),
            ));
        }
        let addrs = resolve_direct_holder_addrs(&params, params.direct_udp_port).await?;
        let hid = random_handshake_id();
        let mut best_err = None;
        for addr in addrs {
            match dial_pinned_udp_holder(addr, &params, hid, 0).await {
                Ok(c) => return Ok(c),
                Err(e) => best_err = merge_race_error(best_err, e),
            }
        }
        Err(best_err.unwrap_or_else(|| OxError::Transport("direct holder UDP probe failed".into())))
    }

    /// Connect directly to a detached `--session-holder`'s ephemeral TCP `QMUX` port only.
    pub async fn connect_direct_holder_tcp_only(
        params: DirectHolderConnectParams,
    ) -> Result<OxQuicClient> {
        if params.transport_mode == TransportMode::Quic
            || params.tcp_companion == TcpCompanionMode::No
        {
            return Err(OxError::Transport(
                "direct session-holder TCP QMUX disabled by transport mode or TcpCompanion=no"
                    .into(),
            ));
        }
        if params.direct_tcp_port == 0 {
            return Err(OxError::Transport(
                "direct session-holder has no TCP QMUX survival port".into(),
            ));
        }
        let addrs = resolve_direct_holder_addrs(&params, params.direct_tcp_port).await?;
        let hid = random_handshake_id();
        let mut best_err = None;
        for addr in addrs {
            match dial_pinned_tcp_qmux_holder(addr, &params, hid, 0).await {
                Ok((c, expand_tx)) => {
                    expand_tx.send_replace(true);
                    return Ok(c);
                }
                Err(e) => best_err = merge_race_error(best_err, e),
            }
        }
        Err(best_err
            .unwrap_or_else(|| OxError::Transport("direct holder TCP QMUX connect failed".into())))
    }

    /// Spawn a background TCP `QMUX` companion or on-demand failover monitor onto an
    /// already-authenticated Direct UDP [`OxQuicClient`]:
    /// - `TcpCompanionMode::Yes`: opens 1 warm standby TCP link (scales up only on ~2s failover).
    /// - `TcpCompanionMode::Auto`: opens 0 TCP links while UDP is healthy; dials on demand on ~2s stall.
    /// - `TransportMode::Quic` or `TcpCompanionMode::No`: strict no-op.
    pub fn spawn_tcp_companion(client: OxQuicClient, tcp_addr: SocketAddr, params: ConnectParams) {
        if params.transport_mode == TransportMode::Quic
            || params.tcp_companion == TcpCompanionMode::No
            || client.is_tcp_qmux()
            || !client.capabilities().multipath
        {
            return;
        }
        let source = if params.tcp_companion == TcpCompanionMode::Auto {
            InFlightQmux::OnDemandOnly
        } else {
            InFlightQmux::DialFresh
        };
        spawn_tcp_companion_bonding_task(client, tcp_addr, params, source);
    }
}
