use super::*;
use crate::forwards::ClientNotice;

// ============================================================================
// `-N` No-Command Forwarding Mode Loop (with OxQuic auto-reconnect)
// ============================================================================

pub(super) async fn run_no_command_loop(
    _args: &CliArgs,
    resolved: &ResolvedHostConfig,
    base_params: ConnectParams,
    mut jump_specs: Vec<JumpConnectSpec>,
    transport_watch_tx: watch::Sender<ClientTransport>,
    forward_registry: ForwardRegistryHandle,
    mut master_handle: Option<&mut ControlMasterHandle>,
) -> Result<i32> {
    diag_debug1!("Entering forwarding-only session (-N).");
    let _established_guard = diag::SessionEstablishedGuard::enter();
    let mut ctrl_c = Box::pin(forwarding_shutdown());
    for hop in &mut jump_specs {
        forward_recovery::account_params(&mut hop.params);
    }
    let force_tcp = base_params.transport_mode == TransportMode::QuicOverUdpMux;
    let allow_tcp_fallback =
        should_failover_to_tcp_qmux(base_params.transport_mode, base_params.tcp_companion);

    loop {
        let current = transport_watch_tx.borrow().clone();
        match current {
            ClientTransport::OxQuic(ox) => {
                let pin = peer_host_key_binding(ox.connection())
                    .ok()
                    .map(|b| b.fingerprint_sha256);
                let mut restart_rx = ox.graceful_restart_rx();
                let mut restart_open = true;
                let mut system_notice_rx = ox.system_notice_rx();
                let mut notice_open = true;
                let (_probe_stop_tx, probe_stop_rx) = watch::channel(false);
                let mut udp_upgrade_rx = if ox.is_tcp_qmux()
                    && base_params.transport_mode == TransportMode::Auto
                    && jump_specs.is_empty()
                {
                    Some(forward_recovery::spawn_forward_udp_upgrade_prober(
                        base_params.clone(),
                        pin.clone(),
                        forward_registry.clone(),
                        probe_stop_rx,
                    ))
                } else {
                    None
                };
                let conn_closed = forward_recovery::wait_for_loss(&ox);
                tokio::pin!(conn_closed);

                let reconnect_delay = loop {
                    tokio::select! {
                        biased;
                        _ = &mut ctrl_c => return Ok(0),
                        _ = async {
                            match master_handle.as_mut() {
                                Some(h) => { let _ = h.wait_exit().await; }
                                None => std::future::pending::<()>().await,
                            }
                        } => return Ok(0),
                        Some(udp_client) = async {
                            match udp_upgrade_rx.as_mut() {
                                Some(rx) => rx.recv().await,
                                None => std::future::pending().await,
                            }
                        } => {
                            forward_recovery::maybe_spawn_standby_tcp_companion(
                                &udp_client,
                                &base_params,
                            );
                            let new_t = ClientTransport::OxQuic(udp_client);
                            transport_watch_tx.send_replace(new_t.clone()).close();
                            if let Err(e) = forward_registry.replace_transport(new_t).await {
                                warn!(error = %e, "forwarding transport upgrade replace failed");
                            }
                            info!("upgraded -N forwarding link seamlessly back to direct UDP QUIC");
                            break None;
                        }
                        res = system_notice_rx.recv(), if notice_open => {
                            match res {
                                Ok(notice) => {
                                    let formatted = format_system_notice(&resolved.hostname, &notice);
                                    let _ = write_local_stderr(formatted.as_bytes());
                                    if notice.kind == SystemNoticeKind::Resume {
                                        info!(
                                            host = %resolved.hostname,
                                            message = %notice.message,
                                            "remote host resumed from sleep/hibernate; triggering QUIC keepalive check"
                                        );
                                        let ping_ox = ox.clone();
                                        tokio::spawn(async move {
                                            match tokio::time::timeout(
                                                Duration::from_secs(4),
                                                ping_ox.ping(),
                                            )
                                            .await
                                            {
                                                Ok(Ok(_)) => {}
                                                Ok(Err(err)) => {
                                                    warn!(error = %err, "post-resume QUIC keepalive failed");
                                                }
                                                Err(_) => {
                                                    warn!("post-resume QUIC keepalive timed out");
                                                }
                                            }
                                        });
                                    }
                                }
                                Err(broadcast::error::RecvError::Lagged(_)) => {}
                                Err(broadcast::error::RecvError::Closed) => notice_open = false,
                            }
                        }
                        res = restart_rx.changed(), if restart_open => match res {
                            Ok(()) => if let Some(ms) = *restart_rx.borrow() {
                                break Some((Duration::from_millis(u64::from(ms)), false));
                            },
                            Err(_) => restart_open = false,
                        },
                        was_udp_stall = &mut conn_closed => {
                            break Some((Duration::from_millis(250), was_udp_stall));
                        }
                    }
                };

                let Some((mut backoff, was_udp_stall)) = reconnect_delay else {
                    continue;
                };
                let effective_persist_n = if resolved.persist_session_explicit {
                    resolved.persist_session
                } else {
                    true
                };
                if !effective_persist_n {
                    let close = ox
                        .connection()
                        .close_reason()
                        .map(|r| format!("QUIC connection closed: {r}"))
                        .unwrap_or_else(|| "QUIC connection closed".into());
                    return Err(OxError::Transport(close));
                }

                forward_registry
                    .reconnecting
                    .store(true, std::sync::atomic::Ordering::Release);
                let mut via_tcp = forward_recovery::initial_reconnect_via_tcp(force_tcp, allow_tcp_fallback, was_udp_stall);
                let mut auth_notice_emitted = false;
                // Auto-reconnect in `-N` mode (skip dead UDP immediately if UDP stall triggered).
                loop {
                    tokio::select! {
                        biased;
                        _ = &mut ctrl_c => return Ok(0),
                        _ = tokio::time::sleep(backoff) => {}
                    }
                    let dial = forward_recovery::dial_forwarding_transport(
                        &base_params,
                        &jump_specs,
                        via_tcp,
                        pin.as_deref(),
                        &forward_registry,
                        Duration::from_secs(20),
                    );
                    let res = tokio::select! {
                        biased;
                        _ = &mut ctrl_c => return Ok(0),
                        res = dial => res,
                    };
                    match res {
                        Ok(new_client) => {
                            forward_recovery::maybe_spawn_standby_tcp_companion(
                                &new_client,
                                &base_params,
                            );
                            let new_t = ClientTransport::OxQuic(new_client);
                            transport_watch_tx.send_replace(new_t.clone()).close();
                            if let Err(e) = forward_registry.replace_transport(new_t).await {
                                warn!(error = %e, "forwarding transport replace failed");
                            }
                            forward_registry
                                .reconnecting
                                .store(false, std::sync::atomic::Ordering::Release);
                            break;
                        }
                        Err(e) => {
                            if matches!(e, OxError::AuthFailed(_) | OxError::PermissionDenied(_))
                                && !auth_notice_emitted
                            {
                                forward_registry.emit_notice(ClientNotice::error(
                                    "Forwarding reauthentication failed",
                                    e.to_string(),
                                ));
                                auth_notice_emitted = true;
                            }
                            if allow_tcp_fallback {
                                via_tcp = !via_tcp;
                            }
                            warn!(error = %e, "forwarding reconnect failed; retrying");
                            backoff = (backoff * 2).min(Duration::from_secs(5));
                        }
                    }
                }
            }
            ClientTransport::Ssh3(s3) => {
                let conn_closed = s3.connection().closed();
                tokio::select! {
                    biased;
                    _ = &mut ctrl_c => return Ok(0),
                    _ = conn_closed => return Ok(0),
                }
            }
            ClientTransport::Ssh2(s2) => {
                let mut poll = tokio::time::interval(Duration::from_millis(250));
                loop {
                    tokio::select! {
                        biased;
                        _ = &mut ctrl_c => return Ok(0),
                        _ = poll.tick() => {
                            if s2.is_closed() {
                                return Ok(0);
                            }
                        }
                    }
                }
            }
        }
    }
}

// ============================================================================
// ControlMaster Lock-Free Backend Adapter (`ChannelMuxBackend`)
// ============================================================================

pub(super) fn spawn_transport_mux_backend(
    mut rx: mpsc::Receiver<BackendCmd>,
    transport_rx: watch::Receiver<ClientTransport>,
    forwards: ForwardRegistryHandle,
    ram_mb: u32,
    require_pq: bool,
) {
    tokio::spawn(async move {
        while let Some(cmd) = rx.recv().await {
            match cmd {
                BackendCmd::OpenSession { params, reply } => {
                    let transport = transport_rx.borrow().clone();
                    tokio::spawn(async move {
                        let res =
                            open_mux_backend_session(transport, params, ram_mb, require_pq).await;
                        let _ = reply.send(res);
                    });
                }
                BackendCmd::AddForward { spec, reply, .. } => {
                    let fwds = forwards.clone();
                    tokio::spawn(async move {
                        let res = fwds.add_forward(spec).await.map(|e| e.bound_addr);
                        if res.is_ok() {
                            forward_recovery::ensure_forward_grant_for_dynamic_forward(&fwds).await;
                        }
                        let _ = reply.send(res);
                    });
                }
                BackendCmd::CancelForward { spec, reply, .. } => {
                    let fwds = forwards.clone();
                    tokio::spawn(async move {
                        let res = fwds.cancel_forward(&spec).await;
                        let _ = reply.send(res);
                    });
                }
                BackendCmd::Shutdown => {
                    break;
                }
            }
        }
    });
}

async fn forwarding_shutdown() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let (Ok(mut term), Ok(mut hup)) = (
            signal(SignalKind::terminate()),
            signal(SignalKind::hangup()),
        ) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {},
                _ = term.recv() => {},
                _ = hup.recv() => {},
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}
