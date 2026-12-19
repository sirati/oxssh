use super::*;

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

    loop {
        let current = transport_watch_tx.borrow().clone();
        match current {
            ClientTransport::OxQuic(ox) => {
                let mut restart_rx = ox.graceful_restart_rx();
                let mut restart_open = true;
                let mut system_notice_rx = ox.system_notice_rx();
                let mut notice_open = true;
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
                        res = restart_rx.changed(), if restart_open => {
                            match res {
                                Ok(()) => {
                                    if let Some(ms) = *restart_rx.borrow() {
                                        break Some(Duration::from_millis(u64::from(ms)));
                                    }
                                }
                                Err(_) => {
                                    restart_open = false;
                                }
                            }
                        }
                        _ = &mut conn_closed => break Some(Duration::from_millis(250)),
                    }
                };

                let Some(mut backoff) = reconnect_delay else {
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
                let mut via_tcp = ox.is_tcp_qmux();
                let pin = peer_host_key_binding(ox.connection())
                    .ok()
                    .map(|b| b.fingerprint_sha256);
                // Auto-reconnect in `-N` forwarding mode and re-establish all forwards.
                loop {
                    tokio::select! {
                        biased;
                        _ = &mut ctrl_c => return Ok(0),
                        _ = tokio::time::sleep(backoff) => {}
                    }
                    let mut reconnect_params = base_params.clone();
                    forward_recovery::account_params(&mut reconnect_params);
                    reconnect_params
                        .auth
                        .resume_host_fingerprint
                        .clone_from(&pin);
                    reconnect_params.transport_mode = if via_tcp {
                        TransportMode::QuicOverUdpMux
                    } else {
                        TransportMode::Quic
                    };
                    let dial = async {
                        if jump_specs.is_empty() {
                            HandshakeRacer::connect(reconnect_params).await
                        } else {
                            HandshakeRacer::connect_with_proxy_jump(&jump_specs, reconnect_params)
                                .await
                        }
                    };
                    let res = tokio::select! {
                        biased;
                        _ = &mut ctrl_c => return Ok(0),
                        res = dial => res,
                    };
                    match res {
                        Ok(raced) => {
                            let new_t = ClientTransport::from(raced);
                            transport_watch_tx.send_replace(new_t.clone()).close();
                            if let Err(e) = forward_registry.replace_transport(new_t).await {
                                let _ =
                                    write_local_stderr(format!("\r\noxssh: {e}\r\n").as_bytes());
                            }
                            forward_registry
                                .reconnecting
                                .store(false, std::sync::atomic::Ordering::Release);
                            break;
                        }
                        Err(e) => {
                            if base_params.tcp_companion != TcpCompanionMode::No
                                && base_params.transport_mode != TransportMode::QuicOverUdpMux
                            {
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
                _=tokio::signal::ctrl_c()=>{},
                _=term.recv()=>{},
                _=hup.recv()=>{},
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}
