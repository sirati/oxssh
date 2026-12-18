use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_tcp_accept_loop(
    listener: TcpListener,
    ddos: DdosHandle,
    ssh2_server: Option<Ssh2Server>,
    permit_reg_tx: Option<mpsc::Sender<(ConnectionId, StartupPermit)>>,
    mux_bridge: Option<MuxServerBridgeHandle>,
    peek_timeout: Duration,
    mut stop_accept_rx: watch::Receiver<bool>,
    force_disconnect_rx: watch::Receiver<bool>,
    active_ssh2_count: Arc<AtomicUsize>,
    active_ssh2_tx: watch::Sender<usize>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                res = stop_accept_rx.changed() => {
                    if res.is_err() || *stop_accept_rx.borrow() {
                        break;
                    }
                }
                accepted = listener.accept() => {
                    let (mut stream, peer_addr) = match accepted {
                        Ok(pair) => pair,
                        Err(e) => {
                            warn!(error = %e, "DualServer TCP accept failed");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                            continue;
                        }
                    };
                    let accepted_at = tokio::time::Instant::now();
                    let _ = stream.set_nodelay(true);
                    let peer_ip = peer_addr.ip();

                    let permit = match ddos.try_acquire_startup(peer_ip).await {
                        Ok(p) => p,
                        Err(e) => {
                            debug!(%peer_addr, error = %e, "refusing TCP startup");
                            continue;
                        }
                    };

                    let ddos_c = ddos.clone();
                    let ssh2_c = ssh2_server.clone();
                    let reg_c = permit_reg_tx.clone();
                    let mux_c = mux_bridge.clone();
                    let mut conn_disconnect = force_disconnect_rx.clone();
                    let ssh2_cnt = Arc::clone(&active_ssh2_count);
                    let ssh2_tx = active_ssh2_tx.clone();

                    tokio::spawn(async move {
                        let mut magic = [0u8; 4];
                        match tokio::time::timeout(peek_timeout, stream.read_exact(&mut magic)).await {
                            Ok(Ok(_)) => {}
                            Ok(Err(_)) => {
                                let _ = ddos_c.record_no_auth(peer_ip).await;
                                drop(permit);
                                return;
                            }
                            Err(_) => {
                                let _ = ddos_c.record_grace_timeout(peer_ip).await;
                                drop(permit);
                                return;
                            }
                        }

                        if &magic == TCP_MAGIC_SSH2 {
                            let Some(srv) = ssh2_c else {
                                let _ = ddos_c.record_no_auth(peer_ip).await;
                                drop(permit);
                                return;
                            };
                            match srv
                                .serve_stream_since(
                                    oxssh_ssh2::PrefixedStream::new(Bytes::from_static(TCP_MAGIC_SSH2), stream),
                                    Some(peer_addr),
                                    accepted_at,
                                )
                                .await
                            {
                                Ok(session) => {
                                    let _active_guard = ActiveSsh2Guard::enter(ssh2_cnt, ssh2_tx);
                                    let conn_id = session.conn_id();
                                    let handle = session.handle();
                                    if let Some(ref reg_tx) = reg_c {
                                        let _ = reg_tx.send((conn_id, permit)).await;
                                    } else {
                                        drop(permit);
                                    }
                                    tokio::select! {
                                        res = session => {
                                            if let Err(e) = res {
                                                debug!(%peer_addr, error = %e, "SSH2 session ended");
                                            }
                                        }
                                        changed = conn_disconnect.changed() => {
                                            if changed.is_ok() && *conn_disconnect.borrow() {
                                                let _ = handle
                                                    .disconnect(
                                                        oxssh_ssh2::russh::Disconnect::ByApplication,
                                                        "server shutting down".into(),
                                                        "en".into(),
                                                    )
                                                    .await;
                                            }
                                        }
                                    }
                                }
                                Err(e) => {
                                    debug!(%peer_addr, error = %e, "SSH2 serve_prefixed_stream failed");
                                    let _ = ddos_c.record_no_auth(peer_ip).await;
                                    drop(permit);
                                }
                            }
                        } else if &magic == TCP_MAGIC_QMUX {
                            let Some(bridge) = mux_c else {
                                let _ = ddos_c.record_no_auth(peer_ip).await;
                                drop(permit);
                                return;
                            };
                            // Hand off QMUX link to MuxServerBridge; release TCP startup permit
                            // immediately so 20-link udpmux bundles do not starve MaxStartupsPerIp.
                            if let Err(e) = bridge.accept_after_magic(stream).await {
                                debug!(%peer_addr, error = %e, "QMUX accept_after_magic failed");
                                let _ = ddos_c.record_no_auth(peer_ip).await;
                            }
                            permit.release();
                        } else {
                            debug!(%peer_addr, ?magic, "unknown TCP prefix; penalizing noauth");
                            let _ = ddos_c.record_no_auth(peer_ip).await;
                            drop(permit);
                        }
                    });
                }
            }
        }
    })
}

/// Lock-free single-owner actor releasing pre-auth `StartupPermit`s as soon as SSHv2 connections
/// authenticate (and penalizing `noauth` if they disconnect without authenticating).
pub(super) fn spawn_ssh2_permit_tracker(
    mut internal_rx: mpsc::Receiver<Ssh2ServerEvent>,
    mut reg_rx: mpsc::Receiver<(ConnectionId, StartupPermit)>,
    outer_tx: mpsc::Sender<Ssh2ServerEvent>,
    ddos: DdosHandle,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut permits: HashMap<ConnectionId, StartupPermit> = HashMap::new();
        let mut completed_early: HashSet<ConnectionId> = HashSet::new();
        let mut reg_closed = false;

        loop {
            tokio::select! {
                biased;
                maybe_reg = reg_rx.recv(), if !reg_closed => {
                    match maybe_reg {
                        Some((conn_id, permit)) => {
                            if completed_early.remove(&conn_id) {
                                permit.release();
                            } else {
                                permits.insert(conn_id, permit);
                            }
                        }
                        None => reg_closed = true,
                    }
                }
                maybe_ev = internal_rx.recv() => {
                    let Some(ev) = maybe_ev else { break; };
                    match &ev {
                        Ssh2ServerEvent::Authenticated { conn_id, .. } => {
                            if let Some(p) = permits.remove(conn_id) {
                                p.release();
                            } else if completed_early.len() < 4096 {
                                completed_early.insert(*conn_id);
                            }
                        }
                        Ssh2ServerEvent::Disconnected { conn_id, peer_addr, user } => {
                            let had_permit = permits.remove(conn_id).is_some();
                            if !had_permit && completed_early.len() < 4096 {
                                completed_early.insert(*conn_id);
                            }
                            if user.is_none()
                                && let Some(addr) = peer_addr
                            {
                                let _ = ddos.record_penalty(addr.ip(), PenaltyKind::NoAuth).await;
                            }
                        }
                        _ => {}
                    }
                    if outer_tx.send(ev).await.is_err() {
                        break;
                    }
                }
            }
        }
    })
}
