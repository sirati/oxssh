use super::*;

// ============================================================================
// UDP QUIC Accept Loop (Stateless Retry under Flood + ALPN "oxssh/1" / "h3")
// ============================================================================

#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_udp_accept_loop(
    endpoint: quinn::Endpoint,
    server_config: quinn::ServerConfig,
    adaptive_socket: Arc<AdaptiveRedundancySocket>,
    ddos: DdosHandle,
    ox_server: Option<OxQuicServer>,
    ssh3_handler: Option<Ssh3ServerHandler>,
    ox_event_tx: mpsc::Sender<OxServerEvent>,
    ssh3_event_tx: mpsc::Sender<Ssh3ServerEvent>,
    handshake_timeout: Duration,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                maybe_incoming = endpoint.accept() => {
                    let Some(incoming) = maybe_incoming else {
                        break;
                    };
                    let accepted_at = tokio::time::Instant::now();
                    let peer_addr = incoming.remote_address();
                    let peer_ip = peer_addr.ip();

                    // 1. Drop penalized peers silently (zero amplification).
                    if matches!(ddos.is_blocked(peer_ip).await, Ok(Some(_))) {
                        incoming.ignore();
                        continue;
                    }

                    // 2. Under UDP flood pressure (> half of MaxStartups), enforce Quinn stateless
                    //    QUIC Retry address validation before allocating any connection state!
                    if ddos.should_require_quic_retry()
                        && !incoming.remote_address_validated()
                        && incoming.may_retry()
                    {
                        debug!(%peer_addr, "requiring QUIC stateless Retry under startup load");
                        let _ = incoming.retry();
                        continue;
                    }

                    // 3. Acquire pre-auth StartupPermit.
                    let permit = match ddos.try_acquire_startup(peer_ip).await {
                        Ok(p) => p,
                        Err(e) => {
                            debug!(%peer_addr, error = %e, "refusing UDP QUIC startup");
                            incoming.refuse();
                            continue;
                        }
                    };

                    let ddos_c = ddos.clone();
                    let ox_srv = ox_server.clone();
                    let ssh3_h = ssh3_handler.clone();
                    let ox_tx = ox_event_tx.clone();
                    let ssh3_tx = ssh3_event_tx.clone();
                    let udp_sock_c = Arc::clone(&adaptive_socket);
                    let mut cfg = server_config.clone();
                    let registration = crate::bulk_dcid::Registration::new(Some(udp_sock_c.clone()));
                    cfg.crypto = Arc::new(crate::bulk_dcid::Server(cfg.crypto, registration.clone()));

                    tokio::spawn(async move {
                        // Choose the bulk CC before Quinn consumes the Initial.
                        // Retry changes the wire CID but preserves orig_dst_cid.
                        let mut cc_bridge = None;
                        if let Some(srv) = &ox_srv
                            && let Some(profile) = srv.bulk_registry().profile(incoming.orig_dst_cid()).await
                        {
                            let (transport, bridge) = profile.build();
                            cfg.transport_config(Arc::new(transport));
                            cc_bridge = Some(bridge);
                        }
                        let connecting = match incoming.accept_with(Arc::new(cfg)) {
                            Ok(c) => c,
                            Err(e) => {
                                debug!(%peer_addr, error = %e, "QUIC incoming.accept failed");
                                drop(permit);
                                return;
                            }
                        };

                        let conn = match tokio::time::timeout(handshake_timeout, connecting).await {
                            Ok(Ok(c)) => c,
                            Ok(Err(e)) => {
                                debug!(%peer_addr, error = %e, "QUIC TLS handshake failed");
                                drop(permit);
                                return;
                            }
                            Err(_) => {
                                let _ = ddos_c.record_grace_timeout(peer_ip).await;
                                drop(permit);
                                return;
                            }
                        };

                        match negotiated_alpn(&conn).as_deref() {
                            Some(a) if a == ALPN_OXSSH_V1 => {
                                if let Some(srv) = ox_srv {
                                    if let Err(e) = srv
                                        .handle_connection_with_socket_since(
                                            conn,
                                            ddos_c,
                                            Some(permit),
                                            ox_tx,
                                            Some(udp_sock_c),
                                            accepted_at,
                                        )
                                        .await
                                    {
                                        debug!(%peer_addr, error = %e, "oxssh/1 connection ended");
                                    }
                                } else {
                                    conn.close(
                                        quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL),
                                        b"oxssh/1 disabled",
                                    );
                                    drop(permit);
                                }
                            }
                            Some(a) if a == ALPN_OXSSH_BULK_V1 => {
                                if let Some(srv) = ox_srv {
                                    if let Err(e) = srv
                                        .handle_bulk_sidecar_connection(
                                            registration,
                                            cc_bridge,
                                            conn,
                                            ddos_c,
                                            Some(permit),
                                            ox_tx,
                                        )
                                        .await
                                    {
                                        debug!(%peer_addr, error = %e, "oxssh-bulk/1 sidecar ended");
                                    }
                                } else {
                                    conn.close(
                                        quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL),
                                        b"oxssh-bulk/1 disabled",
                                    );
                                    drop(permit);
                                }
                            }
                            Some(a) if a == ALPN_HTTP3 => {
                                if let Some(handler) = ssh3_h {
                                    drive_ssh3_connection_with_permit(
                                        handler,
                                        conn,
                                        peer_ip,
                                        permit,
                                        ddos_c,
                                        ssh3_tx,
                                    )
                                    .await;
                                } else {
                                    conn.close(
                                        quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL),
                                        b"h3 disabled",
                                    );
                                    drop(permit);
                                }
                            }
                            other => {
                                debug!(%peer_addr, ?other, "rejecting unknown QUIC ALPN");
                                let _ = ddos_c.record_no_auth(peer_ip).await;
                                conn.close(
                                    quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL),
                                    b"unsupported ALPN",
                                );
                                drop(permit);
                            }
                        }
                    });
                }
            }
        }
    })
}

pub async fn drive_ssh3_connection_with_permit(
    handler: Ssh3ServerHandler,
    conn: quinn::Connection,
    peer_ip: IpAddr,
    permit: StartupPermit,
    ddos: DdosHandle,
    outer_tx: mpsc::Sender<Ssh3ServerEvent>,
) {
    let (inner_tx, mut inner_rx) = mpsc::channel::<Ssh3ServerEvent>(64);
    let forwarder = tokio::spawn(async move {
        let mut permit = Some(permit);
        let mut authed = false;
        while let Some(ev) = inner_rx.recv().await {
            if matches!(ev, Ssh3ServerEvent::ConversationEstablished(_)) {
                authed = true;
                if let Some(p) = permit.take() {
                    p.release();
                }
            }
            if outer_tx.send(ev).await.is_err() {
                break;
            }
        }
        (authed, permit)
    });

    let res = handler.handle_connection(conn, inner_tx).await;
    if let Ok((authed, remaining_permit)) = forwarder.await {
        drop(remaining_permit);
        if !authed {
            if matches!(res, Err(OxError::Timeout(_))) {
                let _ = ddos.record_grace_timeout(peer_ip).await;
            } else {
                let _ = ddos.record_no_auth(peer_ip).await;
            }
        }
    }
}
