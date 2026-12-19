use super::*;

impl ConnectionForwardState {
    pub fn agent_socket_path(&self) -> Option<&std::path::Path> {
        self.agent.as_ref().map(AgentForwardGuard::socket_path)
    }

    pub fn x11_display(&self) -> Option<&str> {
        self.x11.as_ref().map(|x| x.display.as_str())
    }

    pub fn cancel_all(&mut self) {
        for (_, tx) in self.reverse_tcp.drain() {
            let _ = tx.send(true);
        }
        for (_, tx) in self.reverse_udp.drain() {
            let _ = tx.send(true);
        }
        self.streamlocal.clear();
        self.agent = None;
        self.x11 = None;
    }
}

impl Drop for ConnectionForwardState {
    fn drop(&mut self) {
        self.cancel_all();
    }
}

pub fn normalize_bind_key(host: &str) -> String {
    let trimmed = host.trim();
    if trimmed.is_empty() || trimmed == "*" || trimmed == "localhost" {
        "localhost".to_owned()
    } else {
        trimmed.to_ascii_lowercase()
    }
}

// ============================================================================
// Native `oxssh/1` QUIC Forwarding Handlers
// ============================================================================

/// Handle `OxServerEvent::DirectTcpOpen` and `OxServerEvent::StdioForwardOpen`.
pub(crate) fn spawn_ox_direct_tcp_owned(
    owner: Option<u32>,
    policy: ForwardingPolicy<'_>,
    target_host: String,
    target_port: u16,
    recv: quinn::RecvStream,
    responder: OxChannelResponder,
) {
    if let Err(err) = policy.check_local_tcp(&target_host, target_port) {
        let msg = err.to_string();
        tokio::spawn(async move {
            responder.reject(msg).await;
        });
        return;
    }
    legacy_api::spawn_forward(
        owner,
        format!("incoming stream {target_host}:{target_port}"),
        async move {
            if let Err(err) =
                serve_direct_tcp_relay(&target_host, target_port, recv, responder).await
            {
                debug!(%target_host, target_port, error = %err, "direct TCP relay ended");
            }
        },
    );
}

/// Handle `OxServerEvent::ReverseTcpListen` (`-R` TCP).
pub(crate) async fn handle_ox_reverse_tcp_listen_owned(
    owner: Option<u32>,
    policy: ForwardingPolicy<'_>,
    state: &mut ConnectionForwardState,
    conn: OxServerConnectionHandle,
    bind_host: String,
    bind_port: u16,
) -> OxControlReply {
    if let Err(err) = policy.check_remote_tcp(&bind_host, bind_port) {
        return OxControlReply::reject(err.to_string());
    }

    let resolved_host = policy.resolve_bind_host(&bind_host);
    let listener = match TcpListener::bind((resolved_host.as_str(), bind_port)).await {
        Ok(l) => l,
        Err(err) => {
            return OxControlReply::reject(format!(
                "failed to bind reverse TCP {resolved_host}:{bind_port}: {err}"
            ));
        }
    };
    let actual_port = listener.local_addr().map(|a| a.port()).unwrap_or(bind_port);

    let key = (normalize_bind_key(&bind_host), actual_port);
    let (stop_tx, mut stop_rx) = watch::channel(false);
    if let Some(old) = state.reverse_tcp.insert(key, stop_tx) {
        let _ = old.send(true);
    }

    let advertised_host = bind_host;
    legacy_api::spawn_forward(
        owner,
        format!("incoming reverse-listener {advertised_host}:{actual_port}"),
        async move {
            loop {
                tokio::select! {
                    biased;
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let (mut tcp, peer) = match accepted {
                            Ok(pair) => pair,
                            Err(err) => {
                                debug!(error = %err, "reverse TCP accept failed");
                                break;
                            }
                        };
                        let _ = tcp.set_nodelay(true);
                        let conn_c = conn.clone();
                        let host_c = advertised_host.clone();
                        legacy_api::spawn_forward(owner,format!("incoming reverse-stream from {peer}"),async move {
                            match conn_c
                                .open_reverse_tcp_channel(
                                    &host_c,
                                    actual_port,
                                    &peer.ip().to_string(),
                                    peer.port(),
                                )
                                .await
                            {
                                Ok(mut ch) => {
                                    let _ = tokio::io::copy_bidirectional_with_sizes(
                                        &mut tcp,
                                        &mut ch,
                                        256 * 1024,
                                        256 * 1024,
                                    )
                                    .await;
                                }
                                Err(err) => {
                                    debug!(error = %err, "failed opening reverse TCP channel to client");
                                }
                            }
                        });
                    }
                }
            }
        },
    );

    OxControlReply::ok(Some(actual_port), "listening")
}

/// Handle `OxServerEvent::ReverseTcpCancel`.
pub fn handle_ox_reverse_tcp_cancel(
    state: &mut ConnectionForwardState,
    bind_host: &str,
    bind_port: u16,
) -> OxControlReply {
    let key = (normalize_bind_key(bind_host), bind_port);
    if let Some(tx) = state.reverse_tcp.remove(&key) {
        let _ = tx.send(true);
        OxControlReply::ok(None, "cancelled")
    } else {
        OxControlReply::reject("no matching reverse TCP listener")
    }
}

/// Handle `OxServerEvent::DirectUdpOpen` and `OxServerEvent::ProxyJumpUdpOpen`.
pub(crate) fn spawn_ox_direct_udp_owned(
    owner: Option<u32>,
    policy: ForwardingPolicy<'_>,
    target_host: String,
    target_port: u16,
    responder: OxUdpChannelResponder,
) {
    if let Err(err) = policy.check_local_udp(&target_host, target_port) {
        let msg = err.to_string();
        tokio::spawn(async move {
            responder.reject(msg).await;
        });
        return;
    }
    legacy_api::spawn_forward(
        owner,
        format!("incoming stream udp/{target_host}:{target_port}"),
        async move {
            if let Err(err) = serve_udp_relay(&target_host, target_port, responder).await {
                debug!(%target_host, target_port, error = %err, "UDP relay ended");
            }
        },
    );
}

/// Handle `OxServerEvent::ReverseUdpListen` (`-R udp:...`).
pub(crate) async fn handle_ox_reverse_udp_listen_owned(
    owner: Option<u32>,
    policy: ForwardingPolicy<'_>,
    state: &mut ConnectionForwardState,
    channel_id: u32,
    bind_host: String,
    bind_port: u16,
    responder: OxUdpChannelResponder,
) {
    if let Err(err) = policy.check_remote_udp(&bind_host, bind_port) {
        responder.reject(err.to_string()).await;
        return;
    }

    let resolved_host = policy.resolve_bind_host(&bind_host);
    let sock = match UdpSocket::bind((resolved_host.as_str(), bind_port)).await {
        Ok(s) => s,
        Err(err) => {
            responder
                .reject(format!(
                    "failed to bind reverse UDP {resolved_host}:{bind_port}: {err}"
                ))
                .await;
            return;
        }
    };
    let actual_port = sock.local_addr().map(|a| a.port()).unwrap_or(bind_port);

    let udp_ch = match responder.accept(Some(actual_port), "listening").await {
        Ok(ch) => ch,
        Err(err) => {
            debug!(error = %err, "failed accepting reverse UDP channel");
            return;
        }
    };

    let (stop_tx, mut stop_rx) = watch::channel(false);
    if let Some(old) = state.reverse_udp.insert(channel_id, stop_tx) {
        let _ = old.send(true);
    }

    legacy_api::spawn_forward(
        owner,
        format!("incoming reverse-listener udp/{resolved_host}:{actual_port}"),
        async move {
            let (udp_sender, mut udp_receiver) = udp_ch.split();
            let mut buf = vec![0u8; 65_535];
            let mut last_peer: Option<SocketAddr> = None;

            loop {
                tokio::select! {
                    biased;
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    recv_res = sock.recv_from(&mut buf) => {
                        match recv_res {
                            Ok((n, peer)) => {
                                last_peer = Some(peer);
                                if udp_sender.send(peer.to_string(), buf[..n].to_vec()).await.is_err() {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    maybe_dgram = udp_receiver.recv() => {
                        let Some((peer_str, payload)) = maybe_dgram else {
                            break;
                        };
                        let target = peer_str
                            .parse::<SocketAddr>()
                            .ok()
                            .or(last_peer);
                        if let Some(addr) = target {
                            let _ = sock.send_to(&payload, addr).await;
                        }
                    }
                }
            }
            udp_receiver.close();
        },
    );
}

/// Handle `OxServerEvent::ReverseUdpCancel`.
pub fn handle_ox_reverse_udp_cancel(
    state: &mut ConnectionForwardState,
    channel_id: u32,
) -> OxControlReply {
    if let Some(tx) = state.reverse_udp.remove(&channel_id) {
        let _ = tx.send(true);
        OxControlReply::ok(None, "cancelled")
    } else {
        OxControlReply::reject("no matching reverse UDP listener")
    }
}
