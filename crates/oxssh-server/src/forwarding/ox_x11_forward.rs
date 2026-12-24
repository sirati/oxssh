use super::*;

/// Handle `OxServerEvent::X11ForwardRequest`.
///
/// Allocates an available display port starting at `X11DisplayOffset`, runs `xauth add`
/// best-effort, stores `DISPLAY` in `state`, and proxies X11 connections back over
/// `conn.open_x11_channel()`.
pub async fn handle_ox_x11_forward(
    policy: ForwardingPolicy<'_>,
    state: &mut ConnectionForwardState,
    conn: OxServerConnectionHandle,
    single_connection: bool,
    auth_protocol: String,
    auth_cookie: String,
    screen_number: u32,
) -> OxControlReply {
    if let Err(err) = policy.check_x11_forwarding() {
        return OxControlReply::reject(err.to_string());
    }

    let (listener, display_num, bound_port) = match bind_x11_display_listener(
        policy.eff.x11_display_offset,
        policy.eff.x11_use_localhost,
    )
    .await
    {
        Ok(triple) => triple,
        Err(err) => return OxControlReply::reject(err.to_string()),
    };

    let display_str =
        format_remote_x11_display(policy.eff.x11_use_localhost, display_num, screen_number);

    // Best-effort `xauth add` over stdin (do not fail if headless host lacks `xauth`).
    if let Err(err) = xauth_add(None, &display_str, &auth_protocol, &auth_cookie).await {
        debug!(display = %display_str, error = %err, "xauth add skipped or unavailable");
    }

    let (stop_tx, mut stop_rx) = watch::channel(false);
    state.x11 = Some(X11ForwardGuard {
        display: display_str.clone(),
        bound_port,
        stop_tx,
    });

    tokio::spawn(async move {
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
                        Err(_) => break,
                    };
                    let _ = tcp.set_nodelay(true);
                    let conn_c = conn.clone();
                    tokio::spawn(async move {
                        if let Ok(mut ch) = conn_c
                            .open_x11_channel(&peer.ip().to_string(), peer.port())
                            .await
                        {
                            let _ = tokio::io::copy_bidirectional(&mut tcp, &mut ch).await;
                        }
                    });
                    if single_connection {
                        break;
                    }
                }
            }
        }
    });

    OxControlReply::ok(Some(bound_port), display_str)
}

/// Handle `OxServerEvent::TunnelOpen` (`-w` TUN/TAP Layer 3/2 packet pump).
pub fn spawn_ox_tunnel_open(
    policy: ForwardingPolicy<'_>,
    mode: TunnelMode,
    unit: Option<u32>,
    recv: quinn::RecvStream,
    responder: OxChannelResponder,
) {
    spawn_ox_tunnel_open_cancellable(policy, mode, unit, recv, responder, None);
}

pub(crate) fn spawn_ox_tunnel_open_cancellable(
    policy: ForwardingPolicy<'_>,
    mode: TunnelMode,
    unit: Option<u32>,
    mut recv: quinn::RecvStream,
    responder: OxChannelResponder,
    mut cancel: Option<watch::Receiver<bool>>,
) {
    if let Err(err) = policy.check_tunnel(mode) {
        let msg = err.to_string();
        tokio::spawn(async move {
            responder.reject(msg).await;
        });
        return;
    }

    tokio::spawn(async move {
        if cancel.as_ref().is_some_and(|rx| *rx.borrow()) {
            responder.reject("forward grant revoked").await;
            return;
        }
        let mut tunnel = match open_tunnel(mode, unit) {
            Ok(t) => t,
            Err(err) => {
                responder.reject(err.to_string()).await;
                return;
            }
        };

        let mut send = match responder
            .accept(None, format!("tunnel {} opened", tunnel.name()))
            .await
        {
            Ok(s) => s,
            Err(_) => return,
        };

        // Dedicated reader task so `tunnel` remains single-owner with zero locks.
        let (in_tx, mut in_rx) = mpsc::channel::<Vec<u8>>(256);
        let reader_task = tokio::spawn(async move {
            while let Ok(OxMessage::TunnelPacket { payload }) = read_message(&mut recv).await {
                if in_tx.send(payload).await.is_err() {
                    break;
                }
            }
        });

        loop {
            tokio::select! {
                biased;
                _ = async {
                    match cancel.as_mut() {
                        Some(rx) => { let _ = rx.wait_for(|v| *v).await; }
                        None => std::future::pending::<()>().await,
                    }
                } => break,
                maybe_in = in_rx.recv() => {
                    let Some(pkt) = maybe_in else { break; };
                    if let Err(err) = tunnel.write_packet(&pkt).await {
                        debug!(error = %err, "tunnel write_packet ended");
                        break;
                    }
                }
                pkt_res = tunnel.read_packet() => {
                    match pkt_res {
                        Ok(payload) => {
                            if write_message(&mut send, &OxMessage::TunnelPacket { payload }).await.is_err() {
                                break;
                            }
                        }
                        Err(err) => {
                            debug!(error = %err, "tunnel read_packet ended");
                            break;
                        }
                    }
                }
            }
        }

        reader_task.abort();
        let _ = send.finish();
    });
}

// ============================================================================
// SSHv2 (`russh`) Forwarding Handlers
// ============================================================================

pub(crate) fn spawn_ssh2_direct_tcp_owned(
    owner: Option<u32>,
    policy: ForwardingPolicy<'_>,
    host_to_connect: String,
    port_to_connect: u16,
    channel: oxssh_ssh2::russh::Channel<oxssh_ssh2::russh::server::Msg>,
    acceptor: ChannelOpenAcceptor,
) {
    if let Err(err) = policy.check_local_tcp(&host_to_connect, port_to_connect) {
        debug!(error = %err, "SSH2 direct-tcpip denied by policy");
        tokio::spawn(async move {
            acceptor
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
        });
        return;
    }

    legacy_api::spawn_forward(
        owner,
        oxssh_platform::inventory::Service::Tcp,
        format!("incoming stream {host_to_connect}:{port_to_connect}"),
        async move {
            match TcpStream::connect((host_to_connect.as_str(), port_to_connect)).await {
                Ok(mut tcp) => {
                    let _ = tcp.set_nodelay(true);
                    acceptor.accept().await;
                    let mut stream = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional_with_sizes(
                        &mut stream,
                        &mut tcp,
                        256 * 1024,
                        256 * 1024,
                    )
                    .await;
                }
                Err(_) => {
                    acceptor.reject(ChannelOpenFailure::ConnectFailed).await;
                }
            }
        },
    );
}

pub fn spawn_ssh2_direct_streamlocal(
    policy: ForwardingPolicy<'_>,
    socket_path: String,
    uid: u32,
    gid: u32,
    channel: oxssh_ssh2::russh::Channel<oxssh_ssh2::russh::server::Msg>,
    acceptor: ChannelOpenAcceptor,
) {
    if let Err(err) = policy.check_local_streamlocal() {
        debug!(error = %err, "SSH2 direct-streamlocal denied by policy");
        tokio::spawn(async move {
            acceptor
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
        });
        return;
    }

    #[cfg(unix)]
    {
        if let Err(err) = verify_streamlocal_connect(std::path::Path::new(&socket_path), uid, gid) {
            debug!(error = %err, "SSH2 direct-streamlocal denied by Unix DAC");
            tokio::spawn(async move {
                acceptor
                    .reject(ChannelOpenFailure::AdministrativelyProhibited)
                    .await;
            });
            return;
        }
        legacy_api::spawn_forward(
            Some(uid),
            oxssh_platform::inventory::Service::Socket,
            format!("incoming stream {socket_path}"),
            async move {
                match tokio::net::UnixStream::connect(&socket_path).await {
                    Ok(mut uds) => {
                        acceptor.accept().await;
                        let mut stream = channel.into_stream();
                        let _ = tokio::io::copy_bidirectional_with_sizes(
                            &mut stream,
                            &mut uds,
                            256 * 1024,
                            256 * 1024,
                        )
                        .await;
                    }
                    Err(_) => {
                        acceptor.reject(ChannelOpenFailure::ConnectFailed).await;
                    }
                }
            },
        );
    }

    #[cfg(not(unix))]
    {
        let _ = (socket_path, channel);
        tokio::spawn(async move {
            acceptor
                .reject(ChannelOpenFailure::UnknownChannelType)
                .await;
        });
    }
}
