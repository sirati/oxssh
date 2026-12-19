use super::*;

pub(crate) async fn handle_ssh2_reverse_tcp_listen_owned(
    owner: Option<u32>,
    policy: ForwardingPolicy<'_>,
    state: &mut ConnectionForwardState,
    bind_host: String,
    bind_port: u16,
    session_handle: oxssh_ssh2::russh::server::Handle,
) -> TcpipForwardReply {
    if let Err(err) = policy.check_remote_tcp(&bind_host, bind_port) {
        debug!(error = %err, "SSH2 tcpip-forward denied");
        return TcpipForwardReply::Rejected;
    }

    let resolved_host = policy.resolve_bind_host(&bind_host);
    let listener = match TcpListener::bind((resolved_host.as_str(), bind_port)).await {
        Ok(l) => l,
        Err(err) => {
            warn!(%resolved_host, bind_port, error = %err, "SSH2 tcpip-forward bind failed");
            return TcpipForwardReply::Rejected;
        }
    };
    let actual_port = listener.local_addr().map(|a| a.port()).unwrap_or(bind_port);
    let key = (normalize_bind_key(&bind_host), actual_port);
    let (stop_tx, mut stop_rx) = watch::channel(false);
    if let Some(old) = state.reverse_tcp.insert(key, stop_tx) {
        let _ = old.send(true);
    }

    let advertised_addr = if bind_host.is_empty() {
        resolved_host
    } else {
        bind_host
    };

    legacy_api::spawn_forward(
        owner,
        oxssh_platform::inventory::Service::Tcp,
        format!("incoming reverse-listener {advertised_addr}:{actual_port}"),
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
                        let Ok((mut tcp, peer)) = accepted else { break; };
                        let _ = tcp.set_nodelay(true);
                        let sh = session_handle.clone();
                        let addr_c = advertised_addr.clone();
                        legacy_api::spawn_forward(owner,oxssh_platform::inventory::Service::Tcp,format!("incoming reverse-stream from {peer}"),async move {
                            if let Ok(ch) = sh
                                .channel_open_forwarded_tcpip(
                                    addr_c,
                                    u32::from(actual_port),
                                    peer.ip().to_string(),
                                    u32::from(peer.port()),
                                )
                                .await
                            {
                                let mut s = ch.into_stream();
                                let _ = tokio::io::copy_bidirectional_with_sizes(
                                    &mut tcp,
                                    &mut s,
                                    256 * 1024,
                                    256 * 1024,
                                )
                                .await;
                            }
                        });
                    }
                }
            }
        },
    );

    TcpipForwardReply::Accepted {
        bound_port: actual_port,
    }
}

pub fn handle_ssh2_reverse_tcp_cancel(
    state: &mut ConnectionForwardState,
    address: &str,
    port: u16,
) -> bool {
    let key = (normalize_bind_key(address), port);
    state
        .reverse_tcp
        .remove(&key)
        .map(|tx| {
            let _ = tx.send(true);
        })
        .is_some()
}

pub fn handle_ssh2_streamlocal_listen(
    policy: ForwardingPolicy<'_>,
    state: &mut ConnectionForwardState,
    socket_path: String,
    uid: u32,
    gid: u32,
    session_handle: oxssh_ssh2::russh::server::Handle,
) -> bool {
    if policy.check_remote_streamlocal().is_err() {
        return false;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        let path = PathBuf::from(&socket_path);
        if verify_streamlocal_bind(&path, uid, gid, true).is_err() {
            return false;
        }
        if path.exists() {
            let is_sock = std::fs::symlink_metadata(&path)
                .map(|m| m.file_type().is_socket())
                .unwrap_or(false);
            if !is_sock || std::fs::remove_file(&path).is_err() {
                return false;
            }
        }
        let Ok(listener) = tokio::net::UnixListener::bind(&path) else {
            return false;
        };
        let Some(identity) = socket_identity(&path) else {
            return false;
        };
        if chown_bound_socket(&path, uid, gid).is_err() {
            if socket_identity(&path) == Some(identity) {
                let _ = std::fs::remove_file(&path);
            }
            return false;
        }
        let (stop_tx, mut stop_rx) = watch::channel(false);
        state.streamlocal.insert(
            socket_path.clone(),
            StreamLocalListenerGuard {
                stop_tx,
                socket_path: path,
                identity,
            },
        );
        let mut registration = legacy_api::socket_listener(uid, &socket_path);
        let sp = socket_path;
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = registration.cancelled() => {
                        let path = std::path::Path::new(&sp);
                        if socket_identity(path)==Some(identity) { let _=std::fs::remove_file(path); }
                        break;
                    }
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((mut uds, _)) = accepted else { break; };
                        let sh = session_handle.clone();
                        let sp_c = sp.clone();
                        legacy_api::spawn_forward(Some(uid),oxssh_platform::inventory::Service::Socket,format!("incoming reverse-stream {}",sp),async move {
                            if let Ok(ch) = sh.channel_open_forwarded_streamlocal(sp_c).await {
                                let mut s = ch.into_stream();
                                let _ = tokio::io::copy_bidirectional_with_sizes(
                                    &mut uds,
                                    &mut s,
                                    256 * 1024,
                                    256 * 1024,
                                )
                                .await;
                            }
                        });
                    }
                }
            }
        });
        true
    }

    #[cfg(not(unix))]
    {
        let _ = (state, socket_path, session_handle);
        false
    }
}

pub fn handle_ssh2_streamlocal_cancel(
    state: &mut ConnectionForwardState,
    socket_path: &str,
) -> bool {
    state.streamlocal.remove(socket_path).is_some()
}

pub fn handle_ssh2_agent_forward(
    policy: ForwardingPolicy<'_>,
    state: &mut ConnectionForwardState,
    session_handle: oxssh_ssh2::russh::server::Handle,
    expected_uid: u32,
) -> bool {
    if policy.check_agent_forwarding().is_err() {
        return false;
    }
    let Ok(listener) = AgentForwardListener::bind(expected_uid) else {
        return false;
    };
    let (_sock_path, mut rx, guard) = listener.into_parts();
    state.agent = Some(guard);

    tokio::spawn(async move {
        while let Some(mut local_agent) = rx.recv().await {
            let sh = session_handle.clone();
            tokio::spawn(async move {
                if let Ok(ch) = sh.channel_open_agent().await {
                    let mut s = ch.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut local_agent, &mut s).await;
                }
            });
        }
    });
    true
}

pub async fn handle_ssh2_x11_forward(
    policy: ForwardingPolicy<'_>,
    state: &mut ConnectionForwardState,
    session_handle: oxssh_ssh2::russh::server::Handle,
    single_connection: bool,
    auth_protocol: String,
    auth_cookie: String,
    screen_number: u32,
) -> bool {
    if policy.check_x11_forwarding().is_err() {
        return false;
    }
    let Ok((listener, display_num, bound_port)) =
        bind_x11_display_listener(policy.eff.x11_display_offset, policy.eff.x11_use_localhost)
            .await
    else {
        return false;
    };

    let display_str =
        format_remote_x11_display(policy.eff.x11_use_localhost, display_num, screen_number);
    let _ = xauth_add(None, &display_str, &auth_protocol, &auth_cookie).await;

    let (stop_tx, mut stop_rx) = watch::channel(false);
    state.x11 = Some(X11ForwardGuard {
        display: display_str,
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
                    let Ok((mut tcp, peer)) = accepted else { break; };
                    let _ = tcp.set_nodelay(true);
                    let sh = session_handle.clone();
                    tokio::spawn(async move {
                        if let Ok(ch) = sh
                            .channel_open_x11(peer.ip().to_string(), u32::from(peer.port()))
                            .await
                        {
                            let mut s = ch.into_stream();
                            let _ = tokio::io::copy_bidirectional_with_sizes(
                                &mut tcp,
                                &mut s,
                                256 * 1024,
                                256 * 1024,
                            )
                            .await;
                        }
                    });
                    if single_connection {
                        break;
                    }
                }
            }
        }
    });
    true
}
