use super::*;

impl ForwardRegistryActor {
    pub(super) async fn start_local_forward(
        &self,
        id: ForwardId,
        spec: ForwardSpec,
        bind: ForwardEndpoint,
        target: ForwardEndpoint,
    ) -> Result<ManagedForward> {
        let active_conns = Arc::new(AtomicUsize::new(0));
        let (stop_tx, stop_rx) = watch::channel(false);
        let conn_rx = self.connector_tx.subscribe();

        match bind {
            ForwardEndpoint::Tcp { host, port } => {
                let listener = bind_tcp_listener(&host, port).await?;
                let bound_addr = listener.local_addr()?.to_string();
                let conns = Arc::clone(&active_conns);

                tokio::spawn(async move {
                    let mut stop = stop_rx;
                    loop {
                        tokio::select! {
                            biased;
                            res = stop.changed() => {
                                if res.is_err() || *stop.borrow() {
                                    break;
                                }
                            }
                            accepted = listener.accept() => {
                                match accepted {
                                    Ok((stream, peer)) => {
                                        let _ = stream.set_nodelay(true);
                                        let connector = conn_rx.borrow().clone();
                                        let target_clone = target.clone();
                                        let conns_clone = Arc::clone(&conns);
                                        tokio::spawn(async move {
                                            let _guard = ActiveConnGuard::enter(conns_clone);
                                            let remote_res = match target_clone {
                                                ForwardEndpoint::Tcp { host, port } => {
                                                    connector
                                                        .open_direct_tcp(
                                                            &host,
                                                            port,
                                                            &peer.ip().to_string(),
                                                            peer.port(),
                                                        )
                                                        .await
                                                }
                                                ForwardEndpoint::Unix(path) => {
                                                    connector
                                                        .open_streamlocal(&path.to_string_lossy())
                                                        .await
                                                }
                                                ForwardEndpoint::Udp { .. } => Err(OxError::Config(
                                                    "cannot forward TCP listener directly to UDP target".into(),
                                                )),
                                            };
                                            match remote_res {
                                                Ok(remote) => {
                                                    let _ = pump_forwarded_stream(stream, remote).await;
                                                }
                                                Err(e) => {
                                                    debug!(error = %e, "local TCP forward dial failed");
                                                }
                                            }
                                        });
                                    }
                                    Err(e) => {
                                        debug!(error = %e, "local TCP listener accept error");
                                        tokio::time::sleep(Duration::from_millis(25)).await;
                                    }
                                }
                            }
                        }
                    }
                });

                Ok(ManagedForward {
                    id,
                    spec,
                    bound_addr,
                    stop_tx,
                    active_conns,
                    remote_cancel: RemoteCancelHook::None,
                    local_unix_cleanup: None,
                })
            }

            ForwardEndpoint::Unix(local_path) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;

                    if self.options.stream_local_bind_unlink && local_path.exists() {
                        let _ = std::fs::remove_file(&local_path);
                    }
                    let listener = tokio::net::UnixListener::bind(&local_path).map_err(|e| {
                        std::io::Error::new(
                            e.kind(),
                            format!("bind [{}]: {e}", local_path.display()),
                        )
                    })?;
                    let mode = 0o666 & !self.options.stream_local_bind_mask;
                    let _ = std::fs::set_permissions(
                        &local_path,
                        std::fs::Permissions::from_mode(mode),
                    );
                    let bound_addr = local_path.display().to_string();
                    let conns = Arc::clone(&active_conns);

                    tokio::spawn(async move {
                        let mut stop = stop_rx;
                        loop {
                            tokio::select! {
                                biased;
                                res = stop.changed() => {
                                    if res.is_err() || *stop.borrow() {
                                        break;
                                    }
                                }
                                accepted = listener.accept() => {
                                    match accepted {
                                        Ok((stream, _peer)) => {
                                            let connector = conn_rx.borrow().clone();
                                            let target_clone = target.clone();
                                            let conns_clone = Arc::clone(&conns);
                                            tokio::spawn(async move {
                                                let _guard = ActiveConnGuard::enter(conns_clone);
                                                let remote_res = match target_clone {
                                                    ForwardEndpoint::Unix(path) => {
                                                        connector
                                                            .open_streamlocal(&path.to_string_lossy())
                                                            .await
                                                    }
                                                    ForwardEndpoint::Tcp { host, port } => {
                                                        connector
                                                            .open_direct_tcp(&host, port, "unix", 0)
                                                            .await
                                                    }
                                                    ForwardEndpoint::Udp { .. } => Err(OxError::Config(
                                                        "cannot forward Unix listener to UDP target".into(),
                                                    )),
                                                };
                                                match remote_res {
                                                    Ok(remote) => {
                                                        let _ = pump_forwarded_stream(stream, remote).await;
                                                    }
                                                    Err(e) => {
                                                        debug!(error = %e, "local Unix forward dial failed");
                                                    }
                                                }
                                            });
                                        }
                                        Err(e) => {
                                            debug!(error = %e, "local Unix accept error");
                                            tokio::time::sleep(Duration::from_millis(25)).await;
                                        }
                                    }
                                }
                            }
                        }
                    });

                    Ok(ManagedForward {
                        id,
                        spec,
                        bound_addr,
                        stop_tx,
                        active_conns,
                        remote_cancel: RemoteCancelHook::None,
                        local_unix_cleanup: Some(local_path),
                    })
                }
                #[cfg(not(unix))]
                {
                    let _ = (local_path, target, conn_rx, stop_rx);
                    Err(OxError::Unsupported(
                        "local Unix domain socket forwarding is not supported on this platform"
                            .into(),
                    ))
                }
            }

            ForwardEndpoint::Udp { host, port } => {
                let ForwardEndpoint::Udp {
                    host: target_host,
                    port: target_port,
                } = target
                else {
                    return Err(OxError::Config(
                        "local UDP forward requires a UDP target endpoint".into(),
                    ));
                };

                // Verify the current transport supports UDP before binding.
                if let ForwardConnector::Transport(t) = &*self.connector_tx.borrow()
                    && matches!(t.as_ref(), ClientTransport::Ssh2(_))
                {
                    return Err(OxError::Unsupported(
                        "UDP forwarding (-L udp:...) requires OxSSH QUIC or SSH3 transport".into(),
                    ));
                }

                let local_sock = Arc::new(bind_udp_socket(&host, port).await?);
                let bound_addr = format!("udp/{}", local_sock.local_addr()?);
                let idle_timeout = self.options.udp_nat_idle_timeout;
                let gc_interval = self.options.udp_nat_gc_interval;
                let conns = Arc::clone(&active_conns);

                // Single-owner per-peer UDP NAT table actor (zero locks!).
                tokio::spawn(run_local_udp_nat_actor(
                    local_sock,
                    target_host,
                    target_port,
                    conn_rx,
                    stop_rx,
                    conns,
                    idle_timeout,
                    gc_interval,
                ));

                Ok(ManagedForward {
                    id,
                    spec,
                    bound_addr,
                    stop_tx,
                    active_conns,
                    remote_cancel: RemoteCancelHook::None,
                    local_unix_cleanup: None,
                })
            }
        }
    }
}
