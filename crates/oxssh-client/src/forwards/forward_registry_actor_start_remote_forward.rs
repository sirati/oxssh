use super::*;

impl ForwardRegistryActor {
    pub(super) async fn start_remote_forward(
        &mut self,
        id: ForwardId,
        spec: ForwardSpec,
        bind: ForwardEndpoint,
        target: ForwardEndpoint,
    ) -> Result<ManagedForward> {
        let connector = self.connector_tx.borrow().clone();
        let ForwardConnector::Transport(transport) = connector else {
            return Err(OxError::Unsupported(
                "remote forwarding (-R) requires an authenticated SSH transport".into(),
            ));
        };
        let transport = *transport;

        let active_conns = Arc::new(AtomicUsize::new(0));
        let (stop_tx, mut stop_rx) = watch::channel(false);

        match bind {
            ForwardEndpoint::Tcp { host, port } => match transport {
                ClientTransport::OxQuic(client) => {
                    let mut listener = client.listen_reverse_tcp(&host, port).await?;
                    let bound_port = listener.bound_port();
                    let bound_addr = format!("{host}:{bound_port}");
                    let conns = Arc::clone(&active_conns);
                    let target_clone = target.clone();

                    tokio::spawn(async move {
                        loop {
                            tokio::select! {
                                biased;
                                res = stop_rx.changed() => {
                                    if res.is_err() || *stop_rx.borrow() {
                                        break;
                                    }
                                }
                                maybe_in = listener.accept() => {
                                    let Some(inbound) = maybe_in else { break; };
                                    let tgt = target_clone.clone();
                                    let conns_clone = Arc::clone(&conns);
                                    tokio::spawn(async move {
                                        let _guard = ActiveConnGuard::enter(conns_clone);
                                        pump_reverse_target(ForwardedStream::OxQuic(inbound.stream), tgt).await;
                                    });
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
                        remote_cancel: RemoteCancelHook::OxQuicTcp {
                            bind_host: host,
                            bind_port: bound_port,
                        },
                        local_unix_cleanup: None,
                    })
                }
                ClientTransport::Ssh2(client) => {
                    let mut listener = client.listen_remote_tcpip(&host, port).await?;
                    let bound_port = listener.bound_port();
                    let bound_addr = format!("{host}:{bound_port}");
                    let conns = Arc::clone(&active_conns);
                    let target_clone = target.clone();

                    tokio::spawn(async move {
                        loop {
                            tokio::select! {
                                biased;
                                res = stop_rx.changed() => {
                                    if res.is_err() || *stop_rx.borrow() {
                                        break;
                                    }
                                }
                                maybe_in = listener.accept() => {
                                    let Some(inbound) = maybe_in else { break; };
                                    let tgt = target_clone.clone();
                                    let conns_clone = Arc::clone(&conns);
                                    tokio::spawn(async move {
                                        let _guard = ActiveConnGuard::enter(conns_clone);
                                        pump_reverse_target(ForwardedStream::Ssh2(inbound.stream), tgt).await;
                                    });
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
                        remote_cancel: RemoteCancelHook::Ssh2Tcp {
                            bind_host: host,
                            bind_port: bound_port,
                        },
                        local_unix_cleanup: None,
                    })
                }
                ClientTransport::Ssh3(client) => {
                    let ForwardEndpoint::Tcp {
                        host: target_host,
                        port: target_port,
                    } = target
                    else {
                        return Err(OxError::Unsupported(
                            "SSH3 reverse forwarding supports TCP targets only".into(),
                        ));
                    };
                    self.ensure_ssh3_reverse_dispatcher(&client).await?;
                    if let Some(ref reg_tx) = self.ssh3_reverse_tx {
                        let _ = reg_tx
                            .send(Ssh3ReverseReg {
                                bind_host: host.clone(),
                                bind_port: port,
                                target: Ssh3ReverseTarget::Tcp {
                                    target_host,
                                    target_port,
                                },
                            })
                            .await;
                    }
                    Ok(ManagedForward {
                        id,
                        spec,
                        bound_addr: format!("{host}:{port}"),
                        stop_tx,
                        active_conns,
                        remote_cancel: RemoteCancelHook::None,
                        local_unix_cleanup: None,
                    })
                }
            },

            ForwardEndpoint::Unix(remote_path) => {
                let remote_str = remote_path.to_string_lossy().into_owned();
                match transport {
                    ClientTransport::OxQuic(client) => {
                        let mut listener = client
                            .listen_streamlocal(
                                &remote_str,
                                self.options.stream_local_bind_mask,
                                self.options.stream_local_bind_unlink,
                            )
                            .await?;
                        let conns = Arc::clone(&active_conns);
                        let target_clone = target.clone();
                        tokio::spawn(async move {
                            loop {
                                tokio::select! {
                                    biased;
                                    res = stop_rx.changed() => {
                                        if res.is_err() || *stop_rx.borrow() {
                                            break;
                                        }
                                    }
                                    maybe_in = listener.accept() => {
                                        let Some(inbound) = maybe_in else { break; };
                                        let tgt = target_clone.clone();
                                        let conns_clone = Arc::clone(&conns);
                                        tokio::spawn(async move {
                                            let _guard = ActiveConnGuard::enter(conns_clone);
                                            pump_reverse_target(ForwardedStream::OxQuic(inbound.stream), tgt).await;
                                        });
                                    }
                                }
                            }
                        });
                        Ok(ManagedForward {
                            id,
                            spec,
                            bound_addr: remote_str.clone(),
                            stop_tx,
                            active_conns,
                            remote_cancel: RemoteCancelHook::OxQuicStreamLocal {
                                socket_path: remote_str,
                            },
                            local_unix_cleanup: None,
                        })
                    }
                    ClientTransport::Ssh2(client) => {
                        let mut listener = client.listen_remote_streamlocal(&remote_str).await?;
                        let conns = Arc::clone(&active_conns);
                        let target_clone = target.clone();
                        tokio::spawn(async move {
                            loop {
                                tokio::select! {
                                    biased;
                                    res = stop_rx.changed() => {
                                        if res.is_err() || *stop_rx.borrow() {
                                            break;
                                        }
                                    }
                                    maybe_in = listener.accept() => {
                                        let Some(inbound) = maybe_in else { break; };
                                        let tgt = target_clone.clone();
                                        let conns_clone = Arc::clone(&conns);
                                        tokio::spawn(async move {
                                            let _guard = ActiveConnGuard::enter(conns_clone);
                                            pump_reverse_target(ForwardedStream::Ssh2(inbound.stream), tgt).await;
                                        });
                                    }
                                }
                            }
                        });
                        Ok(ManagedForward {
                            id,
                            spec,
                            bound_addr: remote_str.clone(),
                            stop_tx,
                            active_conns,
                            remote_cancel: RemoteCancelHook::Ssh2StreamLocal {
                                socket_path: remote_str,
                            },
                            local_unix_cleanup: None,
                        })
                    }
                    ClientTransport::Ssh3(_) => Err(OxError::Unsupported(
                        "SSH3 does not support remote Unix domain socket forwarding".into(),
                    )),
                }
            }

            ForwardEndpoint::Udp { host, port } => {
                let ForwardEndpoint::Udp {
                    host: target_host,
                    port: target_port,
                } = target
                else {
                    return Err(OxError::Config(
                        "remote UDP forward requires a UDP target endpoint".into(),
                    ));
                };
                let ClientTransport::OxQuic(client) = transport else {
                    return Err(OxError::Unsupported(
                        "remote UDP forwarding (-R udp:...) requires native OxSSH QUIC transport"
                            .into(),
                    ));
                };
                let udp_ch = client.listen_reverse_udp(&host, port).await?;
                let channel_id = udp_ch.channel_id();
                let bound_port = udp_ch.bound_port().unwrap_or(port);
                let bound_addr = format!("udp/{host}:{bound_port}");
                let idle_timeout = self.options.udp_nat_idle_timeout;
                let gc_interval = self.options.udp_nat_gc_interval;
                let conns = Arc::clone(&active_conns);

                // Single-owner per-peer remote UDP NAT table actor (zero locks!).
                tokio::spawn(run_remote_udp_nat_actor(
                    udp_ch,
                    target_host,
                    target_port,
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
                    remote_cancel: RemoteCancelHook::OxQuicUdp { channel_id },
                    local_unix_cleanup: None,
                })
            }
        }
    }
}
