use super::*;

impl ForwardRegistryActor {
    pub(super) async fn start_reverse_dynamic_socks(
        &mut self,
        id: ForwardId,
        spec: ForwardSpec,
        bind_host: String,
        bind_port: u16,
    ) -> Result<ManagedForward> {
        let connector = self.connector_tx.borrow().clone();
        let ForwardConnector::Transport(transport) = connector else {
            return Err(OxError::Unsupported(
                "reverse dynamic SOCKS (-R [bind:]port) requires an authenticated SSH transport"
                    .into(),
            ));
        };
        let transport = *transport;

        let active_conns = Arc::new(AtomicUsize::new(0));
        let (stop_tx, mut stop_rx) = watch::channel(false);

        match transport {
            ClientTransport::OxQuic(client) => {
                let mut listener = client.listen_reverse_tcp(&bind_host, bind_port).await?;
                let bound_port = listener.bound_port();
                let bound_addr = format!("{bind_host}:{bound_port}");
                let conns = Arc::clone(&active_conns);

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
                                let peer = parse_peer_sockaddr(&inbound.peer_host, inbound.peer_port);
                                let conns_clone = Arc::clone(&conns);
                                tokio::spawn(async move {
                                    let _guard = ActiveConnGuard::enter(conns_clone);
                                    let _ = serve_socks_stream(
                                        inbound.stream,
                                        peer,
                                        dial_local_tcp_for_reverse_socks,
                                    )
                                    .await;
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
                        bind_host,
                        bind_port: bound_port,
                    },
                    local_unix_cleanup: None,
                })
            }
            ClientTransport::Ssh2(client) => {
                let mut listener = client.listen_remote_tcpip(&bind_host, bind_port).await?;
                let bound_port = listener.bound_port();
                let bound_addr = format!("{bind_host}:{bound_port}");
                let conns = Arc::clone(&active_conns);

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
                                let peer = parse_peer_sockaddr(
                                    &inbound.originator_address,
                                    inbound.originator_port,
                                );
                                let conns_clone = Arc::clone(&conns);
                                tokio::spawn(async move {
                                    let _guard = ActiveConnGuard::enter(conns_clone);
                                    let _ = serve_socks_stream(
                                        inbound.stream,
                                        peer,
                                        dial_local_tcp_for_reverse_socks,
                                    )
                                    .await;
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
                        bind_host,
                        bind_port: bound_port,
                    },
                    local_unix_cleanup: None,
                })
            }
            ClientTransport::Ssh3(client) => {
                self.ensure_ssh3_reverse_dispatcher(&client).await?;
                if let Some(ref reg_tx) = self.ssh3_reverse_tx {
                    let _ = reg_tx
                        .send(Ssh3ReverseReg {
                            bind_host: bind_host.clone(),
                            bind_port,
                            target: Ssh3ReverseTarget::ReverseSocks,
                        })
                        .await;
                }
                Ok(ManagedForward {
                    id,
                    spec,
                    bound_addr: format!("{bind_host}:{bind_port}"),
                    stop_tx,
                    active_conns,
                    remote_cancel: RemoteCancelHook::None,
                    local_unix_cleanup: None,
                })
            }
        }
    }

    pub(super) async fn ensure_ssh3_reverse_dispatcher(
        &mut self,
        client: &Arc<Ssh3Client>,
    ) -> Result<()> {
        if self.ssh3_reverse_tx.is_some() {
            return Ok(());
        }
        let mut rx = client.accept_forwarded_channels().await?;
        let (reg_tx, mut reg_rx) = mpsc::channel::<Ssh3ReverseReg>(64);
        tokio::spawn(async move {
            let mut routes: HashMap<(String, u16), Ssh3ReverseTarget> = HashMap::new();
            loop {
                tokio::select! {
                    biased;
                    maybe_reg = reg_rx.recv() => {
                        let Some(reg) = maybe_reg else { break; };
                        routes.insert((reg.bind_host, reg.bind_port), reg.target);
                    }
                    maybe_ch = rx.recv() => {
                        let Some(ch) = maybe_ch else { break; };
                        match ch {
                            Ssh3ForwardedChannel::Tcp {
                                connected_host,
                                connected_port,
                                originator_host,
                                originator_port,
                                stream,
                            } => {
                                let route = routes
                                    .get(&(connected_host.clone(), connected_port))
                                    .or_else(|| {
                                        routes.iter().find_map(|((h, p), t)| {
                                            (*p == connected_port
                                                && (h == "*"
                                                    || h == "0.0.0.0"
                                                    || bind_host_matches(h, &connected_host)))
                                                .then_some(t)
                                        })
                                    });
                                if let Some(route) = route {
                                    match route {
                                        Ssh3ReverseTarget::Tcp { target_host, target_port } => {
                                            let tgt = ForwardEndpoint::Tcp {
                                                host: target_host.clone(),
                                                port: *target_port,
                                            };
                                            tokio::spawn(async move {
                                                pump_reverse_target(ForwardedStream::Ssh3(stream), tgt).await;
                                            });
                                        }
                                        Ssh3ReverseTarget::ReverseSocks => {
                                            let _ = (originator_host, originator_port);
                                            debug!("SSH3 reverse SOCKS channel received");
                                        }
                                    }
                                }
                            }
                            Ssh3ForwardedChannel::Udp { .. } => {}
                        }
                    }
                }
            }
        });
        self.ssh3_reverse_tx = Some(reg_tx);
        Ok(())
    }

    pub(super) async fn handle_cancel_exact(&mut self, spec: &ForwardSpec) -> Result<()> {
        let Some(id) = self
            .forwards
            .iter()
            .find(|(_, f)| &f.spec == spec)
            .map(|(id, _)| *id)
        else {
            return Err(OxError::Config(format!(
                "no active forward matching '{}'",
                format_forward_spec(spec)
            )));
        };
        self.remove_and_stop(id).await
    }

    pub(super) async fn handle_cancel_target(
        &mut self,
        target: &CancelTarget,
    ) -> Result<ForwardSpec> {
        let found = self
            .forwards
            .iter()
            .find(|(_, f)| matches_cancel_target(&f.spec, target))
            .map(|(id, f)| (*id, f.spec.clone()));

        let Some((id, spec)) = found else {
            return Err(OxError::Config(format!(
                "no active forward matching cancel target {target:?}"
            )));
        };
        self.remove_and_stop(id).await?;
        Ok(spec)
    }

    pub(super) async fn remove_and_stop(&mut self, id: ForwardId) -> Result<()> {
        self.retry.remove(&id);
        self.inventory.remove(&id);
        let Some(managed) = self.forwards.remove(&id) else {
            return Ok(());
        };
        self.stop_managed(managed).await;
        Ok(())
    }
}
