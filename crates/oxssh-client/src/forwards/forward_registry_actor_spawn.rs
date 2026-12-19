use super::*;

impl ForwardRegistryActor {
    /// Spawn a new [`ForwardRegistryActor`] bound to `connector`.
    pub fn spawn(
        connector: impl Into<ForwardConnector>,
        options: ForwardOptions,
    ) -> ForwardRegistryHandle {
        Self::spawn_for(connector.into(), options, None)
    }

    pub(crate) fn spawn_for(
        connector: ForwardConnector,
        options: ForwardOptions,
        destination: Option<String>,
    ) -> ForwardRegistryHandle {
        let (connector_tx, link) = watch::channel(connector);
        let (cmd_tx, cmd_rx) = mpsc::channel(128);
        let (snapshot_tx, snapshot) = watch::channel(Vec::new());
        let actor = Self {
            snapshot_tx,
            destination,
            lease_stop: watch::channel(false).0,
            resumable: false,
            probed: false,
            retry: HashMap::new(),
            connector_tx,
            options,
            cmd_rx,
            next_id: 1,
            forwards: HashMap::new(),
            inventory: HashMap::new(),
            ssh3_reverse_tx: None,
        };
        tokio::spawn(actor.run());
        ForwardRegistryHandle {
            cmd_tx,
            snapshot,
            link,
            demand: Arc::default(),
            auxiliary: Vec::new(),
            master: None,
            tunnel: None,
            reconnecting: Arc::default(),
        }
    }

    pub(super) async fn run(mut self) {
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let cmd = tokio::select! {
                cmd = self.cmd_rx.recv() => match cmd { Some(c)=>c, None=>break },
                _ = tick.tick(), if !self.forwards.is_empty() => {
                    self.refresh_inventory().await;
                    self.retry_forwards().await;
                    continue;
                }
            };
            match cmd {
                RegistryCmd::AddForward { spec, reply } => {
                    let res = self.handle_add_forward(spec).await;
                    let _ = reply.send(res);
                }
                RegistryCmd::CancelForward { spec, reply } => {
                    let res = self.handle_cancel_exact(&spec).await;
                    let _ = reply.send(res);
                }
                RegistryCmd::CancelByTarget { target, reply } => {
                    let res = self.handle_cancel_target(&target).await;
                    let _ = reply.send(res);
                }
                RegistryCmd::ListForwards { reply } => {
                    let mut list: Vec<ActiveForwardEntry> = self
                        .forwards
                        .values()
                        .map(ManagedForward::snapshot)
                        .collect();
                    list.sort_by_key(|e| e.id);
                    let _ = reply.send(list);
                }
                RegistryCmd::ReplaceTransport { transport, reply } => {
                    let res = self.handle_replace_transport(transport).await;
                    let _ = reply.send(res);
                }
                RegistryCmd::Shutdown { reply } => {
                    self.shutdown_all().await;
                    let _ = reply.send(());
                    break;
                }
            }
            self.publish();
        }
        self.shutdown_all().await;
    }

    pub(super) async fn handle_add_forward(
        &mut self,
        spec: ForwardSpec,
    ) -> Result<ActiveForwardEntry> {
        let id = self.next_id;
        let managed = self.start_forward(id, spec).await?;
        self.next_id = self.next_id.saturating_add(1);
        let entry = managed.snapshot();
        self.track_listener(&managed);
        self.forwards.insert(id, managed);
        self.publish();
        Ok(entry)
    }

    pub(super) async fn start_forward(
        &mut self,
        id: ForwardId,
        spec: ForwardSpec,
    ) -> Result<ManagedForward> {
        if !self.probed {
            let transport = self.connector_tx.borrow().clone();
            self.resumable = if let ForwardConnector::Transport(t) = transport
                && let Some(client) = t.as_ox_quic()
            {
                live::supported(client).await
            } else {
                false
            };
            self.probed = true;
        }
        if self.resumable {
            match &spec {
                ForwardSpec::Remote { bind, target }
                    if !matches!(bind, ForwardEndpoint::Udp { .. }) =>
                {
                    return self
                        .leased_listener(id, spec.clone(), bind.clone(), Some(target.clone()))
                        .await;
                }
                ForwardSpec::ReverseDynamicSocks {
                    bind_host,
                    bind_port,
                } => {
                    return self
                        .leased_listener(
                            id,
                            spec.clone(),
                            ForwardEndpoint::Tcp {
                                host: bind_host.clone(),
                                port: *bind_port,
                            },
                            None,
                        )
                        .await;
                }
                _ => {}
            }
        }
        match &spec {
            ForwardSpec::Local { bind, target } => {
                self.start_local_forward(id, spec.clone(), bind.clone(), target.clone())
                    .await
            }
            ForwardSpec::DynamicSocks {
                bind_host,
                bind_port,
            } => {
                self.start_dynamic_socks(id, spec.clone(), bind_host.clone(), *bind_port)
                    .await
            }
            ForwardSpec::Remote { bind, target } => {
                self.start_remote_forward(id, spec.clone(), bind.clone(), target.clone())
                    .await
            }
            ForwardSpec::ReverseDynamicSocks {
                bind_host,
                bind_port,
            } => {
                self.start_reverse_dynamic_socks(id, spec.clone(), bind_host.clone(), *bind_port)
                    .await
            }
            ForwardSpec::Stdio { .. } => Err(OxError::Config(
                "stdio forwarding (-W) cannot be added to the background forward registry".into(),
            )),
        }
    }
}
