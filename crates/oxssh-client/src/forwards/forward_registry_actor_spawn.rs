use super::*;

impl ForwardRegistryActor {
    /// Spawn a new [`ForwardRegistryActor`] bound to `connector`.
    pub fn spawn(
        connector: impl Into<ForwardConnector>,
        options: ForwardOptions,
    ) -> ForwardRegistryHandle {
        let (connector_tx, _rx) = watch::channel(connector.into());
        let (cmd_tx, cmd_rx) = mpsc::channel(128);
        let actor = Self {
            connector_tx,
            options,
            cmd_rx,
            next_id: 1,
            forwards: HashMap::new(),
            ssh3_reverse_tx: None,
        };
        tokio::spawn(actor.run());
        ForwardRegistryHandle { cmd_tx }
    }

    pub(super) async fn run(mut self) {
        while let Some(cmd) = self.cmd_rx.recv().await {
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
        self.forwards.insert(id, managed);
        Ok(entry)
    }

    pub(super) async fn start_forward(
        &mut self,
        id: ForwardId,
        spec: ForwardSpec,
    ) -> Result<ManagedForward> {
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
