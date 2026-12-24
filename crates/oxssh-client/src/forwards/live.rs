use super::*;

pub(super) async fn supported(client: &OxQuicClient) -> bool {
    client
        .negotiate_extensions(&[oxssh_proto::FORWARD_LEASE_V1])
        .await
        .is_ok_and(|e| {
            e.supported
                .iter()
                .any(|name| name == oxssh_proto::FORWARD_LEASE_V1)
        })
}

#[derive(Clone, Debug)]
pub(super) struct LiveForward {
    entry: ActiveForwardEntry,
    count: Arc<AtomicUsize>,
}

impl ForwardRegistryActor {
    pub(super) fn track_listener(&mut self, f: &ManagedForward) {
        use oxssh_platform::inventory::Service;
        use oxssh_platform::{current_euid, inventory::Registration};
        let service = match &f.spec {
            ForwardSpec::Local { bind, .. } | ForwardSpec::Remote { bind, .. } => {
                Service::from(bind)
            }
            ForwardSpec::DynamicSocks { .. } | ForwardSpec::ReverseDynamicSocks { .. } => {
                Service::Socks
            }
            ForwardSpec::Stdio { .. } => Service::Tcp,
        };
        let name = match f.spec {
            ForwardSpec::Local { .. } => "-L",
            ForwardSpec::Remote { .. } => "-R",
            ForwardSpec::DynamicSocks { .. } => "-D",
            ForwardSpec::ReverseDynamicSocks { .. } => "-R SOCKS",
            ForwardSpec::Stdio { .. } => "-W",
        };
        let mut detail = format!(
            "outgoing listener {name} {} (bound {})",
            format_forward_spec(&f.spec),
            f.bound_addr
        );
        if let Some(destination) = &self.destination {
            detail.push_str(" via ");
            detail.push_str(destination);
        }
        self.inventory.insert(
            f.id,
            Registration::track_as(current_euid(), detail, false, service),
        );
    }

    pub(super) async fn refresh_inventory(&mut self) {
        self.update_availability();
        let mut stop = Vec::new();
        for (id, reg) in &self.inventory {
            if reg.is_stopped()
                || (!self.retry.contains_key(id)
                    && self.forwards.get(id).is_some_and(|f| *f.stop_tx.borrow()))
            {
                stop.push(*id);
            }
        }
        for id in stop {
            let _ = self.remove_and_stop(id).await;
        }
        self.publish();
    }

    fn update_availability(&self) {
        let disconnected = matches!(&*self.connector_tx.borrow(),ForwardConnector::Transport(t)
            if t.as_ox_quic().is_some_and(|c|c.connection().close_reason().is_some()));
        for (id, reg) in &self.inventory {
            reg.set_detached(disconnected || self.retry.contains_key(id));
        }
    }

    pub(super) fn publish(&self) {
        self.update_availability();
        let mut entries: Vec<_> = self
            .forwards
            .values()
            .map(|f| {
                let mut entry = f.snapshot();
                if self.retry.contains_key(&f.id) {
                    entry.bound_addr.push_str(" [retrying]");
                }
                LiveForward {
                    entry,
                    count: f.active_conns.clone(),
                }
            })
            .collect();
        entries.sort_by_key(|e| e.entry.id);
        self.snapshot_tx.send_replace(entries);
    }

    pub(super) async fn retry_forwards(&mut self) {
        let now = Instant::now();
        for f in self.forwards.values() {
            if matches!(f.remote_cancel, RemoteCancelHook::Lease(_))
                && f.stop_tx.is_closed()
                && let std::collections::hash_map::Entry::Vacant(slot) = self.retry.entry(f.id)
            {
                slot.insert(now);
                debug!(id = f.id, "reverse listener detached; scheduling automatic retry");
            }
        }
        let ids: Vec<_> = self
            .retry
            .iter()
            .filter(|(_, t)| **t <= now)
            .map(|(id, _)| *id)
            .collect();
        for id in ids {
            self.restart(id).await;
        }
    }

    pub(super) async fn restart(&mut self, id: ForwardId) {
        let Some(old) = self.forwards.get(&id) else {
            self.retry.remove(&id);
            return;
        };
        let original = old.spec.clone();
        let mut spec = original.clone();
        // An allocated port is already known to applications. Do not silently
        // move the listener to another ephemeral port during a rebind.
        if let Some(port) = old
            .bound_addr
            .rsplit_once(':')
            .and_then(|(_, p)| p.parse::<u16>().ok())
        {
            match &mut spec {
                ForwardSpec::Remote {
                    bind:
                        ForwardEndpoint::Tcp { port: p, .. } | ForwardEndpoint::Udp { port: p, .. },
                    ..
                }
                | ForwardSpec::ReverseDynamicSocks { bind_port: p, .. }
                    if *p == 0 =>
                {
                    *p = port
                }
                _ => {}
            }
        }
        let _ = old.stop_tx.send(true);
        let spec_label = format_forward_spec(&original);
        self.retry.insert(id, Instant::now() + Duration::from_secs(3));
        self.publish();
        let link_alive = matches!(
            &*self.connector_tx.borrow(),
            ForwardConnector::Transport(t)
                if t.as_ox_quic().is_none_or(|c| c.connection().close_reason().is_none())
        );
        match tokio::time::timeout(Duration::from_secs(12), self.start_forward(id, spec)).await {
            Ok(Ok(mut f)) => {
                f.spec = original;
                self.forwards.insert(id, f);
                if let Some(reg) = self.inventory.get(&id) {
                    reg.set_detached(false);
                }
                self.retry.remove(&id);
                self.bind_failures.remove(&id);
                self.notified_failures.remove(&id);
                info!(id, "restored reverse forward");
                self.publish();
            }
            Ok(Err(OxError::PermissionDenied(msg))) if link_alive => {
                if msg == "forward unavailable" {
                    let count = self.bind_failures.entry(id).or_insert(0);
                    *count = count.saturating_add(1);
                    if *count >= 5 && self.notified_failures.insert(id) {
                        let _ = self.notice_tx.send(ClientNotice::warning(
                            "Reverse forward bind unavailable",
                            format!("Reverse forward #{id} ({spec_label}) could not rebind remote port"),
                        ));
                    }
                } else if self.notified_failures.insert(id) {
                    let _ = self.notice_tx.send(ClientNotice::error(
                        "Reverse forward denied",
                        format!("Reverse forward #{id} ({spec_label}) denied: {msg}"),
                    ));
                }
                debug!(id, error = %msg, "reverse forward retry rejected");
            }
            Ok(Err(err)) => {
                debug!(id, error = %err, "reverse forward retry failed; will retry");
            }
            Err(_) => {
                debug!(id, "reverse forward retry timed out; will retry");
            }
        }
    }
}

impl ForwardRegistryHandle {
    pub(crate) fn entries(&self) -> Vec<ActiveForwardEntry> {
        self.snapshot
            .borrow()
            .iter()
            .map(|e| {
                let mut item = e.entry.clone();
                item.active_connections = e.count.load(Ordering::Relaxed);
                if self.reconnecting.load(Ordering::Acquire) {
                    item.bound_addr.push_str(" [reconnecting]");
                }
                item
            })
            .collect()
    }

    pub(crate) async fn wait_for_demand(&self) {
        let mut rx = self.snapshot.clone();
        tokio::select! {
            _=self.demand.notified()=>{},
            _=async {let _ = rx.wait_for(|entries| !entries.is_empty()).await;}=>{},
        }
    }

    pub(crate) fn mux_snapshot(&self) -> Vec<oxssh_mux::ActiveForwardInfo> {
        self.entries()
            .into_iter()
            .map(|e| oxssh_mux::ActiveForwardInfo {
                id: e.id,
                spec: e.spec,
                bound_addr: e.bound_addr,
            })
            .collect()
    }
}
