use super::*;

#[derive(Clone, Debug)]
pub(super) struct LiveForward {
    entry: ActiveForwardEntry,
    count: Arc<AtomicUsize>,
}

impl ForwardRegistryActor {
    pub(super) fn publish(&self) {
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
                eprintln!("\r\noxssh: reverse listener #{} was lost, retrying", f.id);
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
        let first = self
            .retry
            .insert(id, Instant::now() + Duration::from_secs(3))
            .is_none();
        self.publish();
        match tokio::time::timeout(Duration::from_secs(12), self.start_forward(id, spec)).await {
            Ok(Ok(mut f)) => {
                f.spec = original;
                self.forwards.insert(id, f);
                self.retry.remove(&id);
                info!(id, "restored reverse forward");
                self.publish();
            }
            _ if first => eprintln!("\r\noxssh: reverse forward #{id} unavailable, retrying"),
            _ => {}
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
