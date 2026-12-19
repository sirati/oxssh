use super::*;

impl ForwardRegistryActor {
    pub(super) async fn start_dynamic_socks(
        &self,
        id: ForwardId,
        spec: ForwardSpec,
        bind_host: String,
        bind_port: u16,
    ) -> Result<ManagedForward> {
        let listener = bind_tcp_listener(&bind_host, bind_port).await?;
        let bound_addr = listener.local_addr()?.to_string();
        let active_conns = Arc::new(AtomicUsize::new(0));
        let (stop_tx, mut stop_rx) = watch::channel(false);
        let resumable = self.resumable.then(|| self.lease_stop.subscribe());
        let conn_rx = self.connector_tx.subscribe();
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
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, peer)) => {
                                let _ = stream.set_nodelay(true);
                                let links = conn_rx.clone();
                                let resumable = resumable.clone();
                                let conns_clone = Arc::clone(&conns);
                                tokio::spawn(async move {
                                    let _guard = ActiveConnGuard::enter(conns_clone);
                                    let res = serve_registry_socks(
                                        stream,
                                        peer,
                                        move |target_host, target_port, peer_addr| async move {
                                            let target = ForwardEndpoint::Tcp {
                                                host: target_host,
                                                port: target_port,
                                            };
                                            leases::direct(links, target, &peer_addr.ip().to_string(),
                                                peer_addr.port(), resumable, true).await
                                        },
                                    )
                                    .await;
                                    if let Err(e) = res {
                                        debug!(peer = %peer, error = %e, "SOCKS tunnel ended");
                                    }
                                });
                            }
                            Err(e) => {
                                debug!(error = %e, "SOCKS listener accept error");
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
}
