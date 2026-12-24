//! Keep auxiliary forward registrations alive across account-link replacement.
//! Each has an independent stop signal. Pruning one cannot stop its siblings.
use super::*;
use oxssh_platform::inventory::{Registration, Service};

pub(crate) enum Auxiliary {
    Agent(Option<PathBuf>),
    X11(X11ForwardConfig),
    Tunnel(TunnelMode, Option<u32>, Option<u32>),
}

impl Auxiliary {
    fn service(&self) -> Service {
        match self {
            Self::Agent(_) => Service::Agent,
            Self::X11(_) => Service::X11,
            Self::Tunnel(..) => Service::Tunnel,
        }
    }

    async fn start(
        &self,
        link: &ClientTransport,
        stop: watch::Receiver<bool>,
    ) -> Result<Option<String>> {
        match self {
            Self::Agent(path) => start_agent_forwarding(link, path.clone(), stop)
                .await
                .map(|_| None),
            Self::X11(cfg) => start_x11_forwarding(link, cfg, stop).await.map(|_| None),
            Self::Tunnel(mode, local, remote) => {
                start_tunnel_forwarding(link, *mode, *local, *remote, stop)
                    .await
                    .map(Some)
            }
        }
    }
}

impl ForwardRegistryHandle {
    pub(crate) fn enabled(&self, service: Service) -> bool {
        self.auxiliary
            .iter()
            .any(|(s, stop)| *s == service && !*stop.borrow())
    }

    pub(crate) async fn start_auxiliary(
        &mut self,
        transport: &ClientTransport,
        mut parent: watch::Receiver<bool>,
        config: Auxiliary,
        host: &str,
    ) -> Result<Option<String>> {
        let service = config.service();
        let (cancel, stop) = watch::channel(false);
        let mut links = self.link.clone();
        links.borrow_and_update();
        let iface = config.start(transport, stop.clone()).await?;
        let mut registration = Registration::track_as(
            oxssh_platform::current_euid(),
            format!("outgoing {} via {host}", service.label()),
            false,
            service,
        );
        self.auxiliary.push((service, stop.clone()));
        let notice_tx = self.notice_tx.clone();
        tokio::spawn(async move {
            let mark = registration.activity();
            let reconnect = async {
                loop {
                    let link = links.borrow().clone();
                    let ForwardConnector::Transport(t) = link else {
                        return;
                    };
                    let Some(client) = t.as_ox_quic() else {
                        std::future::pending::<()>().await;
                        return;
                    };
                    tokio::select! {
                        _=client.connection().closed()=>{
                            mark(true);
                            if links.changed().await.is_err(){return;}
                        }
                        changed=links.changed()=>if changed.is_err(){return;},
                    }
                    mark(true);
                    // A device's address and routing configuration cannot be
                    // transparently assigned to another interface.
                    if service == Service::Tunnel {
                        std::future::pending::<()>().await;
                    }
                    let next = links.borrow_and_update().clone();
                    let ForwardConnector::Transport(t) = next else {
                        return;
                    };
                    let mut backoff = Duration::from_millis(250);
                    while let Some(active_client) = t.as_ox_quic() {
                        if active_client.connection().close_reason().is_some() {
                            break;
                        }
                        let attempt = tokio::select! {
                            biased;
                            changed = links.changed() => {
                                if changed.is_err() {
                                    return;
                                }
                                break;
                            }
                            _ = active_client.connection().closed() => break,
                            res = tokio::time::timeout(
                                Duration::from_secs(5),
                                config.start(&t, stop.clone()),
                            ) => res,
                        };
                        match attempt {
                            Ok(Ok(_)) => {
                                mark(false);
                                break;
                            }
                            Ok(Err(OxError::PermissionDenied(reason))) => {
                                debug!(
                                    service = service.label(),
                                    error = %reason,
                                    "auxiliary forwarding restore denied by policy"
                                );
                                let _ = notice_tx.send(ClientNotice::warning(
                                    format!("{} forwarding denied", service.label()),
                                    format!(
                                        "{} forwarding could not be restored: {reason}",
                                        service.label()
                                    ),
                                ));
                                break;
                            }
                            Ok(Err(err)) => {
                                debug!(
                                    service = service.label(),
                                    error = %err,
                                    backoff_ms = backoff.as_millis() as u64,
                                    "auxiliary forwarding restore failed; retrying with backoff"
                                );
                            }
                            Err(_) => {
                                debug!(
                                    service = service.label(),
                                    backoff_ms = backoff.as_millis() as u64,
                                    "auxiliary forwarding restore timed out; retrying with backoff"
                                );
                            }
                        }
                        tokio::select! {
                            biased;
                            changed = links.changed() => {
                                if changed.is_err() {
                                    return;
                                }
                                break;
                            }
                            _ = active_client.connection().closed() => break,
                            _ = tokio::time::sleep(backoff) => {}
                        }
                        backoff = (backoff * 2).min(Duration::from_secs(10));
                    }
                }
            };
            tokio::select! {
                biased;
                _=registration.cancelled()=>{},
                _=parent.changed()=>{},
                _=reconnect=>{},
            }
            cancel.send_replace(true);
        });
        Ok(iface)
    }
}
