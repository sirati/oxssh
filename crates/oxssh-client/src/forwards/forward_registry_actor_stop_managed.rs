use super::*;

impl ForwardRegistryActor {
    pub(super) async fn stop_managed(&self, managed: ManagedForward) {
        let _ = managed.stop_tx.send(true);
        if let Some(ref path) = managed.local_unix_cleanup {
            let _ = std::fs::remove_file(path);
        }
        let connector = self.connector_tx.borrow().clone();
        if let ForwardConnector::Transport(transport) = connector {
            match (*transport, managed.remote_cancel) {
                (
                    ClientTransport::OxQuic(c),
                    RemoteCancelHook::OxQuicTcp {
                        bind_host,
                        bind_port,
                    },
                ) => {
                    let _ = c.cancel_reverse_tcp(&bind_host, bind_port).await;
                }
                (ClientTransport::OxQuic(c), RemoteCancelHook::OxQuicUdp { channel_id }) => {
                    let _ = c.cancel_reverse_udp(channel_id).await;
                }
                (
                    ClientTransport::OxQuic(c),
                    RemoteCancelHook::OxQuicStreamLocal { socket_path },
                ) => {
                    let _ = c.cancel_streamlocal(&socket_path).await;
                }
                (
                    ClientTransport::Ssh2(c),
                    RemoteCancelHook::Ssh2Tcp {
                        bind_host,
                        bind_port,
                    },
                ) => {
                    let _ = c.cancel_remote_tcpip(&bind_host, bind_port).await;
                }
                (ClientTransport::Ssh2(c), RemoteCancelHook::Ssh2StreamLocal { socket_path }) => {
                    let _ = c.cancel_remote_streamlocal(&socket_path).await;
                }
                _ => {}
            }
        }
    }

    pub(super) async fn handle_replace_transport(
        &mut self,
        new_transport: ClientTransport,
    ) -> Result<()> {
        // 1. Atomically swap the connector watched by all local `-L` / `-D` listeners!
        let _ = self
            .connector_tx
            .send(ForwardConnector::Transport(Box::new(new_transport)));
        self.ssh3_reverse_tx = None;

        // 2. Re-establish all active remote (`-R`) forwards on the newly reconnected transport.
        let remote_ids: Vec<(ForwardId, ForwardSpec)> = self
            .forwards
            .iter()
            .filter(|(_, f)| {
                matches!(
                    f.spec,
                    ForwardSpec::Remote { .. } | ForwardSpec::ReverseDynamicSocks { .. }
                )
            })
            .map(|(id, f)| (*id, f.spec.clone()))
            .collect();

        for (id, spec) in remote_ids {
            if let Some(old) = self.forwards.remove(&id) {
                let _ = old.stop_tx.send(true);
            }
            match self.start_forward(id, spec.clone()).await {
                Ok(restarted) => {
                    info!(
                        id,
                        bound = %restarted.bound_addr,
                        "re-established remote forward after seamless reconnect"
                    );
                    self.forwards.insert(id, restarted);
                }
                Err(e) => {
                    warn!(
                        id,
                        spec = %format_forward_spec(&spec),
                        error = %e,
                        "failed to re-establish remote forward after reconnect"
                    );
                }
            }
        }
        Ok(())
    }

    pub(super) async fn shutdown_all(&mut self) {
        let all: Vec<ManagedForward> = self.forwards.drain().map(|(_, v)| v).collect();
        for managed in all {
            self.stop_managed(managed).await;
        }
    }
}
