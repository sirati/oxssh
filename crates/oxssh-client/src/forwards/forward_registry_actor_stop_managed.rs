use super::*;

impl ForwardRegistryActor {
    pub(super) async fn stop_managed(&self, managed: ManagedForward) {
        let _ = managed.stop_tx.send(true);
        #[cfg(unix)]
        if let Some((ref path, dev, ino)) = managed.local_unix_cleanup {
            use std::os::unix::fs::MetadataExt;
            if let Ok(meta) = path.symlink_metadata()
                && (meta.dev(), meta.ino()) == (dev, ino)
            {
                let _ = std::fs::remove_file(path);
            }
        }
        let connector = self.connector_tx.borrow().clone();
        if let ForwardConnector::Transport(transport) = connector {
            match (*transport, managed.remote_cancel) {
                (ClientTransport::OxQuic(c), RemoteCancelHook::Lease(mut lease)) => {
                    lease.generation = u64::MAX;
                    let _ =
                        tokio::time::timeout(Duration::from_secs(2), leases::attach(&c, &lease))
                            .await;
                }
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
        // Publish even if no local listener is currently subscribed.
        self.connector_tx.send_replace(new_transport.into());
        self.ssh3_reverse_tx = None;
        self.probed = false;
        let ids: Vec<_> = self
            .forwards
            .values()
            .filter(|f| {
                matches!(
                    f.spec,
                    ForwardSpec::Remote { .. } | ForwardSpec::ReverseDynamicSocks { .. }
                ) && !matches!(f.remote_cancel, RemoteCancelHook::Lease(_))
            })
            .map(|f| f.id)
            .collect();
        for id in ids {
            self.restart(id).await;
        }
        if self.retry.is_empty() {
            Ok(())
        } else {
            Err(OxError::Transport(format!(
                "{} reverse forwards pending automatic retry",
                self.retry.len()
            )))
        }
    }

    pub(super) async fn shutdown_all(&mut self) {
        self.inventory.clear();
        let all: Vec<ManagedForward> = self.forwards.drain().map(|(_, v)| v).collect();
        // Release all live flows concurrently while the authenticated connection
        // still exists. Individual cancellations use their own listener token.
        self.lease_stop.send_replace(true);
        for mut managed in all {
            if matches!(managed.remote_cancel, RemoteCancelHook::Lease(_)) {
                managed.remote_cancel = RemoteCancelHook::None;
            }
            self.stop_managed(managed).await;
        }
        let _ = tokio::time::timeout(Duration::from_secs(2), self.lease_stop.closed()).await;
        self.publish();
    }
}
