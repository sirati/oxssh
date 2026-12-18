use super::*;

impl Ssh2Client {
    /// Request remote TCP port forwarding (`-R`) and receive inbound `"forwarded-tcpip"`
    /// streams over an `mpsc::Receiver`.
    ///
    /// Pass `bind_port == 0` to let the server allocate an ephemeral port (returned by
    /// [`RemoteTcpipForward::bound_port`]).
    pub async fn listen_remote_tcpip(
        &self,
        bind_host: &str,
        bind_port: u16,
    ) -> Result<RemoteTcpipForward> {
        let (tx, rx) = mpsc::channel(128);
        if bind_port == 0 {
            let (ack_tx, ack_rx) = oneshot::channel();
            self.router_tx
                .send(RouterCmd::BeginEphemeralTcpip { ack: ack_tx })
                .await
                .map_err(|_| OxError::ActorClosed("inbound router closed".into()))?;
            let _ = ack_rx.await;
        } else {
            let (ack_tx, ack_rx) = oneshot::channel();
            self.router_tx
                .send(RouterCmd::RegisterTcpip {
                    bind_host: bind_host.to_owned(),
                    port: bind_port,
                    tx: tx.clone(),
                    ack: ack_tx,
                })
                .await
                .map_err(|_| OxError::ActorClosed("inbound router closed".into()))?;
            let _ = ack_rx.await;
        }

        let (reply, reply_rx) = oneshot::channel();
        if self
            .cmd_tx
            .send(ClientCmd::TcpipForward {
                bind_host: bind_host.to_owned(),
                bind_port,
                reply,
            })
            .await
            .is_err()
        {
            self.cleanup_failed_tcpip_registration(bind_host, bind_port)
                .await;
            return Err(OxError::ActorClosed("SSH2 client actor closed".into()));
        }

        let bound_port = match reply_rx.await {
            Ok(Ok(port)) => port,
            Ok(Err(e)) => {
                self.cleanup_failed_tcpip_registration(bind_host, bind_port)
                    .await;
                return Err(e);
            }
            Err(_) => {
                self.cleanup_failed_tcpip_registration(bind_host, bind_port)
                    .await;
                return Err(OxError::ActorClosed(
                    "SSH2 client actor dropped tcpip_forward reply".into(),
                ));
            }
        };

        if bind_port == 0 {
            let (ack_tx, ack_rx) = oneshot::channel();
            let _ = self
                .router_tx
                .send(RouterCmd::FinishEphemeralTcpip {
                    bind_host: bind_host.to_owned(),
                    bound_port: Some(bound_port),
                    tx: Some(tx),
                    ack: ack_tx,
                })
                .await;
            let _ = ack_rx.await;
        }

        Ok(RemoteTcpipForward {
            client: self.clone(),
            bind_host: bind_host.to_owned(),
            bound_port,
            inbound_rx: rx,
        })
    }

    async fn cleanup_failed_tcpip_registration(&self, bind_host: &str, bind_port: u16) {
        let (ack_tx, ack_rx) = oneshot::channel();
        if bind_port == 0 {
            let _ = self
                .router_tx
                .send(RouterCmd::FinishEphemeralTcpip {
                    bind_host: bind_host.to_owned(),
                    bound_port: None,
                    tx: None,
                    ack: ack_tx,
                })
                .await;
        } else {
            let _ = self
                .router_tx
                .send(RouterCmd::UnregisterTcpip {
                    bind_host: bind_host.to_owned(),
                    port: bind_port,
                    ack: ack_tx,
                })
                .await;
        }
        let _ = ack_rx.await;
    }

    /// Cancel a previously registered remote TCP forward (`-R`).
    pub async fn cancel_remote_tcpip(&self, bind_host: &str, bind_port: u16) -> Result<()> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(ClientCmd::CancelTcpipForward {
                bind_host: bind_host.to_owned(),
                bind_port,
                reply,
            })
            .await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor closed".into()))?;
        let res = rx
            .await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor dropped reply".into()))?;

        let (ack_tx, ack_rx) = oneshot::channel();
        let _ = self
            .router_tx
            .send(RouterCmd::UnregisterTcpip {
                bind_host: bind_host.to_owned(),
                port: bind_port,
                ack: ack_tx,
            })
            .await;
        let _ = ack_rx.await;
        res
    }
}
