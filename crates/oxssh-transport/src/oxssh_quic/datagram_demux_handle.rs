use super::*;

impl DatagramDemuxHandle {
    pub(super) fn spawn(conn: quinn::Connection, mut shutdown_rx: watch::Receiver<bool>) -> Self {
        let (cmd_tx, mut cmd_rx) = mpsc::channel::<DgramRouterCmd>(128);
        tokio::spawn(async move {
            let mut routes: HashMap<u32, mpsc::Sender<(String, Vec<u8>)>> = HashMap::new();
            loop {
                tokio::select! {
                    biased;
                    res = shutdown_rx.changed() => {
                        if res.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    maybe_cmd = cmd_rx.recv() => {
                        match maybe_cmd {
                            Some(DgramRouterCmd::Register { channel_id, tx, ack }) => {
                                routes.insert(channel_id, tx);
                                let _ = ack.send(());
                            }
                            Some(DgramRouterCmd::Unregister { channel_id }) => {
                                routes.remove(&channel_id);
                            }
                            None => break,
                        }
                    }
                    dgram = conn.read_datagram() => {
                        match dgram {
                            Ok(bytes) => {
                                if let Ok(OxMessage::UdpDatagram { channel_id, peer_addr, payload }) =
                                    decode_payload::<OxMessage>(&bytes)
                                    && let Some(tx) = routes.get(&channel_id)
                                    && tx.try_send((peer_addr, payload)).is_err()
                                    && tx.is_closed()
                                {
                                    // Drop under backpressure (UDP semantics) or closed route.
                                    routes.remove(&channel_id);
                                }
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        });
        Self { cmd_tx }
    }

    pub(super) async fn register(
        &self,
        channel_id: u32,
        tx: mpsc::Sender<(String, Vec<u8>)>,
    ) -> Result<()> {
        let (ack, ack_rx) = oneshot::channel();
        self.cmd_tx
            .send(DgramRouterCmd::Register {
                channel_id,
                tx,
                ack,
            })
            .await
            .map_err(|_| OxError::ActorClosed("datagram demux router closed".into()))?;
        ack_rx
            .await
            .map_err(|_| OxError::ActorClosed("datagram demux router dropped ack".into()))
    }

    pub(super) fn unregister_nonblocking(&self, channel_id: u32) {
        let _ = self
            .cmd_tx
            .try_send(DgramRouterCmd::Unregister { channel_id });
    }
}
