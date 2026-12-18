use super::*;

impl DatagramRouterHandle {
    /// Spawn a single-owner QUIC datagram router actor for `conn`.
    pub(crate) fn spawn(conn: quinn::Connection, mut shutdown_rx: watch::Receiver<bool>) -> Self {
        let (cmd_tx, mut cmd_rx) = mpsc::channel::<DatagramRouterCmd>(128);

        tokio::spawn(async move {
            let mut routes: HashMap<(u64, u64), mpsc::Sender<Bytes>> = HashMap::new();
            let mut pending: VecDeque<(u64, u64, Bytes)> = VecDeque::new();

            loop {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => break,
                    cmd = cmd_rx.recv() => {
                        let Some(cmd) = cmd else { break; };
                        match cmd {
                            DatagramRouterCmd::Register {
                                quarter_stream_id,
                                channel_id,
                                tx,
                                ack,
                            } => {
                                // Deliver any early datagrams buffered for this channel.
                                let mut remaining = VecDeque::with_capacity(pending.len());
                                while let Some((qsid, cid, payload)) = pending.pop_front() {
                                    if qsid == quarter_stream_id && cid == channel_id {
                                        let _ = tx.try_send(payload);
                                    } else {
                                        remaining.push_back((qsid, cid, payload));
                                    }
                                }
                                pending = remaining;
                                routes.insert((quarter_stream_id, channel_id), tx);
                                let _ = ack.send(());
                            }
                            DatagramRouterCmd::Unregister {
                                quarter_stream_id,
                                channel_id,
                            } => {
                                routes.remove(&(quarter_stream_id, channel_id));
                            }
                        }
                    }
                    dgram = conn.read_datagram() => {
                        let bytes = match dgram {
                            Ok(b) => b,
                            Err(_) => break,
                        };
                        let Ok((qsid, cid, payload)) = decode_h3_ssh3_datagram(&bytes) else {
                            tracing::trace!("dropping malformed HTTP/3 SSH3 datagram");
                            continue;
                        };
                        if let Some(tx) = routes.get(&(qsid, cid)) {
                            if let Err(mpsc::error::TrySendError::Closed(_)) = tx.try_send(payload) {
                                routes.remove(&(qsid, cid));
                            }
                        } else {
                            if pending.len() >= MAX_PENDING_DATAGRAMS {
                                pending.pop_front();
                            }
                            pending.push_back((qsid, cid, payload));
                        }
                    }
                }
            }
        });

        Self { cmd_tx }
    }

    pub(crate) async fn register(
        &self,
        quarter_stream_id: u64,
        channel_id: u64,
    ) -> Result<mpsc::Receiver<Bytes>> {
        let (tx, rx) = mpsc::channel(UDP_CHANNEL_QUEUE_CAPACITY);
        let (ack_tx, ack_rx) = oneshot::channel();
        self.cmd_tx
            .send(DatagramRouterCmd::Register {
                quarter_stream_id,
                channel_id,
                tx,
                ack: ack_tx,
            })
            .await
            .map_err(|_| OxError::ActorClosed("SSH3 datagram router closed".into()))?;
        ack_rx
            .await
            .map_err(|_| OxError::ActorClosed("SSH3 datagram router dropped ack".into()))?;
        Ok(rx)
    }

    pub(crate) fn unregister_best_effort(&self, quarter_stream_id: u64, channel_id: u64) {
        let _ = self.cmd_tx.try_send(DatagramRouterCmd::Unregister {
            quarter_stream_id,
            channel_id,
        });
    }
}
