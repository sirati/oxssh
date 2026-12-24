use super::*;

impl DatagramDemuxHandle {
    pub(super) fn spawn(conn: quinn::Connection, mut shutdown_rx: watch::Receiver<bool>) -> Self {
        let (cmd_tx, mut cmd_rx) = mpsc::channel::<DgramRouterCmd>(128);
        tokio::spawn(async move {
            let mut routes: HashMap<u32, mpsc::Sender<(String, Vec<u8>)>> = HashMap::new();
            let mut next_ping_id: u64 = 1;
            let mut pending_pings: HashMap<u64, (Instant, oneshot::Sender<Result<Duration>>)> =
                HashMap::new();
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
                            Some(DgramRouterCmd::Ping { reply }) => {
                                pending_pings.retain(|_, (_, tx)| !tx.is_closed());
                                let id = next_ping_id;
                                next_ping_id = next_ping_id.wrapping_add(1);
                                let msg = OxMessage::Ping {
                                    id,
                                    sent_ms: now_unix_ms(),
                                };
                                match encode_payload(&msg) {
                                    Ok(encoded)
                                        if conn
                                            .max_datagram_size()
                                            .is_some_and(|max| encoded.len() <= max) =>
                                    {
                                        match conn.send_datagram(Bytes::from(encoded)) {
                                            Ok(()) => {
                                                pending_pings.insert(id, (Instant::now(), reply));
                                            }
                                            Err(e) => {
                                                let _ = reply.send(Err(OxError::Transport(
                                                    format!("datagram ping send failed: {e}"),
                                                )));
                                            }
                                        }
                                    }
                                    Ok(_) => {
                                        let _ = reply.send(Err(OxError::Unsupported(
                                            "QUIC datagrams unavailable for ping probe".into(),
                                        )));
                                    }
                                    Err(e) => {
                                        let _ = reply.send(Err(e));
                                    }
                                }
                            }
                            None => break,
                        }
                    }
                    dgram = conn.read_datagram() => {
                        match dgram {
                            Ok(bytes) => {
                                match decode_payload::<OxMessage>(&bytes) {
                                    Ok(OxMessage::UdpDatagram { channel_id, peer_addr, payload }) => {
                                        if let Some(tx) = routes.get(&channel_id)
                                            && tx.try_send((peer_addr, payload)).is_err()
                                            && tx.is_closed()
                                        {
                                            // Drop under backpressure (UDP semantics) or closed route.
                                            routes.remove(&channel_id);
                                        }
                                    }
                                    Ok(OxMessage::Ping { id, sent_ms }) => {
                                        if let Ok(encoded) = encode_payload(&OxMessage::Pong { id, sent_ms }) {
                                            let _ = conn.send_datagram(Bytes::from(encoded));
                                        }
                                    }
                                    Ok(OxMessage::Pong { id, .. }) => {
                                        if let Some((started, reply)) = pending_pings.remove(&id) {
                                            let _ = reply.send(Ok(started.elapsed()));
                                        }
                                    }
                                    _ => {}
                                }
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
            for (_, (_, reply)) in pending_pings.drain() {
                let _ = reply.send(Err(OxError::Transport("datagram demux closed".into())));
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

    pub(super) async fn ping(&self) -> Result<Duration> {
        ask(&self.cmd_tx, |reply| DgramRouterCmd::Ping { reply }).await?
    }
}
