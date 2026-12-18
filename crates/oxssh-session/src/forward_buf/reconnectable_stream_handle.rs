use super::*;

impl ReconnectableStreamHandle {
    /// Spawn a new single-owner [`ReconnectableStreamBuffer`] actor with an
    /// automatic disconnected idle-timeout watchdog.
    pub fn spawn(config: StreamBufferConfig) -> Self {
        let (tx, mut rx) = mpsc::channel::<StreamActorCmd>(256);
        tokio::spawn(async move {
            let mut state = ReconnectableStreamBuffer::new(config);
            loop {
                let maybe_expiry = state.time_until_expiry(Instant::now());
                let cmd = match maybe_expiry {
                    Some(rem) if rem.is_zero() => break,
                    Some(rem) => {
                        tokio::select! {
                            c = rx.recv() => c,
                            _ = tokio::time::sleep(rem) => {
                                if state.is_expired(Instant::now()) {
                                    break;
                                }
                                continue;
                            }
                        }
                    }
                    None => rx.recv().await,
                };

                let Some(cmd) = cmd else {
                    break;
                };

                match cmd {
                    StreamActorCmd::EnqueueOutbound { data, reply } => {
                        let _ = reply.send(state.enqueue_outbound(&data));
                    }
                    StreamActorCmd::EnqueueEof { reply } => {
                        let _ = reply.send(state.enqueue_outbound_eof());
                    }
                    StreamActorCmd::AckOutbound {
                        acked_offset,
                        eof_acked,
                        reply,
                    } => {
                        let _ = reply.send(state.ack_outbound_with_eof(acked_offset, eof_acked));
                    }
                    StreamActorCmd::AcceptInbound { chunk, reply } => {
                        let _ = reply.send(state.accept_inbound(chunk));
                    }
                    StreamActorCmd::Disconnect { reply } => {
                        state.mark_disconnected(Instant::now());
                        let _ = reply.send(());
                    }
                    StreamActorCmd::Resume { peer_state, reply } => {
                        let _ = reply.send(state.resume_outbound_from_state(peer_state));
                    }
                    StreamActorCmd::State { reply } => {
                        let now = Instant::now();
                        let _ = reply.send(StreamBufferSnapshot {
                            buffered_bytes: state.buffered_bytes(),
                            remaining_capacity: state.remaining_capacity(),
                            outbound_acked_offset: state.outbound_acked_offset(),
                            outbound_next_offset: state.outbound_next_offset(),
                            inbound_next_offset: state.inbound_next_offset(),
                            disconnected: state.is_disconnected(),
                            expired: state.is_expired(now),
                            resume_state: state.resume_state(),
                        });
                    }
                    StreamActorCmd::Shutdown => break,
                }
            }
        });
        Self { tx }
    }

    pub async fn enqueue_outbound(&self, data: Vec<u8>) -> Result<StreamChunk> {
        actor::ask(&self.tx, |reply| StreamActorCmd::EnqueueOutbound {
            data,
            reply,
        })
        .await?
    }

    pub async fn enqueue_outbound_eof(&self) -> Result<StreamChunk> {
        actor::ask(&self.tx, |reply| StreamActorCmd::EnqueueEof { reply }).await
    }

    pub async fn ack_outbound(&self, acked_offset: u64, eof_acked: bool) -> Result<usize> {
        actor::ask(&self.tx, |reply| StreamActorCmd::AckOutbound {
            acked_offset,
            eof_acked,
            reply,
        })
        .await
    }

    pub async fn accept_inbound(&self, chunk: StreamChunk) -> Result<InboundDelivery> {
        actor::ask(&self.tx, |reply| StreamActorCmd::AcceptInbound {
            chunk,
            reply,
        })
        .await?
    }

    pub async fn mark_disconnected(&self) -> Result<()> {
        actor::ask(&self.tx, |reply| StreamActorCmd::Disconnect { reply }).await
    }

    pub async fn resume_outbound(&self, peer_state: StreamResumeState) -> Result<Vec<StreamChunk>> {
        actor::ask(&self.tx, |reply| StreamActorCmd::Resume {
            peer_state,
            reply,
        })
        .await?
    }

    pub async fn snapshot(&self) -> Result<StreamBufferSnapshot> {
        actor::ask(&self.tx, |reply| StreamActorCmd::State { reply }).await
    }

    pub async fn shutdown(&self) {
        let _ = self.tx.send(StreamActorCmd::Shutdown).await;
    }
}
