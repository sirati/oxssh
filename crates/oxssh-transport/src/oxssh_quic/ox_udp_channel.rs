use super::*;

impl OxUdpChannel {
    pub(super) async fn spawn(
        channel_id: u32,
        bound_port: Option<u16>,
        conn: quinn::Connection,
        demux: DatagramDemuxHandle,
        mut send: quinn::SendStream,
        mut recv: quinn::RecvStream,
        adaptive_socket: Option<watch::Receiver<Option<Arc<AdaptiveRedundancySocket>>>>,
    ) -> Result<Self> {
        let (inbound_tx, inbound_rx) = mpsc::channel::<(String, Vec<u8>)>(512);
        demux.register(channel_id, inbound_tx.clone()).await?;

        let (fallback_tx, mut fallback_rx) = mpsc::channel::<OxMessage>(256);
        let (stop_tx, mut stop_rx_w) = watch::channel(false);
        let mut stop_rx_r = stop_tx.subscribe();

        // Reliable stream fallback writer actor.
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    res = stop_rx_w.changed() => {
                        if res.is_err() || *stop_rx_w.borrow() {
                            break;
                        }
                    }
                    maybe_msg = fallback_rx.recv() => {
                        let Some(msg) = maybe_msg else { break; };
                        if write_message(&mut send, &msg).await.is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = send.finish();
        });

        // Reliable stream fallback reader actor.
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    res = stop_rx_r.changed() => {
                        if res.is_err() || *stop_rx_r.borrow() {
                            break;
                        }
                    }
                    res = read_message(&mut recv) => {
                        match res {
                            Ok(OxMessage::UdpDatagram { peer_addr, payload, .. }) => {
                                if inbound_tx.send((peer_addr, payload)).await.is_err() {
                                    break;
                                }
                            }
                            Ok(_) => {}
                            Err(_) => break,
                        }
                    }
                }
            }
        });

        Ok(Self {
            bound_port,
            sender: OxUdpSender {
                channel_id,
                conn,
                fallback_tx,
                adaptive_socket,
            },
            receiver: OxUdpReceiver {
                channel_id,
                rx: inbound_rx,
                demux,
                stop_tx,
            },
        })
    }

    pub fn channel_id(&self) -> u32 {
        self.sender.channel_id
    }

    pub fn bound_port(&self) -> Option<u16> {
        self.bound_port
    }

    pub async fn send(&self, peer_addr: impl Into<String>, payload: Vec<u8>) -> Result<()> {
        self.sender.send(peer_addr, payload).await
    }

    pub async fn recv(&mut self) -> Option<(String, Vec<u8>)> {
        self.receiver.recv().await
    }

    pub fn split(self) -> (OxUdpSender, OxUdpReceiver) {
        (self.sender, self.receiver)
    }
}

// ============================================================================
// Client Auth & 0-RTT Specifications
// ============================================================================

/// 0-RTT pre-encrypted authentication intent attached inside `ClientHello`.
#[derive(Clone)]
#[allow(clippy::large_enum_variant)]
pub enum ZeroRttClientIntent {
    /// Instant 0-RTT reattach to an existing persistent session.
    ResumeSession {
        session_id: SessionId,
        resume_secret: ResumeSecret,
        last_acked_offset: u64,
    },
    /// 0-RTT fresh connect carrying an Ed25519/ECDSA/RSA/ML-DSA signature bound to the server's
    /// static X25519 public key and `(handshake_id, attempt_idx, timestamp_ms, client_nonce)`.
    FreshConnect {
        private_key: PrivateKey,
        initial_command: Option<String>,
        pty: Option<WindowSize>,
    },
}

impl fmt::Debug for ZeroRttClientIntent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ResumeSession {
                session_id,
                last_acked_offset,
                ..
            } => f
                .debug_struct("ZeroRttClientIntent::ResumeSession")
                .field("session_id", session_id)
                .field("last_acked_offset", last_acked_offset)
                .finish(),
            Self::FreshConnect {
                private_key,
                initial_command,
                pty,
            } => f
                .debug_struct("ZeroRttClientIntent::FreshConnect")
                .field("algorithm", &private_key.algorithm())
                .field("initial_command", initial_command)
                .field("pty", pty)
                .finish(),
        }
    }
}
