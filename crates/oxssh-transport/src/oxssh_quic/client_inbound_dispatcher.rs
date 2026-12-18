use super::*;

impl fmt::Debug for OxProxyJumpUdpRelay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OxProxyJumpUdpRelay")
            .field("local_addr", &self.local_addr)
            .field("channel_id", &self.channel_id)
            .finish()
    }
}

impl OxProxyJumpUdpRelay {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn channel_id(&self) -> u32 {
        self.channel_id
    }

    pub fn shutdown(self) {
        let _ = self.stop_tx.send(true);
    }
}

impl Drop for OxProxyJumpUdpRelay {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
    }
}

pub(super) fn publish_bonded_siblings(
    siblings: &HashMap<PathId, ActiveSibling>,
    tx: &watch::Sender<Vec<BondedPathSnapshot>>,
) {
    let mut snapshots: Vec<BondedPathSnapshot> =
        siblings.values().map(|s| s.snapshot.clone()).collect();
    snapshots.sort_by_key(|s| s.info.path_id.0);
    tx.send_replace(snapshots);
}

pub(super) fn normalize_host_key(host: &str) -> String {
    host.trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host.trim())
        .to_ascii_lowercase()
}

pub(super) fn spawn_client_inbound_dispatcher(
    conn: quinn::Connection,
    mut cmd_rx: mpsc::Receiver<ClientInboundCmd>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        let mut reverse_tcp: HashMap<(String, u16), mpsc::Sender<OxReverseTcpStream>> =
            HashMap::new();
        let mut streamlocal: HashMap<String, mpsc::Sender<OxStreamLocalStream>> = HashMap::new();
        let mut agent_sink: Option<mpsc::Sender<OxByteStream>> = None;
        let mut x11_sink: Option<mpsc::Sender<OxX11Channel>> = None;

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
                        Some(ClientInboundCmd::RegisterReverseTcp { bind_host, port, tx, ack }) => {
                            reverse_tcp.insert((normalize_host_key(&bind_host), port), tx);
                            let _ = ack.send(());
                        }
                        Some(ClientInboundCmd::UnregisterReverseTcp { bind_host, port }) => {
                            reverse_tcp.remove(&(normalize_host_key(&bind_host), port));
                        }
                        Some(ClientInboundCmd::RegisterStreamLocal { socket_path, tx, ack }) => {
                            streamlocal.insert(socket_path, tx);
                            let _ = ack.send(());
                        }
                        Some(ClientInboundCmd::UnregisterStreamLocal { socket_path }) => {
                            streamlocal.remove(&socket_path);
                        }
                        Some(ClientInboundCmd::SetAgentSink { tx, ack }) => {
                            agent_sink = Some(tx);
                            let _ = ack.send(());
                        }
                        Some(ClientInboundCmd::SetX11Sink { tx, ack }) => {
                            x11_sink = Some(tx);
                            let _ = ack.send(());
                        }
                        None => break,
                    }
                }
                bi = conn.accept_bi() => {
                    let (mut send, mut recv) = match bi {
                        Ok(pair) => pair,
                        Err(_) => break,
                    };
                    let hdr = match read_message(&mut recv).await {
                        Ok(m) => m,
                        Err(_) => {
                            let _ = send.reset(quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL));
                            continue;
                        }
                    };
                    match hdr {
                        OxMessage::ReverseTcpAccepted {
                            bound_host,
                            bound_port,
                            peer_host,
                            peer_port,
                        } => {
                            set_stream_priority(&send, StreamPriority::Forward);
                            let norm = normalize_host_key(&bound_host);
                            let route = reverse_tcp
                                .get(&(norm.clone(), bound_port))
                                .or_else(|| reverse_tcp.get(&("".to_owned(), bound_port)))
                                .or_else(|| reverse_tcp.get(&("0.0.0.0".to_owned(), bound_port)))
                                .or_else(|| reverse_tcp.get(&("::".to_owned(), bound_port)))
                                .or_else(|| {
                                    reverse_tcp
                                        .iter()
                                        .find(|((_, p), _)| *p == bound_port)
                                        .map(|(_, tx)| tx)
                                })
                                .cloned();
                            if let Some(tx) = route {
                                let _ = tx
                                    .send(OxReverseTcpStream {
                                        bound_host,
                                        bound_port,
                                        peer_host,
                                        peer_port,
                                        stream: OxByteStream::new(send, recv),
                                    })
                                    .await;
                            } else {
                                let _ = send.reset(quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL));
                            }
                        }
                        OxMessage::StreamLocalAccepted { socket_path } => {
                            set_stream_priority(&send, StreamPriority::Forward);
                            if let Some(tx) = streamlocal.get(&socket_path).cloned() {
                                let _ = tx
                                    .send(OxStreamLocalStream {
                                        socket_path,
                                        stream: OxByteStream::new(send, recv),
                                    })
                                    .await;
                            } else {
                                let _ = send.reset(quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL));
                            }
                        }
                        OxMessage::AgentChannelOpen => {
                            set_stream_priority(&send, StreamPriority::Agent);
                            if let Some(ref tx) = agent_sink {
                                let _ = tx.send(OxByteStream::new(send, recv)).await;
                            } else {
                                let _ = send.reset(quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL));
                            }
                        }
                        OxMessage::X11ChannelOpen {
                            origin_addr,
                            origin_port,
                        } => {
                            set_stream_priority(&send, StreamPriority::X11);
                            if let Some(ref tx) = x11_sink {
                                let _ = tx
                                    .send(OxX11Channel {
                                        origin_addr,
                                        origin_port,
                                        stream: OxByteStream::new(send, recv),
                                    })
                                    .await;
                            } else {
                                let _ = send.reset(quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL));
                            }
                        }
                        _ => {
                            let _ = send.reset(quinn::VarInt::from_u32(OXSSH_APP_ERR_PROTOCOL));
                        }
                    }
                }
            }
        }
    });
}

/// Dedicated non-cancelled reader task for `quinn::RecvStream` so `read_message` is never
/// dropped mid-frame inside a `tokio::select!` loop.
pub(super) fn spawn_ox_message_reader(
    mut recv: quinn::RecvStream,
) -> (mpsc::Receiver<Result<OxMessage>>, JoinHandle<()>) {
    let (tx, rx) = mpsc::channel(128);
    let task = tokio::spawn(async move {
        loop {
            let res = read_message(&mut recv).await;
            let stop = res.is_err();
            if tx.send(res).await.is_err() || stop {
                break;
            }
        }
    });
    (rx, task)
}
