use super::*;

pub(super) enum InboundChannelEvent {
    ForwardedTcpip {
        connected_address: String,
        connected_port: u16,
        originator_address: String,
        originator_port: u16,
        channel: Channel<client::Msg>,
        reply: client::ChannelOpenHandle,
    },
    ForwardedStreamLocal {
        socket_path: String,
        channel: Channel<client::Msg>,
        reply: client::ChannelOpenHandle,
    },
    AgentForward {
        channel: Channel<client::Msg>,
        reply: client::ChannelOpenHandle,
    },
    X11 {
        originator_address: String,
        originator_port: u16,
        channel: Channel<client::Msg>,
        reply: client::ChannelOpenHandle,
    },
}

pub(super) enum RouterCmd {
    SetSessionBinding(Option<AgentSessionBinding>),
    RegisterTcpip {
        bind_host: String,
        port: u16,
        tx: mpsc::Sender<InboundForwardedTcpip>,
        ack: oneshot::Sender<()>,
    },
    BeginEphemeralTcpip {
        ack: oneshot::Sender<()>,
    },
    FinishEphemeralTcpip {
        bind_host: String,
        bound_port: Option<u16>,
        tx: Option<mpsc::Sender<InboundForwardedTcpip>>,
        ack: oneshot::Sender<()>,
    },
    UnregisterTcpip {
        bind_host: String,
        port: u16,
        ack: oneshot::Sender<()>,
    },
    RegisterStreamLocal {
        socket_path: String,
        tx: mpsc::Sender<InboundForwardedStreamLocal>,
        ack: oneshot::Sender<()>,
    },
    UnregisterStreamLocal {
        socket_path: String,
        ack: oneshot::Sender<()>,
    },
    SetAgentReceiver {
        tx: mpsc::Sender<InboundAgentChannel>,
        ack: oneshot::Sender<()>,
    },
    SetX11Receiver {
        tx: mpsc::Sender<InboundX11Channel>,
        ack: oneshot::Sender<()>,
    },
}

struct PendingEphemeralTcpip {
    connected_address: String,
    connected_port: u16,
    originator_address: String,
    originator_port: u16,
    stream: ChannelStream<client::Msg>,
}

pub(super) struct InboundRouterActor {
    tcpip_routes: HashMap<(String, u16), mpsc::Sender<InboundForwardedTcpip>>,
    pending_ephemeral_count: usize,
    pending_ephemeral_channels: Vec<PendingEphemeralTcpip>,
    streamlocal_routes: HashMap<String, mpsc::Sender<InboundForwardedStreamLocal>>,
    forward_agent: Option<AgentConnectSpec>,
    require_agent_session_bind: bool,
    agent_session_binding: Option<AgentSessionBinding>,
    custom_agent_tx: Option<mpsc::Sender<InboundAgentChannel>>,
    x11_tx: Option<mpsc::Sender<InboundX11Channel>>,
}

impl InboundRouterActor {
    pub(super) fn spawn(
        forward_agent: Option<AgentConnectSpec>,
        require_agent_session_bind: bool,
        inbound_rx: mpsc::Receiver<InboundChannelEvent>,
    ) -> mpsc::Sender<RouterCmd> {
        let (cmd_tx, cmd_rx) = mpsc::channel(64);
        let actor = Self {
            tcpip_routes: HashMap::new(),
            pending_ephemeral_count: 0,
            pending_ephemeral_channels: Vec::new(),
            streamlocal_routes: HashMap::new(),
            forward_agent,
            require_agent_session_bind,
            agent_session_binding: None,
            custom_agent_tx: None,
            x11_tx: None,
        };
        tokio::spawn(actor.run(inbound_rx, cmd_rx));
        cmd_tx
    }

    async fn run(
        mut self,
        mut inbound_rx: mpsc::Receiver<InboundChannelEvent>,
        mut cmd_rx: mpsc::Receiver<RouterCmd>,
    ) {
        let mut inbound_closed = false;
        let mut cmd_closed = false;

        while !(inbound_closed && cmd_closed) {
            tokio::select! {
                biased;

                maybe_cmd = cmd_rx.recv(), if !cmd_closed => {
                    match maybe_cmd {
                        Some(cmd) => self.handle_cmd(cmd),
                        None => cmd_closed = true,
                    }
                }

                maybe_ev = inbound_rx.recv(), if !inbound_closed => {
                    match maybe_ev {
                        Some(ev) => self.handle_inbound(ev).await,
                        None => inbound_closed = true,
                    }
                }
            }
        }
    }

    fn find_tcpip_sender(
        &self,
        connected_address: &str,
        connected_port: u16,
    ) -> Option<mpsc::Sender<InboundForwardedTcpip>> {
        let norm = normalize_bind_host(connected_address);
        if let Some(tx) = self.tcpip_routes.get(&(norm.clone(), connected_port)) {
            return Some(tx.clone());
        }
        // Fallback: match wildcard bind ("", "0.0.0.0", "::", "localhost") on the same port.
        let mut port_matches = self
            .tcpip_routes
            .iter()
            .filter(|((h, p), _)| *p == connected_port && is_compatible_bind_host(h, &norm))
            .map(|(_, tx)| tx.clone());
        if let Some(first) = port_matches.next() {
            return Some(first);
        }
        // Final fallback: unique listener bound to this port regardless of address alias.
        let all_on_port: Vec<_> = self
            .tcpip_routes
            .iter()
            .filter(|((_, p), _)| *p == connected_port)
            .map(|(_, tx)| tx.clone())
            .collect();
        if all_on_port.len() == 1 {
            return all_on_port.into_iter().next();
        }
        None
    }

    fn handle_cmd(&mut self, cmd: RouterCmd) {
        match cmd {
            RouterCmd::SetSessionBinding(binding) => {
                self.agent_session_binding = binding;
            }
            RouterCmd::RegisterTcpip {
                bind_host,
                port,
                tx,
                ack,
            } => {
                self.tcpip_routes
                    .insert((normalize_bind_host(&bind_host), port), tx);
                let _ = ack.send(());
            }
            RouterCmd::BeginEphemeralTcpip { ack } => {
                self.pending_ephemeral_count = self.pending_ephemeral_count.saturating_add(1);
                let _ = ack.send(());
            }
            RouterCmd::FinishEphemeralTcpip {
                bind_host,
                bound_port,
                tx,
                ack,
            } => {
                self.pending_ephemeral_count = self.pending_ephemeral_count.saturating_sub(1);
                if let (Some(port), Some(tx)) = (bound_port, tx) {
                    let norm = normalize_bind_host(&bind_host);
                    self.tcpip_routes.insert((norm, port), tx);
                }
                // Flush any channels buffered while ephemeral bind was in flight.
                let buffered = std::mem::take(&mut self.pending_ephemeral_channels);
                for item in buffered {
                    if let Some(target_tx) =
                        self.find_tcpip_sender(&item.connected_address, item.connected_port)
                    {
                        let _ = target_tx.try_send(InboundForwardedTcpip {
                            connected_address: item.connected_address,
                            connected_port: item.connected_port,
                            originator_address: item.originator_address,
                            originator_port: item.originator_port,
                            stream: item.stream,
                        });
                    } else if self.pending_ephemeral_count > 0 {
                        self.pending_ephemeral_channels.push(item);
                    }
                }
                let _ = ack.send(());
            }
            RouterCmd::UnregisterTcpip {
                bind_host,
                port,
                ack,
            } => {
                self.tcpip_routes
                    .remove(&(normalize_bind_host(&bind_host), port));
                let _ = ack.send(());
            }
            RouterCmd::RegisterStreamLocal {
                socket_path,
                tx,
                ack,
            } => {
                self.streamlocal_routes.insert(socket_path, tx);
                let _ = ack.send(());
            }
            RouterCmd::UnregisterStreamLocal { socket_path, ack } => {
                self.streamlocal_routes.remove(&socket_path);
                let _ = ack.send(());
            }
            RouterCmd::SetAgentReceiver { tx, ack } => {
                self.custom_agent_tx = Some(tx);
                let _ = ack.send(());
            }
            RouterCmd::SetX11Receiver { tx, ack } => {
                self.x11_tx = Some(tx);
                let _ = ack.send(());
            }
        }
    }
}
fn normalize_bind_host(host: &str) -> String {
    host.trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host.trim())
        .to_ascii_lowercase()
}

fn is_compatible_bind_host(registered: &str, reported: &str) -> bool {
    if registered == reported {
        return true;
    }
    if matches!(registered, "" | "*" | "0.0.0.0" | "::") {
        return true;
    }
    matches!(
        (registered, reported),
        ("localhost", "127.0.0.1" | "::1") | ("127.0.0.1" | "::1", "localhost")
    )
}

mod delivery;
