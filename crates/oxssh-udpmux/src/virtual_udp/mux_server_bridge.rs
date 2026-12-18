use super::*;

impl MuxServerBridge {
    /// Spawn a [`MuxServerBridge`] actor task without binding a TCP listener
    /// (ideal when embedded inside `oxsshd`'s `"SSH-"` / `"QMUX"` TCP demultiplexer).
    pub fn spawn(config: MuxServerConfig) -> MuxServerBridgeHandle {
        let handshake_timeout = config.handshake_timeout;
        let (tx, rx) = mpsc::channel(256);
        let (ev_tx, ev_rx) = mpsc::channel(256);

        let actor = MuxServerBridgeActor {
            config,
            sessions: HashMap::new(),
            ev_tx,
        };
        tokio::spawn(actor.run(rx, ev_rx));

        MuxServerBridgeHandle {
            tx,
            handshake_timeout,
        }
    }

    /// Bind a standalone TCP listener on `bind_addr` and serve incoming `"QMUX"`
    /// link bundles directly.
    pub async fn listen(
        bind_addr: SocketAddr,
        config: MuxServerConfig,
    ) -> Result<(SocketAddr, MuxServerBridgeHandle, JoinHandle<()>)> {
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let handle = Self::spawn(config);
        let accept_task = handle.serve_listener(listener);
        Ok((local_addr, handle, accept_task))
    }
}
