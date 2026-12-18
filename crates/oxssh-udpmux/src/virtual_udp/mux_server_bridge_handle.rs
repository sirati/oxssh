use super::*;

impl MuxServerBridgeHandle {
    /// Read a complete 24-byte `"QMUX"` [`Hello`] from `stream`, configure
    /// `TCP_NODELAY`, and attach the link to its `session_token`'s pool.
    pub async fn accept_stream(&self, mut stream: TcpStream) -> Result<()> {
        let hello = tokio::time::timeout(self.handshake_timeout, read_hello(&mut stream))
            .await
            .map_err(|_| OxError::Timeout("QMUX handshake timed out".into()))??;
        let _ = stream.set_nodelay(true);
        let (rd, wr) = stream.into_split();
        self.attach_link(hello, Box::new(rd), Box::new(wr)).await
    }

    /// Read the remaining 20-byte [`Hello`] body from `stream` after the leading
    /// 4-byte `"QMUX"` magic was already consumed by an upstream TCP demultiplexer.
    pub async fn accept_after_magic(&self, mut stream: TcpStream) -> Result<()> {
        let hello =
            tokio::time::timeout(self.handshake_timeout, read_hello_after_magic(&mut stream))
                .await
                .map_err(|_| OxError::Timeout("QMUX handshake body timed out".into()))??;
        let _ = stream.set_nodelay(true);
        let (rd, wr) = stream.into_split();
        self.attach_link(hello, Box::new(rd), Box::new(wr)).await
    }

    /// Attach an already-handshaked link pair to its `session_token`'s pool.
    pub async fn attach_link(&self, hello: Hello, reader: BoxRead, writer: BoxWrite) -> Result<()> {
        // Direct callers can construct Hello without going through the wire decoder.
        crate::frame::validate_slots(hello.slot_idx, hello.total_slots)?;
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(BridgeCmd::AttachLink {
                hello,
                reader,
                writer,
                reply,
            })
            .await
            .map_err(|_| OxError::ActorClosed("mux server bridge closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("mux server bridge dropped attach reply".into()))?
    }

    /// Spawn an accept loop on `listener` feeding every incoming `"QMUX"` connection
    /// into this bridge. Exits automatically when the bridge shuts down.
    pub fn serve_listener(&self, listener: TcpListener) -> JoinHandle<()> {
        let handle = self.clone();
        let handshakes = Arc::new(tokio::sync::Semaphore::new(handle.tx.max_capacity()));
        tokio::spawn(async move {
            loop {
                if handle.tx.is_closed() {
                    break;
                }
                tokio::select! {
                    biased;
                    _ = handle.tx.closed() => break,
                    res = listener.accept() => {
                        match res {
                            Ok((stream, peer)) => {
                                let Ok(permit) = handshakes.clone().try_acquire_owned() else {
                                    continue;
                                };
                                let h = handle.clone();
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    if let Err(e) = h.accept_stream(stream).await {
                                        debug!(%peer, error = %e, "rejected QMUX link");
                                    }
                                });
                            }
                            Err(e) => {
                                warn!(error = %e, "QMUX TCP accept failed");
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                        }
                    }
                }
            }
        })
    }

    /// Return the current number of active client sessions.
    pub async fn active_sessions(&self) -> Result<usize> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .send(BridgeCmd::ActiveSessions(tx))
            .await
            .map_err(|_| OxError::ActorClosed("mux server bridge closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("mux server bridge dropped reply".into()))
    }

    /// Inspect live [`MuxStats`] for a given `session_token`, if present.
    pub async fn session_stats(&self, token: [u8; SESSION_TOKEN_LEN]) -> Result<Option<MuxStats>> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(BridgeCmd::SessionStats { token, reply })
            .await
            .map_err(|_| OxError::ActorClosed("mux server bridge closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("mux server bridge dropped reply".into()))
    }

    /// Inspect the dedicated ephemeral loopback UDP socket address allocated for `token`.
    pub async fn session_udp_addr(
        &self,
        token: [u8; SESSION_TOKEN_LEN],
    ) -> Result<Option<SocketAddr>> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(BridgeCmd::SessionUdpAddr { token, reply })
            .await
            .map_err(|_| OxError::ActorClosed("mux server bridge closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("mux server bridge dropped reply".into()))
    }

    /// Explicitly tear down and remove one client session by `session_token`.
    pub async fn remove_session(&self, token: [u8; SESSION_TOKEN_LEN]) -> Result<bool> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(BridgeCmd::RemoveSession { token, reply })
            .await
            .map_err(|_| OxError::ActorClosed("mux server bridge closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("mux server bridge dropped reply".into()))
    }

    /// Shut down the bridge actor and all active client sessions cleanly.
    pub async fn shutdown(&self) -> Result<()> {
        let _ = self.tx.send(BridgeCmd::Shutdown).await;
        Ok(())
    }
}
