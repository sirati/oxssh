use super::*;

impl std::fmt::Debug for MuxPoolHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MuxPoolHandle")
            .field("num_links", &self.num_links)
            .field("up_count", &self.up_count())
            .field("closed", &self.is_closed())
            .finish()
    }
}

impl MuxPoolHandle {
    /// Enable sequencing only on a dedicated, authenticated relay that
    /// announced support in the QUIC setup response.
    pub fn enable_relay_ordering(&self) {
        self.shared.seq.enable();
    }

    pub(crate) fn sequence(&self) -> Arc<crate::reorder::Sequence> {
        self.shared.seq.clone()
    }

    /// Total configured slot count.
    #[inline]
    pub fn num_links(&self) -> usize {
        self.num_links
    }

    /// Current number of live links (lock-free atomic load).
    #[inline]
    pub fn up_count(&self) -> usize {
        self.shared.up_count.load(Ordering::Relaxed)
    }

    /// True if the pool dispatcher actor has exited or shut down.
    #[inline]
    pub fn is_closed(&self) -> bool {
        self.tx_ctrl.is_closed() || (self.tx_priority.is_closed() && self.tx_bulk.is_closed())
    }

    /// Subscribe to live [`MuxStats`] snapshots published by the dispatcher actor.
    pub fn stats_rx(&self) -> watch::Receiver<MuxStats> {
        self.stats_rx.clone()
    }

    /// Subscribe to decoded inbound `KIND_TELEMETRY` ([`MuxTelemetry`]) frames received from the peer.
    pub fn telemetry_rx(&self) -> watch::Receiver<MuxTelemetry> {
        self.telemetry_rx.clone()
    }

    /// Read the most recent [`MuxTelemetry`] received from the remote peer.
    pub fn telemetry(&self) -> MuxTelemetry {
        *self.telemetry_rx.borrow()
    }

    /// Subscribe to local [`MuxTelemetry`] snapshots computed by this pool's dispatcher actor.
    pub fn local_telemetry_rx(&self) -> watch::Receiver<MuxTelemetry> {
        self.local_telemetry_rx.clone()
    }

    /// Read the most recent local [`MuxTelemetry`] snapshot for this pool.
    pub fn local_telemetry(&self) -> MuxTelemetry {
        *self.local_telemetry_rx.borrow()
    }

    /// Force an immediate outbound `KIND_TELEMETRY` frame carrying this pool's current health.
    pub async fn emit_telemetry(&self) -> Result<bool> {
        let (tx, rx) = oneshot::channel();
        self.tx_ctrl
            .send(PoolCmd::EmitTelemetry(tx))
            .await
            .map_err(|_| OxError::ActorClosed("mux pool closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("mux pool dropped telemetry reply".into()))
    }

    /// Read the most recent [`MuxStats`] combined with live lock-free reader counters.
    pub fn stats(&self) -> MuxStats {
        let mut s = *self.stats_rx.borrow();
        s.up_count = self.shared.up_count.load(Ordering::Relaxed);
        s.recv = self.shared.recv.load(Ordering::Relaxed);
        s.recv_bytes = self.shared.recv_bytes.load(Ordering::Relaxed);
        s.rx_any = self.shared.rx_any.load(Ordering::Relaxed);
        s.ctrl_recv = self.shared.ctrl_recv.load(Ordering::Relaxed);
        s.peak_frame_in = self.shared.peak_frame_in.load(Ordering::Relaxed);
        s.dropped_full = s
            .dropped_full
            .saturating_add(self.shared.dropped_ingress_full.load(Ordering::Relaxed));
        s
    }

    /// Synchronize with the dispatcher actor and return an exact up-to-date [`MuxStats`].
    pub async fn flush_stats(&self) -> Result<MuxStats> {
        let (tx, rx) = oneshot::channel();
        self.tx_ctrl
            .send(PoolCmd::FlushStats(tx))
            .await
            .map_err(|_| OxError::ActorClosed("mux pool closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("mux pool dropped stats reply".into()))
    }

    /// Non-blocking enqueue of a frame into the dispatcher actor.
    ///
    /// Frames on `port_idx == 0` are routed to the high-priority interactive ingress queue,
    /// strictly preempting `port_idx != 0` bulk frames.
    ///
    /// Returns `Ok(true)` if accepted, `Ok(false)` if dropped because the ingress
    /// queue was full (UDP drop semantics), or `Err(OxError::ActorClosed)` if shut down.
    pub fn try_send_frame(&self, frame: Frame) -> Result<bool> {
        let frame = self.shared.seq.wrap(frame);
        let tx = if frame.port_idx == 0 {
            &self.tx_priority
        } else {
            &self.tx_bulk
        };
        match tx.try_send(frame) {
            Ok(()) => Ok(true),
            Err(mpsc::error::TrySendError::Full(_)) => {
                self.shared
                    .dropped_ingress_full
                    .fetch_add(1, Ordering::Relaxed);
                Ok(false)
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                Err(OxError::ActorClosed("mux pool closed".into()))
            }
        }
    }

    /// Non-blocking UDP datagram dispatch (on `port_idx = 0`, IPv4 flag = false).
    ///
    /// Drops silently (incrementing `dropped_full`) on ingress saturation to preserve
    /// UDP semantics; returns `Err(OxError::ActorClosed)` only if the pool is closed.
    pub fn try_send_datagram(&self, payload: &[u8]) -> Result<()> {
        let frame = Frame::data(0, Bytes::copy_from_slice(payload), false);
        let _ = self.try_send_frame(frame)?;
        Ok(())
    }

    /// Async send into the dispatcher actor (waits for ingress queue space).
    ///
    /// Routes `port_idx == 0` to the priority ingress queue and `port_idx != 0` to the bulk queue.
    pub async fn send_frame(&self, frame: Frame) -> Result<()> {
        let tx = if frame.port_idx == 0 {
            &self.tx_priority
        } else {
            &self.tx_bulk
        };
        tx.send(frame)
            .await
            .map_err(|_| OxError::ActorClosed("mux pool closed".into()))
    }

    /// Install a freshly connected `(reader, writer)` pair into slot `idx`.
    ///
    /// Returns a `oneshot::Receiver<()>` that resolves as soon as this link fails,
    /// closes, or is replaced.
    pub async fn install_link(
        &self,
        idx: usize,
        reader: BoxRead,
        writer: BoxWrite,
    ) -> Result<oneshot::Receiver<()>> {
        let (down_reply, reply_rx) = oneshot::channel();
        self.tx_ctrl
            .send(PoolCmd::InstallLink {
                idx,
                reader,
                writer,
                down_reply,
            })
            .await
            .map_err(|_| OxError::ActorClosed("mux pool closed".into()))?;
        reply_rx
            .await
            .map_err(|_| OxError::ActorClosed("mux pool dropped install reply".into()))?
    }

    /// Convenience helper to configure `TCP_NODELAY` and install a [`TcpStream`] into slot `idx`.
    pub async fn install_tcp_link(
        &self,
        idx: usize,
        stream: TcpStream,
    ) -> Result<oneshot::Receiver<()>> {
        if let Err(e) = stream.set_nodelay(true) {
            warn!(link = idx, error = %e, "failed to set TCP_NODELAY on mux link");
        }
        let (rd, wr) = stream.into_split();
        self.install_link(idx, Box::new(rd), Box::new(wr)).await
    }

    /// Send a frame directly on slot `idx` without advancing round-robin.
    pub async fn send_on(&self, idx: usize, frame: Frame) -> Result<bool> {
        let (reply, rx) = oneshot::channel();
        self.tx_ctrl
            .send(PoolCmd::SendOn { idx, frame, reply })
            .await
            .map_err(|_| OxError::ActorClosed("mux pool closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("mux pool dropped send_on reply".into()))
    }

    /// Broadcast a control frame (e.g. `Frame::shutdown()`) across every currently live slot.
    pub async fn broadcast(&self, frame: Frame) -> Result<usize> {
        let (reply, rx) = oneshot::channel();
        self.tx_ctrl
            .send(PoolCmd::Broadcast { frame, reply })
            .await
            .map_err(|_| OxError::ActorClosed("mux pool closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("mux pool dropped broadcast reply".into()))
    }

    /// Update the single-segment frame budget dynamically.
    pub async fn set_max_frame(&self, max_frame: usize) -> Result<()> {
        self.tx_ctrl
            .send(PoolCmd::SetMaxFrame(max_frame))
            .await
            .map_err(|_| OxError::ActorClosed("mux pool closed".into()))
    }

    /// Shut down the pool, terminating all link reader/writer tasks and closing the actor.
    pub async fn shutdown(&self) -> Result<()> {
        let _ = self.tx_ctrl.send(PoolCmd::Shutdown).await;
        Ok(())
    }

    /// Wait until at least `min_up` links are online or `timeout` elapses.
    /// Returns the observed live link count.
    pub async fn wait_for_links(&self, min_up: usize, timeout: Duration) -> usize {
        let target = min_up.min(self.num_links);
        let mut rx = self.stats_rx.clone();
        let deadline = Instant::now() + timeout;
        loop {
            let up = self.up_count();
            if up >= target {
                return up;
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return self.up_count();
            }
            match tokio::time::timeout(remaining, rx.changed()).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) => return self.up_count(),
                Err(_) => return self.up_count(),
            }
        }
    }
}
