use super::*;

/// Sample live QUIC path RTT, packet loss, and congestion window into [`PathMetrics`].
pub(super) fn quinn_path_metrics(conn: &quinn::Connection) -> PathMetrics {
    path_sample(conn, (0, 0)).0
}

// Report deltas over a rolling two-second window. Historical outage losses
// should not keep steering traffic away from a recovered path.
pub(super) fn path_sample(
    conn: &quinn::Connection,
    baseline: (u64, u64),
) -> (PathMetrics, (u64, u64)) {
    let stats = conn.stats();
    let rtt_us = (stats.path.rtt.as_micros() as u64).max(100);
    let totals = (stats.path.sent_packets, stats.path.lost_packets);
    let sent = totals.0.saturating_sub(baseline.0);
    let lost = totals.1.saturating_sub(baseline.1);
    let loss_ppm = lost
        .saturating_mul(1_000_000)
        .checked_div(sent)
        .unwrap_or(0)
        .min(1_000_000) as u32;
    let cwnd = stats.path.cwnd;
    let goodput_bps = cwnd
        .saturating_mul(1_000_000)
        .checked_div(rtt_us)
        .unwrap_or(1_000_000)
        .max(64_000);
    (
        PathMetrics {
            rtt_us,
            rtt_var_us: (rtt_us / 10).max(50),
            loss_ppm,
            goodput_bps,
            inflight_bytes: 0,
            cwnd_bytes: cwnd,
            healthy: conn.close_reason().is_none(),
            last_seen_ms: now_unix_ms(),
        },
        totals,
    )
}

/// Convert a wire `OxMessage::MultipathStripeAck` into a `MultipathBond` control [`StripeFrame`].
pub(super) fn stripe_control_frame_from_wire_ack(
    acked_seq: u64,
    missing_seqs: Vec<u64>,
) -> StripeFrame {
    if !missing_seqs.is_empty() {
        MissingSeqRequest {
            stream_id: 0,
            cumulative_ack: acked_seq,
            missing_seqs,
        }
        .into_control_frame()
    } else {
        StripeAck {
            cumulative_seq: acked_seq,
            echoed_seq: None,
            selective_seqs: Vec::new(),
        }
        .into_control_frame()
    }
}

/// Spawn a lightweight lock-free telemetry task feeding Quinn RTT/loss metrics for `path_id`
/// into `bond` until `conn` closes or `shutdown_rx` fires.
pub(super) fn spawn_multipath_metrics_feeder(
    conn: quinn::Connection,
    bond: MultipathBondHandle,
    path_id: PathId,
    mut shutdown_rx: watch::Receiver<bool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut baseline = std::collections::VecDeque::with_capacity(8);
        let mut ticker = tokio::time::interval(Duration::from_millis(250));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = conn.closed() => {
                    break;
                }
                _ = ticker.tick() => {
                    if conn.close_reason().is_some() {
                        break;
                    }
                    let oldest = if baseline.len() == 8 {
                        baseline.pop_front().unwrap_or_default()
                    } else {
                        (0, 0)
                    };
                    let (metrics, sample) = path_sample(&conn, oldest);
                    baseline.push_back(sample);
                    if bond.update_path_metrics(path_id, metrics).await.is_err() {
                        break;
                    }
                }
            }
        }
    })
}

/// Send an arbitrary [`MultipathJoinPacket`] as the first message on a newly connected QUIC
/// connection and return the server's [`OxMessage::MultipathJoinAck`] reply.
///
/// Useful for testing and custom sibling join flows (including deterministic replay verification).
pub async fn send_raw_multipath_join(
    conn: &quinn::Connection,
    packet: &MultipathJoinPacket,
    timeout: Duration,
) -> Result<OxMessage> {
    let (mut send, mut recv) = tokio::time::timeout(timeout, conn.open_bi())
        .await
        .map_err(|_| OxError::Timeout("timed out opening multipath join stream".into()))?
        .map_err(|e| OxError::Transport(format!("failed to open multipath join stream: {e}")))?;
    set_stream_priority(&send, StreamPriority::Control);

    let msg = OxMessage::MultipathJoin {
        handshake_id: packet.handshake_id,
        group_id: packet.group_id.0,
        path_id: packet.path_id.0,
        attempt_idx: packet.attempt_idx,
        timestamp_ms: packet.timestamp_ms,
        join_mac: packet.join_mac,
    };
    tokio::time::timeout(timeout, write_message(&mut send, &msg))
        .await
        .map_err(|_| OxError::Timeout("timed out writing MultipathJoin".into()))??;

    let reply = tokio::time::timeout(timeout, read_message(&mut recv))
        .await
        .map_err(|_| OxError::Timeout("timed out reading MultipathJoinAck".into()))??;
    Ok(reply)
}

impl OxByteStream {
    pub fn new(send: quinn::SendStream, recv: quinn::RecvStream) -> Self {
        Self { send, recv }
    }

    /// Update the QUIC stream scheduling priority.
    pub fn set_priority(&self, priority: StreamPriority) {
        set_stream_priority(&self.send, priority);
    }

    /// Underlying QUIC stream ID.
    pub fn stream_id(&self) -> u64 {
        u64::from(self.send.id())
    }

    /// Split into independent `quinn::SendStream` and `quinn::RecvStream` halves.
    pub fn split(self) -> (quinn::SendStream, quinn::RecvStream) {
        (self.send, self.recv)
    }

    /// Finish the outbound half cleanly (send QUIC FIN).
    pub fn finish(&mut self) -> Result<()> {
        self.send
            .finish()
            .map_err(|e| OxError::Transport(format!("QUIC stream finish failed: {e}")))
    }
}

impl AsyncRead for OxByteStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for OxByteStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(Pin::new(&mut self.send), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(Pin::new(&mut self.send), cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(Pin::new(&mut self.send), cx)
    }
}
