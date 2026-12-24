use super::*;

impl MultipathBondHandle {
    /// Return a cloneable sender for pushing inbound `(PathId, StripeFrame)` frames
    /// when this bond was created with [`MultipathBond::spawn`].
    pub fn inbound_sender(&self) -> Option<mpsc::Sender<(PathId, StripeFrame)>> {
        self.inbound_tx.clone()
    }

    /// Dynamically attach an outbound physical path channel to this bond.
    pub async fn add_path(
        &self,
        path_id: PathId,
        metrics: PathMetrics,
        tx: mpsc::Sender<StripeFrame>,
    ) -> Result<()> {
        ask(&self.cmd_tx, |reply| BondCmd::AddPath {
            path_id,
            metrics,
            standby: false,
            tx,
            reply,
        })
        .await?
    }

    /// Dynamically attach a failover-only standby path (e.g. warm TCP `QMUX` companion).
    /// Excluded from scheduling while any non-standby path is healthy.
    pub async fn add_standby_path(
        &self,
        path_id: PathId,
        metrics: PathMetrics,
        tx: mpsc::Sender<StripeFrame>,
    ) -> Result<()> {
        ask(&self.cmd_tx, |reply| BondCmd::AddPath {
            path_id,
            metrics,
            standby: true,
            tx,
            reply,
        })
        .await?
    }

    /// Update whether an attached path is failover-only standby.
    pub async fn set_path_standby(&self, path_id: PathId, standby: bool) -> Result<()> {
        ask(&self.cmd_tx, |reply| BondCmd::SetPathStandby {
            path_id,
            standby,
            reply,
        })
        .await?
    }

    /// Reversibly mark an attached path stalled (`true`, triggering standby failover while keeping
    /// its outbound channel intact) or recovered (`false`, routing traffic back immediately).
    pub async fn set_path_stalled(&self, path_id: PathId, stalled: bool) -> Result<()> {
        ask(&self.cmd_tx, |reply| BondCmd::SetPathStalled {
            path_id,
            stalled,
            reply,
        })
        .await?
    }

    /// Enable automatic server-side standby failover when inbound frames arrive on a standby
    /// path, and automatic recovery when inbound frames resume on a degraded non-standby path.
    pub async fn set_auto_standby_on_inbound(&self, enabled: bool) -> Result<()> {
        ask(&self.cmd_tx, |reply| BondCmd::SetAutoStandbyOnInbound {
            enabled,
            reply,
        })
        .await
    }

    /// Reversibly mark all live non-standby paths stalled (`true`) or recovered (`false`).
    pub async fn set_non_standby_stalled(&self, stalled: bool) -> Result<()> {
        ask(&self.cmd_tx, |reply| BondCmd::SetNonStandbyStalled {
            stalled,
            reply,
        })
        .await
    }

    /// Immediately emit a `StripeAck` control frame on the currently active scheduled path.
    pub async fn emit_ack(&self) -> Result<()> {
        ask(&self.cmd_tx, |reply| BondCmd::EmitAck { reply }).await
    }

    /// Return `true` while standby failover is actively carrying traffic (zero healthy primaries).
    pub fn is_standby_failover_active(&self) -> bool {
        *self.standby_active_rx.borrow()
    }

    /// Lock-free watch receiver notified whenever standby failover activates or deactivates.
    pub fn standby_failover_rx(&self) -> watch::Receiver<bool> {
        self.standby_active_rx.clone()
    }

    /// Dynamically attach a full-duplex physical path `(outbound_tx, inbound_rx)`.
    /// Spawns a lightweight lock-free relay forwarding inbound frames tagged with `path_id`
    /// and immediately notifies the bond if `inbound_rx` closes.
    pub async fn attach_duplex_path(
        &self,
        path_id: PathId,
        metrics: PathMetrics,
        tx: mpsc::Sender<StripeFrame>,
        mut rx: mpsc::Receiver<StripeFrame>,
    ) -> Result<()> {
        let Some(inbound_tx) = self.inbound_tx.clone() else {
            return Err(OxError::Config(
                "attach_duplex_path requires MultipathBond::spawn (internal inbound channel)"
                    .into(),
            ));
        };
        self.add_path(path_id, metrics, tx).await?;
        let closed_tx = self.closed_path_tx.clone();
        tokio::spawn(async move {
            while let Some(frame) = rx.recv().await {
                if inbound_tx.send((path_id, frame)).await.is_err() {
                    return;
                }
            }
            let _ = closed_tx.send(path_id).await;
        });
        Ok(())
    }

    /// Remove a physical path and immediately fail over its in-flight frames to surviving siblings.
    pub async fn remove_path(&self, path_id: PathId) -> Result<()> {
        ask(&self.cmd_tx, |reply| BondCmd::RemovePath { path_id, reply }).await?
    }

    /// Mark a path dead while preserving its telemetry record, immediately failing over in-flight frames.
    pub async fn mark_path_dead(&self, path_id: PathId) -> Result<()> {
        ask(&self.cmd_tx, |reply| BondCmd::MarkPathDead {
            path_id,
            reply,
        })
        .await?
    }

    /// Update live telemetry metrics for an attached path.
    pub async fn update_path_metrics(&self, path_id: PathId, metrics: PathMetrics) -> Result<()> {
        ask(&self.cmd_tx, |reply| BondCmd::UpdateMetrics {
            path_id,
            metrics,
            reply,
        })
        .await?
    }

    /// Change the active [`SplitPolicy`] dynamically at runtime.
    pub async fn set_policy(&self, policy: SplitPolicy) -> Result<()> {
        ask(&self.cmd_tx, |reply| BondCmd::SetPolicy { policy, reply }).await
    }

    /// Send a single frame on the bonded multipath group, returning its monotonic `stripe_seq`.
    pub async fn send(&self, stream_id: u32, class: TrafficClass, payload: Bytes) -> Result<u64> {
        self.send_with_flags(stream_id, class, payload, STRIPE_FLAG_DATA)
            .await
    }

    /// Send a single frame with explicit extra stripe flags (e.g., [`STRIPE_FLAG_FIN`]).
    pub async fn send_with_flags(
        &self,
        stream_id: u32,
        class: TrafficClass,
        payload: Bytes,
        flags: u8,
    ) -> Result<u64> {
        ask(&self.cmd_tx, |reply| {
            BondCmd::Send(PendingSend {
                stream_id,
                class,
                payload,
                flags,
                reply,
            })
        })
        .await?
    }

    /// Slice a large payload into `max_chunk_bytes` frames and stripe them across the bond.
    pub async fn send_chunked(
        &self,
        stream_id: u32,
        class: TrafficClass,
        payload: Bytes,
        max_chunk_bytes: usize,
    ) -> Result<Vec<u64>> {
        let chunk_size = max_chunk_bytes.max(1);
        let mut seqs = Vec::with_capacity(payload.len().div_ceil(chunk_size));
        let mut offset = 0;
        while offset < payload.len() {
            let end = (offset + chunk_size).min(payload.len());
            let chunk = payload.slice(offset..end);
            let seq = self.send(stream_id, class, chunk).await?;
            seqs.push(seq);
            offset = end;
        }
        Ok(seqs)
    }

    /// Capture a lock-free telemetry snapshot of the bond's active paths, weights, bytes, and failovers.
    pub async fn snapshot(&self) -> Result<MultipathBondSnapshot> {
        ask(&self.cmd_tx, |reply| BondCmd::Snapshot { reply }).await
    }

    /// Gracefully shut down the [`MultipathBond`] actor task.
    pub async fn shutdown(&self) -> Result<()> {
        ask(&self.cmd_tx, |reply| BondCmd::Shutdown { reply }).await
    }
}
