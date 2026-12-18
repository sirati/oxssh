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
            tx,
            reply,
        })
        .await?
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
