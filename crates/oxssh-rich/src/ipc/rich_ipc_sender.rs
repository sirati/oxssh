use super::*;

impl RichIpcSender {
    /// Negotiated `AcceptInfo` from handshake, if this session performed `ACCEPT`.
    pub fn accept_info(&self) -> Option<&AcceptInfo> {
        self.accept_info.as_ref()
    }

    /// Latest TX [`CreditSnapshot`].
    pub fn credit_snapshot(&self) -> CreditSnapshot {
        *self.credit_rx.borrow()
    }

    /// Subscribe to live [`CreditSnapshot`] updates via a lock-free Tokio `watch` channel.
    pub fn subscribe_credit(&self) -> watch::Receiver<CreditSnapshot> {
        self.credit_rx.clone()
    }

    /// Most recently received [`SessionStats`] record, if any.
    pub fn latest_stats(&self) -> Option<SessionStats> {
        *self.stats_rx.borrow()
    }

    /// Subscribe to live [`SessionStats`] updates.
    pub fn subscribe_stats(&self) -> watch::Receiver<Option<SessionStats>> {
        self.stats_rx.clone()
    }

    /// Send an arbitrary [`RichRecord`] with `flags = 0`.
    ///
    /// For `RichRecord::ObjData` when `enforce_tx_credit` is enabled, this asynchronously
    /// waits under `CREDIT` backpressure until sufficient peer credit is available.
    pub async fn send_record(&self, record: RichRecord) -> Result<()> {
        self.send_record_with_flags(0, record).await
    }

    /// Send an arbitrary [`RichRecord`] with explicit `flags`.
    pub async fn send_record_with_flags(&self, flags: u16, record: RichRecord) -> Result<()> {
        // Validate eagerly on the caller side before entering the actor queue.
        record.validate()?;
        let (ack_tx, ack_rx) = oneshot::channel();
        self.cmd_tx
            .send(ActorCmd::Send {
                flags,
                record,
                ack: ack_tx,
            })
            .await
            .map_err(|_| RichError::ChannelClosed)?;
        ack_rx.await.map_err(|_| RichError::ChannelClosed)?
    }

    /// Send ordered low-latency control bytes (`StreamData`).
    pub async fn send_stream_data(&self, bytes: Bytes) -> Result<()> {
        self.send_record(RichRecord::StreamData { bytes }).await
    }

    /// Declare an independent bulk object (`ObjOpen`).
    #[allow(clippy::too_many_arguments)]
    pub async fn send_obj_open(
        &self,
        obj_id: u64,
        total_len: Option<u64>,
        mode: ObjectDeliveryMode,
        codec: ObjectCodec,
        prio: u32,
        deps: Vec<u64>,
        regen: bool,
    ) -> Result<()> {
        self.send_record(RichRecord::ObjOpen {
            obj_id,
            total_len,
            mode,
            codec,
            prio,
            deps,
            regen,
        })
        .await
    }

    /// Send bulk object bytes (`ObjData`), gated by `CREDIT` when enabled.
    pub async fn send_obj_data(&self, obj_id: u64, offset: u64, bytes: Bytes) -> Result<()> {
        self.send_record(RichRecord::ObjData {
            obj_id,
            offset,
            bytes,
        })
        .await
    }

    /// Emit a Mode 1 ordered `Splice` directive.
    pub async fn send_splice(&self, obj_id: u64, offset: u64, len: u64) -> Result<()> {
        self.send_record(RichRecord::Splice {
            obj_id,
            offset,
            len,
        })
        .await
    }

    /// Emit a `BatchHint` advisory record.
    pub async fn send_batch_hint(
        &self,
        remaining_objects: u64,
        remaining_bytes: u64,
    ) -> Result<()> {
        self.send_record(RichRecord::BatchHint {
            remaining_objects,
            remaining_bytes,
        })
        .await
    }

    /// Finalize an object with an optional BLAKE3 digest (`ObjEnd`).
    pub async fn send_obj_end(&self, obj_id: u64, blake3: Option<[u8; 32]>) -> Result<()> {
        self.send_record(RichRecord::ObjEnd { obj_id, blake3 })
            .await
    }

    /// Abort an in-flight object (`ObjAbort`).
    pub async fn send_obj_abort(&self, obj_id: u64, reason: impl Into<String>) -> Result<()> {
        self.send_record(RichRecord::ObjAbort {
            obj_id,
            reason: reason.into(),
        })
        .await
    }

    /// Grant additional TX byte credit to the peer (`Credit`).
    pub async fn grant_credit(&self, add_bytes: u64) -> Result<()> {
        self.send_record(RichRecord::Credit { add_bytes }).await
    }

    /// Request byte range re-emission from a regenerable object (`Refill`).
    pub async fn send_refill(&self, obj_id: u64, offset: u64, len: u64) -> Result<()> {
        self.send_record(RichRecord::Refill {
            obj_id,
            offset,
            len,
        })
        .await
    }

    /// Notify the peer of end-to-end object commit status (`ObjCommitted`).
    pub async fn send_obj_committed(
        &self,
        obj_id: u64,
        ok: bool,
        message: impl Into<String>,
    ) -> Result<()> {
        self.send_record(RichRecord::ObjCommitted {
            obj_id,
            ok,
            message: message.into(),
        })
        .await
    }

    /// Emit a transport telemetry snapshot (`Stats`).
    pub async fn send_stats(&self, stats: SessionStats) -> Result<()> {
        self.send_record(RichRecord::Stats {
            tx_bytes: stats.tx_bytes,
            rx_bytes: stats.rx_bytes,
            srtt_ms: stats.srtt_ms,
            loss_ppm: stats.loss_ppm,
            inflight_bytes: stats.inflight_bytes,
        })
        .await
    }

    /// Announce a Mode 2 incoming object (`ObjIncoming`).
    pub async fn send_obj_incoming(
        &self,
        obj_id: u64,
        total_len: Option<u64>,
        mode: ObjectDeliveryMode,
        prio: u32,
        deps: Vec<u64>,
    ) -> Result<()> {
        self.send_record(RichRecord::ObjIncoming {
            obj_id,
            total_len,
            mode,
            prio,
            deps,
        })
        .await
    }

    /// Signal completion of a Mode 2 object (`ObjComplete`).
    pub async fn send_obj_complete(
        &self,
        obj_id: u64,
        blake3: [u8; 32],
        total_len: u64,
    ) -> Result<()> {
        self.send_record(RichRecord::ObjComplete {
            obj_id,
            blake3,
            total_len,
        })
        .await
    }

    /// Send a Mode 2 remote application commit acknowledgment (`Commit`).
    pub async fn send_commit(
        &self,
        obj_id: u64,
        ok: bool,
        message: impl Into<String>,
    ) -> Result<()> {
        self.send_record(RichRecord::Commit {
            obj_id,
            ok,
            message: message.into(),
        })
        .await
    }

    /// Wait asynchronously until `ObjCommitted` arrives for `obj_id` (returns immediately
    /// if the notification has already been received).
    pub async fn wait_obj_committed(&self, obj_id: u64) -> Result<ObjectCommit> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(ActorCmd::WaitCommit { obj_id, reply: tx })
            .await
            .map_err(|_| RichError::ChannelClosed)?;
        rx.await.map_err(|_| RichError::ChannelClosed)?
    }

    /// Flush all buffered outbound frames and half-close the underlying write stream.
    pub async fn shutdown(&self) -> Result<()> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(ActorCmd::Shutdown { ack: tx })
            .await
            .map_err(|_| RichError::ChannelClosed)?;
        rx.await.map_err(|_| RichError::ChannelClosed)?
    }
}
