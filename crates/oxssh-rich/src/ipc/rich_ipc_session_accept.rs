use super::*;

impl RichIpcSession {
    /// Server (`oxssh`) side: send `ACCEPT` (and optional initial `CREDIT`), then start
    /// the single-owner IPC session actor.
    pub async fn accept<S>(
        mut stream: S,
        accept: AcceptInfo,
        initial_credit: u64,
        config: RichIpcConfig,
    ) -> Result<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let accept_rec = RichRecord::Accept {
            version: accept.version,
            features: accept.features.clone(),
            max_tx_ram: accept.max_tx_ram,
            max_rx_ram: accept.max_rx_ram,
            path_count: accept.path_count,
        };
        let mut next_seq = 0u64;
        write_rich_record(&mut stream, next_seq, 0, &accept_rec).await?;
        next_seq += 1;

        if initial_credit > 0 {
            let credit_rec = RichRecord::Credit {
                add_bytes: initial_credit,
            };
            write_rich_record(&mut stream, next_seq, 0, &credit_rec).await?;
            next_seq += 1;
        }
        stream.flush().await?;

        Ok(Self::spawn_actor(stream, config, next_seq, Some(accept)))
    }

    /// Server (`oxssh`) side: send `DECLINE { reason }`, flush, and shut down the socket.
    pub async fn decline<S>(mut stream: S, reason: impl Into<String>) -> Result<()>
    where
        S: AsyncWrite + Unpin,
    {
        let rec = RichRecord::Decline {
            reason: reason.into(),
        };
        write_rich_record(&mut stream, 0, 0, &rec).await?;
        stream.flush().await?;
        let _ = stream.shutdown().await;
        Ok(())
    }

    /// Client (App) side: await the peer's `ACCEPT` or `DECLINE` handshake record and
    /// start the single-owner IPC session actor on acceptance.
    pub async fn connect_client<S>(mut stream: S, config: RichIpcConfig) -> Result<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let frame = read_rich_record(&mut stream)
            .await?
            .ok_or(RichError::UnexpectedEof)?;

        match frame.record {
            RichRecord::Accept {
                version,
                features,
                max_tx_ram,
                max_rx_ram,
                path_count,
            } => {
                if version != APP_TRANSPORT_VERSION {
                    return Err(RichError::UnsupportedVersion {
                        got: version,
                        expected: APP_TRANSPORT_VERSION,
                    });
                }
                let info = AcceptInfo {
                    version,
                    features,
                    max_tx_ram,
                    max_rx_ram,
                    path_count,
                };
                Ok(Self::spawn_actor(stream, config, 0, Some(info)))
            }
            RichRecord::Decline { reason } => Err(RichError::HandshakeDeclined { reason }),
            other => Err(RichError::UnexpectedHandshakeRecord {
                got: other.kind_name(),
            }),
        }
    }

    /// Wrap an already-negotiated stream in a single-owner `RichIpcSession` actor
    /// (for Mode 2 or custom handshakes).
    pub fn from_stream<S>(stream: S, config: RichIpcConfig) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::spawn_actor(stream, config, 0, None)
    }

    pub(super) fn spawn_actor<S>(
        stream: S,
        config: RichIpcConfig,
        initial_seq: u64,
        accept_info: Option<AcceptInfo>,
    ) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let cmd_cap = config.cmd_queue_capacity.max(1);
        let in_cap = config.inbound_queue_capacity.max(1);
        let (cmd_tx, cmd_rx) = mpsc::channel(cmd_cap);
        let (inbound_tx, inbound_rx) = mpsc::channel(in_cap);

        let gate = CreditGate::new(config.initial_tx_credit, config.max_tx_credit);
        let (credit_tx, credit_rx) = watch::channel(gate.snapshot());
        let (stats_tx, stats_rx) = watch::channel(None);

        let actor = IpcActor {
            stream,
            read_buf: BytesMut::with_capacity(READ_SCRATCH_BYTES),
            expected_frame_len: None,
            write_buf: BytesMut::with_capacity(READ_SCRATCH_BYTES),
            needs_flush: false,
            write_eof_requested: false,
            write_shutdown_done: false,
            shutdown_acks: Vec::new(),
            read_eof: false,
            cmd_closed: false,
            inbound_closed: false,
            next_seq: initial_seq,
            enforce_tx_credit: config.enforce_tx_credit,
            credit_gate: gate,
            pending_bulk: VecDeque::new(),
            pending_bulk_counts: HashMap::new(),
            commit_waiters: HashMap::new(),
            completed_commits: HashMap::new(),
            cmd_rx,
            inbound_tx: Some(inbound_tx),
            credit_tx,
            stats_tx,
            stashed_inbound: None,
        };

        tokio::spawn(actor.run());

        Self {
            sender: RichIpcSender {
                cmd_tx,
                credit_rx,
                stats_rx,
                accept_info,
            },
            receiver: RichIpcReceiver { inbound_rx },
        }
    }

    /// Split into cloneable [`RichIpcSender`] and [`RichIpcReceiver`] halves for
    /// concurrent multi-task send and receive pipelines.
    pub fn split(self) -> (RichIpcSender, RichIpcReceiver) {
        (self.sender, self.receiver)
    }

    /// Borrow the send/control half.
    pub fn sender(&self) -> &RichIpcSender {
        &self.sender
    }

    /// Negotiated `AcceptInfo` from handshake, if any.
    pub fn accept_info(&self) -> Option<&AcceptInfo> {
        self.sender.accept_info()
    }

    /// Current TX [`CreditSnapshot`].
    pub fn credit_snapshot(&self) -> CreditSnapshot {
        self.sender.credit_snapshot()
    }

    /// Subscribe to live [`CreditSnapshot`] changes.
    pub fn subscribe_credit(&self) -> watch::Receiver<CreditSnapshot> {
        self.sender.subscribe_credit()
    }

    /// Latest received [`SessionStats`].
    pub fn latest_stats(&self) -> Option<SessionStats> {
        self.sender.latest_stats()
    }

    /// Send an arbitrary [`RichRecord`].
    pub async fn send_record(&self, record: RichRecord) -> Result<()> {
        self.sender.send_record(record).await
    }

    /// Send an arbitrary [`RichRecord`] with explicit wire flags.
    pub async fn send_record_with_flags(&self, flags: u16, record: RichRecord) -> Result<()> {
        self.sender.send_record_with_flags(flags, record).await
    }

    /// Send ordered control bytes (`StreamData`).
    pub async fn send_stream_data(&self, bytes: Bytes) -> Result<()> {
        self.sender.send_stream_data(bytes).await
    }

    /// Open a bulk object (`ObjOpen`).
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
        self.sender
            .send_obj_open(obj_id, total_len, mode, codec, prio, deps, regen)
            .await
    }

    /// Send bulk object data (`ObjData`) under `CREDIT` flow control.
    pub async fn send_obj_data(&self, obj_id: u64, offset: u64, bytes: Bytes) -> Result<()> {
        self.sender.send_obj_data(obj_id, offset, bytes).await
    }

    /// Send a Mode 1 ordered `Splice` directive.
    pub async fn send_splice(&self, obj_id: u64, offset: u64, len: u64) -> Result<()> {
        self.sender.send_splice(obj_id, offset, len).await
    }

    /// Send a `BatchHint` advisory record.
    pub async fn send_batch_hint(
        &self,
        remaining_objects: u64,
        remaining_bytes: u64,
    ) -> Result<()> {
        self.sender
            .send_batch_hint(remaining_objects, remaining_bytes)
            .await
    }

    /// Finalize an object (`ObjEnd`).
    pub async fn send_obj_end(&self, obj_id: u64, blake3: Option<[u8; 32]>) -> Result<()> {
        self.sender.send_obj_end(obj_id, blake3).await
    }

    /// Abort an object (`ObjAbort`).
    pub async fn send_obj_abort(&self, obj_id: u64, reason: impl Into<String>) -> Result<()> {
        self.sender.send_obj_abort(obj_id, reason).await
    }

    /// Grant TX byte credit to the peer (`Credit`).
    pub async fn grant_credit(&self, add_bytes: u64) -> Result<()> {
        self.sender.grant_credit(add_bytes).await
    }

    /// Request range regeneration (`Refill`).
    pub async fn send_refill(&self, obj_id: u64, offset: u64, len: u64) -> Result<()> {
        self.sender.send_refill(obj_id, offset, len).await
    }

    /// Emit end-to-end object commit result (`ObjCommitted`).
    pub async fn send_obj_committed(
        &self,
        obj_id: u64,
        ok: bool,
        message: impl Into<String>,
    ) -> Result<()> {
        self.sender.send_obj_committed(obj_id, ok, message).await
    }

    /// Emit transport telemetry (`Stats`).
    pub async fn send_stats(&self, stats: SessionStats) -> Result<()> {
        self.sender.send_stats(stats).await
    }
}

impl RichIpcSession {
    /// Wait for end-to-end `ObjCommitted` for `obj_id`.
    pub async fn wait_obj_committed(&self, obj_id: u64) -> Result<ObjectCommit> {
        self.sender.wait_obj_committed(obj_id).await
    }

    /// Receive the next decoded inbound [`RichFrame`], or `Ok(None)` on clean EOF.
    pub async fn recv(&mut self) -> Result<Option<RichFrame>> {
        self.receiver.recv().await
    }

    /// Flush buffered outbound frames and shut down the write half cleanly.
    pub async fn shutdown(&self) -> Result<()> {
        self.sender.shutdown().await
    }
}
