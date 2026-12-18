use super::*;

impl MuxPool {
    /// Spawn a new [`MuxPool`] dispatcher actor task.
    ///
    /// Returns the cloneable [`MuxPoolHandle`] and the `mpsc::Receiver<Frame>` carrying
    /// all frames received across the pool's links.
    pub fn spawn(config: MuxPoolConfig) -> Result<(MuxPoolHandle, mpsc::Receiver<Frame>)> {
        if config.num_links == 0 || config.num_links > MAX_SLOTS as usize {
            return Err(OxError::Config(format!(
                "num_links {} must be in 1..={MAX_SLOTS}",
                config.num_links
            )));
        }
        if config.link_queue_depth == 0 {
            return Err(OxError::Config("link_queue_depth must be > 0".into()));
        }
        if config.data_channel_depth == 0 || config.inbound_channel_depth == 0 {
            return Err(OxError::Config(
                "data_channel_depth and inbound_channel_depth must be > 0".into(),
            ));
        }

        let (tx_priority, priority_rx) = mpsc::channel(config.data_channel_depth);
        let (tx_bulk, bulk_rx) = mpsc::channel(config.data_channel_depth);
        let (tx_ctrl, ctrl_rx) = mpsc::channel(256);
        let (inbound_tx, inbound_rx) = mpsc::channel(config.inbound_channel_depth);
        let (event_tx, event_rx) = mpsc::unbounded_channel();

        let initial_stats = MuxStats {
            total_slots: config.num_links,
            ..MuxStats::default()
        };
        let (stats_tx, stats_rx) = watch::channel(initial_stats);
        let (telemetry_tx, telemetry_rx) = watch::channel(MuxTelemetry::default());
        let (local_telemetry_tx, local_telemetry_rx) = watch::channel(MuxTelemetry::default());
        let shared = Arc::new(SharedCounters::default());

        let actor = MuxPoolActor {
            slots: (0..config.num_links).map(|_| SlotState::new()).collect(),
            next_slot: 0,
            keepalive_cursor: 0,
            max_frame: config.max_frame,
            drop_oversize: config.drop_oversize,
            max_inbound_payload: config.max_inbound_payload.min(MAX_PAYLOAD),
            link_queue_depth: config.link_queue_depth,
            keepalive_interval: config.keepalive_interval,
            enable_keepalives: config.enable_keepalives,
            telemetry_interval: config.telemetry_interval,
            inbound_tx,
            event_tx,
            stats_tx,
            telemetry_tx,
            local_telemetry_tx,
            shared: shared.clone(),
            sent: 0,
            sent_bytes: 0,
            ctrl_sent: 0,
            dropped_full: 0,
            oversize: 0,
            peak_frame: 0,
            last_sent_telemetry: MuxTelemetry::default(),
            last_telemetry_sent_at: None,
        };

        tokio::spawn(actor.run(priority_rx, bulk_rx, ctrl_rx, event_rx));

        let handle = MuxPoolHandle {
            tx_priority,
            tx_bulk,
            tx_ctrl,
            stats_rx,
            telemetry_rx,
            local_telemetry_rx,
            shared,
            num_links: config.num_links,
        };

        Ok((handle, inbound_rx))
    }
}
