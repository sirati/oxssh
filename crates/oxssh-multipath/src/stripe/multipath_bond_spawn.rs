use super::*;

impl MultipathBond {
    /// Spawn a new [`MultipathBond`] actor with an internal inbound channel.
    pub fn spawn(
        cfg: MultipathBondConfig,
    ) -> (MultipathBondHandle, mpsc::Receiver<DeliveredFrame>) {
        let (inbound_tx, inbound_rx) =
            mpsc::channel::<(PathId, StripeFrame)>(cfg.inbound_channel_capacity.max(64));
        Self::spawn_inner(cfg, Some(inbound_tx), inbound_rx)
    }

    /// Spawn a new [`MultipathBond`] actor consuming frames from an externally supplied
    /// `inbound_rx: mpsc::Receiver<(PathId, StripeFrame)>`.
    /// The caller must authenticate and authorize path IDs on this receive-only interface.
    pub fn spawn_with_inbound(
        cfg: MultipathBondConfig,
        inbound_rx: mpsc::Receiver<(PathId, StripeFrame)>,
    ) -> (MultipathBondHandle, mpsc::Receiver<DeliveredFrame>) {
        Self::spawn_inner(cfg, None, inbound_rx)
    }

    pub(super) fn spawn_inner(
        cfg: MultipathBondConfig,
        inbound_tx: Option<mpsc::Sender<(PathId, StripeFrame)>>,
        inbound_rx: mpsc::Receiver<(PathId, StripeFrame)>,
    ) -> (MultipathBondHandle, mpsc::Receiver<DeliveredFrame>) {
        let (cmd_tx, cmd_rx) = mpsc::channel::<BondCmd>(2048);
        let (delivered_tx, delivered_rx) =
            mpsc::channel::<DeliveredFrame>(cfg.delivered_channel_capacity.max(64));
        let (closed_path_tx, closed_path_rx) = mpsc::channel::<PathId>(128);
        let (standby_active_tx, standby_active_rx) = watch::channel(false);

        let actor = Self {
            scheduler: MultipathScheduler::new(cfg.policy.clone()),
            reorder: MultipathReorderBuffer::new(cfg.max_buffered_frames, cfg.max_buffered_bytes),
            cfg,
            started_at: Instant::now(),
            paths: HashMap::new(),
            inflight: BTreeMap::new(),
            inflight_bytes: 0,
            deferred_sends: VecDeque::new(),
            deferred_bytes: 0,
            upstream_queue: VecDeque::new(),
            upstream_bytes: 0,
            require_attached_path: inbound_tx.is_some(),
            next_send_seq: 0,
            frames_since_ack: 0,
            last_rx_data_seq: None,
            last_rx_stream_id: 0,
            total_bytes_sent: 0,
            total_bytes_received: 0,
            total_frames_sent: 0,
            total_frames_received: 0,
            redundant_copies_sent: 0,
            retransmits_sent: 0,
            failover_count: 0,
            standby_active_tx,
            auto_standby_on_inbound: false,
        };

        tokio::spawn(actor.run(cmd_rx, inbound_rx, closed_path_rx, delivered_tx));

        let handle = MultipathBondHandle {
            cmd_tx,
            inbound_tx,
            closed_path_tx,
            standby_active_rx,
        };
        (handle, delivered_rx)
    }

    pub(super) fn publish_standby_active(&self) {
        let active = self.scheduler.is_standby_failover_active();
        if *self.standby_active_tx.borrow() != active {
            self.standby_active_tx.send_replace(active);
        }
    }

    pub(super) fn apply_path_stalled(
        &mut self,
        path_id: PathId,
        stalled: bool,
        now_ms: u64,
    ) -> Result<()> {
        let Some(path) = self.paths.get_mut(&path_id) else {
            return Err(OxError::Transport(format!("unknown path {path_id}")));
        };
        if path.state == PathState::Dead || path.tx.is_none() {
            return Ok(());
        }
        if stalled {
            if path.state != PathState::Degraded {
                path.state = PathState::Degraded;
                path.outbound_queue.clear();
                self.failover_count += 1;
            }
            self.scheduler.set_path_healthy(path_id, false);
            self.publish_standby_active();
            self.retransmit_orphaned_inflight(now_ms);
        } else if path.state == PathState::Degraded {
            let had_healthy = !self.scheduler.healthy_paths().is_empty();
            path.state = if self.scheduler.is_path_standby(path_id) {
                PathState::Standby
            } else {
                PathState::Active
            };
            self.scheduler.set_path_healthy(path_id, true);
            self.publish_standby_active();
            if !had_healthy {
                self.retransmit_orphaned_inflight(now_ms);
            }
            self.drain_deferred_sends();
        }
        Ok(())
    }

    pub(super) fn apply_non_standby_stalled(&mut self, stalled: bool, now_ms: u64) {
        let targets: Vec<PathId> = self
            .paths
            .iter()
            .filter(|(pid, path)| {
                !self.scheduler.is_path_standby(**pid)
                    && path.state != PathState::Dead
                    && path.tx.is_some()
                    && if stalled {
                        path.state != PathState::Degraded
                    } else {
                        path.state == PathState::Degraded
                    }
            })
            .map(|(&pid, _)| pid)
            .collect();
        for pid in targets {
            let _ = self.apply_path_stalled(pid, stalled, now_ms);
        }
    }

    pub(super) fn now_us(&self) -> u64 {
        self.started_at.elapsed().as_micros() as u64
    }

    pub(super) fn now_ms(&self) -> u64 {
        self.started_at.elapsed().as_millis() as u64
    }

    pub(super) fn needs_fast_tick(&self) -> bool {
        !self.inflight.is_empty()
            || self.reorder.buffered_frames() > 0
            || self.frames_since_ack > 0
            || !self.deferred_sends.is_empty()
            || self.paths.values().any(|p| !p.outbound_queue.is_empty())
    }

    pub(super) async fn run(
        mut self,
        mut cmd_rx: mpsc::Receiver<BondCmd>,
        mut inbound_rx: mpsc::Receiver<(PathId, StripeFrame)>,
        mut closed_path_rx: mpsc::Receiver<PathId>,
        delivered_tx: mpsc::Sender<DeliveredFrame>,
    ) {
        let fast_period = self.cfg.tick_interval.max(Duration::from_millis(1));
        let mut fast_tick = tokio::time::interval(fast_period);
        fast_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        // When no stripe frames are in flight, queued, or awaiting ACK/reorder, avoid 200 Hz
        // wakeups (`syscw` eventfd churn) while still checking for dropped channels periodically.
        let mut idle_tick = tokio::time::interval(fast_period.max(Duration::from_millis(250)));
        idle_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        let mut inbound_open = true;

        loop {
            let active_work = self.needs_fast_tick();
            tokio::select! {
                biased;

                // Deliver ordered upstream frames immediately when consumer has capacity.
                permit = delivered_tx.reserve(), if !self.upstream_queue.is_empty() => {
                    match permit {
                        Ok(p) => {
                            if let Some(frame) = self.upstream_queue.pop_front() {
                                self.upstream_bytes -= frame.payload.len();
                                p.send(frame);
                            }
                        }
                        Err(_) => {
                            // Upstream consumer dropped; clear queue to avoid unbounded growth.
                            self.upstream_queue.clear();
                            self.upstream_bytes = 0;
                        }
                    }
                }

                // Process explicit path-close notifications immediately for 0-RTT failover.
                Some(dead_pid) = closed_path_rx.recv() => {
                    let now_ms = self.now_ms();
                    self.handle_path_failure(dead_pid, now_ms);
                }

                // Process inbound frames from all bonded physical paths.
                // Backpressure a slow consumer. One insert can additionally release
                // the bounded reorder window when it fills a gap.
                inbound = inbound_rx.recv(), if inbound_open
                    && self.upstream_queue.len() < self.cfg.max_buffered_frames.max(1)
                    && self.upstream_bytes < self.cfg.max_buffered_bytes.max(1) => {
                    match inbound {
                        Some((path_id, frame)) => {
                            self.handle_inbound(path_id, frame);
                            self.drain_deferred_sends();
                        }
                        None => {
                            inbound_open = false;
                        }
                    }
                }

                // Process commands from handle(s).
                cmd = cmd_rx.recv() => {
                    let Some(cmd) = cmd else {
                        break;
                    };
                    if self.handle_command(cmd) {
                        break;
                    }
                }

                // Maintenance tick: 5 ms when stripe traffic is active, coarse 250 ms when idle.
                _ = fast_tick.tick(), if active_work => {
                    self.on_tick();
                }
                _ = idle_tick.tick(), if !active_work => {
                    self.on_tick();
                }
            }
        }
    }
}
