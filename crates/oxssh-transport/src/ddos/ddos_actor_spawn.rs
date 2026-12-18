use super::*;

impl DdosActor {
    /// Spawn the single-owner [`DdosActor`] and paired [`ReplayHandle`] on the Tokio runtime.
    pub fn spawn(config: DdosConfig) -> DdosHandle {
        let retry_threshold = config.quic_retry_threshold();
        let exempt_list = Arc::new(config.exempt_list.clone());
        let replay = ReplayHandle::spawn(config.replay_window_ms, config.replay_max_entries);
        let active_global = Arc::new(AtomicUsize::new(0));
        let (cmd_tx, cmd_rx) = mpsc::channel(2048);
        let (release_tx, release_rx) = mpsc::unbounded_channel();
        let (metrics_tx, metrics_rx) = watch::channel(DdosMetrics::default());

        let actor = Self {
            config,
            penalties: HashMap::new(),
            v4_count: 0,
            v6_count: 0,
            active_per_bucket: HashMap::new(),
            active_global_actor: 0,
            active_global: Arc::clone(&active_global),
            retry_threshold,
            total_rejected_penalties: 0,
            total_rejected_startups: 0,
            release_tx,
            metrics_tx,
        };

        tokio::spawn(actor.run(cmd_rx, release_rx));

        DdosHandle {
            cmd_tx,
            metrics_rx,
            active_global,
            retry_threshold,
            exempt_list,
            replay,
            replay_started_ms: crate::oxssh_quic::now_unix_ms(),
        }
    }

    pub(super) async fn run(
        mut self,
        mut cmd_rx: mpsc::Receiver<DdosCmd>,
        mut release_rx: mpsc::UnboundedReceiver<PeerBucket>,
    ) {
        let mut sweep_timer = tokio::time::interval(Duration::from_secs(10));
        sweep_timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                biased;

                Some(bucket) = release_rx.recv() => {
                    self.release_bucket(bucket);
                    while let Ok(next_bucket) = release_rx.try_recv() {
                        self.release_bucket(next_bucket);
                    }
                    self.publish_metrics();
                }

                maybe_cmd = cmd_rx.recv() => {
                    // Drain any already-queued releases before evaluating new admission checks.
                    while let Ok(next_bucket) = release_rx.try_recv() {
                        self.release_bucket(next_bucket);
                    }

                    match maybe_cmd {
                        Some(DdosCmd::TryAcquireStartup { peer_ip, reply }) => {
                            let res = self.handle_try_acquire(peer_ip);
                            self.publish_metrics();
                            let _ = reply.send(res);
                        }
                        Some(DdosCmd::IsBlocked { peer_ip, reply }) => {
                            let res = self.check_blocked(peer_ip, Instant::now());
                            let _ = reply.send(res);
                        }
                        Some(DdosCmd::RecordPenalty { peer_ip, kind, reply }) => {
                            let status = self.handle_record_penalty(peer_ip, kind);
                            self.publish_metrics();
                            let _ = reply.send(status);
                        }
                        Some(DdosCmd::SyncMetrics { reply }) => {
                            self.gc_expired(Instant::now());
                            let snap = self.snapshot_metrics();
                            self.metrics_tx.send_replace(snap);
                            let _ = reply.send(snap);
                        }
                        Some(DdosCmd::Shutdown) | None => break,
                    }
                }

                _ = sweep_timer.tick() => {
                    self.gc_expired(Instant::now());
                    self.publish_metrics();
                }
            }
        }
    }

    pub(super) fn is_exempt(&self, peer_ip: IpAddr) -> bool {
        !self.config.exempt_list.is_empty()
            && match_address_list(peer_ip, &self.config.exempt_list, false)
    }

    pub(super) fn release_bucket(&mut self, bucket: PeerBucket) {
        self.active_global_actor = self.active_global_actor.saturating_sub(1);
        if let Some(count) = self.active_per_bucket.get_mut(&bucket) {
            if *count <= 1 {
                self.active_per_bucket.remove(&bucket);
            } else {
                *count -= 1;
            }
        }
    }

    pub(super) fn gc_expired(&mut self, now: Instant) {
        let mut removed_v4 = 0usize;
        let mut removed_v6 = 0usize;
        self.penalties.retain(|bucket, entry| {
            if entry.expires_at <= now {
                match bucket {
                    PeerBucket::V4(_) => removed_v4 += 1,
                    PeerBucket::V6Prefix64(_) => removed_v6 += 1,
                }
                false
            } else {
                true
            }
        });
        self.v4_count = self.v4_count.saturating_sub(removed_v4);
        self.v6_count = self.v6_count.saturating_sub(removed_v6);
    }

    pub(super) fn check_blocked(&mut self, peer_ip: IpAddr, now: Instant) -> Option<Duration> {
        if !self.config.penalties.enabled || self.is_exempt(peer_ip) {
            return None;
        }
        let bucket = PeerBucket::from(peer_ip);
        if let Some(entry) = self.penalties.get(&bucket) {
            if entry.expires_at <= now {
                self.remove_penalty_bucket(bucket);
                return None;
            }
            if entry.blocked {
                return Some(entry.expires_at.saturating_duration_since(now));
            }
        } else if self.is_table_overflowing(bucket, now)
            && self.config.penalties.overflow_mode == PenaltyOverflowMode::Deny
        {
            return Some(Duration::from_secs(self.config.penalties.min_secs.max(1)));
        }
        None
    }

    pub(super) fn remove_penalty_bucket(&mut self, bucket: PeerBucket) {
        if self.penalties.remove(&bucket).is_some() {
            match bucket {
                PeerBucket::V4(_) => self.v4_count = self.v4_count.saturating_sub(1),
                PeerBucket::V6Prefix64(_) => self.v6_count = self.v6_count.saturating_sub(1),
            }
        }
    }

    pub(super) fn is_table_overflowing(&mut self, bucket: PeerBucket, now: Instant) -> bool {
        let at_cap = match bucket {
            PeerBucket::V4(_) => {
                self.config.penalties.max_sources4 > 0
                    && self.v4_count >= self.config.penalties.max_sources4
            }
            PeerBucket::V6Prefix64(_) => {
                self.config.penalties.max_sources6 > 0
                    && self.v6_count >= self.config.penalties.max_sources6
            }
        };
        if !at_cap {
            return false;
        }
        self.gc_expired(now);
        match bucket {
            PeerBucket::V4(_) => self.v4_count >= self.config.penalties.max_sources4,
            PeerBucket::V6Prefix64(_) => self.v6_count >= self.config.penalties.max_sources6,
        }
    }

    pub(super) fn handle_try_acquire(&mut self, peer_ip: IpAddr) -> Result<StartupPermit> {
        let now = Instant::now();
        let bucket = PeerBucket::from(peer_ip);
        let exempt = self.is_exempt(peer_ip);

        // 1. Per-source penalty check (exempt peers bypass penalties).
        if !exempt && let Some(remaining) = self.check_blocked(peer_ip, now) {
            self.total_rejected_penalties = self.total_rejected_penalties.saturating_add(1);
            return Err(OxError::RateLimited(format!(
                "peer {peer_ip} penalized for another {:.1}s",
                remaining.as_secs_f64()
            )));
        }

        // 2. Per-IP concurrent startup ceiling (exempt peers still respect global hard cap).
        let per_ip_active = self.active_per_bucket.get(&bucket).copied().unwrap_or(0);
        if !exempt
            && self.config.max_startups_per_ip > 0
            && per_ip_active >= self.config.max_startups_per_ip
        {
            self.total_rejected_startups = self.total_rejected_startups.saturating_add(1);
            return Err(OxError::RateLimited(format!(
                "per-IP MaxStartupsPerIp ({}) exceeded for {peer_ip}",
                self.config.max_startups_per_ip
            )));
        }

        // 3. Global MaxStartups (`start:rate:full`) admission control.
        let ms = self.config.max_startups;
        if ms.full > 0 && self.active_global_actor >= ms.full {
            self.total_rejected_startups = self.total_rejected_startups.saturating_add(1);
            return Err(OxError::RateLimited(format!(
                "global MaxStartups hard cap ({}) reached",
                ms.full
            )));
        }

        if !exempt && ms.start > 0 && self.active_global_actor >= ms.start {
            let drop_prob: u8 = if ms.full <= ms.start || ms.rate >= 100 {
                100
            } else {
                let over = self.active_global_actor - ms.start;
                let span = ms.full - ms.start;
                let extra = ((100u64 - u64::from(ms.rate)) * (over as u64)) / (span as u64);
                (u64::from(ms.rate) + extra).min(100) as u8
            };
            let roll: u8 = rand::rng().random_range(0..100);
            if roll < drop_prob {
                self.total_rejected_startups = self.total_rejected_startups.saturating_add(1);
                return Err(OxError::RateLimited(format!(
                    "global MaxStartups RED drop (active={}, start={}, full={})",
                    self.active_global_actor, ms.start, ms.full
                )));
            }
        }

        // Grant permit and bump counters.
        self.active_global_actor = self.active_global_actor.saturating_add(1);
        *self.active_per_bucket.entry(bucket).or_insert(0) += 1;
        self.active_global.fetch_add(1, Ordering::AcqRel);

        Ok(StartupPermit {
            bucket,
            active_global: Arc::clone(&self.active_global),
            release_tx: self.release_tx.clone(),
            released: false,
        })
    }
}
