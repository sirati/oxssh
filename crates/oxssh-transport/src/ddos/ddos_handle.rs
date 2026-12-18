use super::*;

impl std::fmt::Debug for DdosHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DdosHandle")
            .field("active_startups", &self.active_startups())
            .field("retry_threshold", &self.retry_threshold)
            .field("require_quic_retry", &self.should_require_quic_retry())
            .finish()
    }
}

impl DdosHandle {
    /// Spawn a new [`DdosActor`] with the given configuration and return its handle.
    pub fn spawn(config: DdosConfig) -> Self {
        DdosActor::spawn(config)
    }

    /// Spawn a [`DdosActor`] with default settings.
    pub fn spawn_default() -> Self {
        Self::spawn(DdosConfig::default())
    }

    /// Returns `true` if `peer_ip` matches the configured `PerSourcePenaltyExemptList`.
    #[inline]
    pub fn is_exempt(&self, peer_ip: IpAddr) -> bool {
        !self.exempt_list.is_empty() && match_address_list(peer_ip, &self.exempt_list, false)
    }

    /// Current number of active unauthenticated startups across all peers (O(1), lock-free).
    #[inline]
    pub fn active_startups(&self) -> usize {
        self.active_global.load(Ordering::Acquire)
    }

    /// Returns `true` when global unauthenticated startups exceed half of `MaxStartups.start`,
    /// signaling the QUIC listener to require stateless Retry address validation.
    #[inline]
    pub fn should_require_quic_retry(&self) -> bool {
        self.active_global.load(Ordering::Acquire) > self.retry_threshold
    }

    /// Snapshot the latest [`DdosMetrics`] published by the actor.
    pub fn metrics(&self) -> DdosMetrics {
        let mut m = *self.metrics_rx.borrow();
        let active = self.active_startups();
        m.active_startups = active;
        m.require_quic_retry = active > self.retry_threshold;
        m
    }

    /// Subscribe to live [`DdosMetrics`] updates.
    pub fn subscribe_metrics(&self) -> watch::Receiver<DdosMetrics> {
        self.metrics_rx.clone()
    }

    /// Synchronize with the actor and retrieve exact metrics (useful after drops in tests).
    pub async fn sync_metrics(&self) -> Result<DdosMetrics> {
        ask(&self.cmd_tx, |reply| DdosCmd::SyncMetrics { reply }).await
    }

    /// Access the integrated anti-replay / dual-UDP handshake deduplication handle.
    #[inline]
    pub fn replay_handle(&self) -> &ReplayHandle {
        &self.replay
    }

    /// Legacy 0-RTT has no durable challenge. Under a non-regressing server clock,
    /// adjacent cache lifetimes must accept disjoint timestamp ranges. Accepting a
    /// future timestamp would let it survive a subsequent restart.
    pub async fn check_and_record_zero_rtt(
        &self,
        handshake_id: HandshakeId,
        attempt_idx: u8,
        packet_timestamp_ms: u64,
        now_ms: u64,
    ) -> Result<DedupOutcome> {
        if self.replay_started_ms == 0
            || packet_timestamp_ms <= self.replay_started_ms
            || packet_timestamp_ms > now_ms
        {
            return Ok(DedupOutcome::ExpiredTimestamp);
        }
        self.check_and_record_handshake(handshake_id, attempt_idx, packet_timestamp_ms, now_ms)
            .await
    }

    /// Validate and record a `(handshake_id, attempt_idx, packet_timestamp_ms)` tuple via the
    /// integrated [`ReplayHandle`].
    pub async fn check_and_record_handshake(
        &self,
        handshake_id: HandshakeId,
        attempt_idx: u8,
        packet_timestamp_ms: u64,
        now_ms: u64,
    ) -> Result<DedupOutcome> {
        self.replay
            .check_and_record(handshake_id, attempt_idx, packet_timestamp_ms, now_ms)
            .await
    }

    /// Check whether `peer_ip` is currently blocked by per-source penalties.
    /// Returns `Ok(Some(remaining))` if blocked, or `Ok(None)` if permitted.
    pub async fn is_blocked(&self, peer_ip: IpAddr) -> Result<Option<Duration>> {
        if self.is_exempt(peer_ip) {
            return Ok(None);
        }
        ask(&self.cmd_tx, |reply| DdosCmd::IsBlocked { peer_ip, reply }).await
    }

    /// Attempt to acquire a pre-auth [`StartupPermit`] for `peer_ip`, enforcing:
    /// 1. Per-source penalty blocks (`PeerBucket` IPv4 `/32`, IPv6 `/64`)
    /// 2. Per-IP concurrent startup ceiling (`max_startups_per_ip`)
    /// 3. Global `MaxStartups` (`start:rate:full`) random early drop and hard cap
    pub async fn try_acquire_startup(&self, peer_ip: IpAddr) -> Result<StartupPermit> {
        ask(&self.cmd_tx, |reply| DdosCmd::TryAcquireStartup {
            peer_ip,
            reply,
        })
        .await?
    }

    /// Record a penalty offense for `peer_ip` and return the updated [`PenaltyStatus`].
    pub async fn record_penalty(
        &self,
        peer_ip: IpAddr,
        kind: PenaltyKind,
    ) -> Result<PenaltyStatus> {
        ask(&self.cmd_tx, |reply| DdosCmd::RecordPenalty {
            peer_ip,
            kind,
            reply,
        })
        .await
    }

    /// Record an `authfail` penalty for `peer_ip`.
    pub async fn record_auth_fail(&self, peer_ip: IpAddr) -> Result<PenaltyStatus> {
        self.record_penalty(peer_ip, PenaltyKind::AuthFail).await
    }

    /// Record a `noauth` penalty for `peer_ip`.
    pub async fn record_no_auth(&self, peer_ip: IpAddr) -> Result<PenaltyStatus> {
        self.record_penalty(peer_ip, PenaltyKind::NoAuth).await
    }

    /// Record a `grace_timeout` penalty for `peer_ip`.
    pub async fn record_grace_timeout(&self, peer_ip: IpAddr) -> Result<PenaltyStatus> {
        self.record_penalty(peer_ip, PenaltyKind::GraceTimeout)
            .await
    }

    /// Record a `crash` penalty for `peer_ip`.
    pub async fn record_crash(&self, peer_ip: IpAddr) -> Result<PenaltyStatus> {
        self.record_penalty(peer_ip, PenaltyKind::Crash).await
    }

    /// Gracefully shut down the [`DdosActor`] task.
    pub async fn shutdown(&self) {
        let _ = self.cmd_tx.send(DdosCmd::Shutdown).await;
    }
}
