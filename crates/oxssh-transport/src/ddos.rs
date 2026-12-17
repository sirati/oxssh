//! Lock-free DDoS defense, per-source penalty tracking, `MaxStartups` admission
//! control, QUIC stateless Retry pressure signaling, and anti-replay gating.
//!
//! All mutable state lives inside a single-owner Tokio actor ([`DdosActor`])
//! accessed via a cheaply cloneable [`DdosHandle`] over typed `mpsc`, `oneshot`,
//! and `watch` channels plus lock-free atomics for fast startup counting.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use oxssh_config::{
    MaxStartups, PenaltyConfig, PenaltyOverflowMode, ServerConfig, match_address_list,
};
use oxssh_core::{
    DEFAULT_MAX_STARTUPS_PER_IP, HandshakeId, OxError, PeerBucket, Result,
    ZERO_RTT_REPLAY_WINDOW_MS, actor::ask,
};
use oxssh_proto::{DedupOutcome, MAX_REPLAY_CACHE_ENTRIES, ReplayHandle};
use rand::Rng;
use tokio::sync::{mpsc, oneshot, watch};

/// Configuration for the pre-authentication [`DdosActor`].
#[derive(Debug, Clone)]
pub struct DdosConfig {
    /// Per-source penalty durations, thresholds, table capacities, and overflow mode.
    pub penalties: PenaltyConfig,
    /// OpenSSH-compatible CIDR / IP / wildcard exempt patterns (`PerSourcePenaltyExemptList`).
    pub exempt_list: Vec<String>,
    /// Global unauthenticated concurrent startup limit (`start:rate:full`).
    pub max_startups: MaxStartups,
    /// Per-source (`PeerBucket`) unauthenticated concurrent startup cap.
    pub max_startups_per_ip: usize,
    /// Anti-replay / 0-RTT clock window in milliseconds.
    pub replay_window_ms: u64,
    /// Hard cap on entries retained in the anti-replay deduplication table.
    pub replay_max_entries: usize,
}

impl Default for DdosConfig {
    fn default() -> Self {
        Self {
            penalties: PenaltyConfig::default(),
            exempt_list: Vec::new(),
            max_startups: MaxStartups::default(),
            max_startups_per_ip: DEFAULT_MAX_STARTUPS_PER_IP,
            replay_window_ms: ZERO_RTT_REPLAY_WINDOW_MS,
            replay_max_entries: MAX_REPLAY_CACHE_ENTRIES,
        }
    }
}

impl DdosConfig {
    /// Construct a [`DdosConfig`] from an `oxssh_config::ServerConfig`.
    pub fn from_server_config(cfg: &ServerConfig) -> Self {
        Self {
            penalties: cfg.per_source_penalties.clone(),
            exempt_list: cfg.per_source_penalty_exempt_list.clone(),
            max_startups: cfg.max_startups,
            max_startups_per_ip: cfg.max_startups_per_ip.max(1),
            replay_window_ms: ZERO_RTT_REPLAY_WINDOW_MS,
            replay_max_entries: MAX_REPLAY_CACHE_ENTRIES,
        }
    }

    /// Startup count strictly above which Quinn stateless Retry validation is requested.
    #[inline]
    pub fn quic_retry_threshold(&self) -> usize {
        self.max_startups.start / 2
    }
}

/// Reason a pre-auth or transport penalty is applied to a peer bucket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PenaltyKind {
    /// Failed authentication or replay attack.
    AuthFail,
    /// Client connected and disconnected without authenticating (or sent garbage prefix).
    NoAuth,
    /// Client exceeded `LoginGraceTime` before authenticating.
    GraceTimeout,
    /// Protocol violation / severe session crash.
    Crash,
}

/// Snapshot of a peer bucket's penalty state returned after recording an offense.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PenaltyStatus {
    pub bucket: PeerBucket,
    pub exempt: bool,
    pub blocked: bool,
    pub remaining: Duration,
    pub offense_count: u64,
}

/// Live telemetry snapshot published by [`DdosActor`] over a `watch` channel.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DdosMetrics {
    pub active_startups: usize,
    pub tracked_v4_buckets: usize,
    pub tracked_v6_buckets: usize,
    pub blocked_buckets: usize,
    pub require_quic_retry: bool,
    pub total_rejected_penalties: u64,
    pub total_rejected_startups: u64,
}

/// Drop-safe permit representing one in-flight unauthenticated startup slot.
///
/// Releasing (or dropping) this permit decrements the global and per-IP startup
/// counters lock-free without ever blocking.
#[derive(Debug)]
pub struct StartupPermit {
    bucket: PeerBucket,
    active_global: Arc<AtomicUsize>,
    release_tx: mpsc::UnboundedSender<PeerBucket>,
    released: bool,
}

impl StartupPermit {
    /// The peer bucket (`IPv4 /32` or `IPv6 /64`) this startup belongs to.
    #[inline]
    pub fn bucket(&self) -> PeerBucket {
        self.bucket
    }

    /// Explicitly release this startup slot (e.g. immediately after authentication succeeds).
    pub fn release(mut self) {
        self.release_inner();
    }

    fn release_inner(&mut self) {
        if !self.released {
            self.released = true;
            let mut cur = self.active_global.load(Ordering::Acquire);
            while cur > 0 {
                match self.active_global.compare_exchange_weak(
                    cur,
                    cur - 1,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => break,
                    Err(actual) => cur = actual,
                }
            }
            let _ = self.release_tx.send(self.bucket);
        }
    }
}

impl Drop for StartupPermit {
    fn drop(&mut self) {
        self.release_inner();
    }
}

enum DdosCmd {
    TryAcquireStartup {
        peer_ip: IpAddr,
        reply: oneshot::Sender<Result<StartupPermit>>,
    },
    IsBlocked {
        peer_ip: IpAddr,
        reply: oneshot::Sender<Option<Duration>>,
    },
    RecordPenalty {
        peer_ip: IpAddr,
        kind: PenaltyKind,
        reply: oneshot::Sender<PenaltyStatus>,
    },
    SyncMetrics {
        reply: oneshot::Sender<DdosMetrics>,
    },
    Shutdown,
}

#[derive(Debug, Clone)]
struct BucketPenalty {
    expires_at: Instant,
    blocked: bool,
    offense_count: u64,
}

/// Cheaply cloneable, lock-free handle to the [`DdosActor`] and integrated [`ReplayHandle`].
#[derive(Clone)]
pub struct DdosHandle {
    cmd_tx: mpsc::Sender<DdosCmd>,
    metrics_rx: watch::Receiver<DdosMetrics>,
    active_global: Arc<AtomicUsize>,
    retry_threshold: usize,
    exempt_list: Arc<Vec<String>>,
    replay: ReplayHandle,
    replay_started_ms: u64,
}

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

/// Single-owner Tokio actor managing per-source penalties and `MaxStartups` admission.
pub struct DdosActor {
    config: DdosConfig,
    penalties: HashMap<PeerBucket, BucketPenalty>,
    v4_count: usize,
    v6_count: usize,
    active_per_bucket: HashMap<PeerBucket, usize>,
    active_global_actor: usize,
    active_global: Arc<AtomicUsize>,
    retry_threshold: usize,
    total_rejected_penalties: u64,
    total_rejected_startups: u64,
    release_tx: mpsc::UnboundedSender<PeerBucket>,
    metrics_tx: watch::Sender<DdosMetrics>,
}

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

    async fn run(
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

    fn is_exempt(&self, peer_ip: IpAddr) -> bool {
        !self.config.exempt_list.is_empty()
            && match_address_list(peer_ip, &self.config.exempt_list, false)
    }

    fn release_bucket(&mut self, bucket: PeerBucket) {
        self.active_global_actor = self.active_global_actor.saturating_sub(1);
        if let Some(count) = self.active_per_bucket.get_mut(&bucket) {
            if *count <= 1 {
                self.active_per_bucket.remove(&bucket);
            } else {
                *count -= 1;
            }
        }
    }

    fn gc_expired(&mut self, now: Instant) {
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

    fn check_blocked(&mut self, peer_ip: IpAddr, now: Instant) -> Option<Duration> {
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

    fn remove_penalty_bucket(&mut self, bucket: PeerBucket) {
        if self.penalties.remove(&bucket).is_some() {
            match bucket {
                PeerBucket::V4(_) => self.v4_count = self.v4_count.saturating_sub(1),
                PeerBucket::V6Prefix64(_) => self.v6_count = self.v6_count.saturating_sub(1),
            }
        }
    }

    fn is_table_overflowing(&mut self, bucket: PeerBucket, now: Instant) -> bool {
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

    fn handle_try_acquire(&mut self, peer_ip: IpAddr) -> Result<StartupPermit> {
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

    fn handle_record_penalty(&mut self, peer_ip: IpAddr, kind: PenaltyKind) -> PenaltyStatus {
        let bucket = PeerBucket::from(peer_ip);
        let exempt = self.is_exempt(peer_ip);
        if exempt || !self.config.penalties.enabled {
            return PenaltyStatus {
                bucket,
                exempt,
                blocked: false,
                remaining: Duration::ZERO,
                offense_count: 0,
            };
        }

        let delta_secs = match kind {
            PenaltyKind::AuthFail => self.config.penalties.authfail_secs,
            PenaltyKind::NoAuth => self.config.penalties.noauth_secs,
            PenaltyKind::GraceTimeout => self.config.penalties.grace_timeout_secs,
            PenaltyKind::Crash => self.config.penalties.crash_secs,
        };
        let delta = Duration::from_secs(delta_secs);
        let now = Instant::now();

        if delta.is_zero() {
            let (blocked, remaining, offense_count) = match self.penalties.get(&bucket) {
                Some(e) if e.expires_at > now => (
                    e.blocked,
                    e.expires_at.saturating_duration_since(now),
                    e.offense_count,
                ),
                _ => (false, Duration::ZERO, 0),
            };
            return PenaltyStatus {
                bucket,
                exempt: false,
                blocked,
                remaining,
                offense_count,
            };
        }

        let max_dur = Duration::from_secs(self.config.penalties.max_secs.max(1));
        let min_dur = Duration::from_secs(self.config.penalties.min_secs).min(max_dur);

        if let Some(entry) = self.penalties.get_mut(&bucket) {
            let existing = if entry.expires_at > now {
                entry.expires_at.saturating_duration_since(now)
            } else {
                entry.blocked = false;
                Duration::ZERO
            };
            let new_rem = existing.saturating_add(delta).min(max_dur);
            entry.expires_at = now + new_rem;
            entry.offense_count = entry.offense_count.saturating_add(1);
            let ceil_secs = (new_rem.as_nanos().saturating_add(999_999_999)) / 1_000_000_000;
            if ceil_secs >= min_dur.as_secs() as u128 {
                entry.blocked = true;
            }
            return PenaltyStatus {
                bucket,
                exempt: false,
                blocked: entry.blocked,
                remaining: new_rem,
                offense_count: entry.offense_count,
            };
        }

        // New bucket: enforce table capacity caps (`max_sources4` / `max_sources6`).
        if self.is_table_overflowing(bucket, now) {
            match self.config.penalties.overflow_mode {
                PenaltyOverflowMode::Deny => {
                    return PenaltyStatus {
                        bucket,
                        exempt: false,
                        blocked: true,
                        remaining: min_dur,
                        offense_count: 1,
                    };
                }
                PenaltyOverflowMode::Permissive => {
                    // Evict oldest expiring entry of the same IP family.
                    let victim = self
                        .penalties
                        .iter()
                        .filter(|(b, _)| {
                            matches!(
                                (b, bucket),
                                (PeerBucket::V4(_), PeerBucket::V4(_))
                                    | (PeerBucket::V6Prefix64(_), PeerBucket::V6Prefix64(_))
                            )
                        })
                        .min_by_key(|(_, e)| e.expires_at)
                        .map(|(&b, _)| b);
                    if let Some(v) = victim {
                        self.remove_penalty_bucket(v);
                    }
                }
            }
        }

        let new_rem = delta.min(max_dur);
        let blocked = new_rem >= min_dur;
        self.penalties.insert(
            bucket,
            BucketPenalty {
                expires_at: now + new_rem,
                blocked,
                offense_count: 1,
            },
        );
        match bucket {
            PeerBucket::V4(_) => self.v4_count += 1,
            PeerBucket::V6Prefix64(_) => self.v6_count += 1,
        }

        PenaltyStatus {
            bucket,
            exempt: false,
            blocked,
            remaining: new_rem,
            offense_count: 1,
        }
    }

    fn snapshot_metrics(&self) -> DdosMetrics {
        let now = Instant::now();
        let blocked_buckets = self
            .penalties
            .values()
            .filter(|e| e.blocked && e.expires_at > now)
            .count();
        DdosMetrics {
            active_startups: self.active_global_actor,
            tracked_v4_buckets: self.v4_count,
            tracked_v6_buckets: self.v6_count,
            blocked_buckets,
            require_quic_retry: self.active_global_actor > self.retry_threshold,
            total_rejected_penalties: self.total_rejected_penalties,
            total_rejected_startups: self.total_rejected_startups,
        }
    }

    fn publish_metrics(&self) {
        self.metrics_tx.send_replace(self.snapshot_metrics());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[tokio::test]
    async fn penalty_accumulation_ipv6_prefix64_and_exempt_cidrs() {
        let cfg = DdosConfig {
            penalties: PenaltyConfig {
                enabled: true,
                authfail_secs: 5,
                noauth_secs: 2,
                grace_timeout_secs: 10,
                crash_secs: 30,
                min_secs: 15,
                max_secs: 60,
                max_sources4: 1024,
                max_sources6: 1024,
                overflow_mode: PenaltyOverflowMode::Deny,
            },
            exempt_list: vec!["10.0.0.0/8".into(), "2001:db8:cafe::/48".into()],
            ..DdosConfig::default()
        };
        let ddos = DdosHandle::spawn(cfg);

        // Exempt IPv4 and IPv6 peers never accumulate penalties or get blocked.
        let exempt_v4 = IpAddr::V4(Ipv4Addr::new(10, 42, 1, 9));
        let exempt_v6: IpAddr = "2001:db8:cafe::99".parse().unwrap();
        for _ in 0..10 {
            let st = ddos.record_auth_fail(exempt_v4).await.unwrap();
            assert!(st.exempt);
            assert!(!st.blocked);
            let st6 = ddos.record_auth_fail(exempt_v6).await.unwrap();
            assert!(st6.exempt);
            assert!(!st6.blocked);
        }
        assert!(ddos.is_blocked(exempt_v4).await.unwrap().is_none());
        assert!(ddos.try_acquire_startup(exempt_v4).await.is_ok());

        // Non-exempt IPv4: 5s + 5s < 15s (not blocked yet), 3rd authfail hits 15s -> blocked!
        let attacker_v4 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
        assert!(!ddos.record_auth_fail(attacker_v4).await.unwrap().blocked);
        assert!(!ddos.record_auth_fail(attacker_v4).await.unwrap().blocked);
        let st3 = ddos.record_auth_fail(attacker_v4).await.unwrap();
        assert!(st3.blocked);
        assert!(ddos.is_blocked(attacker_v4).await.unwrap().is_some());
        assert!(matches!(
            ddos.try_acquire_startup(attacker_v4).await,
            Err(OxError::RateLimited(_))
        ));

        // IPv6 /64 bucketing: two different host IDs in the same /64 share one bucket!
        let v6_a = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x1111, 0x2222, 0, 0, 0, 1));
        let v6_b = IpAddr::V6(Ipv6Addr::new(
            0x2001, 0x0db8, 0x1111, 0x2222, 0xffff, 0, 0, 2,
        ));
        let v6_other_prefix = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x1111, 0x3333, 0, 0, 0, 1));

        ddos.record_auth_fail(v6_a).await.unwrap(); // 5s
        ddos.record_auth_fail(v6_b).await.unwrap(); // 10s (same /64!)
        let st_v6 = ddos.record_auth_fail(v6_a).await.unwrap(); // 15s -> blocked!
        assert!(st_v6.blocked);
        assert!(ddos.is_blocked(v6_b).await.unwrap().is_some());
        assert!(ddos.is_blocked(v6_other_prefix).await.unwrap().is_none());

        ddos.shutdown().await;
    }

    #[tokio::test]
    async fn max_startups_permit_drop_release_and_quic_retry_threshold() {
        let cfg = DdosConfig {
            max_startups: MaxStartups {
                start: 4,
                rate: 100,
                full: 4,
            },
            max_startups_per_ip: 2,
            ..DdosConfig::default()
        };
        let ddos = DdosHandle::spawn(cfg);

        let ip1 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));
        let ip3 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 3));

        assert!(!ddos.should_require_quic_retry());

        let p1 = ddos.try_acquire_startup(ip1).await.unwrap();
        let p2 = ddos.try_acquire_startup(ip1).await.unwrap();
        // Per-IP cap (2) reached for ip1.
        assert!(matches!(
            ddos.try_acquire_startup(ip1).await,
            Err(OxError::RateLimited(_))
        ));
        // 2 active == 4/2 (not strictly exceeding half yet).
        assert!(!ddos.should_require_quic_retry());

        // 3rd startup strictly exceeds half of MaxStartups (3 > 2) -> QUIC Retry required!
        let p3 = ddos.try_acquire_startup(ip2).await.unwrap();
        assert!(ddos.should_require_quic_retry());
        let p4 = ddos.try_acquire_startup(ip3).await.unwrap();
        // Global full cap (4) reached.
        assert!(matches!(
            ddos.try_acquire_startup(ip2).await,
            Err(OxError::RateLimited(_))
        ));

        // Dropping permits releases slots lock-free and clears QUIC Retry pressure.
        drop(p1);
        drop(p2);
        assert!(!ddos.should_require_quic_retry());
        let snap = ddos.sync_metrics().await.unwrap();
        assert_eq!(snap.active_startups, 2);

        // ip1 can now acquire again.
        let p5 = ddos.try_acquire_startup(ip1).await.unwrap();
        p3.release();
        p4.release();
        p5.release();
        let final_snap = ddos.sync_metrics().await.unwrap();
        assert_eq!(final_snap.active_startups, 0);

        ddos.shutdown().await;
    }

    #[tokio::test]
    async fn legacy_zero_rtt_rejects_replays_across_cache_restarts() {
        let mut first = DdosActor::spawn(DdosConfig::default());
        first.replay_started_ms = 100;
        let hid = HandshakeId([7; 16]);
        for ts in [99, 100, 102] {
            assert_eq!(
                first.check_and_record_zero_rtt(hid, 0, ts, 101).await.unwrap(),
                DedupOutcome::ExpiredTimestamp
            );
        }
        assert_eq!(
            first.check_and_record_zero_rtt(hid, 0, 101, 101).await.unwrap(),
            DedupOutcome::AcceptFirst
        );
        let mut restarted = DdosActor::spawn(DdosConfig::default());
        restarted.replay_started_ms = 101;
        assert_eq!(
            restarted.check_and_record_zero_rtt(hid, 0, 101, 102).await.unwrap(),
            DedupOutcome::ExpiredTimestamp
        );
        assert_eq!(restarted.replay_handle().cached_count().await.unwrap(), 0);
    }

    #[tokio::test]
    async fn integrated_replay_dedup_distinguishes_benign_duplicate_and_replay() {
        let ddos = DdosHandle::spawn_default();
        let hid = HandshakeId([0xAB; 16]);
        let now = 1_700_000_000_000u64;

        assert_eq!(
            ddos.check_and_record_handshake(hid, 0, now, now)
                .await
                .unwrap(),
            DedupOutcome::AcceptFirst
        );
        assert_eq!(
            ddos.check_and_record_handshake(hid, 1, now, now + 5)
                .await
                .unwrap(),
            DedupOutcome::BenignDuplicate { winning_attempt: 0 }
        );
        assert_eq!(
            ddos.check_and_record_handshake(hid, 0, now, now + 10)
                .await
                .unwrap(),
            DedupOutcome::ReplayAttack
        );
        assert_eq!(
            ddos.check_and_record_handshake(hid, 1, now, now + 10)
                .await
                .unwrap(),
            DedupOutcome::ReplayAttack
        );

        ddos.shutdown().await;
    }
}
