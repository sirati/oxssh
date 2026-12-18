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

#[cfg(test)]
mod tests;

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

mod ddos_actor_record_penalty;
mod ddos_actor_spawn;
mod ddos_handle;
mod startup_permit;
