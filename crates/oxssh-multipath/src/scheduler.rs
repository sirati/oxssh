//! Adaptive split-tunneling and path-diverse multipath packet scheduler.
//!
//! Pure, deterministic, zero-lock state machine supporting:
//! - Automatic dominance detection (prefer single fastest path when one dominates
//!   to avoid reorder-buffer stalls),
//! - Proportional weighted split-tunneling (e.g. exact 50/50 split on balanced
//!   IPv4+IPv6 or dual-link paths using smooth byte-weighted deficit round-robin),
//! - Path-diverse redundant duplication for latency-sensitive `Interactive` and
//!   `Control` frames across distinct healthy paths under elevated packet loss,
//! - Instant zero-RTT failover to surviving sibling paths when a path drops.
//!
//! Zero locks, `#![forbid(unsafe_code)]`.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::group::PathId;

/// Loss ceiling (40% = 400,000 ppm) above which a path is filtered out if cleaner paths exist.
pub const MAX_HEALTHY_LOSS_PPM: u32 = 400_000;

/// Default loss threshold (1.5% = 15,000 ppm) triggering 2-path redundancy for Interactive/Control frames.
pub const DEFAULT_REDUNDANCY_2X_LOSS_PPM: u32 = 15_000;

/// Default loss threshold (8.0% = 80,000 ppm) triggering 3-path redundancy for Interactive frames.
pub const DEFAULT_REDUNDANCY_3X_LOSS_PPM: u32 = 80_000;

/// Default maximum payload length eligible for path-diverse redundant duplication (2 KiB).
pub const DEFAULT_MAX_REDUNDANT_PAYLOAD_BYTES: usize = 2048;

/// Floor applied to RTT in microseconds to prevent division by zero on loopback links.
const MIN_EFFECTIVE_RTT_US: u64 = 100;

/// Floor applied to bandwidth estimates (64 KB/s) so freshly connected paths with no
/// throughput samples yet still participate proportionally in dual-path splitting.
const MIN_EFFECTIVE_GOODPUT_BPS: u64 = 64_000;

/// Live health, latency, loss, and capacity telemetry for a single physical path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathMetrics {
    /// EWMA smoothed round-trip time in microseconds.
    pub rtt_us: u64,
    /// RTT jitter / variance in microseconds.
    pub rtt_var_us: u64,
    /// Estimated packet loss in parts-per-million (`0..=1_000_000`).
    pub loss_ppm: u32,
    /// Estimated link goodput / capacity in bytes per second.
    pub goodput_bps: u64,
    /// Unacknowledged bytes currently in flight on this path.
    pub inflight_bytes: u64,
    /// Estimated congestion window / byte headroom (`0` = unbounded / unknown).
    pub cwnd_bytes: u64,
    /// Whether this path is currently considered alive and usable.
    pub healthy: bool,
    /// Last monotonic or unix timestamp (ms) when activity was observed on this path.
    pub last_seen_ms: u64,
}

/// Application traffic class controlling latency vs throughput vs redundancy behavior.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TrafficClass {
    /// Keystrokes, interactive terminal output, small RPC frames: minimize latency and
    /// duplicate across distinct paths under elevated packet loss.
    Interactive,
    /// File transfers, SFTP, large stdout, TCP/UDP port forwards: maximize aggregate
    /// throughput via smooth byte-weighted split-tunneling.
    Bulk,
    /// Window resizes, ACKs, signals, control frames: fastest healthy path + optional
    /// path-diverse redundancy under loss.
    Control,
}

/// Strategy governing how bulk traffic is distributed across healthy paths.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum SplitPolicy {
    /// Automatically prefer the single fastest path when one dominates, or split
    /// proportionally (e.g. 50/50) across comparable paths.
    #[default]
    Auto,
    /// Always route over the lowest-RTT healthy path with instant failover if it drops.
    FastestOnly,
    /// Distribute traffic evenly (`1/N`) across all healthy paths.
    EqualSplit,
    /// Explicit per-path relative weights.
    Weighted(Vec<(PathId, u32)>),
}

/// Scheduling outcome emitted by [`MultipathScheduler::select`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScheduleDecision {
    /// Transmit frame once on a single selected path.
    Primary(PathId),
    /// Transmit identical frame copies across 2..=3 distinct physical paths for
    /// zero-RTT path-diverse loss recovery.
    Redundant(Vec<PathId>),
}

/// Pure, deterministic, zero-lock multipath scheduler state machine.
#[derive(Debug, Clone)]
pub struct MultipathScheduler {
    policy: SplitPolicy,
    paths: HashMap<PathId, PathMetrics>,
    /// Failover-only paths (e.g. warm TCP `QMUX` companion) excluded whenever any
    /// non-standby direct UDP path is healthy.
    standby_paths: HashSet<PathId>,
    /// Smooth byte-weighted deficit round-robin credits (invariant: sum ≈ 0.0 across active paths).
    deficits: HashMap<PathId, f64>,
    redundancy_2x_loss_ppm: u32,
    redundancy_3x_loss_ppm: u32,
    max_redundant_payload_bytes: usize,
}

#[cfg(test)]
mod tests;

mod multipath_scheduler_compute_auto_weights;
mod multipath_scheduler_new;
mod path_metrics;
