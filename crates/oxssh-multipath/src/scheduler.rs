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

use std::collections::HashMap;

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

impl Default for PathMetrics {
    fn default() -> Self {
        Self {
            rtt_us: 20_000,
            rtt_var_us: 2_000,
            loss_ppm: 0,
            goodput_bps: 1_000_000,
            inflight_bytes: 0,
            cwnd_bytes: 0,
            healthy: true,
            last_seen_ms: 0,
        }
    }
}

impl PathMetrics {
    /// Convenience constructor for a healthy path with known RTT (µs) and goodput (bytes/sec).
    pub const fn new_healthy(rtt_us: u64, goodput_bps: u64) -> Self {
        Self {
            rtt_us,
            rtt_var_us: rtt_us / 10,
            loss_ppm: 0,
            goodput_bps,
            inflight_bytes: 0,
            cwnd_bytes: 0,
            healthy: true,
            last_seen_ms: 0,
        }
    }

    /// Return packet loss as a ratio in `[0.0, 1.0]`.
    pub fn loss_ratio(&self) -> f64 {
        (self.loss_ppm.min(1_000_000) as f64) / 1_000_000.0
    }

    /// Effective RTT clamped away from zero.
    pub const fn effective_rtt_us(&self) -> u64 {
        if self.rtt_us < MIN_EFFECTIVE_RTT_US {
            MIN_EFFECTIVE_RTT_US
        } else {
            self.rtt_us
        }
    }

    /// Incorporate a fresh RTT measurement (µs) using RFC 6298 EWMA smoothing.
    pub fn record_rtt_sample(&mut self, sample_us: u64, now_ms: u64) {
        let sample = sample_us.max(MIN_EFFECTIVE_RTT_US);
        if self.rtt_us == 0 {
            self.rtt_us = sample;
            self.rtt_var_us = sample / 2;
        } else {
            let diff = self.rtt_us.abs_diff(sample);
            self.rtt_var_us = (self.rtt_var_us.saturating_mul(3).saturating_add(diff)) / 4;
            self.rtt_us = (self.rtt_us.saturating_mul(7).saturating_add(sample)) / 8;
        }
        self.last_seen_ms = now_ms;
    }

    /// Incorporate a packet delivery/loss observation (`lost = true` on loss, `false` on clean ack)
    /// with asymmetric EWMA (react fast to loss spikes, decay smoothly on recovery).
    pub fn record_loss_event(&mut self, lost: bool) {
        let sample_ppm: u64 = if lost { 1_000_000 } else { 0 };
        let cur = self.loss_ppm as u64;
        // Alpha = 1/4 on loss spike, 1/16 on clean delivery.
        let next = if lost {
            (cur.saturating_mul(3).saturating_add(sample_ppm)) / 4
        } else {
            (cur.saturating_mul(15).saturating_add(sample_ppm)) / 16
        };
        self.loss_ppm = next.min(1_000_000) as u32;
    }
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
    /// Smooth byte-weighted deficit round-robin credits (invariant: sum ≈ 0.0 across active paths).
    deficits: HashMap<PathId, f64>,
    redundancy_2x_loss_ppm: u32,
    redundancy_3x_loss_ppm: u32,
    max_redundant_payload_bytes: usize,
}

impl Default for MultipathScheduler {
    fn default() -> Self {
        Self::new(SplitPolicy::Auto)
    }
}

impl MultipathScheduler {
    pub fn new(policy: SplitPolicy) -> Self {
        Self {
            policy,
            paths: HashMap::new(),
            deficits: HashMap::new(),
            redundancy_2x_loss_ppm: DEFAULT_REDUNDANCY_2X_LOSS_PPM,
            redundancy_3x_loss_ppm: DEFAULT_REDUNDANCY_3X_LOSS_PPM,
            max_redundant_payload_bytes: DEFAULT_MAX_REDUNDANT_PAYLOAD_BYTES,
        }
    }

    pub fn policy(&self) -> &SplitPolicy {
        &self.policy
    }

    pub fn set_policy(&mut self, policy: SplitPolicy) {
        self.policy = policy;
        self.deficits.clear();
    }

    pub fn set_redundancy_thresholds(&mut self, two_x_ppm: u32, three_x_ppm: u32) {
        self.redundancy_2x_loss_ppm = two_x_ppm.min(1_000_000);
        self.redundancy_3x_loss_ppm = three_x_ppm.max(self.redundancy_2x_loss_ppm).min(1_000_000);
    }

    pub fn set_max_redundant_payload_bytes(&mut self, max_bytes: usize) {
        self.max_redundant_payload_bytes = max_bytes;
    }

    /// Insert or update telemetry for a path.
    pub fn update_metrics(&mut self, path_id: PathId, metrics: PathMetrics) {
        if !metrics.healthy {
            self.deficits.remove(&path_id);
        }
        self.paths.insert(path_id, metrics);
    }

    pub fn get_metrics(&self, path_id: PathId) -> Option<&PathMetrics> {
        self.paths.get(&path_id)
    }

    pub fn get_metrics_mut(&mut self, path_id: PathId) -> Option<&mut PathMetrics> {
        self.paths.get_mut(&path_id)
    }

    /// Mark a path dead immediately (zero-RTT failover removes it from scheduling).
    pub fn mark_path_dead(&mut self, path_id: PathId) {
        if let Some(m) = self.paths.get_mut(&path_id) {
            m.healthy = false;
            m.inflight_bytes = 0;
        }
        self.deficits.remove(&path_id);
    }

    /// Remove a path completely from the scheduler.
    pub fn remove_path(&mut self, path_id: PathId) {
        self.paths.remove(&path_id);
        self.deficits.remove(&path_id);
    }

    /// Return all currently eligible healthy paths sorted deterministically by `PathId`.
    pub fn healthy_paths(&self) -> Vec<PathId> {
        let mut eligible: Vec<PathId> = self
            .eligible_candidates()
            .into_iter()
            .map(|(pid, _)| pid)
            .collect();
        eligible.sort();
        eligible
    }

    /// Return the maximum effective RTT (µs) among currently active weighted paths (or healthy paths).
    pub fn max_active_rtt_us(&self) -> u64 {
        let weights = self.compute_weights();
        let active_max = weights
            .iter()
            .filter(|(_, w)| *w > 0.0)
            .filter_map(|(pid, _)| self.paths.get(pid))
            .map(PathMetrics::effective_rtt_us)
            .max();
        if let Some(v) = active_max {
            return v;
        }
        self.paths
            .values()
            .filter(|m| m.healthy)
            .map(PathMetrics::effective_rtt_us)
            .max()
            .unwrap_or(20_000)
    }

    /// Select the single lowest-latency healthy path.
    pub fn fastest_healthy_path(&self) -> Option<PathId> {
        self.ranked_latency_paths().into_iter().next()
    }

    /// Pick the best surviving healthy sibling path excluding `failed_path`.
    pub fn select_failover_path(&self, failed_path: PathId) -> Option<PathId> {
        self.select_sibling_path(&[failed_path])
    }

    /// Pick the best healthy path NOT in `excluded` (falling back to the fastest healthy path
    /// if every healthy path is in `excluded`).
    pub fn select_sibling_path(&self, excluded: &[PathId]) -> Option<PathId> {
        let ranked = self.ranked_latency_paths();
        ranked
            .iter()
            .copied()
            .find(|pid| !excluded.contains(pid))
            .or_else(|| ranked.into_iter().next())
    }

    /// Filter to healthy paths below [`MAX_HEALTHY_LOSS_PPM`], falling back to all
    /// `healthy == true` paths if every live link currently suffers extreme loss.
    fn eligible_candidates(&self) -> Vec<(PathId, PathMetrics)> {
        let mut clean: Vec<(PathId, PathMetrics)> = self
            .paths
            .iter()
            .filter(|(_, m)| m.healthy && m.loss_ppm < MAX_HEALTHY_LOSS_PPM)
            .map(|(&pid, &m)| (pid, m))
            .collect();

        if clean.is_empty() {
            clean = self
                .paths
                .iter()
                .filter(|(_, m)| m.healthy)
                .map(|(&pid, &m)| (pid, m))
                .collect();
        }
        clean.sort_by_key(|(pid, _)| *pid);
        clean
    }

    /// Rank eligible paths from lowest effective latency (with loss penalty) to highest.
    fn ranked_latency_paths(&self) -> Vec<PathId> {
        let mut candidates = self.eligible_candidates();
        candidates.sort_by(|(pid_a, a), (pid_b, b)| {
            let lat_a = (a.effective_rtt_us() + a.rtt_var_us / 2) as f64
                * (1.0 + 4.0 * a.loss_ratio());
            let lat_b = (b.effective_rtt_us() + b.rtt_var_us / 2) as f64
                * (1.0 + 4.0 * b.loss_ratio());
            lat_a
                .total_cmp(&lat_b)
                .then_with(|| a.loss_ppm.cmp(&b.loss_ppm))
                .then_with(|| pid_a.cmp(pid_b))
        });
        candidates.into_iter().map(|(pid, _)| pid).collect()
    }

    /// Compute normalized traffic-split weights `(PathId, weight)` in `[0.0, 1.0]`
    /// summing to `1.0` across eligible healthy paths.
    pub fn compute_weights(&self) -> Vec<(PathId, f64)> {
        let candidates = self.eligible_candidates();
        if candidates.is_empty() {
            return Vec::new();
        }
        if candidates.len() == 1 {
            return vec![(candidates[0].0, 1.0)];
        }

        match &self.policy {
            SplitPolicy::FastestOnly => {
                let best_pid = candidates
                    .iter()
                    .min_by(|(pa, a), (pb, b)| {
                        a.effective_rtt_us()
                            .cmp(&b.effective_rtt_us())
                            .then_with(|| a.loss_ppm.cmp(&b.loss_ppm))
                            .then_with(|| pa.cmp(pb))
                    })
                    .map(|(pid, _)| *pid)
                    .unwrap();
                candidates
                    .into_iter()
                    .map(|(pid, _)| (pid, if pid == best_pid { 1.0 } else { 0.0 }))
                    .collect()
            }
            SplitPolicy::EqualSplit => {
                let w = 1.0 / (candidates.len() as f64);
                candidates.into_iter().map(|(pid, _)| (pid, w)).collect()
            }
            SplitPolicy::Weighted(explicit) => {
                let mut raw: Vec<(PathId, f64)> = Vec::with_capacity(candidates.len());
                let mut total = 0.0;
                for (pid, _) in &candidates {
                    let w = explicit
                        .iter()
                        .find(|(id, _)| id == pid)
                        .map(|(_, weight)| *weight as f64)
                        .unwrap_or(0.0);
                    total += w;
                    raw.push((*pid, w));
                }
                if total > 0.0 {
                    for (_, w) in &mut raw {
                        *w /= total;
                    }
                    raw
                } else {
                    // Failover fallback: if all explicitly weighted paths died, split evenly among survivors.
                    let equal = 1.0 / (candidates.len() as f64);
                    candidates
                        .into_iter()
                        .map(|(pid, _)| (pid, equal))
                        .collect()
                }
            }
            SplitPolicy::Auto => self.compute_auto_weights(&candidates),
        }
    }

    fn compute_auto_weights(&self, candidates: &[(PathId, PathMetrics)]) -> Vec<(PathId, f64)> {
        // Identify the fastest eligible path (lowest RTT, tie-break on loss, goodput, PathId).
        let (best_pid, best_metrics) = candidates
            .iter()
            .copied()
            .min_by(|(pa, a), (pb, b)| {
                a.effective_rtt_us()
                    .cmp(&b.effective_rtt_us())
                    .then_with(|| a.loss_ppm.cmp(&b.loss_ppm))
                    .then_with(|| b.goodput_bps.cmp(&a.goodput_bps))
                    .then_with(|| pa.cmp(pb))
            })
            .unwrap();

        let min_rtt = best_metrics.effective_rtt_us() as f64;
        let best_eff_bw = effective_bandwidth(&best_metrics);

        let mut scores: Vec<(PathId, f64)> = Vec::with_capacity(candidates.len());
        let mut total_score = 0.0;

        for &(pid, m) in candidates {
            let eff_bw = effective_bandwidth(&m);
            let rtt_ratio = (m.effective_rtt_us() as f64) / min_rtt;

            let dominated = if pid == best_pid {
                false
            } else {
                // Dominance rules preventing reorder-buffer head-of-line stalls:
                // 1) Fastest path has < 0.5x RTT (rtt_ratio > 2.0) AND higher/comparable capacity.
                let fast_and_capable_dominates = rtt_ratio > 2.0 && best_eff_bw >= 0.75 * eff_bw;
                // 2) Slower path has > 2.5x RTT and elevated (>= 2%) loss.
                let slow_and_lossy = rtt_ratio > 2.5 && m.loss_ppm >= 20_000;
                // 3) Extreme > 6x RTT disparity would stall reorder buffers regardless.
                let extreme_disparity = rtt_ratio > 6.0;

                fast_and_capable_dominates || slow_and_lossy || extreme_disparity
            };

            let score = if dominated {
                0.0
            } else {
                let rtt_penalty = rtt_ratio.powf(1.25);
                let headroom = congestion_headroom(&m);
                (eff_bw * headroom) / rtt_penalty
            };

            total_score += score;
            scores.push((pid, score));
        }

        if total_score <= 0.0 {
            return candidates
                .iter()
                .map(|(pid, _)| (*pid, if *pid == best_pid { 1.0 } else { 0.0 }))
                .collect();
        }

        for (_, score) in &mut scores {
            *score /= total_score;
        }
        scores
    }

    /// Select one or more distinct paths for a frame of class `class` and size `payload_len`.
    pub fn select(&mut self, class: TrafficClass, payload_len: usize) -> Option<ScheduleDecision> {
        match class {
            TrafficClass::Interactive | TrafficClass::Control => {
                self.select_latency_sensitive(class, payload_len)
            }
            TrafficClass::Bulk => self.select_bulk_weighted(payload_len),
        }
    }

    fn select_latency_sensitive(
        &self,
        class: TrafficClass,
        payload_len: usize,
    ) -> Option<ScheduleDecision> {
        let ranked = self.ranked_latency_paths();
        let primary = *ranked.first()?;
        let primary_metrics = self.paths.get(&primary)?;

        let allow_duplication =
            ranked.len() >= 2 && payload_len <= self.max_redundant_payload_bytes;

        if allow_duplication && primary_metrics.loss_ppm >= self.redundancy_2x_loss_ppm {
            let max_copies = match class {
                TrafficClass::Interactive
                    if primary_metrics.loss_ppm >= self.redundancy_3x_loss_ppm =>
                {
                    3
                }
                _ => 2,
            };
            let copies = max_copies.min(ranked.len());
            return Some(ScheduleDecision::Redundant(ranked[..copies].to_vec()));
        }

        Some(ScheduleDecision::Primary(primary))
    }

    fn select_bulk_weighted(&mut self, payload_len: usize) -> Option<ScheduleDecision> {
        let weights = self.compute_weights();
        let active: Vec<(PathId, f64)> = weights
            .into_iter()
            .filter(|(_, w)| *w > 0.0)
            .collect();

        if active.is_empty() {
            return None;
        }
        if active.len() == 1 {
            let pid = active[0].0;
            self.deficits.clear();
            return Some(ScheduleDecision::Primary(pid));
        }

        // Prune inactive paths from the deficit map and re-center if membership changed.
        let before_len = self.deficits.len();
        self.deficits
            .retain(|pid, _| active.iter().any(|(a, _)| a == pid));
        if self.deficits.len() != before_len && !self.deficits.is_empty() {
            let sum: f64 = active
                .iter()
                .map(|(pid, _)| self.deficits.get(pid).copied().unwrap_or(0.0))
                .sum();
            let mean = sum / (active.len() as f64);
            for (pid, _) in &active {
                let d = self.deficits.entry(*pid).or_insert(0.0);
                *d -= mean;
            }
        }

        // Smooth byte-weighted deficit round-robin (generalized Nginx SWRR):
        // Add `weight * cost` to every active path, choose the maximum deficit, and
        // subtract `cost` from the chosen path. Preserves exact byte ratios with zero burstiness.
        let cost = (payload_len.max(1)) as f64;
        let mut chosen_pid = active[0].0;
        let mut chosen_val = f64::NEG_INFINITY;

        for &(pid, weight) in &active {
            let deficit = self.deficits.entry(pid).or_insert(0.0);
            *deficit += weight * cost;
            let val = *deficit;
            if val > chosen_val || (val == chosen_val && pid < chosen_pid) {
                chosen_val = val;
                chosen_pid = pid;
            }
        }

        if let Some(d) = self.deficits.get_mut(&chosen_pid) {
            *d -= cost;
        }

        Some(ScheduleDecision::Primary(chosen_pid))
    }
}

fn effective_bandwidth(m: &PathMetrics) -> f64 {
    let base_bw = m.goodput_bps.max(MIN_EFFECTIVE_GOODPUT_BPS) as f64;
    let delivery_ratio = (1.0 - m.loss_ratio()).max(0.05);
    base_bw * delivery_ratio
}

fn congestion_headroom(m: &PathMetrics) -> f64 {
    if m.cwnd_bytes == 0 || m.inflight_bytes == 0 {
        return 1.0;
    }
    let utilization = (m.inflight_bytes as f64) / (m.cwnd_bytes as f64);
    if utilization <= 0.75 {
        1.0
    } else {
        (1.0 - 0.5 * (utilization - 0.75).min(1.5)).clamp(0.25, 1.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn balanced_paths_converge_to_exact_50_50_split() {
        let mut sched = MultipathScheduler::new(SplitPolicy::Auto);
        let p1 = PathId(1);
        let p2 = PathId(2);
        sched.update_metrics(p1, PathMetrics::new_healthy(10_000, 10_000_000));
        sched.update_metrics(p2, PathMetrics::new_healthy(10_000, 10_000_000));

        let weights = sched.compute_weights();
        assert_eq!(weights.len(), 2);
        assert!((weights[0].1 - 0.5).abs() < 1e-9);
        assert!((weights[1].1 - 0.5).abs() < 1e-9);

        let mut bytes_1 = 0usize;
        let mut bytes_2 = 0usize;
        // Mix of packet sizes to exercise byte-weighted DRR.
        for i in 0..400usize {
            let sz = 512 + (i % 4) * 512;
            match sched.select(TrafficClass::Bulk, sz).unwrap() {
                ScheduleDecision::Primary(pid) if pid == p1 => bytes_1 += sz,
                ScheduleDecision::Primary(pid) if pid == p2 => bytes_2 += sz,
                other => panic!("unexpected decision: {other:?}"),
            }
        }
        let ratio = (bytes_1 as f64) / ((bytes_1 + bytes_2) as f64);
        assert!(
            (0.49..=0.51).contains(&ratio),
            "expected ~50/50 split, got {:.4} (p1={bytes_1}, p2={bytes_2})",
            ratio
        );
    }

    #[test]
    fn dominant_fast_path_receives_100_percent_and_fails_over_instantly() {
        let mut sched = MultipathScheduler::new(SplitPolicy::Auto);
        let fast = PathId(1);
        let slow = PathId(2);
        sched.update_metrics(fast, PathMetrics::new_healthy(5_000, 100_000_000));
        sched.update_metrics(slow, PathMetrics::new_healthy(180_000, 1_000_000));

        let weights = sched.compute_weights();
        let w_fast = weights.iter().find(|(p, _)| *p == fast).unwrap().1;
        let w_slow = weights.iter().find(|(p, _)| *p == slow).unwrap().1;
        assert!((w_fast - 1.0).abs() < 1e-9);
        assert!(w_slow.abs() < 1e-9);

        for _ in 0..100 {
            assert_eq!(
                sched.select(TrafficClass::Bulk, 1200),
                Some(ScheduleDecision::Primary(fast))
            );
        }

        // Instant failover when fast path drops!
        sched.mark_path_dead(fast);
        assert_eq!(
            sched.select(TrafficClass::Bulk, 1200),
            Some(ScheduleDecision::Primary(slow))
        );
    }

    #[test]
    fn interactive_duplicates_across_distinct_paths_under_loss() {
        let mut sched = MultipathScheduler::new(SplitPolicy::Auto);
        let p1 = PathId(1);
        let p2 = PathId(2);
        let p3 = PathId(3);

        let mut m1 = PathMetrics::new_healthy(10_000, 10_000_000);
        let mut m2 = PathMetrics::new_healthy(12_000, 10_000_000);
        let mut m3 = PathMetrics::new_healthy(15_000, 10_000_000);

        // Clean links -> no redundant copies.
        sched.update_metrics(p1, m1);
        sched.update_metrics(p2, m2);
        assert_eq!(
            sched.select(TrafficClass::Interactive, 64),
            Some(ScheduleDecision::Primary(p1))
        );

        // 5% loss -> 2-path redundancy across distinct paths.
        m1.loss_ppm = 50_000;
        m2.loss_ppm = 50_000;
        sched.update_metrics(p1, m1);
        sched.update_metrics(p2, m2);
        assert_eq!(
            sched.select(TrafficClass::Interactive, 64),
            Some(ScheduleDecision::Redundant(vec![p1, p2]))
        );

        // 20% loss with 3 paths -> 3-path redundancy for Interactive, 2-path for Control.
        m1.loss_ppm = 200_000;
        m2.loss_ppm = 200_000;
        m3.loss_ppm = 200_000;
        sched.update_metrics(p1, m1);
        sched.update_metrics(p2, m2);
        sched.update_metrics(p3, m3);
        assert_eq!(
            sched.select(TrafficClass::Interactive, 64),
            Some(ScheduleDecision::Redundant(vec![p1, p2, p3]))
        );
        assert_eq!(
            sched.select(TrafficClass::Control, 32),
            Some(ScheduleDecision::Redundant(vec![p1, p2]))
        );
    }

    #[test]
    fn weighted_and_equal_split_policies_respect_weights_and_failover() {
        let p1 = PathId(1);
        let p2 = PathId(2);
        let p3 = PathId(3);

        let mut sched = MultipathScheduler::new(SplitPolicy::Weighted(vec![(p1, 3), (p2, 1)]));
        sched.update_metrics(p1, PathMetrics::new_healthy(10_000, 1_000_000));
        sched.update_metrics(p2, PathMetrics::new_healthy(10_000, 1_000_000));
        sched.update_metrics(p3, PathMetrics::new_healthy(10_000, 1_000_000));

        let mut c1 = 0;
        let mut c2 = 0;
        for _ in 0..400 {
            match sched.select(TrafficClass::Bulk, 1000).unwrap() {
                ScheduleDecision::Primary(p) if p == p1 => c1 += 1,
                ScheduleDecision::Primary(p) if p == p2 => c2 += 1,
                other => panic!("unexpected {other:?}"),
            }
        }
        assert_eq!(c1, 300);
        assert_eq!(c2, 100);

        // Kill both explicitly weighted paths -> gracefully fails over to healthy p3!
        sched.mark_path_dead(p1);
        sched.mark_path_dead(p2);
        assert_eq!(
            sched.select(TrafficClass::Bulk, 1000),
            Some(ScheduleDecision::Primary(p3))
        );
    }

    #[test]
    fn auto_policy_splits_proportionally_by_capacity_and_filters_extreme_loss() {
        let mut sched = MultipathScheduler::new(SplitPolicy::Auto);
        let p1 = PathId(1);
        let p2 = PathId(2);
        let p3 = PathId(3);

        sched.update_metrics(p1, PathMetrics::new_healthy(10_000, 20_000_000));
        sched.update_metrics(p2, PathMetrics::new_healthy(10_000, 10_000_000));
        let mut lossy = PathMetrics::new_healthy(10_000, 50_000_000);
        lossy.loss_ppm = 500_000; // 50% >= MAX_HEALTHY_LOSS_PPM -> excluded while clean paths exist
        sched.update_metrics(p3, lossy);

        let weights = sched.compute_weights();
        assert_eq!(weights.len(), 2);
        let w1 = weights.iter().find(|(p, _)| *p == p1).unwrap().1;
        let w2 = weights.iter().find(|(p, _)| *p == p2).unwrap().1;
        assert!((w1 - (2.0 / 3.0)).abs() < 1e-6, "expected 2/3, got {w1}");
        assert!((w2 - (1.0 / 3.0)).abs() < 1e-6, "expected 1/3, got {w2}");

        // If clean paths die, falls back to the surviving high-loss path rather than stalling.
        sched.mark_path_dead(p1);
        sched.mark_path_dead(p2);
        assert_eq!(
            sched.select(TrafficClass::Bulk, 1000),
            Some(ScheduleDecision::Primary(p3))
        );
    }
}
