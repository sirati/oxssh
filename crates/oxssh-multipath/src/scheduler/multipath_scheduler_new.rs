use super::*;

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
            standby_paths: HashSet::new(),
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
        self.set_path_healthy(path_id, false);
    }

    /// Update a path's health without dropping its registration (used for reversible stall failover).
    pub fn set_path_healthy(&mut self, path_id: PathId, healthy: bool) {
        if let Some(m) = self.paths.get_mut(&path_id) {
            m.healthy = healthy;
            if !healthy {
                m.inflight_bytes = 0;
            }
        }
        if !healthy {
            self.deficits.remove(&path_id);
        }
    }

    /// Return `true` when ZERO non-standby paths are healthy and at least one standby path is healthy.
    pub fn is_standby_failover_active(&self) -> bool {
        let has_healthy_primary = self
            .paths
            .iter()
            .any(|(pid, m)| m.healthy && !self.standby_paths.contains(pid));
        if has_healthy_primary {
            return false;
        }
        self.paths
            .iter()
            .any(|(pid, m)| m.healthy && self.standby_paths.contains(pid))
    }

    /// Mark `path_id` as standby (failover-only) or active primary.
    /// Standby paths are excluded from all scheduling while any non-standby path is healthy.
    pub fn set_path_standby(&mut self, path_id: PathId, standby: bool) {
        if standby {
            self.standby_paths.insert(path_id);
            self.deficits.remove(&path_id);
        } else {
            self.standby_paths.remove(&path_id);
        }
    }

    /// Return `true` if `path_id` is marked failover-only standby.
    pub fn is_path_standby(&self, path_id: PathId) -> bool {
        self.standby_paths.contains(&path_id)
    }

    /// Remove a path completely from the scheduler.
    pub fn remove_path(&mut self, path_id: PathId) {
        self.paths.remove(&path_id);
        self.standby_paths.remove(&path_id);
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
        self.eligible_candidates()
            .into_iter()
            .map(|(_, m)| m.effective_rtt_us())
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
    /// `healthy == true` paths in the active tier if every live link currently suffers extreme loss.
    ///
    /// While ANY non-standby path is healthy, standby (failover-only) paths are strictly excluded.
    /// Only when ZERO non-standby paths are healthy are healthy standby paths eligible.
    pub(super) fn eligible_candidates(&self) -> Vec<(PathId, PathMetrics)> {
        let has_healthy_primary = self
            .paths
            .iter()
            .any(|(pid, m)| m.healthy && !self.standby_paths.contains(pid));
        let in_tier = |pid: &PathId| -> bool {
            if has_healthy_primary {
                !self.standby_paths.contains(pid)
            } else {
                self.standby_paths.contains(pid)
            }
        };

        let mut clean: Vec<(PathId, PathMetrics)> = self
            .paths
            .iter()
            .filter(|(pid, m)| m.healthy && in_tier(pid) && m.loss_ppm < MAX_HEALTHY_LOSS_PPM)
            .map(|(&pid, &m)| (pid, m))
            .collect();

        if clean.is_empty() {
            clean = self
                .paths
                .iter()
                .filter(|(pid, m)| m.healthy && in_tier(pid))
                .map(|(&pid, &m)| (pid, m))
                .collect();
        }
        clean.sort_by_key(|(pid, _)| *pid);
        clean
    }

    /// Rank eligible paths from lowest effective latency (with loss penalty) to highest.
    pub(super) fn ranked_latency_paths(&self) -> Vec<PathId> {
        let mut candidates = self.eligible_candidates();
        candidates.sort_by(|(pid_a, a), (pid_b, b)| {
            let lat_a =
                (a.effective_rtt_us() + a.rtt_var_us / 2) as f64 * (1.0 + 4.0 * a.loss_ratio());
            let lat_b =
                (b.effective_rtt_us() + b.rtt_var_us / 2) as f64 * (1.0 + 4.0 * b.loss_ratio());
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
}
