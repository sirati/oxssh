use super::*;

impl MultipathScheduler {
    pub(super) fn compute_auto_weights(
        &self,
        candidates: &[(PathId, PathMetrics)],
    ) -> Vec<(PathId, f64)> {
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

    pub(super) fn select_latency_sensitive(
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

    pub(super) fn select_bulk_weighted(&mut self, payload_len: usize) -> Option<ScheduleDecision> {
        let weights = self.compute_weights();
        let active: Vec<(PathId, f64)> = weights.into_iter().filter(|(_, w)| *w > 0.0).collect();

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

pub(super) fn effective_bandwidth(m: &PathMetrics) -> f64 {
    let base_bw = m.goodput_bps.max(MIN_EFFECTIVE_GOODPUT_BPS) as f64;
    let delivery_ratio = (1.0 - m.loss_ratio()).max(0.05);
    base_bw * delivery_ratio
}

pub(super) fn congestion_headroom(m: &PathMetrics) -> f64 {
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
