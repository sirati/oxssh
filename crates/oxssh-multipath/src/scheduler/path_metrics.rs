use super::*;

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
