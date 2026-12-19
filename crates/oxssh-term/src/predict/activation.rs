use super::PredictiveEchoMode;

/// Pending duration (ms) that triggers Mosh-style `glitch_trigger` activation.
pub(super) const GLITCH_THRESHOLD_MS: u64 = 250;
/// Number of fast confirmations required to clear `glitch_trigger`.
pub(super) const GLITCH_REPAIR_COUNT: u32 = 10;
/// Minimum spacing (ms) between fast confirmations that decrement `glitch_trigger`.
pub(super) const GLITCH_REPAIR_MIN_INTERVAL_MS: u64 = 150;
/// SRTT threshold (ms) above which adaptive underline turns on in `Auto` mode.
pub(super) const UNDERLINE_SRTT_ON_MS: f64 = 160.0;
/// SRTT threshold (ms) at or below which adaptive underline turns off in `Auto` mode.
pub(super) const UNDERLINE_SRTT_OFF_MS: f64 = 100.0;
/// Pending duration (ms) that forces underline flagging on regardless of SRTT.
pub(super) const UNDERLINE_GLITCH_MS: u64 = 5_000;

/// Mosh-inspired activation hysteresis, glitch trigger, and adaptive underline state.
#[derive(Debug, Clone, Default)]
pub(super) struct ActivationState {
    srtt_active: bool,
    echo_ms: u64,
    glitch_trigger: u32,
    last_glitch_repair_ms: Option<u64>,
    underline_srtt_active: bool,
}

impl ActivationState {
    pub(super) const fn new() -> Self {
        Self {
            srtt_active: false,
            echo_ms: 0,
            glitch_trigger: 0,
            last_glitch_repair_ms: None,
            underline_srtt_active: false,
        }
    }

    pub(super) fn reset(&mut self) {
        self.echo_ms = 0;
        self.srtt_active = false;
        self.glitch_trigger = 0;
        self.last_glitch_repair_ms = None;
        self.underline_srtt_active = false;
    }

    /// Update SRTT hysteresis and adaptive underline hysteresis from current link metrics.
    pub(super) fn update_metrics(
        &mut self,
        srtt_ms: f64,
        high_threshold_ms: f64,
        has_pending: bool,
    ) {
        // SSH2 has no QUIC SRTT. On a nested connection the outer hop's
        // SRTT also excludes the trip from the jump host to the final shell.
        let srtt_ms = srtt_ms.max(self.echo_ms as f64);
        let high = high_threshold_ms.max(0.0);
        let low = high * (2.0 / 3.0);

        if srtt_ms >= high {
            self.srtt_active = true;
        } else if srtt_ms <= low && !has_pending {
            self.srtt_active = false;
        }

        if srtt_ms > UNDERLINE_SRTT_ON_MS {
            self.underline_srtt_active = true;
        } else if srtt_ms <= UNDERLINE_SRTT_OFF_MS {
            self.underline_srtt_active = false;
        }
    }

    /// Trigger `glitch_trigger` if the oldest pending op or probe has waited `>= 250ms`.
    pub(super) fn check_pending_glitch(&mut self, oldest_sent_ms: Option<u64>, now_ms: u64) {
        if let Some(sent_ms) = oldest_sent_ms
            && now_ms.saturating_sub(sent_ms) >= GLITCH_THRESHOLD_MS
        {
            self.glitch_trigger = GLITCH_REPAIR_COUNT;
        }
    }

    /// Record a confirmed prediction's echo latency to trigger or repair `glitch_trigger`.
    pub(super) fn on_confirmation(&mut self, sent_ms: u64, now_ms: u64) {
        let elapsed_ms = now_ms.saturating_sub(sent_ms);
        self.echo_ms = elapsed_ms;
        if elapsed_ms >= GLITCH_THRESHOLD_MS {
            self.glitch_trigger = GLITCH_REPAIR_COUNT;
            self.last_glitch_repair_ms = Some(now_ms);
            return;
        }

        if self.glitch_trigger > 0 {
            let spaced = self
                .last_glitch_repair_ms
                .is_none_or(|prev| now_ms.saturating_sub(prev) >= GLITCH_REPAIR_MIN_INTERVAL_MS);
            if spaced {
                self.glitch_trigger -= 1;
                self.last_glitch_repair_ms = Some(now_ms);
            }
        }
    }

    /// Returns whether local echo prediction should be active for the given mode and metrics.
    pub(super) fn is_active(
        &self,
        mode: PredictiveEchoMode,
        srtt_ms: f64,
        loss_rate: f64,
        high_threshold_ms: f64,
        loss_threshold: f64,
    ) -> bool {
        match mode {
            PredictiveEchoMode::Off => false,
            PredictiveEchoMode::Always => true,
            PredictiveEchoMode::Auto => {
                self.srtt_active
                    || srtt_ms >= high_threshold_ms
                    || loss_rate >= loss_threshold
                    || self.glitch_trigger > 0
            }
        }
    }

    /// Returns whether speculative glyphs should be styled with dim+underline.
    pub(super) fn should_underline(
        &self,
        mode: PredictiveEchoMode,
        underline_enabled: bool,
        oldest_pending_ms: Option<u64>,
        now_ms: u64,
    ) -> bool {
        if !underline_enabled {
            return false;
        }
        if mode == PredictiveEchoMode::Always {
            return true;
        }
        if self.underline_srtt_active {
            return true;
        }
        oldest_pending_ms
            .is_some_and(|sent_ms| now_ms.saturating_sub(sent_ms) >= UNDERLINE_GLITCH_MS)
    }

    #[cfg(test)]
    pub(super) const fn glitch_trigger(&self) -> u32 {
        self.glitch_trigger
    }
}
