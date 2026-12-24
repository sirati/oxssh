use super::*;

impl LocalEchoPredictor {
    /// Create a new predictor with `PredictiveEchoMode::Off` (safe default) and
    /// 30 ms RTT / 1% loss auto-activation thresholds.
    #[must_use]
    pub fn new(size: WindowSize) -> Self {
        Self {
            confirmed: TerminalMirror::new(size),
            mode: PredictiveEchoMode::Off,
            underline_predictions: true,
            auto_rtt_threshold_ms: DEFAULT_AUTO_RTT_THRESHOLD_MS,
            auto_loss_threshold: DEFAULT_AUTO_LOSS_THRESHOLD,
            epoch: 0,
            epoch_confirmed: false,
            pending: VecDeque::new(),
            unconfirmed_probes: VecDeque::new(),
            rendered_overlays: Vec::new(),
            rendered_cells: BTreeMap::new(),
            predicted_cursor: None,
            last_active: false,
            overlay_mouse_only: false,
            external_suppress: false,
            activation: activation::ActivationState::new(),
            input_decoder: input_parser::InputDecoder::new(),
            clock_origin: Instant::now(),
        }
    }

    /// Builder setter for [`PredictiveEchoMode`].
    #[must_use]
    pub fn with_mode(mut self, mode: PredictiveEchoMode) -> Self {
        self.mode = mode;
        self
    }

    /// Change the active [`PredictiveEchoMode`].
    pub fn set_mode(&mut self, mode: PredictiveEchoMode) {
        self.mode = mode;
        if mode == PredictiveEchoMode::Off {
            self.pending.clear();
            self.unconfirmed_probes.clear();
            self.epoch_confirmed = false;
            self.last_active = false;
            self.activation.reset();
            self.input_decoder.reset();
        }
    }

    /// Current [`PredictiveEchoMode`].
    #[must_use]
    pub const fn mode(&self) -> PredictiveEchoMode {
        self.mode
    }

    /// Builder toggle for dim+underline SGR styling on speculative glyphs.
    #[must_use]
    pub fn with_underline_predictions(mut self, underline: bool) -> Self {
        self.underline_predictions = underline;
        self
    }

    /// Enable or disable dim+underline SGR styling on speculative glyphs.
    pub fn set_underline_predictions(&mut self, underline: bool) {
        self.underline_predictions = underline;
    }

    /// Returns whether speculative glyphs may be rendered with dim+underline SGR.
    #[must_use]
    pub const fn underline_predictions(&self) -> bool {
        self.underline_predictions
    }

    /// Builder setter for the `Auto` mode SRTT activation threshold (milliseconds).
    #[must_use]
    pub fn with_auto_rtt_threshold_ms(mut self, threshold_ms: f64) -> Self {
        self.auto_rtt_threshold_ms = threshold_ms.max(0.0);
        self
    }

    /// Update the `Auto` mode SRTT activation threshold (milliseconds).
    pub fn set_auto_rtt_threshold_ms(&mut self, threshold_ms: f64) {
        self.auto_rtt_threshold_ms = threshold_ms.max(0.0);
    }

    /// Current `Auto` mode SRTT activation threshold in milliseconds.
    #[must_use]
    pub const fn auto_rtt_threshold_ms(&self) -> f64 {
        self.auto_rtt_threshold_ms
    }

    /// Builder setter for the `Auto` mode packet loss threshold (e.g. `0.01` for 1%).
    #[must_use]
    pub fn with_auto_loss_threshold(mut self, threshold: f64) -> Self {
        self.auto_loss_threshold = threshold.clamp(0.0, 1.0);
        self
    }

    /// Current prediction epoch counter.
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Whether the current epoch has been confirmed by at least one matching server echo.
    #[must_use]
    pub const fn is_epoch_confirmed(&self) -> bool {
        self.epoch_confirmed
    }

    /// Number of unconfirmed speculative editing operations currently in flight.
    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// Coordinates currently overlaid with speculative glyphs on the local terminal.
    #[must_use]
    pub fn rendered_overlays(&self) -> &[(u16, u16)] {
        &self.rendered_overlays
    }

    /// Borrow the exact server-confirmed [`TerminalMirror`].
    #[must_use]
    pub const fn confirmed(&self) -> &TerminalMirror {
        &self.confirmed
    }

    /// Returns `true` if prediction should activate given current link metrics and hysteresis.
    #[must_use]
    pub fn is_active(&self, srtt_ms: f64, loss_rate: f64) -> bool {
        self.activation.is_active(
            self.mode,
            srtt_ms,
            loss_rate,
            self.auto_rtt_threshold_ms,
            self.auto_loss_threshold,
        )
    }

    /// Inform the predictor whether mouse tracking is currently enabled solely by a client-side
    /// floating overlay (not by the remote app), so predictive echo is not falsely suspended.
    pub fn set_overlay_mouse_only(&mut self, active: bool) {
        self.overlay_mouse_only = active;
    }

    /// Enable or disable external prediction suppression (for example when a nested hop
    /// reports a target password prompt, alt-screen, hidden cursor, or mouse mode).
    ///
    /// Returns any ANSI restore bytes needed to erase currently displayed speculative glyphs.
    pub fn set_external_suppress(&mut self, suppressed: bool) -> Vec<u8> {
        if self.external_suppress == suppressed {
            return Vec::new();
        }
        self.external_suppress = suppressed;
        self.clear_predictions()
    }

    /// Returns whether external prediction suppression is currently active.
    #[must_use]
    pub const fn external_suppress(&self) -> bool {
        self.external_suppress
    }

    /// Reset speculative state and RTT/echo hysteresis on a nested session boundary
    /// (entering or exiting an inner hop) so latency measurements from one hop do not
    /// carry stale activation or underline state into another hop.
    pub fn on_nested_session_transition(&mut self) -> Vec<u8> {
        self.external_suppress = false;
        let out = self.clear_predictions();
        self.last_active = false;
        self.activation.reset();
        out
    }

    /// Wrap client-only floating overlay ANSI output so any currently rendered predictive echo
    /// is temporarily restored before the overlay paint and re-applied afterward without clearing
    /// pending predictions, resetting epoch confirmation, or polluting `self.confirmed`.
    #[must_use]
    pub fn wrap_local_overlay_output(&mut self, overlay_ansi: &[u8]) -> Vec<u8> {
        if overlay_ansi.is_empty() {
            return Vec::new();
        }
        if self.rendered_cells.is_empty() && self.predicted_cursor.is_none() {
            return overlay_ansi.to_vec();
        }
        let snap = self.confirmed.snapshot();
        let active_style = self.confirmed.active_style();
        let mut out = Vec::with_capacity(overlay_ansi.len() + self.rendered_cells.len() * 16 + 32);
        self.emit_restore_to_confirmed(&mut out, &snap, active_style);
        out.extend_from_slice(overlay_ansi);

        if self.epoch_confirmed && self.last_active && !self.pending.is_empty() {
            let mut sim = SimState::from_snapshot(&snap);
            let mut valid_len = 0;
            for &op in &self.pending {
                if sim.apply(&snap, op) {
                    valid_len += 1;
                } else {
                    break;
                }
            }
            self.pending.truncate(valid_len);
            if !self.pending.is_empty() {
                let now_ms = self.elapsed_ms();
                let underline = self.activation.should_underline(
                    self.mode,
                    self.underline_predictions,
                    self.pending.front().map(|op| op.sent_ms()),
                    now_ms,
                );
                let re_pred = self.render_overlay_delta(&snap, active_style, &sim, underline);
                out.extend_from_slice(&re_pred);
            }
        }
        out
    }

    /// Advance glitch detection timers using an explicit millisecond timestamp.
    pub fn tick_at(&mut self, now_ms: u64) {
        self.activation
            .check_pending_glitch(self.oldest_sent_ms(), now_ms);
    }

    pub(super) fn elapsed_ms(&self) -> u64 {
        self.clock_origin.elapsed().as_millis() as u64
    }

    pub(super) fn oldest_sent_ms(&self) -> Option<u64> {
        match (self.pending.front(), self.unconfirmed_probes.front()) {
            (Some(a), Some(b)) => Some(a.sent_ms().min(b.sent_ms())),
            (Some(a), None) => Some(a.sent_ms()),
            (None, Some(b)) => Some(b.sent_ms()),
            (None, None) => None,
        }
    }
}
