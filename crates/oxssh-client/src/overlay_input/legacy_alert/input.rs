use super::super::format_alert_fallback_notice;
use super::*;

/// Result of polling elapsed [`LegacyAlertState`] timers.
#[derive(Debug, Default)]
pub struct LegacyAlertTimerResult {
    /// Local ANSI bytes (overlay open/update, flash revert, dismissal) to emit to stdout.
    pub stdout_ansi: Vec<u8>,
    /// Fallback notice bytes to emit to stderr if a pending CPR alert could not be rendered.
    pub stderr_fallback: Vec<u8>,
    /// Whether the caller should reset escape-processor line-start state.
    pub reset_line_start: bool,
}

impl LegacyAlertState {
    /// Returns `true` when the tracked viewport is wide enough to render an `AlertModal`.
    #[must_use]
    pub const fn can_render(&self) -> bool {
        self.mirror.cols() >= oxssh_term::MIN_OVERLAY_COLS
    }

    /// Route clean stdin bytes through an active or CPR-pending `AlertModal`.
    pub fn filter_input(
        &mut self,
        clean: &[u8],
        now: Instant,
        mut predictor: Option<&mut LocalEchoPredictor>,
    ) -> LegacyAlertInputResult {
        if !self.has_active_or_pending() {
            return LegacyAlertInputResult {
                remaining: clean.to_vec(),
                ..Default::default()
            };
        }
        let mut res = LegacyAlertInputResult::default();
        let tokens = self.input.feed(clean, self.pending_cpr_overlay.is_some());
        let mut non_cpr = Vec::new();
        for tok in tokens {
            match tok {
                InputToken::CprReply { row, .. } if self.pending_cpr_overlay.is_some() => {
                    self.cpr_deadline = None;
                    if let Some(ov) = self.pending_cpr_overlay.take() {
                        let fallback = format_alert_fallback_notice(&ov);
                        let ansi = self.show_fresh_overlay(ov, Some(row));
                        append_wrapped(&mut res.stdout_ansi, &ansi, predictor.as_deref_mut());
                        if !self.has_active_overlay() {
                            self.clear_dropped_alert_state(&mut res.stdout_ansi);
                            res.stderr_fallback.extend_from_slice(fallback.as_bytes());
                        }
                        self.sync_cleanup(predictor.as_deref_mut());
                    }
                }
                other => non_cpr.push(other),
            }
        }
        let mut dismissed = false;
        for tok in non_cpr {
            if dismissed || !self.has_active_overlay() {
                forward_token(
                    tok,
                    self.mirror.terminal_modes().focus_in_out,
                    &mut res.remaining,
                );
                continue;
            }
            match tok {
                InputToken::Keys(k) => match self.alert.on_key_bytes(&k) {
                    AlertInputAction::Consumed => {}
                    AlertInputAction::ArmEscTimer { gen_id, delay_ms } => {
                        self.esc_deadline = Some((gen_id, now + Duration::from_millis(delay_ms)));
                    }
                    AlertInputAction::ForwardToRemote {
                        bytes,
                        idle_gen_id,
                        idle_delay_ms,
                    } => {
                        res.remaining.extend_from_slice(&bytes);
                        self.idle_deadline =
                            Some((idle_gen_id, now + Duration::from_millis(idle_delay_ms)));
                    }
                    AlertInputAction::Dismiss {
                        reset_escape_line_start,
                    } => {
                        dismissed = true;
                        let ansi = self.dismiss(predictor.as_deref_mut());
                        res.stdout_ansi.extend_from_slice(&ansi);
                        res.reset_escape_line_start |= reset_escape_line_start;
                    }
                },
                InputToken::FocusEvent(f) => {
                    if self.mirror.terminal_modes().focus_in_out {
                        res.remaining.extend_from_slice(&f);
                    }
                }
                InputToken::CprReply { raw, .. } => res.remaining.extend_from_slice(&raw),
                InputToken::Mouse(ev) => {
                    let rect = self
                        .decoder
                        .as_ref()
                        .and_then(ClientScreenDecoder::active_overlay_rect_screen);
                    let modes = self.mirror.terminal_modes();
                    if let Some(rect) = rect {
                        match self.alert.route_mouse(ev, rect, modes, &mut self.drag) {
                            AlertMouseAction::Close => {
                                dismissed = true;
                                let ansi = self.dismiss(predictor.as_deref_mut());
                                res.stdout_ansi.extend_from_slice(&ansi);
                            }
                            AlertMouseAction::MoveTo { col, row } => {
                                if let Some(ref mut dec) = self.decoder {
                                    let ansi = dec.move_overlay_to(col, row);
                                    if let Some(r) = dec.active_overlay_rect_screen() {
                                        self.alert.set_anchor(Some((r.col, r.row)));
                                    }
                                    append_wrapped(
                                        &mut res.stdout_ansi,
                                        &ansi,
                                        predictor.as_deref_mut(),
                                    );
                                }
                                if !self.has_active_overlay() {
                                    self.clear_dropped_alert_state(&mut res.stdout_ansi);
                                    self.sync_cleanup(predictor.as_deref_mut());
                                }
                            }
                            AlertMouseAction::Consume => {}
                            AlertMouseAction::ForwardToRemote(raw) => {
                                res.remaining.extend_from_slice(&raw);
                            }
                        }
                    } else {
                        res.remaining.extend_from_slice(&ev.raw);
                    }
                }
            }
        }
        res
    }

    #[must_use]
    pub fn next_deadline(&self) -> Option<Instant> {
        [
            self.cpr_deadline,
            self.idle_deadline.map(|(_, t)| t),
            self.esc_deadline.map(|(_, t)| t),
            self.flash_deadline.map(|(_, t)| t),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// Fire any elapsed CPR / flash / Esc / idle timers, returning `(stdout_ansi, reset_line_start)`.
    pub fn poll_timers(
        &mut self,
        now: Instant,
        predictor: Option<&mut LocalEchoPredictor>,
    ) -> (Vec<u8>, bool) {
        let res = self.poll_timers_with_fallback(now, predictor);
        (res.stdout_ansi, res.reset_line_start)
    }

    /// Fire any elapsed CPR / flash / Esc / idle timers, also returning any stderr fallback notice
    /// if a pending CPR alert could not be rendered after a mid-CPR resize below `MIN_OVERLAY_COLS`.
    pub fn poll_timers_with_fallback(
        &mut self,
        now: Instant,
        mut predictor: Option<&mut LocalEchoPredictor>,
    ) -> LegacyAlertTimerResult {
        let mut res = LegacyAlertTimerResult::default();
        if self.cpr_deadline.is_some_and(|dl| now >= dl) {
            self.cpr_deadline = None;
            if let Some(ov) = self.pending_cpr_overlay.take() {
                let fallback = format_alert_fallback_notice(&ov);
                let ansi = self.show_fresh_overlay(ov, None);
                append_wrapped(&mut res.stdout_ansi, &ansi, predictor.as_deref_mut());
                if !self.has_active_overlay() {
                    self.clear_dropped_alert_state(&mut res.stdout_ansi);
                    res.stderr_fallback.extend_from_slice(fallback.as_bytes());
                }
                self.sync_cleanup(predictor.as_deref_mut());
            }
        }
        if let Some((gen_id, dl)) = self.flash_deadline
            && now >= dl
        {
            self.flash_deadline = None;
            if let Some(ansi) = self.alert.on_flash_timer(gen_id, &self.cleanup) {
                res.stdout_ansi.extend_from_slice(ansi);
            }
        }
        if let Some((gen_id, dl)) = self.esc_deadline
            && now >= dl
        {
            self.esc_deadline = None;
            if matches!(self.alert.on_esc_timer(gen_id), AlertTimerAction::Dismiss) {
                let ansi = self.dismiss(predictor.as_deref_mut());
                res.stdout_ansi.extend_from_slice(&ansi);
                res.reset_line_start = true;
            }
        }
        if let Some((gen_id, dl)) = self.idle_deadline
            && now >= dl
        {
            self.idle_deadline = None;
            let modes = self.mirror.terminal_modes();
            if let AlertTimerAction::UpdateOverlay(ov) = self.alert.on_idle_timer(gen_id, modes) {
                self.last_remote_mouse = modes.any_mouse();
                let ansi = self
                    .decoder
                    .as_mut()
                    .map(|d| d.update_overlay(ov))
                    .unwrap_or_default();
                append_wrapped(&mut res.stdout_ansi, &ansi, predictor.as_deref_mut());
                if !self.has_active_overlay() {
                    self.clear_dropped_alert_state(&mut res.stdout_ansi);
                }
                self.sync_cleanup(predictor);
            }
        }
        res
    }

    pub(super) fn clear_dropped_alert_state(&mut self, out: &mut Vec<u8>) {
        self.pending_cpr_overlay = None;
        self.cpr_deadline = None;
        self.idle_deadline = None;
        self.esc_deadline = None;
        self.drag.reset();
        self.input.clear();
        self.alert.dismiss();
        if let Some(ansi) = self.revert_flash() {
            out.extend_from_slice(ansi);
        }
        self.decoder = None;
        self.mirror.end_overlay_tracking();
    }
}

fn forward_token(tok: InputToken, focus_in_out: bool, remaining: &mut Vec<u8>) {
    match tok {
        InputToken::Keys(k) | InputToken::CprReply { raw: k, .. } => remaining.extend_from_slice(&k),
        InputToken::FocusEvent(f) if focus_in_out => remaining.extend_from_slice(&f),
        InputToken::FocusEvent(_) => {}
        InputToken::Mouse(ev) => remaining.extend_from_slice(&ev.raw),
    }
}

pub(super) fn append_wrapped(
    out: &mut Vec<u8>,
    ansi: &[u8],
    predictor: Option<&mut LocalEchoPredictor>,
) {
    if ansi.is_empty() {
        return;
    }
    if let Some(pred) = predictor {
        out.extend_from_slice(&pred.wrap_local_overlay_output(ansi));
    } else {
        out.extend_from_slice(ansi);
    }
}
