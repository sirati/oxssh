use super::*;
use crate::diff::{
    render_ansi_diff_between_opts, render_full_clear_and_paint, render_primary_viewport_repaint,
};

impl LocalEchoPredictor {
    /// Process remote PTY output while a floating client overlay is open (`screen_diff=no`),
    /// feeding only `uncomposited` remote output into `self.confirmed` while wrapping
    /// `composited_display` for the terminal so overlay box cells never pollute `self.confirmed`.
    pub fn on_server_output_with_overlay(
        &mut self,
        uncomposited: &[u8],
        composited_display: &[u8],
    ) -> Vec<u8> {
        let now_ms = self.elapsed_ms();
        self.on_server_output_with_overlay_at(uncomposited, composited_display, now_ms)
    }

    /// Deterministic-clock variant of [`Self::on_server_output_with_overlay`].
    pub fn on_server_output_with_overlay_at(
        &mut self,
        uncomposited: &[u8],
        composited_display: &[u8],
        now_ms: u64,
    ) -> Vec<u8> {
        if uncomposited.is_empty() && composited_display.is_empty() {
            return Vec::new();
        }
        if self.mode == PredictiveEchoMode::Off
            && self.rendered_cells.is_empty()
            && self.predicted_cursor.is_none()
        {
            if !uncomposited.is_empty() {
                self.confirmed.feed(uncomposited);
            }
            return composited_display.to_vec();
        }

        let pre_snap = self.confirmed.snapshot();
        let pre_active_style = self.confirmed.active_style();
        let mut out =
            Vec::with_capacity(composited_display.len() + self.rendered_cells.len() * 8 + 32);

        if !self.rendered_cells.is_empty() || self.predicted_cursor.is_some() {
            self.emit_restore_to_confirmed(&mut out, &pre_snap, pre_active_style);
        }

        out.extend_from_slice(composited_display);
        if !uncomposited.is_empty() {
            self.confirmed.feed(uncomposited);
        }
        let post_snap = self.confirmed.snapshot();
        self.finish_server_output_reconcile(&mut out, &pre_snap, &post_snap, now_ms);
        out
    }

    /// Process a decoded `ScreenDiff` frame while a floating client overlay is open,
    /// syncing `self.confirmed` strictly from the uncomposited `clean_snap` while emitting
    /// `composited_display` so overlay box cells never pollute `self.confirmed`.
    pub fn on_server_snapshot_with_overlay(
        &mut self,
        clean_snap: &ScreenSnapshot,
        composited_display: &[u8],
    ) -> Vec<u8> {
        let now_ms = self.elapsed_ms();
        self.on_server_snapshot_with_overlay_at(clean_snap, composited_display, now_ms)
    }

    /// Deterministic-clock variant of [`Self::on_server_snapshot_with_overlay`].
    pub fn on_server_snapshot_with_overlay_at(
        &mut self,
        clean_snap: &ScreenSnapshot,
        composited_display: &[u8],
        now_ms: u64,
    ) -> Vec<u8> {
        let pre_snap = self.confirmed.snapshot();
        if self.mode == PredictiveEchoMode::Off
            && self.rendered_cells.is_empty()
            && self.predicted_cursor.is_none()
        {
            self.sync_confirmed_from_clean_snapshot(&pre_snap, clean_snap);
            return composited_display.to_vec();
        }

        let pre_active_style = self.confirmed.active_style();
        let mut out =
            Vec::with_capacity(composited_display.len() + self.rendered_cells.len() * 8 + 32);

        if !self.rendered_cells.is_empty() || self.predicted_cursor.is_some() {
            self.emit_restore_to_confirmed(&mut out, &pre_snap, pre_active_style);
        }

        out.extend_from_slice(composited_display);
        self.sync_confirmed_from_clean_snapshot(&pre_snap, clean_snap);
        let post_snap = self.confirmed.snapshot();
        self.finish_server_output_reconcile(&mut out, &pre_snap, &post_snap, now_ms);
        out
    }

    fn sync_confirmed_from_clean_snapshot(
        &mut self,
        pre_snap: &ScreenSnapshot,
        clean_snap: &ScreenSnapshot,
    ) {
        if pre_snap.cols != clean_snap.cols || pre_snap.rows != clean_snap.rows {
            self.confirmed.resize(WindowSize {
                cols: u32::from(clean_snap.cols),
                rows: u32::from(clean_snap.rows),
                pixel_width: 0,
                pixel_height: 0,
            });
            let repaint = if clean_snap.alt_screen {
                render_full_clear_and_paint(clean_snap, false)
            } else {
                render_primary_viewport_repaint(clean_snap, false, false)
            };
            self.confirmed.feed(&repaint);
        } else if pre_snap != clean_snap {
            let clean_ansi = render_ansi_diff_between_opts(
                pre_snap, clean_snap, None, false, false, false, false,
            );
            self.confirmed.feed(&clean_ansi);
        }
    }

    pub(super) fn finish_server_output_reconcile(
        &mut self,
        out: &mut Vec<u8>,
        pre_snap: &ScreenSnapshot,
        post_snap: &ScreenSnapshot,
        now_ms: u64,
    ) {
        if post_snap.alt_screen
            || self.mode == PredictiveEchoMode::Off
            || is_password_prompt_snapshot(post_snap)
        {
            self.pending.clear();
            self.unconfirmed_probes.clear();
            self.epoch = self.epoch.wrapping_add(1);
            self.epoch_confirmed = false;
            return;
        }

        if pre_snap != post_snap {
            self.reconcile_queues(pre_snap, post_snap, now_ms);
        }
        self.activation
            .check_pending_glitch(self.oldest_sent_ms(), now_ms);

        if !self.external_suppress
            && self.epoch_confirmed
            && self.last_active
            && !self.pending.is_empty()
            && !post_snap.alt_screen
            && (!post_snap.modes.any_mouse() || self.overlay_mouse_only)
            && post_snap.cursor.visible
        {
            let mut sim = SimState::from_snapshot(post_snap);
            let mut valid_len = 0;
            for &op in &self.pending {
                if sim.apply(post_snap, op) {
                    valid_len += 1;
                } else {
                    break;
                }
            }
            self.pending.truncate(valid_len);
            if !self.pending.is_empty() {
                let post_style = self.confirmed.active_style();
                let underline = self.activation.should_underline(
                    self.mode,
                    self.underline_predictions,
                    self.pending.front().map(|op| op.sent_ms()),
                    now_ms,
                );
                let overlay_bytes =
                    self.render_overlay_delta(post_snap, post_style, &sim, underline);
                out.extend_from_slice(&overlay_bytes);
            }
        }
    }
}
