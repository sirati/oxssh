use super::*;

impl ClientScreenDecoder {
    pub(super) fn sync_local_shadow_without_overlay(
        &mut self,
        next_snap: ScreenSnapshot,
        scrolled: bool,
        saw_explicit_clear: bool,
        saw_abs_cup: bool,
    ) {
        self.shadow = next_snap;
        self.initialized = true;
        if !self.shadow.alt_screen {
            if saw_abs_cup {
                self.primary_relative_mode = false;
            } else if !self.primary_relative_mode && scrolled {
                self.primary_relative_mode = true;
                self.primary_local_max_line = usize::from(self.shadow.rows.saturating_sub(1));
            }
            if saw_explicit_clear {
                self.primary_local_max_line = usize::from(self.shadow.cursor.row);
            } else {
                self.primary_local_max_line = self
                    .primary_local_max_line
                    .max(usize::from(self.shadow.cursor.row))
                    .min(usize::from(self.shadow.rows.saturating_sub(1)));
            }
        }
    }

    pub(super) fn apply_local_update_alt_modal(
        &mut self,
        next_snap: ScreenSnapshot,
        dims_changed: bool,
        overlay: FloatingOverlay,
        rect: OverlayRect,
        displayed: ScreenSnapshot,
        saved_primary_before: ScreenSnapshot,
    ) -> Vec<u8> {
        self.shadow = next_snap;
        self.initialized = true;
        if dims_changed {
            let mut modal_base = ScreenSnapshot::blank(self.shadow.cols, self.shadow.rows);
            modal_base.alt_screen = true;
            if let Some((composed, next_rect)) =
                compose_snapshot_with_overlay(&modal_base, &overlay, 0, self.shadow.rows)
            {
                self.pending_exit_alt_screen = false;
                let out = render_full_clear_and_paint(&composed, self.synchronized_output);
                self.active_overlay = Some(ActiveOverlayState {
                    overlay,
                    mode: OverlayRenderMode::AltScreenModal {
                        rect: next_rect,
                        displayed: composed,
                        saved_primary_before,
                    },
                });
                return out;
            }
            return self.dismiss_alt_modal_to_shadow(&displayed);
        }
        self.active_overlay = Some(ActiveOverlayState {
            overlay,
            mode: OverlayRenderMode::AltScreenModal {
                rect,
                displayed,
                saved_primary_before,
            },
        });
        Vec::new()
    }

    pub(super) fn render_local_full_viewport_overlay(
        &mut self,
        prev_displayed: ScreenSnapshot,
        overlay: FloatingOverlay,
        force_unknown_style: bool,
        passthrough_ansi: &[u8],
    ) -> Vec<u8> {
        let Some((next_displayed, next_rect)) =
            compose_snapshot_with_overlay(&self.shadow, &overlay, 0, self.shadow.rows)
        else {
            let mut out = render_ansi_diff_between_opts(
                &prev_displayed,
                &self.shadow,
                None,
                self.synchronized_output,
                false,
                true,
                force_unknown_style,
            );
            self.append_sanitized_passthrough(&mut out, passthrough_ansi);
            return out;
        };
        let mut out = render_ansi_diff_between_opts(
            &prev_displayed,
            &next_displayed,
            None,
            self.synchronized_output,
            false,
            true,
            force_unknown_style,
        );
        self.append_sanitized_passthrough(&mut out, passthrough_ansi);
        self.active_overlay = Some(ActiveOverlayState {
            overlay,
            mode: OverlayRenderMode::InPlace {
                min_row: 0,
                max_row_excl: self.shadow.rows,
                screen_row_offset: 0,
                rect: next_rect,
                prev_displayed: next_displayed,
            },
        });
        out
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_local_update_transition(
        &mut self,
        before: ScreenSnapshot,
        prev_displayed: ScreenSnapshot,
        overlay: FloatingOverlay,
        screen_row_offset: u16,
        dims_changed: bool,
        effects: FrameEffects,
        passthrough_ansi: &[u8],
    ) -> Vec<u8> {
        let before_alt = before.alt_screen;
        let mut out = Vec::new();
        if dims_changed {
            self.clear_local_tracking();
            self.saved_primary = None;
            self.rendered_saved_primary = None;
            self.pending_primary_resize_resync = false;
            let pending_exit_alt = std::mem::take(&mut self.pending_exit_alt_screen);
            client_screen_decoder_new::emit_overlay_mode_teardown(
                &mut out,
                &prev_displayed,
                &self.shadow,
            );
            if self.shadow.alt_screen {
                if !prev_displayed.alt_screen {
                    self.pending_overlay_resize_repaint = true;
                }
                out.extend_from_slice(&render_full_clear_and_paint(
                    &self.shadow,
                    self.synchronized_output,
                ));
            } else {
                self.pending_overlay_resize_repaint = false;
                self.ever_initialized_primary = true;
                if effects.saw_abs_cup {
                    self.primary_relative_mode = false;
                } else if !self.primary_relative_mode && !effects.scrolled_out.is_empty() {
                    self.primary_relative_mode = true;
                }
                self.primary_local_max_line = usize::from(self.shadow.rows.saturating_sub(1));
                out.extend_from_slice(&render_primary_viewport_repaint(
                    &self.shadow,
                    self.synchronized_output,
                    prev_displayed.alt_screen || pending_exit_alt,
                ));
            }
            self.append_sanitized_passthrough(&mut out, passthrough_ansi);
            out.extend_from_slice(&self.show_overlay(overlay, None));
            return out;
        }
        if prev_displayed.cols == before.cols && prev_displayed.rows == before.rows {
            out.extend_from_slice(&self.render_inplace_snapshot_diff(
                &prev_displayed,
                &before,
                self.synchronized_output,
                false,
            ));
        }
        if self.shadow.alt_screen {
            self.pending_exit_alt_screen = false;
            if !before_alt {
                self.rendered_saved_primary = Some(before.clone());
                self.saved_primary = Some(before);
                self.saved_primary_local_max_line = self.primary_local_max_line;
                self.saved_primary_relative_mode = self.primary_relative_mode;
            }
            self.clear_local_tracking();
            out.extend_from_slice(&render_full_clear_and_paint(
                &self.shadow,
                self.synchronized_output,
            ));
        } else if before_alt {
            let overlay_resize_repaint = std::mem::take(&mut self.pending_overlay_resize_repaint);
            self.pending_exit_alt_screen = false;
            self.primary_relative_mode = self.saved_primary_relative_mode;
            if effects.saw_abs_cup {
                self.primary_relative_mode = false;
            }
            if overlay_resize_repaint || !self.primary_relative_mode {
                self.clear_local_tracking();
                self.rendered_saved_primary = None;
                self.ever_initialized_primary = true;
                self.primary_local_max_line = usize::from(self.shadow.rows.saturating_sub(1));
                out.extend_from_slice(&render_primary_viewport_repaint(
                    &self.shadow,
                    self.synchronized_output,
                    true,
                ));
            } else {
                out.extend_from_slice(&self.restore_primary(&before, effects));
            }
        } else {
            let overlay_resize_repaint = std::mem::take(&mut self.pending_overlay_resize_repaint);
            let pending_exit_alt = std::mem::take(&mut self.pending_exit_alt_screen);
            self.clear_local_tracking();
            if overlay_resize_repaint || pending_exit_alt {
                self.rendered_saved_primary = None;
                self.ever_initialized_primary = true;
                self.primary_local_max_line = usize::from(self.shadow.rows.saturating_sub(1));
                out.extend_from_slice(&render_primary_viewport_repaint(
                    &self.shadow,
                    self.synchronized_output,
                    pending_exit_alt,
                ));
            } else {
                self.primary_local_max_line = active_max_row(&self.shadow)
                    .max(usize::from(self.shadow.cursor.row))
                    .min(usize::from(self.shadow.rows.saturating_sub(1)));
                out.extend_from_slice(&render_primary_mode_only_sync(&before, &self.shadow));
            }
        }
        self.append_sanitized_passthrough(&mut out, passthrough_ansi);
        let cpr_hint =
            if !self.shadow.alt_screen && self.primary_relative_mode && screen_row_offset > 0 {
                Some(screen_row_offset.saturating_add(self.shadow.cursor.row))
            } else {
                None
            };
        out.extend_from_slice(&self.show_overlay(overlay, cpr_hint));
        out
    }
}
