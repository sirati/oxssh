use super::client_screen_decoder_decode_without_overlay::FrameEffects;
use super::*;

mod scrolling;

/// Overlay placement and the last paint, used to undo the overlay before
/// the terminal moves background lines into native scrollback.
pub(super) struct OverlayPlacement {
    pub(super) min_row: u16,
    pub(super) max_row_excl: u16,
    pub(super) screen_row_offset: u16,
    pub(super) overlay: FloatingOverlay,
    pub(super) prev_displayed: ScreenSnapshot,
}

impl ClientScreenDecoder {
    pub(super) fn decode_with_active_overlay(
        &mut self,
        frame: &MotionDiffFrame,
        overlay_state: ActiveOverlayState,
    ) -> Vec<u8> {
        match overlay_state.mode {
            OverlayRenderMode::AltScreenModal {
                rect,
                displayed,
                saved_primary_before,
            } => {
                // Update authoritative `self.shadow` silently in memory while temporary modal is
                // displayed; changes flush seamlessly the instant the modal is dismissed.
                let dims_changed = self.shadow.cols != frame.cols
                    || self.shadow.rows != frame.rows
                    || displayed.cols != frame.cols
                    || displayed.rows != frame.rows;

                self.apply_shadow_frame(frame, dims_changed);
                if dims_changed {
                    let mut modal_base = ScreenSnapshot::blank(frame.cols, frame.rows);
                    modal_base.alt_screen = true;
                    if let Some((composed, next_rect)) = compose_snapshot_with_overlay(
                        &modal_base,
                        &overlay_state.overlay,
                        0,
                        frame.rows,
                    ) {
                        self.pending_exit_alt_screen = false;
                        let out = render_full_clear_and_paint(&composed, self.synchronized_output);
                        self.active_overlay = Some(ActiveOverlayState {
                            overlay: overlay_state.overlay,
                            mode: OverlayRenderMode::AltScreenModal {
                                rect: next_rect,
                                displayed: composed,
                                saved_primary_before,
                            },
                        });
                        return out;
                    }
                    let mut out = self.dismiss_alt_modal_to_shadow(&displayed);
                    self.append_sanitized_passthrough(&mut out, &frame.passthrough_ansi);
                    return out;
                }
                self.active_overlay = Some(ActiveOverlayState {
                    overlay: overlay_state.overlay,
                    mode: OverlayRenderMode::AltScreenModal {
                        rect,
                        displayed,
                        saved_primary_before,
                    },
                });
                Vec::new()
            }
            OverlayRenderMode::InPlace {
                min_row,
                mut max_row_excl,
                mut screen_row_offset,
                rect: prev_rect,
                prev_displayed,
            } => {
                let dims_changed = self.shadow.cols != frame.cols
                    || self.shadow.rows != frame.rows
                    || prev_displayed.cols != frame.cols
                    || prev_displayed.rows != frame.rows;
                let before = self.shadow.clone();
                let before_alt = before.alt_screen;
                let mut overlay = overlay_state.overlay;

                // Fast path: same dimensions, same screen (alt or primary), no full resync.
                if self.initialized && !dims_changed && !frame.full_resync && before_alt == frame.is_alt_screen {
                    let effects = self.apply_shadow_frame(frame, dims_changed);
                    let force_unknown_style = std::mem::take(&mut self.local_style_dirty);

                    // Absolute cursor motion changes primary-screen rendering, but
                    // must not change the saved primary mode during alt-screen use.
                    if !self.shadow.alt_screen
                        && (!frame.block_copies.is_empty() || effects.saw_abs_cup)
                    {
                        self.primary_relative_mode = false;
                    } else if !self.shadow.alt_screen
                        && !self.primary_relative_mode
                        && !effects.scrolled_out.is_empty()
                    {
                        self.primary_relative_mode = true;
                        self.primary_local_max_line =
                            usize::from(self.shadow.rows.saturating_sub(1));
                    }
                    if self.shadow.alt_screen || !self.primary_relative_mode {
                        let Some((next_displayed, next_rect)) = compose_snapshot_with_overlay(
                            &self.shadow,
                            &overlay,
                            0,
                            self.shadow.rows,
                        ) else {
                            let mut out = render_ansi_diff_between_opts(
                                &prev_displayed,
                                &self.shadow,
                                None,
                                self.synchronized_output,
                                false,
                                true,
                                force_unknown_style,
                            );
                            self.append_sanitized_passthrough(&mut out, &frame.passthrough_ansi);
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
                        self.append_sanitized_passthrough(&mut out, &frame.passthrough_ansi);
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
                        return out;
                    }

                    if effects.scrolled_out.is_empty()
                        && !effects.saw_explicit_clear
                        && !effects.saw_clear_saved
                    {
                        // Primary update without shadow overflow: track whether newly appended
                        // lines scrolled a partially filled terminal upward (`overflow > 0`), so
                        // we keep the overlay visually pinned at the exact same screen coordinate
                        // while fixing the lines that moved upward into native scrollback!
                        let owned = (self.primary_local_max_line + 1)
                            .max(active_max_row(&self.shadow) + 1)
                            .max(usize::from(self.shadow.cursor.row) + 1)
                            .min(usize::from(self.shadow.rows))
                            as u16;
                        let overflow = screen_row_offset
                            .saturating_add(owned)
                            .saturating_sub(self.shadow.rows);
                        if overflow > 0 {
                            screen_row_offset = screen_row_offset.saturating_sub(overflow);
                            // Keep overlay pinned visually in place as background rows scroll up!
                            let pinned_col =
                                overlay.anchor.map(|(c, _)| c).unwrap_or(prev_rect.col);
                            let pinned_row = overlay
                                .anchor
                                .map(|(_, r)| r)
                                .unwrap_or(prev_rect.row)
                                .saturating_add(overflow);
                            overlay.anchor = Some((pinned_col, pinned_row));
                        }
                        max_row_excl = max_row_excl.max(owned).min(self.shadow.rows);
                        if owned >= self.shadow.rows {
                            screen_row_offset = 0;
                            max_row_excl = self.shadow.rows;
                        }
                        let Some((next_displayed, next_rect)) = compose_snapshot_with_overlay(
                            &self.shadow,
                            &overlay,
                            min_row,
                            max_row_excl,
                        ) else {
                            let target = self.shadow.clone();
                            let mut out = self.render_inplace_snapshot_diff(
                                &prev_displayed,
                                &target,
                                self.synchronized_output,
                                force_unknown_style,
                            );
                            self.append_sanitized_passthrough(&mut out, &frame.passthrough_ansi);
                            return out;
                        };
                        let mut out = self.render_inplace_snapshot_diff(
                            &prev_displayed,
                            &next_displayed,
                            self.synchronized_output,
                            force_unknown_style,
                        );
                        self.append_sanitized_passthrough(&mut out, &frame.passthrough_ansi);
                        self.active_overlay = Some(ActiveOverlayState {
                            overlay,
                            mode: OverlayRenderMode::InPlace {
                                min_row,
                                max_row_excl,
                                screen_row_offset,
                                rect: next_rect,
                                prev_displayed: next_displayed,
                            },
                        });
                        return out;
                    }

                    let placement = OverlayPlacement {
                        min_row,
                        max_row_excl,
                        screen_row_offset,
                        overlay,
                        prev_displayed,
                    };
                    return self.scroll_with_overlay(
                        &frame.passthrough_ansi,
                        placement,
                        before,
                        effects,
                        force_unknown_style,
                    );
                }

                // Transition path (`alt_screen` switch, `dims_changed`, or `full_resync`):
                // cleanly restore or repaint the screen, then re-composite the overlay!
                let mut out = Vec::new();
                if self.initialized
                    && !dims_changed
                    && prev_displayed.cols == before.cols
                    && prev_displayed.rows == before.rows
                {
                    out.extend_from_slice(&self.render_inplace_snapshot_diff(
                        &prev_displayed,
                        &before,
                        self.synchronized_output,
                        false,
                    ));
                    out.extend_from_slice(&self.decode_without_overlay(frame));
                } else {
                    self.clear_local_tracking();
                    self.saved_primary = None;
                    self.rendered_saved_primary = None;
                    self.pending_primary_resize_resync = false;
                    let pending_exit_alt = std::mem::take(&mut self.pending_exit_alt_screen);
                    let effects = self.apply_shadow_frame(frame, true);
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
                        if !frame.block_copies.is_empty() || effects.saw_abs_cup {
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
                    self.append_sanitized_passthrough(&mut out, &frame.passthrough_ansi);
                }
                let cpr_hint = if !dims_changed
                    && !self.shadow.alt_screen
                    && self.primary_relative_mode
                    && screen_row_offset > 0
                {
                    Some(screen_row_offset.saturating_add(self.shadow.cursor.row))
                } else {
                    None
                };
                out.extend_from_slice(&self.show_overlay(overlay, cpr_hint));
                out
            }
        }
    }
}
