use super::*;

impl ClientScreenDecoder {
    /// Open (or replace) a floating client overlay on top of the live terminal buffer.
    ///
    /// Returns the minimal ANSI bytes to paint the overlay cleanly onto the local terminal.
    pub fn show_overlay(
        &mut self,
        overlay: FloatingOverlay,
        cpr_cursor_row_0based: Option<u16>,
    ) -> Vec<u8> {
        if !self.initialized {
            return Vec::new();
        }
        let mut out = Vec::new();
        if self.active_overlay.is_some() {
            out.extend_from_slice(&self.dismiss_overlay());
        }

        let base_displayed = self
            .local_display
            .clone()
            .unwrap_or_else(|| self.shadow.clone());
        let force_unknown_style = self.local_display.is_some() || self.local_style_dirty;

        let rows = self.shadow.rows;
        let full_viewport = self.shadow.alt_screen
            || !self.primary_relative_mode
            || (self.primary_local_max_line + 1 >= usize::from(rows));
        let (min_row, max_row_excl, screen_row_offset) =
            self.compute_inplace_band(cpr_cursor_row_0based);
        let safe_h = max_row_excl.saturating_sub(min_row);
        let desired_h = overlay.desired_height(rows);

        // For `HelpModal` (`~?`) on a partially filled primary screen where fewer safe rows exist
        // than the modal height (cursor near bottom of a terminal filled with pre-SSH output),
        // use a lossless temporary `\x1b[?1049h` modal so pre-SSH lines above the prompt are
        // never overwritten. Whenever `safe_h >= desired_h`, use full live-background `InPlace`!
        if overlay.kind == OverlayKind::HelpModal && !full_viewport && safe_h < desired_h {
            let mut modal_base = ScreenSnapshot::blank(self.shadow.cols, self.shadow.rows);
            modal_base.alt_screen = true;
            let Some((composed, rect)) =
                compose_snapshot_with_overlay(&modal_base, &overlay, 0, rows)
            else {
                return out;
            };
            out.extend_from_slice(&render_full_clear_and_paint(
                &composed,
                self.synchronized_output,
            ));
            self.active_overlay = Some(ActiveOverlayState {
                overlay,
                mode: OverlayRenderMode::AltScreenModal {
                    rect,
                    displayed: composed,
                    saved_primary_before: self.shadow.clone(),
                },
            });
            return out;
        }

        let Some((composed, rect)) =
            compose_snapshot_with_overlay(&self.shadow, &overlay, min_row, max_row_excl)
        else {
            return out;
        };

        out.extend_from_slice(&self.render_inplace_snapshot_diff(
            &base_displayed,
            &composed,
            self.synchronized_output,
            force_unknown_style,
        ));
        self.clear_local_tracking();
        self.active_overlay = Some(ActiveOverlayState {
            overlay,
            mode: OverlayRenderMode::InPlace {
                min_row,
                max_row_excl,
                screen_row_offset,
                rect,
                prev_displayed: composed,
            },
        });
        out
    }

    /// Update the active overlay's content (e.g. live 500 ms RTT/packet-drop refresh), preserving
    /// its dragged anchor and emitting only changed cells with zero flicker.
    pub fn update_overlay(&mut self, mut next_overlay: FloatingOverlay) -> Vec<u8> {
        let Some(mut state) = self.active_overlay.take() else {
            return Vec::new();
        };
        if next_overlay.anchor.is_none() {
            next_overlay.anchor = state.overlay.anchor;
        }
        if !self.initialized {
            state.overlay = next_overlay;
            self.active_overlay = Some(state);
            return Vec::new();
        }
        match state.mode {
            OverlayRenderMode::InPlace {
                mut min_row,
                mut max_row_excl,
                mut screen_row_offset,
                rect: prev_rect,
                prev_displayed,
            } => {
                let dims_mismatch = prev_displayed.cols != self.shadow.cols
                    || prev_displayed.rows != self.shadow.rows;
                let base = if dims_mismatch {
                    let (new_min, new_max, new_off) = self.compute_inplace_band(None);
                    min_row = new_min;
                    max_row_excl = new_max;
                    screen_row_offset = new_off;
                    self.shadow.clone()
                } else {
                    // Allow a compact badge on a fresh primary shell to auto-expand smoothly once
                    // enough SSH-owned rows have accumulated!
                    let owned_rows =
                        (self.primary_local_max_line + 1).min(usize::from(self.shadow.rows)) as u16;
                    if self.shadow.alt_screen || !self.primary_relative_mode {
                        max_row_excl = self.shadow.rows;
                    } else {
                        max_row_excl = max_row_excl.max(owned_rows).min(self.shadow.rows);
                    }
                    // Preserve any local-only cells/cursor outside `prev_rect` (e.g. live
                    // `LocalReadline` typing) while restoring `prev_rect` from `self.shadow` so
                    // 600 ms stats refreshes or HUD drags never erase what the user is typing!
                    let mut base = prev_displayed.clone();
                    restore_rect_from_shadow(&mut base, &self.shadow, prev_rect);
                    base.modes = self.shadow.modes;
                    base.cursor.visible = self.shadow.cursor.visible;
                    base
                };
                let Some((composed, rect)) = compose_snapshot_with_overlay(
                    &base,
                    &next_overlay,
                    min_row,
                    max_row_excl,
                ) else {
                    let restore = self.render_inplace_snapshot_diff(
                        &prev_displayed,
                        &base,
                        self.synchronized_output,
                        false,
                    );
                    return restore;
                };
                let bytes = self.render_inplace_snapshot_diff(
                    &prev_displayed,
                    &composed,
                    self.synchronized_output,
                    false,
                );
                state.overlay = next_overlay;
                state.mode = OverlayRenderMode::InPlace {
                    min_row,
                    max_row_excl,
                    screen_row_offset,
                    rect,
                    prev_displayed: composed,
                };
                self.active_overlay = Some(state);
                bytes
            }
            OverlayRenderMode::AltScreenModal {
                displayed,
                saved_primary_before,
                ..
            } => {
                let mut modal_base = ScreenSnapshot::blank(self.shadow.cols, self.shadow.rows);
                modal_base.alt_screen = true;
                let Some((composed, rect)) =
                    compose_snapshot_with_overlay(&modal_base, &next_overlay, 0, self.shadow.rows)
                else {
                    return self.dismiss_alt_modal_to_shadow(&displayed);
                };
                let bytes = if displayed.cols != composed.cols || displayed.rows != composed.rows {
                    render_full_clear_and_paint(&composed, self.synchronized_output)
                } else {
                    render_ansi_diff_between_opts(
                        &displayed,
                        &composed,
                        None,
                        self.synchronized_output,
                        false,
                        true,
                        false,
                    )
                };
                self.active_overlay = Some(ActiveOverlayState {
                    overlay: next_overlay,
                    mode: OverlayRenderMode::AltScreenModal {
                        rect,
                        displayed: composed,
                        saved_primary_before,
                    },
                });
                bytes
            }
        }
    }

    /// Move the active floating overlay to `(screen_col, screen_row)` (0-based viewport top-left)
    /// during mouse dragging, restoring uncovered background cells in one atomic frame.
    pub fn move_overlay_to(&mut self, screen_col: u16, screen_row: u16) -> Vec<u8> {
        let Some(ref mut state) = self.active_overlay else {
            return Vec::new();
        };
        let local_row = match &state.mode {
            OverlayRenderMode::InPlace {
                screen_row_offset, ..
            } => screen_row.saturating_sub(*screen_row_offset),
            OverlayRenderMode::AltScreenModal { .. } => screen_row,
        };
        let mut next = state.overlay.clone();
        next.anchor = Some((screen_col, local_row));
        self.update_overlay(next)
    }
}

/// Restore cells covered by `rect` (plus 1-col horizontal wide-glyph edge neighbors) in `dst`
/// from the server-authoritative `shadow` snapshot, leaving all other cells untouched.
fn restore_rect_from_shadow(dst: &mut ScreenSnapshot, shadow: &ScreenSnapshot, rect: OverlayRect) {
    let col_start = rect.col.saturating_sub(1);
    let col_end = rect.col.saturating_add(rect.width).saturating_add(1).min(dst.cols).min(shadow.cols);
    let row_end = rect.row.saturating_add(rect.height).min(dst.rows).min(shadow.rows);
    for r in rect.row..row_end {
        for c in col_start..col_end {
            if let (Some(src_cell), Some(dst_cell)) = (shadow.cell(c, r), dst.cell_mut(c, r)) {
                *dst_cell = *src_cell;
            }
        }
    }
}
