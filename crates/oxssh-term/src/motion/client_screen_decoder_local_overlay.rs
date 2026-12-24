use super::client_screen_decoder_decode_with_active_overlay::OverlayPlacement;
use super::client_screen_decoder_decode_without_overlay::FrameEffects;
use super::*;

mod transitions;

impl ClientScreenDecoder {
    /// Construct an already-initialized [`ClientScreenDecoder`] directly from a local viewport
    /// [`ScreenSnapshot`] (e.g. captured by [`LocalViewportMirror`] when `screen_diff=no`),
    /// enabling lossless in-place floating overlay compositing and cell restoration without
    /// enabling server-side `ScreenDiff`.
    #[must_use]
    pub fn from_local_snapshot(
        snap: ScreenSnapshot,
        primary_relative_mode: bool,
        primary_local_max_line: usize,
    ) -> Self {
        Self::from_local_snapshot_with_saved_primary(
            snap,
            None,
            primary_relative_mode,
            primary_local_max_line,
        )
    }

    /// Variant of [`Self::from_local_snapshot`] that also preserves the pre-alt-screen primary
    /// snapshot so exiting alt-screen (`\x1b[?1049l`) while an overlay is open restores primary
    /// rows cleanly.
    #[must_use]
    pub fn from_local_snapshot_with_saved_primary(
        snap: ScreenSnapshot,
        saved_primary: Option<ScreenSnapshot>,
        primary_relative_mode: bool,
        primary_local_max_line: usize,
    ) -> Self {
        let rows = usize::from(snap.rows);
        let max_row_idx = rows.saturating_sub(1);
        let clamped_max_line = if snap.alt_screen {
            primary_local_max_line.min(max_row_idx)
        } else {
            primary_local_max_line
                .max(usize::from(snap.cursor.row))
                .min(max_row_idx)
        };
        let ever_initialized_primary = !snap.alt_screen || saved_primary.is_some();
        Self {
            shadow: snap,
            saved_primary: saved_primary.clone(),
            parser: Processor::new(),
            local_display: None,
            local_saved_primary: None,
            local_scrolled_out: Vec::new(),
            local_cleared_screen: false,
            local_parser: Processor::new(),
            local_style: CellStyle::default(),
            local_input_needs_wrap: false,
            local_style_dirty: false,
            primary_relative_mode,
            primary_local_max_line: clamped_max_line,
            rendered_saved_primary: saved_primary,
            saved_primary_local_max_line: clamped_max_line,
            saved_primary_relative_mode: primary_relative_mode,
            ever_initialized_primary,
            pending_primary_resize_resync: false,
            pending_overlay_resize_repaint: false,
            pending_exit_alt_screen: false,
            synchronized_output: true,
            initialized: true,
            active_overlay: None,
            passthrough_sanitizer: OxsshExtStripper::new(),
        }
    }

    /// Apply an authoritative local viewport snapshot update (produced from raw PTY `SessionData`
    /// while `screen_diff=no`) behind an active floating overlay and emit minimal atomic ANSI
    /// keeping the overlay pinned and scrollback uncorrupted.
    ///
    /// When no overlay is active, updates `self.shadow` silently and returns an empty buffer.
    pub fn apply_local_snapshot_update(
        &mut self,
        next_snap: ScreenSnapshot,
        scrolled_out: Vec<Vec<SnapshotCell>>,
        saw_explicit_clear: bool,
        saw_clear_saved: bool,
        saw_abs_cup: bool,
        passthrough_ansi: &[u8],
    ) -> Vec<u8> {
        let Some(overlay_state) = self.active_overlay.take() else {
            self.sync_local_shadow_without_overlay(
                next_snap,
                !scrolled_out.is_empty(),
                saw_explicit_clear,
                saw_abs_cup,
            );
            return Vec::new();
        };

        let effects = FrameEffects {
            scrolled_out,
            saw_abs_cup,
            saw_explicit_clear,
            saw_clear_saved,
        };
        match overlay_state.mode {
            OverlayRenderMode::AltScreenModal {
                rect,
                displayed,
                saved_primary_before,
            } => {
                let was_initialized = self.initialized;
                let dims_changed = !was_initialized
                    || self.shadow.cols != next_snap.cols
                    || self.shadow.rows != next_snap.rows
                    || displayed.cols != next_snap.cols
                    || displayed.rows != next_snap.rows;
                self.apply_local_update_alt_modal(
                    next_snap,
                    dims_changed,
                    overlay_state.overlay,
                    rect,
                    displayed,
                    saved_primary_before,
                )
            }
            OverlayRenderMode::InPlace {
                min_row,
                mut max_row_excl,
                mut screen_row_offset,
                rect: prev_rect,
                prev_displayed,
            } => {
                let was_initialized = self.initialized;
                let dims_changed = self.shadow.cols != next_snap.cols
                    || self.shadow.rows != next_snap.rows
                    || prev_displayed.cols != next_snap.cols
                    || prev_displayed.rows != next_snap.rows;
                let before = self.shadow.clone();
                let before_alt = before.alt_screen;
                let mut overlay = overlay_state.overlay;
                self.shadow = next_snap;
                self.initialized = true;

                if !was_initialized || dims_changed || before_alt != self.shadow.alt_screen {
                    return self.apply_local_update_transition(
                        before,
                        prev_displayed,
                        overlay,
                        screen_row_offset,
                        dims_changed || !was_initialized,
                        effects,
                        passthrough_ansi,
                    );
                }

                let force_unknown_style = std::mem::take(&mut self.local_style_dirty);
                if !self.shadow.alt_screen && effects.saw_abs_cup {
                    self.primary_relative_mode = false;
                } else if !self.shadow.alt_screen
                    && !self.primary_relative_mode
                    && !effects.scrolled_out.is_empty()
                {
                    self.primary_relative_mode = true;
                    self.primary_local_max_line = usize::from(self.shadow.rows.saturating_sub(1));
                }
                if self.shadow.alt_screen || !self.primary_relative_mode {
                    return self.render_local_full_viewport_overlay(
                        prev_displayed,
                        overlay,
                        force_unknown_style,
                        passthrough_ansi,
                    );
                }

                if effects.scrolled_out.is_empty()
                    && !effects.saw_explicit_clear
                    && !effects.saw_clear_saved
                {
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
                        let pinned_col = overlay.anchor.map(|(c, _)| c).unwrap_or(prev_rect.col);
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
                        self.append_sanitized_passthrough(&mut out, passthrough_ansi);
                        return out;
                    };
                    let mut out = self.render_inplace_snapshot_diff(
                        &prev_displayed,
                        &next_displayed,
                        self.synchronized_output,
                        force_unknown_style,
                    );
                    self.append_sanitized_passthrough(&mut out, passthrough_ansi);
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
                self.scroll_with_overlay(
                    passthrough_ansi,
                    placement,
                    before,
                    effects,
                    force_unknown_style,
                )
            }
        }
    }
}
