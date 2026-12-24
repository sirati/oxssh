use super::*;

impl ClientScreenDecoder {
    /// Create a new decoder initialized to a blank screen of `size`.
    #[must_use]
    pub fn new(size: WindowSize) -> Self {
        let (cols, rows) = clamp_window_size(size);
        Self {
            shadow: ScreenSnapshot::blank(cols, rows),
            saved_primary: None,
            parser: Processor::new(),
            local_display: None,
            local_saved_primary: None,
            local_scrolled_out: Vec::new(),
            local_cleared_screen: false,
            local_parser: Processor::new(),
            local_style: CellStyle::default(),
            local_input_needs_wrap: false,
            local_style_dirty: false,
            primary_relative_mode: true,
            primary_local_max_line: 0,
            rendered_saved_primary: None,
            saved_primary_local_max_line: 0,
            saved_primary_relative_mode: true,
            ever_initialized_primary: false,
            pending_primary_resize_resync: false,
            pending_overlay_resize_repaint: false,
            pending_exit_alt_screen: false,
            synchronized_output: true,
            initialized: false,
            active_overlay: None,
            passthrough_sanitizer: OxsshExtStripper::new(),
        }
    }

    pub(super) fn append_sanitized_passthrough(&mut self, out: &mut Vec<u8>, raw: &[u8]) {
        if !raw.is_empty() {
            self.passthrough_sanitizer.feed_into(raw, out);
        }
    }

    /// Returns `true` once at least one server frame has been decoded into `self.shadow`.
    #[must_use]
    pub const fn is_initialized(&self) -> bool {
        self.initialized
    }

    /// Builder toggle for wrapping emitted local-terminal updates in Synchronized Output (`?2026h`/`?2026l`).
    #[must_use]
    pub fn with_synchronized_output(mut self, enabled: bool) -> Self {
        self.synchronized_output = enabled;
        self
    }

    /// Enable or disable Synchronized Output wrapping for local terminal output.
    pub fn set_synchronized_output(&mut self, enabled: bool) {
        self.synchronized_output = enabled;
    }

    /// Borrow the client's current decoded shadow [`ScreenSnapshot`].
    #[must_use]
    pub const fn snapshot(&self) -> &ScreenSnapshot {
        &self.shadow
    }

    /// Returns `true` when any floating client overlay (`~?` popup or `~S` stats HUD) is open.
    #[must_use]
    pub const fn has_active_overlay(&self) -> bool {
        self.active_overlay.is_some()
    }

    /// Return the kind of currently active floating overlay, if any.
    #[must_use]
    pub fn active_overlay_kind(&self) -> Option<OverlayKind> {
        self.active_overlay.as_ref().map(|st| st.overlay.kind)
    }

    /// Borrow the currently active [`FloatingOverlay`] definition, if any.
    #[must_use]
    pub fn active_overlay(&self) -> Option<&FloatingOverlay> {
        self.active_overlay.as_ref().map(|st| &st.overlay)
    }

    /// Return the active overlay's 0-based rectangle in **real terminal viewport coordinates**.
    #[must_use]
    pub fn active_overlay_rect_screen(&self) -> Option<OverlayRect> {
        self.active_overlay.as_ref().map(|st| match &st.mode {
            OverlayRenderMode::InPlace {
                rect,
                screen_row_offset,
                ..
            } => rect.offset_rows(*screen_row_offset),
            OverlayRenderMode::AltScreenModal { rect, .. } => *rect,
        })
    }

    /// Returns `true` when the active overlay is displayed on a temporary `\x1b[?1049h` modal.
    #[must_use]
    pub fn overlay_uses_alt_screen_modal(&self) -> bool {
        matches!(
            self.active_overlay,
            Some(ActiveOverlayState {
                mode: OverlayRenderMode::AltScreenModal { .. },
                ..
            })
        )
    }

    /// Returns `true` when the active overlay itself enabled `?1002h` drag tracking on top of
    /// a remote screen that did not request `?1002h`/`?1003h`.
    #[must_use]
    pub fn overlay_enabled_mouse_drag(&self) -> bool {
        let Some(ref st) = self.active_overlay else {
            return false;
        };
        let disp_modes = match &st.mode {
            OverlayRenderMode::InPlace { prev_displayed, .. } => prev_displayed.modes,
            OverlayRenderMode::AltScreenModal { displayed, .. } => displayed.modes,
        };
        disp_modes.mouse_drag && !self.shadow.modes.mouse_drag
    }

    /// Returns `true` when the active overlay itself enabled `?1006h` SGR mouse tracking on top of
    /// a remote screen that did not request `?1006h`.
    #[must_use]
    pub fn overlay_enabled_sgr_mouse(&self) -> bool {
        let Some(ref st) = self.active_overlay else {
            return false;
        };
        let disp_modes = match &st.mode {
            OverlayRenderMode::InPlace { prev_displayed, .. } => prev_displayed.modes,
            OverlayRenderMode::AltScreenModal { displayed, .. } => displayed.modes,
        };
        disp_modes.sgr_mouse && !self.shadow.modes.sgr_mouse
    }

    /// Returns `true` when a one-shot local CPR (`\x1b[6n`) cursor-row probe is helpful to
    /// calibrate mouse coordinates on a partially filled relative primary screen.
    #[must_use]
    pub fn needs_cpr_for_overlay(&self) -> bool {
        self.initialized
            && self.shadow.cols >= MIN_OVERLAY_COLS
            && !self.shadow.alt_screen
            && self.primary_relative_mode
            && (self.primary_local_max_line + 1 < usize::from(self.shadow.rows))
    }

    /// Hit-test a 0-based `(screen_col, screen_row)` mouse coordinate against the active overlay.
    #[must_use]
    pub fn hit_test_overlay(&self, screen_col: u16, screen_row: u16) -> OverlayHit {
        let Some(rect) = self.active_overlay_rect_screen() else {
            return OverlayHit::Outside;
        };
        rect.hit_test(screen_col, screen_row)
    }

    /// Compute safe vertical band `(min_row, max_row_excl, screen_row_offset)` for in-place
    /// overlay compositing on the current screen.
    pub(super) fn compute_inplace_band(
        &self,
        cpr_cursor_row_0based: Option<u16>,
    ) -> (u16, u16, u16) {
        let rows = self.shadow.rows;
        let full_viewport = self.shadow.alt_screen
            || !self.primary_relative_mode
            || (self.primary_local_max_line + 1 >= usize::from(rows));
        if full_viewport {
            return (0, rows, 0);
        }
        let owned_rows = (self.primary_local_max_line + 1).min(usize::from(rows)) as u16;
        if let Some(real_cur_row) = cpr_cursor_row_0based {
            let screen_row_offset = real_cur_row.saturating_sub(self.shadow.cursor.row);
            // Everything from `shadow` row 0 down to the bottom of the terminal is either
            // SSH-owned (`0..owned_rows`) or blank space below the prompt (`owned_rows..safe_rows`).
            let safe_rows = rows.saturating_sub(screen_row_offset).max(owned_rows);
            (0, safe_rows.min(rows), screen_row_offset)
        } else {
            (0, owned_rows.max(1), 0)
        }
    }

    /// Render a pure diff between two same-dimension snapshots on the current screen mode
    /// (zero scroll-off, zero `\x1b[2J`, zero scroll hints across overlay cells).
    pub(super) fn render_inplace_snapshot_diff(
        &mut self,
        from_snap: &ScreenSnapshot,
        to_snap: &ScreenSnapshot,
        synchronized_output: bool,
        force_unknown_style: bool,
    ) -> Vec<u8> {
        if from_snap.cols != to_snap.cols || from_snap.rows != to_snap.rows {
            let mut out = Vec::new();
            emit_overlay_mode_teardown(&mut out, from_snap, to_snap);
            if to_snap.alt_screen {
                out.extend_from_slice(&render_full_clear_and_paint(to_snap, synchronized_output));
                return out;
            }
            self.primary_local_max_line = usize::from(to_snap.rows.saturating_sub(1));
            out.extend_from_slice(&render_primary_viewport_repaint(
                to_snap,
                synchronized_output,
                from_snap.alt_screen,
            ));
            return out;
        }
        if to_snap.alt_screen || !self.primary_relative_mode {
            render_ansi_diff_between_opts(
                from_snap,
                to_snap,
                None,
                synchronized_output,
                false,
                true,
                force_unknown_style,
            )
        } else {
            let rows = usize::from(to_snap.rows);
            let prev_rows: Vec<&[SnapshotCell]> = (0..rows)
                .map(|r| from_snap.row_cells(r as u16).expect("valid row"))
                .collect();
            let after_rows: Vec<&[SnapshotCell]> = (0..rows)
                .map(|r| to_snap.row_cells(r as u16).expect("valid row"))
                .collect();
            let prev_cursor_line = usize::from(from_snap.cursor.row);
            let prev_max = self.primary_local_max_line.max(prev_cursor_line);
            let prev_meta = PrimaryMeta::from_snapshot(from_snap);
            let curr_meta = PrimaryMeta::from_snapshot(to_snap);
            let (bytes, new_max) = render_primary_scroll_preserving_diff(
                &prev_rows,
                prev_cursor_line,
                from_snap.cursor.col,
                prev_max,
                &prev_meta,
                &after_rows,
                usize::from(to_snap.cursor.row),
                to_snap.cursor.col,
                &curr_meta,
                PrimaryDiffOpts {
                    viewport_rows: rows,
                    synchronized_output,
                    enable_horizontal_shift: false,
                    wrap_cursor_hide: true,
                    force_unknown_style,
                    force_reanchor_col: force_unknown_style,
                    emit_all_modes: false,
                    prefix: b"",
                    prefix_resets_cursor: false,
                    prefix_invalidates_style: false,
                },
            );
            self.primary_local_max_line = new_max;
            bytes
        }
    }

    /// Exit a temporary `\x1b[?1049h` modal cleanly onto `self.shadow` without `\x1b[2J` on
    /// primary screens, tearing down overlay mouse/cursor modes.
    pub(super) fn dismiss_alt_modal_to_shadow(&mut self, displayed: &ScreenSnapshot) -> Vec<u8> {
        let mut out = Vec::new();
        if self.synchronized_output {
            out.extend_from_slice(SYNC_OUTPUT_BEGIN);
        }
        emit_overlay_mode_teardown(&mut out, displayed, &self.shadow);
        out.extend_from_slice(b"\x1b[?1049l");
        self.pending_exit_alt_screen = false;
        if self.shadow.alt_screen {
            out.extend_from_slice(&render_full_clear_and_paint(&self.shadow, false));
        } else {
            self.clear_local_tracking();
            self.primary_local_max_line = usize::from(self.shadow.rows.saturating_sub(1));
            out.extend_from_slice(&render_primary_viewport_repaint(&self.shadow, false, false));
        }
        if self.synchronized_output {
            out.extend_from_slice(SYNC_OUTPUT_END);
        }
        out
    }
}

/// Tear down overlay-added mouse tracking (`?1002l`/`?1006l`) and hidden cursor (`?25h`)
/// whenever an overlay snapshot is discarded (e.g. resize to `cols < 12` or dimension change).
pub(super) fn emit_overlay_mode_teardown(
    out: &mut Vec<u8>,
    prev_displayed: &ScreenSnapshot,
    target: &ScreenSnapshot,
) {
    if prev_displayed.modes.mouse_drag && !target.modes.mouse_drag {
        out.extend_from_slice(b"\x1b[?1002l");
    }
    if prev_displayed.modes.sgr_mouse && !target.modes.sgr_mouse {
        out.extend_from_slice(b"\x1b[?1006l");
    }
    if !prev_displayed.cursor.visible && target.cursor.visible {
        out.extend_from_slice(b"\x1b[?25h");
    }
}
