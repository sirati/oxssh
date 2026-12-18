use super::*;

impl ScreenDiffEngine {
    /// Render a complete self-contained full-resync [`MotionDiffFrame`] including
    /// all active custom modes and any queued passthrough escape sequences.
    pub fn render_full_resync_motion_frame(&mut self) -> MotionDiffFrame {
        let prev_sync = self.synchronized_output;
        self.synchronized_output = false;
        let residual_ansi = self.render_full_resync_inner(0, false);
        self.synchronized_output = prev_sync;
        let passthrough_ansi = self.passthrough.render_resync_and_take_pending();
        MotionDiffFrame {
            full_resync: true,
            cols: self.mirror.cols(),
            rows: self.mirror.rows(),
            is_alt_screen: self.mirror.is_alt_screen(),
            block_copies: Vec::new(),
            residual_ansi,
            passthrough_ansi,
        }
    }

    /// Render a complete self-contained resync stream (optionally prepending up to
    /// `include_scrollback_lines` of scrollback history above the viewport) for
    /// seamless client reconnects after outages or ring buffer truncation.
    pub fn render_full_resync(&mut self, include_scrollback_lines: usize) -> Vec<u8> {
        self.render_full_resync_inner(include_scrollback_lines, true)
    }

    pub(super) fn render_full_resync_inner(
        &mut self,
        include_scrollback_lines: usize,
        include_passthrough: bool,
    ) -> Vec<u8> {
        let current = self.mirror.snapshot();
        self.dirty_bytes_since_emit = 0;
        self.needs_clear = false;
        let delta = self.inspect_primary_epochs(&current);
        let was_alt = self.last_sent.as_ref().is_some_and(|s| s.alt_screen);

        let mut out = if current.alt_screen {
            self.saved_primary_sent = Some(ScreenSnapshot::blank(current.cols, current.rows));
            self.saved_primary_scroll_total = delta.curr_scroll;
            self.saved_primary_max_line = delta.curr_scroll;
            self.saved_primary_abs_mode = self.primary_abs_mode;
            render_full_clear_and_paint(&current, self.synchronized_output)
        } else {
            self.saved_primary_sent = None;
            if !self.primary_abs_mode {
                let cols = usize::from(current.cols);
                let rows = usize::from(current.rows);
                let curr_meta = PrimaryMeta::from_snapshot(&current);
                let scrollback_count = if include_scrollback_lines > 0 {
                    self.mirror.history_size().min(include_scrollback_lines)
                } else {
                    0
                };

                // Fresh blank primary session with default modes: emit zero bytes so connecting
                // NEVER emits `\x1b[2J`, `\x1b[H`, `\x1b[?1049l`, or blank-line gaps!
                if !was_alt
                    && scrollback_count == 0
                    && snapshot_is_all_blank(&current)
                    && current.cursor.row == 0
                    && current.cursor.col == 0
                    && curr_meta == PrimaryMeta::default()
                {
                    Vec::new()
                } else {
                    let blank_row = vec![SnapshotCell::default(); cols];
                    let mut scrolled_owned: Vec<Vec<SnapshotCell>> =
                        Vec::with_capacity(scrollback_count);
                    for lines_above in (1..=scrollback_count).rev() {
                        if let Some(row_cells) = self.mirror.scrollback_row_cells(lines_above) {
                            scrolled_owned.push(row_cells);
                        } else {
                            scrolled_owned.push(blank_row.clone());
                        }
                    }

                    let visible_count = if scrollback_count > 0 {
                        rows
                    } else {
                        active_max_row(&current) + 1
                    };
                    let mut curr_rows: Vec<&[SnapshotCell]> =
                        Vec::with_capacity(scrollback_count + visible_count);
                    for row in &scrolled_owned {
                        curr_rows.push(row.as_slice());
                    }
                    for r in 0..visible_count {
                        curr_rows.push(current.row_cells(r as u16).expect("valid row"));
                    }
                    let prev_rows: Vec<&[SnapshotCell]> =
                        vec![blank_row.as_slice(); curr_rows.len()];
                    let prefix: &[u8] = if was_alt { b"\x1b[?1049l" } else { b"" };
                    let (bytes, _) = render_primary_scroll_preserving_diff_with_min_alloc(
                        &prev_rows,
                        0,
                        0,
                        0,
                        &PrimaryMeta::default(),
                        &curr_rows,
                        scrollback_count + usize::from(current.cursor.row),
                        current.cursor.col,
                        &curr_meta,
                        if scrollback_count > 0 {
                            scrollback_count + rows.saturating_sub(1)
                        } else {
                            0
                        },
                        PrimaryDiffOpts {
                            viewport_rows: rows,
                            synchronized_output: self.synchronized_output,
                            enable_horizontal_shift: false,
                            wrap_cursor_hide: true,
                            force_unknown_style: false,
                            force_reanchor_col: false,
                            emit_all_modes: true,
                            prefix,
                            prefix_resets_cursor: false,
                            prefix_invalidates_style: was_alt,
                        },
                    );
                    bytes
                }
            } else {
                // Primary Absolute Viewport mode: repaint every row in place via CUP + EL
                // (NEVER emitting `\x1b[2J` on primary screen!).
                render_primary_viewport_repaint(&current, self.synchronized_output, was_alt)
            }
        };

        if include_passthrough {
            let pt = self.passthrough.render_resync_and_take_pending();
            if !pt.is_empty() {
                out.extend_from_slice(&pt);
            }
        }

        let max_abs = delta
            .curr_scroll
            .saturating_add(active_max_row(&current) as u64);
        self.commit_primary_epochs(delta, Some(max_abs));
        self.diff_bytes_out = self.diff_bytes_out.saturating_add(out.len() as u64);
        self.last_row_hashes = current.compute_row_hashes();
        self.last_sent = Some(current);
        out
    }
}
