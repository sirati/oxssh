use super::*;

impl ScreenDiffEngine {
    /// Render a scroll-preserving primary-screen ANSI delta from `prev_opt` (at
    /// `prev_scroll_total`, `prev_max_line_abs`) into `current` (at `delta.curr_scroll`),
    /// capturing all newly scrolled-off primary scrollback rows so every scrolled line
    /// enters the local terminal's scrollback cleanly via genuine `\r\n`.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn render_primary_stream_delta(
        &self,
        prev_opt: Option<&ScreenSnapshot>,
        prev_meta: &PrimaryMeta,
        prev_scroll_total: u64,
        prev_max_line_abs: u64,
        current: &ScreenSnapshot,
        delta: PrimaryEpochDelta,
        synchronized_output: bool,
        enable_horizontal_shift: bool,
        wrap_cursor_hide: bool,
        emit_all_modes: bool,
        alt_exit: bool,
    ) -> (Vec<u8>, u64) {
        let cols = usize::from(current.cols);
        let rows = usize::from(current.rows);
        let curr_meta = PrimaryMeta::from_snapshot(current);

        // Explicit remote `clear` (`\x1b[2J\x1b[H` or `\x1bc`): honor cleanly and reset anchor.
        if delta.saw_clear {
            let mut prefix = Vec::with_capacity(24);
            if alt_exit {
                prefix.extend_from_slice(b"\x1b[?1049l");
            }
            if delta.saw_clear_saved {
                prefix.extend_from_slice(b"\x1b[3J");
            }
            prefix.extend_from_slice(b"\x1b[m\x1b[2J\x1b[H");

            let blank_row = vec![SnapshotCell::default(); cols];
            let prev_rows: Vec<&[SnapshotCell]> = vec![blank_row.as_slice(); rows];
            let curr_rows: Vec<&[SnapshotCell]> = (0..rows)
                .map(|r| current.row_cells(r as u16).expect("valid row"))
                .collect();

            let (bytes, new_max_rel) = render_primary_scroll_preserving_diff(
                &prev_rows,
                0,
                0,
                0,
                prev_meta,
                &curr_rows,
                usize::from(current.cursor.row),
                current.cursor.col,
                &curr_meta,
                PrimaryDiffOpts {
                    viewport_rows: rows,
                    synchronized_output,
                    enable_horizontal_shift: false,
                    wrap_cursor_hide,
                    force_unknown_style: false,
                    force_reanchor_col: false,
                    emit_all_modes,
                    prefix: &prefix,
                    prefix_resets_cursor: true,
                    prefix_invalidates_style: false,
                },
            );
            return (bytes, delta.curr_scroll.saturating_add(new_max_rel as u64));
        }

        let mut prefix = Vec::with_capacity(16);
        if alt_exit {
            prefix.extend_from_slice(b"\x1b[?1049l");
        }
        if delta.saw_clear_saved {
            prefix.extend_from_slice(b"\x1b[3J");
        }

        let blank_row = vec![SnapshotCell::default(); cols];
        let prev_rows_vec: Vec<&[SnapshotCell]> = match prev_opt {
            Some(prev) if prev.cols == current.cols && prev.rows == current.rows => (0..rows)
                .map(|r| prev.row_cells(r as u16).expect("valid row"))
                .collect(),
            _ => vec![blank_row.as_slice(); rows],
        };
        let (prev_cursor_line, prev_cursor_col, prev_max_rel) = match prev_opt {
            Some(prev) if prev.cols == current.cols && prev.rows == current.rows => {
                let c_row = usize::from(prev.cursor.row);
                let max_rel = (prev_max_line_abs.saturating_sub(prev_scroll_total) as usize)
                    .max(c_row)
                    .min(rows.saturating_sub(1));
                (c_row, prev.cursor.col, max_rel)
            }
            _ => (0, 0, 0),
        };

        let scroll_delta = delta.curr_scroll.saturating_sub(prev_scroll_total) as usize;
        let avail_hist = self.mirror.history_size();

        if scroll_delta == 0 {
            let curr_rows: Vec<&[SnapshotCell]> = (0..rows)
                .map(|r| current.row_cells(r as u16).expect("valid row"))
                .collect();
            let (bytes, new_max_rel) = render_primary_scroll_preserving_diff(
                &prev_rows_vec,
                prev_cursor_line,
                prev_cursor_col,
                prev_max_rel,
                prev_meta,
                &curr_rows,
                usize::from(current.cursor.row),
                current.cursor.col,
                &curr_meta,
                PrimaryDiffOpts {
                    viewport_rows: rows,
                    synchronized_output,
                    enable_horizontal_shift,
                    wrap_cursor_hide,
                    force_unknown_style: false,
                    force_reanchor_col: false,
                    emit_all_modes,
                    prefix: &prefix,
                    prefix_resets_cursor: false,
                    prefix_invalidates_style: alt_exit,
                },
            );
            return (bytes, prev_scroll_total.saturating_add(new_max_rel as u64));
        }

        if scroll_delta <= avail_hist && scroll_delta <= MAX_PRIMARY_SCROLL_DELTA_LINES {
            let mut scrolled_owned: Vec<Vec<SnapshotCell>> = Vec::with_capacity(scroll_delta);
            for lines_above in (1..=scroll_delta).rev() {
                if let Some(row_cells) = self.mirror.scrollback_row_cells(lines_above) {
                    scrolled_owned.push(row_cells);
                } else {
                    scrolled_owned.push(blank_row.clone());
                }
            }
            let mut curr_rows: Vec<&[SnapshotCell]> =
                Vec::with_capacity(scrolled_owned.len() + rows);
            for row in &scrolled_owned {
                curr_rows.push(row.as_slice());
            }
            for r in 0..rows {
                curr_rows.push(current.row_cells(r as u16).expect("valid row"));
            }
            let curr_cursor_line = scrolled_owned.len() + usize::from(current.cursor.row);

            let (bytes, new_max_rel) = render_primary_scroll_preserving_diff(
                &prev_rows_vec,
                prev_cursor_line,
                prev_cursor_col,
                prev_max_rel,
                prev_meta,
                &curr_rows,
                curr_cursor_line,
                current.cursor.col,
                &curr_meta,
                PrimaryDiffOpts {
                    viewport_rows: rows,
                    synchronized_output,
                    enable_horizontal_shift,
                    wrap_cursor_hide,
                    force_unknown_style: false,
                    force_reanchor_col: false,
                    emit_all_modes,
                    prefix: &prefix,
                    prefix_resets_cursor: false,
                    prefix_invalidates_style: alt_exit,
                },
            );
            return (bytes, prev_scroll_total.saturating_add(new_max_rel as u64));
        }

        // Flood cap: preserve existing `0..=prev_max_rel` untouched so they scroll cleanly
        // into local scrollback, then append the newest `keep` scrolled lines + all visible rows.
        let keep = scroll_delta
            .min(avail_hist)
            .min(MAX_PRIMARY_SCROLL_DELTA_LINES);
        let prefix_keep_count = if prev_opt.is_some() {
            (prev_max_rel + 1).min(prev_rows_vec.len())
        } else {
            0
        };
        let mut scrolled_owned: Vec<Vec<SnapshotCell>> = Vec::with_capacity(keep);
        for lines_above in (1..=keep).rev() {
            if let Some(row_cells) = self.mirror.scrollback_row_cells(lines_above) {
                scrolled_owned.push(row_cells);
            } else {
                scrolled_owned.push(blank_row.clone());
            }
        }
        let mut curr_rows: Vec<&[SnapshotCell]> =
            Vec::with_capacity(prefix_keep_count + scrolled_owned.len() + rows);
        for row in prev_rows_vec.iter().take(prefix_keep_count) {
            curr_rows.push(row);
        }
        for row in &scrolled_owned {
            curr_rows.push(row.as_slice());
        }
        for r in 0..rows {
            curr_rows.push(current.row_cells(r as u16).expect("valid row"));
        }
        let curr_cursor_line =
            prefix_keep_count + scrolled_owned.len() + usize::from(current.cursor.row);

        let (bytes, _) = render_primary_scroll_preserving_diff(
            &prev_rows_vec,
            prev_cursor_line,
            prev_cursor_col,
            prev_max_rel,
            prev_meta,
            &curr_rows,
            curr_cursor_line,
            current.cursor.col,
            &curr_meta,
            PrimaryDiffOpts {
                viewport_rows: rows,
                synchronized_output,
                enable_horizontal_shift: false,
                wrap_cursor_hide,
                force_unknown_style: false,
                force_reanchor_col: false,
                emit_all_modes,
                prefix: &prefix,
                prefix_resets_cursor: false,
                prefix_invalidates_style: alt_exit,
            },
        );
        let max_abs = delta
            .curr_scroll
            .saturating_add(active_max_row(current) as u64);
        (bytes, max_abs)
    }

    /// Cached per-row splitmix64 content hashes for the last emitted shadow snapshot.
    #[must_use]
    pub fn last_row_hashes(&self) -> &[u64] {
        &self.last_row_hashes
    }

    /// Borrow the underlying [`TerminalMirror`].
    #[must_use]
    pub const fn mirror(&self) -> &TerminalMirror {
        &self.mirror
    }

    /// Number of raw PTY bytes ingested since the last diff or resync was emitted.
    #[must_use]
    pub const fn dirty_bytes_since_emit(&self) -> usize {
        self.dirty_bytes_since_emit
    }

    /// Total raw PTY bytes ingested over the lifetime of this engine.
    #[must_use]
    pub const fn raw_bytes_in(&self) -> u64 {
        self.raw_bytes_in
    }

    /// Total compressed ANSI diff / motion / resync bytes emitted over the lifetime of this engine.
    #[must_use]
    pub const fn diff_bytes_out(&self) -> u64 {
        self.diff_bytes_out
    }
}
