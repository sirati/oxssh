use super::*;

impl LocalEchoPredictor {
    /// Resize the confirmed terminal mirror and clear all speculative overlays cleanly.
    pub fn on_resize(&mut self, size: WindowSize) {
        self.confirmed.resize(size);
        self.pending.clear();
        self.unconfirmed_probes.clear();
        self.rendered_overlays.clear();
        self.rendered_cells.clear();
        self.predicted_cursor = None;
        self.epoch = self.epoch.wrapping_add(1);
        self.epoch_confirmed = false;
    }

    pub(super) fn bump_epoch_unconfirmed(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
        self.epoch_confirmed = false;
        self.unconfirmed_probes.clear();
    }

    /// Reconcile `self.pending` and `self.unconfirmed_probes` against `pre_snap -> post_snap`.
    pub(super) fn reconcile_queues(
        &mut self,
        pre_snap: &ScreenSnapshot,
        post_snap: &ScreenSnapshot,
    ) {
        // First, attempt to match a prefix of active `pending` predictions (longest first).
        if !self.pending.is_empty() {
            if let Some(matched) = find_longest_matching_prefix(&self.pending, pre_snap, post_snap)
            {
                let mut confirmed_printable = false;
                for _ in 0..matched {
                    if let Some(PredictedOp::InsertChar { epoch, .. }) = self.pending.pop_front()
                        && epoch == self.epoch
                    {
                        confirmed_printable = true;
                    }
                }
                if confirmed_printable {
                    self.epoch_confirmed = true;
                }
                return;
            }

            // Server output diverged from pending predictions (e.g., tab completion,
            // shell rewrite, masked `*`, or unsolicited output). Roll back cleanly.
            self.pending.clear();
            self.unconfirmed_probes.clear();
            self.epoch = self.epoch.wrapping_add(1);
            self.epoch_confirmed = false;
            return;
        }

        // Next, check if `unconfirmed_probes` matched (confirms the current epoch!).
        if !self.unconfirmed_probes.is_empty() {
            if let Some(matched) =
                find_longest_matching_prefix(&self.unconfirmed_probes, pre_snap, post_snap)
            {
                let mut confirmed_in_epoch = false;
                for _ in 0..matched {
                    if let Some(PredictedOp::InsertChar { epoch, .. }) =
                        self.unconfirmed_probes.pop_front()
                        && epoch == self.epoch
                    {
                        confirmed_in_epoch = true;
                    }
                }
                if confirmed_in_epoch {
                    self.epoch_confirmed = true;
                }
                return;
            }

            // Server output did not match the user's probed input (e.g., `*` mask or prompt change).
            self.unconfirmed_probes.clear();
            self.epoch = self.epoch.wrapping_add(1);
            self.epoch_confirmed = false;
            return;
        }

        // Unsolicited server output (e.g., `"Password: "` prompt or command output):
        // always increment epoch and lock prediction until a new matching echo occurs.
        self.epoch = self.epoch.wrapping_add(1);
        self.epoch_confirmed = false;
    }

    /// Restore all overlaid cells, cursor position, and active SGR template to `confirmed`.
    pub(super) fn emit_restore_to_confirmed(
        &mut self,
        out: &mut Vec<u8>,
        pre_snap: &ScreenSnapshot,
        pre_active_style: CellStyle,
    ) {
        let hide_cursor = pre_snap.cursor.visible && !self.rendered_cells.is_empty();
        if hide_cursor {
            out.extend_from_slice(b"\x1b[?25l");
        }

        let mut cur_pos = self
            .predicted_cursor
            .map(|(col, row)| (row, col))
            .or(Some((pre_snap.cursor.row, pre_snap.cursor.col)));
        let mut wrap_pending = false;
        let mut cur_style: Option<CellStyle> = None;

        // Sort coordinates in row-major order for minimal cursor movement.
        let mut coords: Vec<(u16, u16)> = self.rendered_cells.keys().copied().collect();
        coords.sort_by_key(|&(col, row)| (row, col));

        for (col, row) in coords {
            let Some(orig) = pre_snap.cell(col, row) else {
                continue;
            };
            if orig.wide_spacer {
                continue;
            }
            emit_relative_cursor_move_in_viewport(out, &mut cur_pos, &mut wrap_pending, row, col);
            emit_sgr_diff(out, &mut cur_style, orig.style);
            emit_safe_char(out, orig.ch);

            let advance = if orig.wide { 2 } else { 1 };
            if col + advance < pre_snap.cols {
                cur_pos = Some((row, col + advance));
                wrap_pending = false;
            } else {
                cur_pos = Some((row, pre_snap.cols.saturating_sub(1)));
                wrap_pending = true;
            }
        }

        // Restore exact confirmed SGR template and cursor position before server bytes arrive.
        emit_sgr_diff(out, &mut cur_style, pre_active_style);
        emit_relative_cursor_move_in_viewport(
            out,
            &mut cur_pos,
            &mut wrap_pending,
            pre_snap.cursor.row,
            pre_snap.cursor.col,
        );

        if hide_cursor {
            out.extend_from_slice(b"\x1b[?25h");
        }

        self.rendered_cells.clear();
        self.rendered_overlays.clear();
        self.predicted_cursor = None;
    }

    /// Emit incremental ANSI overlay bytes updating the local terminal from `self.rendered_cells`
    /// to the simulated speculative state `sim`.
    pub(super) fn render_overlay_delta(
        &mut self,
        confirmed_snap: &ScreenSnapshot,
        active_style: CellStyle,
        sim: &SimState,
    ) -> Vec<u8> {
        let mut pred_style = active_style;
        if self.underline_predictions {
            pred_style.dim = true;
            pred_style.underline = true;
        }

        let mut desired: BTreeMap<(u16, u16), (char, CellStyle)> = BTreeMap::new();
        for (&(col, row), &ch) in &sim.overlay {
            let style = if ch == ' ' {
                CellStyle::default()
            } else {
                pred_style
            };
            desired.insert((col, row), (ch, style));
        }

        // Collect all coordinates that changed between previously rendered overlays and `desired`.
        let mut dirty_coords: Vec<(u16, u16)> = Vec::new();
        for &coord in self.rendered_cells.keys() {
            if !desired.contains_key(&coord) {
                dirty_coords.push(coord);
            }
        }
        for (&coord, &val) in &desired {
            if self.rendered_cells.get(&coord) != Some(&val) {
                dirty_coords.push(coord);
            }
        }
        dirty_coords.sort_by_key(|&(col, row)| (row, col));
        dirty_coords.dedup();

        let target_cursor = (sim.cursor_col, sim.cursor_row);
        if dirty_coords.is_empty() && self.predicted_cursor == Some(target_cursor) {
            return Vec::new();
        }

        let mut out = Vec::with_capacity(dirty_coords.len() * 8 + 16);
        let mut cur_pos = self
            .predicted_cursor
            .map(|(col, row)| (row, col))
            .or(Some((confirmed_snap.cursor.row, confirmed_snap.cursor.col)));
        let mut wrap_pending = false;
        let mut cur_style: Option<CellStyle> = None;

        for (col, row) in dirty_coords {
            let (ch, style) = match desired.get(&(col, row)) {
                Some(&(c, s)) => (c, s),
                None => match confirmed_snap.cell(col, row) {
                    Some(orig) => (orig.ch, orig.style),
                    None => continue,
                },
            };

            emit_relative_cursor_move_in_viewport(
                &mut out,
                &mut cur_pos,
                &mut wrap_pending,
                row,
                col,
            );
            emit_sgr_diff(&mut out, &mut cur_style, style);
            emit_safe_char(&mut out, ch);

            if col + 1 < confirmed_snap.cols {
                cur_pos = Some((row, col + 1));
                wrap_pending = false;
            } else {
                cur_pos = Some((row, confirmed_snap.cols.saturating_sub(1)));
                wrap_pending = true;
            }
        }

        // Restore the confirmed active SGR style after speculative draw.
        if cur_style.is_some() && cur_style != Some(active_style) {
            emit_sgr_diff(&mut out, &mut cur_style, active_style);
        }

        emit_relative_cursor_move_in_viewport(
            &mut out,
            &mut cur_pos,
            &mut wrap_pending,
            sim.cursor_row,
            sim.cursor_col,
        );

        self.rendered_cells = desired;
        self.rendered_overlays = self.rendered_cells.keys().copied().collect();
        self.predicted_cursor = Some(target_cursor);
        out
    }
}
