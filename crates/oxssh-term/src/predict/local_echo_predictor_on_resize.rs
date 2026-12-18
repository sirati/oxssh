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
        self.input_decoder.reset();
    }

    pub(super) fn bump_epoch_unconfirmed(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
        self.epoch_confirmed = false;
        self.unconfirmed_probes.clear();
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

        // Collect coords in row-major order; include wide head if a wide spacer was overlaid.
        let mut coords: Vec<(u16, u16)> = Vec::with_capacity(self.rendered_cells.len());
        for &(col, row) in self.rendered_cells.keys() {
            if let Some(orig) = pre_snap.cell(col, row)
                && orig.wide_spacer
                && col > 0
            {
                coords.push((col - 1, row));
            }
            coords.push((col, row));
        }
        coords.sort_by_key(|&(col, row)| (row, col));
        coords.dedup();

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
        underline: bool,
    ) -> Vec<u8> {
        let mut pred_style = inherited_pred_style(confirmed_snap, active_style);
        if underline {
            pred_style.dim = true;
            pred_style.underline = true;
        }

        let mut desired: BTreeMap<(u16, u16), (SimCell, CellStyle)> = BTreeMap::new();
        for (&(col, row), &cell) in &sim.overlay {
            let style = if cell.ch == ' ' && !cell.wide && !cell.wide_spacer {
                CellStyle::default()
            } else {
                pred_style
            };
            desired.insert((col, row), (cell, style));
        }

        let mut dirty_coords: Vec<(u16, u16)> = Vec::new();
        for &coord in self.rendered_cells.keys() {
            if !desired.contains_key(&coord) {
                dirty_coords.push(coord);
                if let Some(orig) = confirmed_snap.cell(coord.0, coord.1)
                    && orig.wide_spacer
                    && coord.0 > 0
                {
                    dirty_coords.push((coord.0 - 1, coord.1));
                }
            }
        }
        for (&coord, &val) in &desired {
            if self.rendered_cells.get(&coord) != Some(&val) {
                dirty_coords.push(coord);
                if val.0.wide_spacer && coord.0 > 0 {
                    dirty_coords.push((coord.0 - 1, coord.1));
                }
            }
        }
        dirty_coords.sort_by_key(|&(col, row)| (row, col));
        dirty_coords.dedup();

        let target_cursor = (sim.cursor_col, sim.cursor_row);
        if dirty_coords.is_empty() && self.predicted_cursor == Some(target_cursor) {
            return Vec::new();
        }

        let sync_wrap = dirty_coords.len() > 1;
        let mut out = Vec::with_capacity(dirty_coords.len() * 8 + 32);
        if sync_wrap {
            out.extend_from_slice(SYNC_OUTPUT_BEGIN);
        }

        let mut cur_pos = self
            .predicted_cursor
            .map(|(col, row)| (row, col))
            .or(Some((confirmed_snap.cursor.row, confirmed_snap.cursor.col)));
        let mut wrap_pending = false;
        let mut cur_style: Option<CellStyle> = None;

        for (col, row) in dirty_coords {
            let (cell, style) = match desired.get(&(col, row)) {
                Some(&(c, s)) => (c, s),
                None => match confirmed_snap.cell(col, row) {
                    Some(orig) => (
                        SimCell {
                            ch: orig.ch,
                            wide: orig.wide,
                            wide_spacer: orig.wide_spacer,
                        },
                        orig.style,
                    ),
                    None => continue,
                },
            };

            if cell.wide_spacer {
                continue;
            }

            emit_relative_cursor_move_in_viewport(
                &mut out,
                &mut cur_pos,
                &mut wrap_pending,
                row,
                col,
            );
            emit_sgr_diff(&mut out, &mut cur_style, style);
            emit_safe_char(&mut out, cell.ch);

            let advance = if cell.wide { 2 } else { 1 };
            if col + advance < confirmed_snap.cols {
                cur_pos = Some((row, col + advance));
                wrap_pending = false;
            } else {
                cur_pos = Some((row, confirmed_snap.cols.saturating_sub(1)));
                wrap_pending = true;
            }
        }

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

        if sync_wrap {
            out.extend_from_slice(SYNC_OUTPUT_END);
        }

        self.rendered_cells = desired;
        self.rendered_overlays = self.rendered_cells.keys().copied().collect();
        self.predicted_cursor = Some(target_cursor);
        out
    }
}

/// Inherit foreground/background style from left neighbor when `active_style` is default.
fn inherited_pred_style(confirmed_snap: &ScreenSnapshot, active_style: CellStyle) -> CellStyle {
    if active_style != CellStyle::default() || confirmed_snap.cursor.col == 0 {
        return active_style;
    }
    let Some(left) = confirmed_snap.cell(confirmed_snap.cursor.col - 1, confirmed_snap.cursor.row)
    else {
        return active_style;
    };
    if left.ch == ' ' && !left.wide && !left.wide_spacer {
        return active_style;
    }
    let mut style = left.style;
    style.dim = false;
    style.underline = false;
    style
}
