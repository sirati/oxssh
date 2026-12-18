use super::*;

impl SimState {
    pub(super) fn from_snapshot(snap: &ScreenSnapshot) -> Self {
        let mut touched_rows = BTreeSet::new();
        touched_rows.insert(snap.cursor.row);
        Self {
            cols: snap.cols,
            rows: snap.rows,
            cursor_col: snap.cursor.col,
            cursor_row: snap.cursor.row,
            overlay: BTreeMap::new(),
            touched_rows,
        }
    }

    pub(super) fn cell_at(&self, base: &ScreenSnapshot, col: u16, row: u16) -> SimCell {
        if let Some(&cell) = self.overlay.get(&(col, row)) {
            cell
        } else {
            base.cell(col, row).map_or(SimCell::SPACE, |c| SimCell {
                ch: c.ch,
                wide: c.wide,
                wide_spacer: c.wide_spacer,
            })
        }
    }

    pub(super) fn rightmost_nonblank(
        &self,
        base: &ScreenSnapshot,
        start_col: u16,
        row: u16,
    ) -> Option<u16> {
        (start_col..self.cols)
            .rev()
            .find(|&c| self.cell_at(base, c, row) != SimCell::SPACE)
    }

    pub(super) fn row_is_blank(&self, base: &ScreenSnapshot, row: u16) -> bool {
        (0..self.cols).all(|c| self.cell_at(base, c, row) == SimCell::SPACE)
    }

    fn prev_char_step(&self, base: &ScreenSnapshot, col: u16, row: u16) -> Option<u16> {
        if col == 0 {
            return None;
        }
        let prev = self.cell_at(base, col - 1, row);
        if prev.wide_spacer {
            (col >= 2 && self.cell_at(base, col - 2, row).wide).then_some(2)
        } else if prev.wide {
            None
        } else {
            Some(1)
        }
    }

    /// Apply a single [`PredictedOp`] to the simulated state.
    pub(super) fn apply(&mut self, base: &ScreenSnapshot, op: PredictedOp) -> bool {
        if self.cols < 2 || self.rows < 1 {
            return false;
        }
        match op {
            PredictedOp::InsertChar { ch, .. } => self.apply_insert(base, ch),
            PredictedOp::Backspace { .. } => self.apply_backspace(base),
            PredictedOp::DeleteChar { .. } => self.apply_delete(base),
            PredictedOp::MoveLeft { .. } => {
                let Some(step) = self.prev_char_step(base, self.cursor_col, self.cursor_row) else {
                    return false;
                };
                self.cursor_col -= step;
                true
            }
            PredictedOp::MoveRight { .. } => {
                let cur = self.cell_at(base, self.cursor_col, self.cursor_row);
                let step = if cur.wide { 2 } else { 1 };
                if cur.wide_spacer
                    || self.cursor_col + step >= self.cols
                    || self
                        .rightmost_nonblank(base, self.cursor_col, self.cursor_row)
                        .is_none()
                {
                    return false;
                }
                self.cursor_col += step;
                true
            }
        }
    }

    fn apply_insert(&mut self, base: &ScreenSnapshot, ch: char) -> bool {
        let w = unicode_char_width(ch) as u16;
        let (row, col) = (self.cursor_row, self.cursor_col);
        if !matches!(w, 1 | 2) || row >= self.rows || col + w > self.cols {
            return false;
        }
        if self.cell_at(base, col, row).wide_spacer {
            return false;
        }
        match self.rightmost_nonblank(base, col, row) {
            None => {
                let prev0 = self.overlay.get(&(col, row)).copied();
                let prev1 = (w == 2).then(|| self.overlay.get(&(col + 1, row)).copied());
                self.write_char(base, col, row, ch, w);
                if col + w < self.cols {
                    self.cursor_col = col + w;
                    true
                } else if row + 1 < self.rows && self.row_is_blank(base, row + 1) {
                    self.cursor_col = 0;
                    self.cursor_row = row + 1;
                    self.touched_rows.insert(self.cursor_row);
                    true
                } else {
                    self.restore_slot(col, row, prev0);
                    if let Some(p1) = prev1 {
                        self.restore_slot(col + 1, row, p1);
                    }
                    false
                }
            }
            Some(last) => {
                if last + w >= self.cols {
                    return false;
                }
                for c in (col..=last).rev() {
                    let shifted = self.cell_at(base, c, row);
                    self.set_cell(base, c + w, row, shifted);
                }
                self.write_char(base, col, row, ch, w);
                self.cursor_col = col + w;
                true
            }
        }
    }

    fn apply_backspace(&mut self, base: &ScreenSnapshot) -> bool {
        let (row, col) = (self.cursor_row, self.cursor_col);
        if row >= self.rows {
            return false;
        }
        let Some(step) = self.prev_char_step(base, col, row) else {
            return false;
        };
        let erase_col = col - step;
        match self.rightmost_nonblank(base, col, row) {
            None => {
                for c in erase_col..col {
                    self.set_cell(base, c, row, SimCell::SPACE);
                }
            }
            Some(last) => {
                for c in col..=last {
                    let shifted = self.cell_at(base, c, row);
                    self.set_cell(base, c - step, row, shifted);
                }
                for c in (last + 1 - step)..=last {
                    self.set_cell(base, c, row, SimCell::SPACE);
                }
            }
        }
        self.cursor_col = erase_col;
        true
    }

    fn apply_delete(&mut self, base: &ScreenSnapshot) -> bool {
        let (row, col) = (self.cursor_row, self.cursor_col);
        if row >= self.rows || col >= self.cols {
            return false;
        }
        let cur = self.cell_at(base, col, row);
        if cur.wide_spacer {
            return false;
        }
        let Some(last) = self.rightmost_nonblank(base, col, row) else {
            return false;
        };
        let step = if cur.wide {
            if col + 1 < self.cols && self.cell_at(base, col + 1, row).wide_spacer {
                2
            } else {
                return false;
            }
        } else {
            1
        };
        if col + step <= last {
            for c in (col + step)..=last {
                let shifted = self.cell_at(base, c, row);
                self.set_cell(base, c - step, row, shifted);
            }
            for c in (last + 1 - step)..=last {
                self.set_cell(base, c, row, SimCell::SPACE);
            }
        } else {
            for c in col..col + step {
                self.set_cell(base, c, row, SimCell::SPACE);
            }
        }
        true
    }

    fn write_char(&mut self, base: &ScreenSnapshot, col: u16, row: u16, ch: char, width: u16) {
        if width == 2 {
            self.set_cell(base, col, row, SimCell::wide_head(ch));
            self.set_cell(base, col + 1, row, SimCell::wide_spacer());
        } else {
            self.set_cell(base, col, row, SimCell::single(ch));
        }
    }

    fn restore_slot(&mut self, col: u16, row: u16, prev: Option<SimCell>) {
        if let Some(cell) = prev {
            self.overlay.insert((col, row), cell);
        } else {
            self.overlay.remove(&(col, row));
        }
    }

    pub(super) fn set_cell(&mut self, base: &ScreenSnapshot, col: u16, row: u16, cell: SimCell) {
        self.touched_rows.insert(row);
        let base_cell = base.cell(col, row).map_or(SimCell::SPACE, |c| SimCell {
            ch: c.ch,
            wide: c.wide,
            wide_spacer: c.wide_spacer,
        });
        if cell == base_cell {
            self.overlay.remove(&(col, row));
        } else {
            self.overlay.insert((col, row), cell);
        }
    }

    /// Check whether `post` matches this simulated state on touched rows and cursor.
    pub(super) fn matches_snapshot(&self, pre: &ScreenSnapshot, post: &ScreenSnapshot) -> bool {
        if pre.cols != post.cols
            || pre.rows != post.rows
            || post.alt_screen
            || post.cursor.col != self.cursor_col
            || post.cursor.row != self.cursor_row
        {
            return false;
        }
        for &row in &self.touched_rows {
            let max_ov = self
                .overlay
                .keys()
                .filter(|&&(_, r)| r == row)
                .map(|&(c, _)| c)
                .max()
                .unwrap_or(0);
            let end_col = max_ov
                .max(if row == self.cursor_row {
                    self.cursor_col
                } else {
                    0
                })
                .max(if row == pre.cursor.row {
                    pre.cursor.col
                } else {
                    0
                })
                .min(post.cols.saturating_sub(1));

            for col in 0..=end_col {
                let (Some(pre_cell), Some(post_cell)) = (pre.cell(col, row), post.cell(col, row))
                else {
                    return false;
                };
                let expected = self.cell_at(pre, col, row);
                if post_cell.ch != expected.ch
                    || post_cell.wide != expected.wide
                    || post_cell.wide_spacer != expected.wide_spacer
                {
                    return false;
                }
                if !self.overlay.contains_key(&(col, row)) && pre_cell.ch != post_cell.ch {
                    return false;
                }
            }
        }
        true
    }
}
