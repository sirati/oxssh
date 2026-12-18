use super::*;

impl SimState {
    pub(super) fn from_snapshot(snap: &ScreenSnapshot) -> Self {
        Self {
            cols: snap.cols,
            rows: snap.rows,
            cursor_col: snap.cursor.col,
            cursor_row: snap.cursor.row,
            overlay: BTreeMap::new(),
        }
    }

    pub(super) fn char_at(&self, base: &ScreenSnapshot, col: u16, row: u16) -> char {
        if let Some(&ch) = self.overlay.get(&(col, row)) {
            ch
        } else {
            base.cell(col, row).map_or(' ', |c| c.ch)
        }
    }

    pub(super) fn is_wide_at(base: &ScreenSnapshot, col: u16, row: u16) -> bool {
        base.cell(col, row).is_some_and(|c| c.wide || c.wide_spacer)
    }

    pub(super) fn has_wide_from(base: &ScreenSnapshot, start_col: u16, row: u16) -> bool {
        for c in start_col..base.cols {
            if Self::is_wide_at(base, c, row) {
                return true;
            }
        }
        false
    }

    pub(super) fn rightmost_nonblank(
        &self,
        base: &ScreenSnapshot,
        start_col: u16,
        row: u16,
    ) -> Option<u16> {
        let mut last = None;
        for c in start_col..self.cols {
            if self.char_at(base, c, row) != ' ' {
                last = Some(c);
            }
        }
        last
    }

    pub(super) fn row_is_blank(&self, base: &ScreenSnapshot, row: u16) -> bool {
        for c in 0..self.cols {
            if Self::is_wide_at(base, c, row) || self.char_at(base, c, row) != ' ' {
                return false;
            }
        }
        true
    }

    /// Apply a single [`PredictedOp`] to the simulated state. Returns `false` if the
    /// operation cannot be predicted safely (e.g., scrolling required or wide glyphs in path).
    pub(super) fn apply(&mut self, base: &ScreenSnapshot, op: PredictedOp) -> bool {
        if self.cols < 2 || self.rows < 1 {
            return false;
        }
        match op {
            PredictedOp::InsertChar { ch, .. } => {
                let row = self.cursor_row;
                let col = self.cursor_col;
                if row >= self.rows || col >= self.cols {
                    return false;
                }
                if Self::has_wide_from(base, col, row) {
                    return false;
                }

                match self.rightmost_nonblank(base, col, row) {
                    None => {
                        // Inserting on an empty line tail.
                        self.set_cell(base, col, row, ch);
                        if col + 1 < self.cols {
                            self.cursor_col = col + 1;
                            true
                        } else if row + 1 < self.rows && self.row_is_blank(base, row + 1) {
                            // Clean wrap onto blank next row (never scrolling bottom row).
                            self.cursor_col = 0;
                            self.cursor_row = row + 1;
                            true
                        } else {
                            // Bottom-right corner would require scrolling; abort prediction.
                            self.overlay.remove(&(col, row));
                            false
                        }
                    }
                    Some(last) => {
                        // Mid-line insertion: shift tail right if there is slack before EOL.
                        if last + 1 >= self.cols {
                            return false;
                        }
                        for c in (col..=last).rev() {
                            let shifted = self.char_at(base, c, row);
                            self.set_cell(base, c + 1, row, shifted);
                        }
                        self.set_cell(base, col, row, ch);
                        self.cursor_col = col + 1;
                        true
                    }
                }
            }
            PredictedOp::Backspace { .. } => {
                let row = self.cursor_row;
                let col = self.cursor_col;
                if col == 0 || row >= self.rows {
                    return false;
                }
                if Self::has_wide_from(base, col - 1, row) {
                    return false;
                }
                match self.rightmost_nonblank(base, col, row) {
                    None => {
                        self.cursor_col = col - 1;
                        self.set_cell(base, self.cursor_col, row, ' ');
                        true
                    }
                    Some(last) => {
                        for c in col..=last {
                            let shifted = self.char_at(base, c, row);
                            self.set_cell(base, c - 1, row, shifted);
                        }
                        self.set_cell(base, last, row, ' ');
                        self.cursor_col = col - 1;
                        true
                    }
                }
            }
            PredictedOp::MoveLeft { .. } => {
                if self.cursor_col == 0 {
                    return false;
                }
                if Self::is_wide_at(base, self.cursor_col - 1, self.cursor_row) {
                    return false;
                }
                self.cursor_col -= 1;
                true
            }
            PredictedOp::MoveRight { .. } => {
                if self.cursor_col + 1 >= self.cols {
                    return false;
                }
                if Self::is_wide_at(base, self.cursor_col, self.cursor_row) {
                    return false;
                }
                // Only move right within the existing edited line content.
                if self
                    .rightmost_nonblank(base, self.cursor_col, self.cursor_row)
                    .is_none()
                {
                    return false;
                }
                self.cursor_col += 1;
                true
            }
        }
    }

    pub(super) fn set_cell(&mut self, base: &ScreenSnapshot, col: u16, row: u16, ch: char) {
        let base_ch = base.cell(col, row).map_or(' ', |c| c.ch);
        if ch == base_ch {
            self.overlay.remove(&(col, row));
        } else {
            self.overlay.insert((col, row), ch);
        }
    }

    /// Check whether `post` matches this simulated state derived from `pre`.
    ///
    /// Allows server-applied syntax highlighting styles on cells inside `self.overlay`
    /// while requiring exact character equality everywhere and exact cursor placement.
    pub(super) fn matches_snapshot(&self, pre: &ScreenSnapshot, post: &ScreenSnapshot) -> bool {
        if pre.cols != post.cols || pre.rows != post.rows || post.alt_screen {
            return false;
        }
        if post.cursor.col != self.cursor_col || post.cursor.row != self.cursor_row {
            return false;
        }
        for row in 0..post.rows {
            for col in 0..post.cols {
                let Some(pre_cell) = pre.cell(col, row) else {
                    return false;
                };
                let Some(post_cell) = post.cell(col, row) else {
                    return false;
                };
                let expected_ch = self.char_at(pre, col, row);
                if post_cell.ch != expected_ch {
                    return false;
                }
                // Cells untouched by the prediction must remain completely unchanged.
                if !self.overlay.contains_key(&(col, row)) && pre_cell != post_cell {
                    return false;
                }
            }
        }
        true
    }
}
