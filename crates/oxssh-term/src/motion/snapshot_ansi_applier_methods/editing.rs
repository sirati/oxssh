use super::*;

impl SnapshotAnsiApplier<'_> {
    pub(super) fn apply_insert_blank(&mut self, count: usize) {
        if !self.snap.alt_screen {
            self.flush_pending_home();
        }
        let cols = self.cols();
        let row = usize::from(self.snap.cursor.row);
        let start = usize::from(self.snap.cursor.col);
        let n = count.min(cols.saturating_sub(start));
        if n == 0 {
            return;
        }
        self.clear_wide_partner_at(row, start);
        let base = row * cols;
        let blank = self.blank_with_bg();
        let num_cells = cols - (start + n);
        for offset in (0..num_cells).rev() {
            self.snap.cells[base + start + n + offset] = self.snap.cells[base + start + offset];
        }
        self.snap.cells[base + start..base + start + n].fill(blank);
        if cols > 0 && self.snap.cells[base + cols - 1].wide {
            self.snap.cells[base + cols - 1] = blank;
        }
    }

    pub(super) fn apply_insert_blank_lines(&mut self, lines: usize) {
        if !self.snap.alt_screen {
            self.pending_home_before_clear = false;
            self.just_cleared_primary = false;
            self.saw_abs_cup = true;
        }
        let row = usize::from(self.snap.cursor.row);
        if row >= self.scroll_start && row < self.scroll_end {
            self.scroll_down_region(row, self.scroll_end, lines);
        }
    }

    pub(super) fn apply_delete_lines(&mut self, lines: usize) {
        if !self.snap.alt_screen {
            self.pending_home_before_clear = false;
            self.just_cleared_primary = false;
            self.saw_abs_cup = true;
        }
        let row = usize::from(self.snap.cursor.row);
        if row >= self.scroll_start && row < self.scroll_end {
            self.scroll_up_region(row, self.scroll_end, lines);
        }
    }

    pub(super) fn apply_delete_chars(&mut self, count: usize) {
        if !self.snap.alt_screen {
            self.flush_pending_home();
        }
        let cols = self.cols();
        let row = usize::from(self.snap.cursor.row);
        let start = usize::from(self.snap.cursor.col);
        let n = count.min(cols.saturating_sub(start));
        if n == 0 {
            return;
        }
        self.clear_wide_partner_at(row, start);
        let end = start + n;
        if end < cols {
            self.clear_wide_partner_at(row, end);
        }
        let base = row * cols;
        let blank = self.blank_with_bg();
        let num_cells = cols - end;
        for offset in 0..num_cells {
            self.snap.cells[base + start + offset] = self.snap.cells[base + end + offset];
        }
        let clear_from = cols - n;
        self.snap.cells[base + clear_from..base + cols].fill(blank);
    }

    pub(super) fn apply_erase_chars(&mut self, count: usize) {
        if !self.snap.alt_screen {
            self.flush_pending_home();
        }
        let cols = self.cols();
        let row = usize::from(self.snap.cursor.row);
        let start = usize::from(self.snap.cursor.col);
        let end = (start + count).min(cols);
        if start < end {
            self.clear_wide_partner_at(row, start);
            self.clear_wide_partner_at(row, end - 1);
        }
        let base = row * cols;
        let blank = self.blank_with_bg();
        self.snap.cells[base + start..base + end].fill(blank);
    }

    pub(super) fn apply_clear_line(&mut self, mode: LineClearMode) {
        if !self.snap.alt_screen {
            self.flush_pending_home();
        }
        let cols = self.cols();
        let row = usize::from(self.snap.cursor.row);
        let col = usize::from(self.snap.cursor.col);
        let (left, right) = match mode {
            LineClearMode::Right if self.input_needs_wrap => return,
            LineClearMode::Right => (col, cols),
            LineClearMode::Left => (0, (col + 1).min(cols)),
            LineClearMode::All => (0, cols),
        };
        if left < right {
            self.clear_wide_partner_at(row, left);
            self.clear_wide_partner_at(row, right - 1);
        }
        let base = row * cols;
        let blank = self.blank_with_bg();
        self.snap.cells[base + left..base + right].fill(blank);
    }

    pub(super) fn apply_clear_screen(&mut self, mode: ClearMode) {
        let cols = self.cols();
        let rows = self.rows();
        let row = usize::from(self.snap.cursor.row);
        let col = usize::from(self.snap.cursor.col);
        let blank = self.blank_with_bg();

        match mode {
            ClearMode::All => {
                if !self.snap.alt_screen {
                    self.saw_explicit_clear = true;
                    self.just_cleared_primary = true;
                    self.pending_home_before_clear = false;
                    self.scrolled_out.clear();
                }
                self.snap.cells.fill(blank);
            }
            ClearMode::Below => {
                if !self.snap.alt_screen {
                    self.flush_pending_home();
                }
                let start = row * cols + col;
                self.snap.cells[start..].fill(blank);
            }
            ClearMode::Above => {
                if !self.snap.alt_screen {
                    self.flush_pending_home();
                }
                let end = (row * cols + col + 1).min(cols * rows);
                self.snap.cells[..end].fill(blank);
            }
            ClearMode::Saved => {
                if !self.snap.alt_screen {
                    self.saw_clear_saved = true;
                }
            }
        }
    }

    pub(super) fn apply_set_scrolling_region(&mut self, top: usize, bottom: Option<usize>) {
        let bottom = bottom.unwrap_or_else(|| self.rows());
        if top >= bottom || top == 0 {
            return;
        }
        if !self.snap.alt_screen {
            self.pending_home_before_clear = false;
            self.just_cleared_primary = false;
            self.saw_abs_cup = true;
        }
        self.scroll_start = (top - 1).min(self.rows());
        self.scroll_end = bottom.min(self.rows());
        self.set_cursor_pos(0, 0);
    }
}
