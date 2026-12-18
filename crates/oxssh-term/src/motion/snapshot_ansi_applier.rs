use super::*;

impl<'a> SnapshotAnsiApplier<'a> {
    pub(super) fn new(
        snap: &'a mut ScreenSnapshot,
        saved_primary: &'a mut Option<ScreenSnapshot>,
    ) -> Self {
        Self::with_state(snap, saved_primary, CellStyle::default(), false)
    }

    pub(super) fn with_state(
        snap: &'a mut ScreenSnapshot,
        saved_primary: &'a mut Option<ScreenSnapshot>,
        style: CellStyle,
        input_needs_wrap: bool,
    ) -> Self {
        let rows = usize::from(snap.rows);
        Self {
            snap,
            saved_primary,
            style,
            input_needs_wrap,
            scroll_start: 0,
            scroll_end: rows,
            scrolled_out: std::collections::VecDeque::new(),
            saw_abs_cup: false,
            saw_explicit_clear: false,
            saw_clear_saved: false,
            pending_home_before_clear: false,
            just_cleared_primary: false,
        }
    }

    #[inline]
    pub(super) fn flush_pending_home(&mut self) {
        if self.pending_home_before_clear {
            self.pending_home_before_clear = false;
            self.saw_abs_cup = true;
        }
        self.just_cleared_primary = false;
    }

    /// Finalize pending home-before-clear classification after feeding a complete frame.
    #[inline]
    pub(super) fn finish(&mut self) {
        if self.pending_home_before_clear {
            self.pending_home_before_clear = false;
            self.saw_abs_cup = true;
        }
    }

    #[inline]
    pub(super) fn cols(&self) -> usize {
        usize::from(self.snap.cols)
    }

    #[inline]
    pub(super) fn rows(&self) -> usize {
        usize::from(self.snap.rows)
    }

    #[inline]
    pub(super) fn blank_with_bg(&self) -> SnapshotCell {
        SnapshotCell {
            ch: ' ',
            style: CellStyle {
                bg: self.style.bg,
                ..CellStyle::default()
            },
            wide_spacer: false,
            wide: false,
        }
    }

    pub(super) fn clear_wide_partner_at(&mut self, row: usize, col: usize) {
        let cols = self.cols();
        let idx = row * cols + col;
        let cell = self.snap.cells[idx];
        if cell.wide && col + 1 < cols {
            self.snap.cells[idx + 1].wide_spacer = false;
        } else if cell.wide_spacer && col > 0 {
            self.snap.cells[idx - 1].wide = false;
            self.snap.cells[idx - 1].ch = ' ';
        }
    }

    pub(super) fn write_cell(
        &mut self,
        row: usize,
        col: usize,
        ch: char,
        wide: bool,
        wide_spacer: bool,
    ) {
        self.clear_wide_partner_at(row, col);
        let idx = row * self.cols() + col;
        self.snap.cells[idx] = SnapshotCell {
            ch,
            style: self.style,
            wide_spacer,
            wide,
        };
    }

    pub(super) fn scroll_up_region(&mut self, start: usize, end: usize, lines: usize) {
        if start >= end || lines == 0 {
            return;
        }
        let cols = self.cols();
        let height = end - start;
        let k = lines.min(height);
        let blank = self.blank_with_bg();

        // Capture evicted top primary-screen rows so ClientScreenDecoder can preserve
        // recent scrollback across bursts without unbounded expansion from CSI S.
        if !self.snap.alt_screen && start == 0 && end == self.rows() {
            for r in 0..k {
                let row_start = r * cols;
                if self.scrolled_out.len() >= scrollback_limit(cols) {
                    self.scrolled_out.pop_front();
                }
                self.scrolled_out
                    .push_back(self.snap.cells[row_start..row_start + cols].to_vec());
            }
        }

        for r in start..(end - k) {
            let src_start = (r + k) * cols;
            let dst_start = r * cols;
            self.snap
                .cells
                .copy_within(src_start..src_start + cols, dst_start);
        }
        for r in (end - k)..end {
            let dst_start = r * cols;
            self.snap.cells[dst_start..dst_start + cols].fill(blank);
        }
    }

    pub(super) fn scroll_down_region(&mut self, start: usize, end: usize, lines: usize) {
        if start >= end || lines == 0 {
            return;
        }
        let cols = self.cols();
        let height = end - start;
        let k = lines.min(height);
        let blank = self.blank_with_bg();

        for r in ((start + k)..end).rev() {
            let src_start = (r - k) * cols;
            let dst_start = r * cols;
            self.snap
                .cells
                .copy_within(src_start..src_start + cols, dst_start);
        }
        for r in start..(start + k) {
            let dst_start = r * cols;
            self.snap.cells[dst_start..dst_start + cols].fill(blank);
        }
    }

    pub(super) fn wrapline(&mut self) {
        let row = usize::from(self.snap.cursor.row);
        if row + 1 >= self.scroll_end {
            self.scroll_up_region(self.scroll_start, self.scroll_end, 1);
        } else if row + 1 < self.rows() {
            self.snap.cursor.row = (row + 1) as u16;
        }
        self.snap.cursor.col = 0;
        self.input_needs_wrap = false;
    }
    pub(super) fn set_cursor_pos(&mut self, line: i32, col: usize) {
        let max_row = self.rows().saturating_sub(1);
        let max_col = self.cols().saturating_sub(1);
        self.snap.cursor.row = (line.max(0) as usize).min(max_row) as u16;
        self.snap.cursor.col = col.min(max_col) as u16;
        self.input_needs_wrap = false;
    }
}
