use super::*;

#[derive(Debug, Clone, Copy)]
pub(super) struct ViewportTracker {
    pub(super) scroll_top: usize,
    pub(super) scroll_bottom: usize,
    pub(super) pending_home_before_clear: bool,
    pub(super) just_cleared_primary: bool,
}

impl ViewportTracker {
    pub(super) const fn new(rows: usize) -> Self {
        Self {
            scroll_top: 0,
            scroll_bottom: rows,
            pending_home_before_clear: false,
            just_cleared_primary: false,
        }
    }

    pub(super) fn on_resize(&mut self, rows: usize) {
        self.scroll_top = 0;
        self.scroll_bottom = rows;
        self.pending_home_before_clear = false;
        self.just_cleared_primary = false;
    }
}

#[derive(Default)]
pub(super) struct ViewportStepEffects {
    pub(super) scrolled_out: Vec<Vec<SnapshotCell>>,
    pub(super) saw_primary_scroll: bool,
    pub(super) saw_abs_cup: bool,
    pub(super) saw_explicit_clear: bool,
    pub(super) saw_clear_saved: bool,
}

pub(super) struct ViewportObserver<'a> {
    pub(super) term: &'a mut Term<ViewportTitleListener>,
    pub(super) tracker: &'a mut ViewportTracker,
    pub(super) cols: u16,
    pub(super) rows: u16,
    pub(super) title: &'a Option<String>,
    pub(super) capture_scrolled_out: bool,
    pub(super) effects: &'a mut ViewportStepEffects,
    pub(super) saved_primary: &'a mut Option<ScreenSnapshot>,
    pub(super) primary_relative_mode: &'a mut bool,
    pub(super) primary_local_max_line: &'a mut usize,
    pub(super) saved_primary_relative_mode: &'a mut bool,
    pub(super) saved_primary_local_max_line: &'a mut usize,
}

impl ViewportObserver<'_> {
    #[inline]
    pub(super) fn is_alt(&self) -> bool {
        self.term.mode().contains(TermMode::ALT_SCREEN)
    }

    #[inline]
    pub(super) fn flush_pending_home(&mut self) {
        if self.tracker.pending_home_before_clear {
            self.tracker.pending_home_before_clear = false;
            self.effects.saw_abs_cup = true;
        }
        self.tracker.just_cleared_primary = false;
    }

    #[inline]
    pub(super) fn note_abs_cup(&mut self) {
        self.tracker.pending_home_before_clear = false;
        self.tracker.just_cleared_primary = false;
        self.effects.saw_abs_cup = true;
    }

    pub(super) fn capture_top_rows(&mut self, count: usize) {
        if count == 0 {
            return;
        }
        self.effects.saw_primary_scroll = true;
        if !self.capture_scrolled_out {
            return;
        }
        let grid = self.term.grid();
        let cols = grid.columns();
        let rows = grid.screen_lines();
        let k = count.min(rows);
        for r in 0..k {
            let mut row_cells = Vec::with_capacity(cols);
            for c in 0..cols {
                row_cells.push(SnapshotCell::from_alacritty(
                    &grid[Point::new(Line(r as i32), Column(c))],
                ));
            }
            self.effects.scrolled_out.push(row_cells);
        }
    }

    pub(super) fn note_primary_cursor_row(&mut self) {
        if !self.is_alt() {
            let cur_row = (self.term.grid().cursor.point.line.0.max(0) as usize)
                .min(usize::from(self.rows.saturating_sub(1)));
            *self.primary_local_max_line = (*self.primary_local_max_line).max(cur_row);
        }
    }
}
