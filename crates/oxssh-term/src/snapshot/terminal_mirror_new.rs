use super::*;

impl TerminalMirror {
    /// Create a new virtual terminal sized to `size` with 10,000 lines of scrollback history.
    #[must_use]
    pub fn new(size: WindowSize) -> Self {
        let (cols, rows) = clamp_window_size(size);
        let grid_size = GridSize {
            columns: usize::from(cols),
            screen_lines: usize::from(rows),
        };
        let config = Config {
            scrolling_history: DEFAULT_SCROLLBACK_HISTORY,
            ..Config::default()
        };
        let (tx, title_rx) = mpsc::unbounded_channel();
        let term = Term::new(config, &grid_size, TitleEventListener { tx });
        Self {
            term,
            parser: Processor::new(),
            signal_scanner: StreamingSignalScanner::new(),
            pending_pty_replies: Vec::new(),
            primary_tracker: PrimaryTracker::new(usize::from(rows)),
            cols,
            rows,
            title: None,
            title_rx,
        }
    }

    /// Feed raw PTY / ANSI output bytes into the terminal state machine.
    pub fn feed(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let sig = self.signal_scanner.scan(bytes);
        if sig.has_decrqm_2026 && self.pending_pty_replies.len() < MAX_PENDING_REPLIES {
            let reply = if sig.decrqm_2026_was_active {
                DECRQM_2026_ACTIVE_REPLY
            } else {
                DECRQM_2026_IDLE_REPLY
            };
            self.pending_pty_replies.push(reply.to_vec());
        }
        let mut observer = MirrorObserver {
            term: &mut self.term,
            tracker: &mut self.primary_tracker,
        };
        self.parser.advance(&mut observer, bytes);
        while let Ok(next_title) = self.title_rx.try_recv() {
            self.title = next_title;
        }
    }

    /// Returns `true` when DEC Mode 2026 (Synchronized Output) is currently active.
    #[must_use]
    pub const fn is_sync_output_active(&self) -> bool {
        self.signal_scanner.is_sync_mode_2026_active()
    }

    /// Exact `DECRQM ?2026$p` response bytes for the current Synchronized Output mode state.
    #[must_use]
    pub const fn decrqm_2026_reply(&self) -> &'static [u8] {
        self.signal_scanner.decrqm_2026_reply()
    }

    /// Drain queued PTY responses (such as `DECRQM ?2026$p` replies) to write back to the PTY master fd.
    #[must_use]
    pub fn take_pending_pty_replies(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.pending_pty_replies)
    }

    /// Resize the virtual terminal to `size`, reflowing primary scrollback as appropriate.
    pub fn resize(&mut self, size: WindowSize) {
        let (cols, rows) = clamp_window_size(size);
        if cols == self.cols && rows == self.rows {
            return;
        }
        let grid_size = GridSize {
            columns: usize::from(cols),
            screen_lines: usize::from(rows),
        };
        self.term.resize(grid_size);
        self.cols = cols;
        self.rows = rows;
        self.primary_tracker.scroll_top = 0;
        self.primary_tracker.scroll_bottom = usize::from(rows);
        self.primary_tracker.pending_home_before_clear = false;
        self.primary_tracker.just_cleared_primary = false;
    }

    /// Current number of lines stored in the primary scrollback history ring.
    #[must_use]
    pub fn history_size(&self) -> usize {
        self.term.grid().history_size()
    }

    /// Monotonic count of lines scrolled off the top of the primary viewport
    /// (continues incrementing accurately even past [`DEFAULT_SCROLLBACK_HISTORY`]).
    #[must_use]
    pub const fn primary_scroll_total(&self) -> u64 {
        self.primary_tracker.primary_scroll_total
    }

    /// Monotonic counter incremented whenever the remote PTY explicitly clears the primary
    /// screen (`\x1b[2J` or `\x1bc`).
    #[must_use]
    pub const fn primary_clear_epoch(&self) -> u64 {
        self.primary_tracker.primary_clear_epoch
    }

    /// Monotonic counter incremented whenever the remote PTY explicitly clears primary
    /// scrollback (`\x1b[3J` or `\x1bc`).
    #[must_use]
    pub const fn primary_clear_saved_epoch(&self) -> u64 {
        self.primary_tracker.primary_clear_saved_epoch
    }

    /// Monotonic counter incremented whenever the remote PTY uses absolute viewport row
    /// addressing (`CUP`/`HVP`/`VPA`/`DECSTBM`/`DL`/`IL`/`SD`) on the primary screen
    /// outside an explicit `clear` (`\x1b[2J\x1b[H` / `\x1b[H\x1b[2J`).
    #[must_use]
    pub const fn primary_abs_cup_epoch(&self) -> u64 {
        self.primary_tracker.primary_abs_cup_epoch
    }

    /// Extract a styled row from primary scrollback at `lines_above` (`1` = newest line
    /// directly above visible row `0`, up to `self.history_size()`), or `None` if unavailable.
    #[must_use]
    pub fn scrollback_row_cells(&self, lines_above: usize) -> Option<Vec<SnapshotCell>> {
        let grid = self.term.grid();
        let history = grid.history_size();
        if lines_above == 0 || lines_above > history {
            return None;
        }
        let cols = grid.columns();
        let line = Line(-(lines_above as i32));
        let mut out = Vec::with_capacity(cols);
        for col in 0..cols {
            let cell = &grid[Point::new(line, Column(col))];
            out.push(SnapshotCell::from_alacritty(cell));
        }
        Some(out)
    }

    /// Visible grid width in columns.
    #[must_use]
    pub const fn cols(&self) -> u16 {
        self.cols
    }

    /// Visible grid height in rows.
    #[must_use]
    pub const fn rows(&self) -> u16 {
        self.rows
    }

    /// Current terminal dimensions as a [`WindowSize`].
    #[must_use]
    pub const fn size(&self) -> WindowSize {
        WindowSize {
            cols: self.cols as u32,
            rows: self.rows as u32,
            pixel_width: 0,
            pixel_height: 0,
        }
    }

    /// Returns `true` when the alternate screen buffer (`\x1b[?1049h`) is active.
    #[must_use]
    pub fn is_alt_screen(&self) -> bool {
        self.term.mode().contains(TermMode::ALT_SCREEN)
    }

    /// Returns `true` when bracketed paste mode (`\x1b[?2004h`) is active.
    #[must_use]
    pub fn is_bracketed_paste(&self) -> bool {
        self.term.mode().contains(TermMode::BRACKETED_PASTE)
    }

    /// Current window title set via OSC 0 / OSC 2, if any.
    #[must_use]
    pub fn title(&self) -> Option<&str> {
        self.title.as_deref()
    }

    /// Current interactive terminal input, mouse, scroll, and keyboard modes.
    #[must_use]
    pub fn terminal_modes(&self) -> TerminalModes {
        let m = *self.term.mode();
        let mut kitty_keyboard_flags = 0u8;
        if m.contains(TermMode::DISAMBIGUATE_ESC_CODES) {
            kitty_keyboard_flags |= 1;
        }
        if m.contains(TermMode::REPORT_EVENT_TYPES) {
            kitty_keyboard_flags |= 2;
        }
        if m.contains(TermMode::REPORT_ALTERNATE_KEYS) {
            kitty_keyboard_flags |= 4;
        }
        if m.contains(TermMode::REPORT_ALL_KEYS_AS_ESC) {
            kitty_keyboard_flags |= 8;
        }
        if m.contains(TermMode::REPORT_ASSOCIATED_TEXT) {
            kitty_keyboard_flags |= 16;
        }
        TerminalModes {
            app_cursor: m.contains(TermMode::APP_CURSOR),
            app_keypad: m.contains(TermMode::APP_KEYPAD),
            mouse_click: m.contains(TermMode::MOUSE_REPORT_CLICK),
            mouse_drag: m.contains(TermMode::MOUSE_DRAG),
            mouse_motion: m.contains(TermMode::MOUSE_MOTION),
            focus_in_out: m.contains(TermMode::FOCUS_IN_OUT),
            utf8_mouse: m.contains(TermMode::UTF8_MOUSE),
            sgr_mouse: m.contains(TermMode::SGR_MOUSE),
            alternate_scroll: m.contains(TermMode::ALTERNATE_SCROLL),
            kitty_keyboard_flags,
        }
    }

    /// Current active SGR template style that subsequent printed characters inherit.
    #[must_use]
    pub fn active_style(&self) -> CellStyle {
        CellStyle::from_alacritty(&self.term.grid().cursor.template)
    }

    /// Current cursor coordinates, visibility, and shape.
    #[must_use]
    pub fn cursor(&self) -> CursorState {
        let point = self.term.grid().cursor.point;
        let max_col = self.cols.saturating_sub(1);
        let max_row = self.rows.saturating_sub(1);
        let col = (point.column.0 as u16).min(max_col);
        let row = (point.line.0.max(0) as u16).min(max_row);
        let visible = self.term.mode().contains(TermMode::SHOW_CURSOR);
        let shape = CursorShape::from(self.term.cursor_style().shape);
        CursorState {
            col,
            row,
            visible,
            shape,
        }
    }

    /// Capture a complete immutable [`ScreenSnapshot`] of the visible viewport.
    ///
    /// Uses direct `Point::new(Line(row as i32), Column(col))` indexing rather than
    /// `display_iter()` so `(0, 0)` is always the exact top-left visible cell.
    #[must_use]
    pub fn snapshot(&self) -> ScreenSnapshot {
        let grid = self.term.grid();
        let cols = grid.columns();
        let rows = grid.screen_lines();
        let mut cells = Vec::with_capacity(cols * rows);
        for row in 0..rows {
            for col in 0..cols {
                let point = Point::new(Line(row as i32), Column(col));
                let cell = &grid[point];
                cells.push(SnapshotCell::from_alacritty(cell));
            }
        }
        ScreenSnapshot {
            cols: cols as u16,
            rows: rows as u16,
            alt_screen: self.is_alt_screen(),
            cells,
            cursor: self.cursor(),
            bracketed_paste: self.is_bracketed_paste(),
            title: self.title.clone(),
            modes: self.terminal_modes(),
        }
    }
}
