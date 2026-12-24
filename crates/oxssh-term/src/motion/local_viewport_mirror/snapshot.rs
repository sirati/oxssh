use super::*;

#[derive(Debug, Clone, Copy)]
pub(super) struct ViewportGridSize {
    pub(super) columns: usize,
    pub(super) screen_lines: usize,
}

impl Dimensions for ViewportGridSize {
    fn total_lines(&self) -> usize {
        self.screen_lines
    }

    fn screen_lines(&self) -> usize {
        self.screen_lines
    }

    fn columns(&self) -> usize {
        self.columns
    }
}

#[derive(Clone)]
pub(super) struct ViewportTitleListener {
    pub(super) tx: mpsc::UnboundedSender<Option<String>>,
}

impl EventListener for ViewportTitleListener {
    fn send_event(&self, event: Event) {
        match event {
            Event::Title(title) => {
                let _ = self.tx.send(Some(title));
            }
            Event::ResetTitle => {
                let _ = self.tx.send(None);
            }
            _ => {}
        }
    }
}

pub(super) fn extract_terminal_modes(term: &Term<ViewportTitleListener>) -> TerminalModes {
    let m = *term.mode();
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

pub(super) fn capture_term_snapshot(
    term: &Term<ViewportTitleListener>,
    cols: u16,
    rows: u16,
    title: Option<String>,
) -> ScreenSnapshot {
    let grid = term.grid();
    let ncols = grid.columns();
    let nrows = grid.screen_lines();
    let mut cells = Vec::with_capacity(ncols * nrows);
    for row in 0..nrows {
        for col in 0..ncols {
            let cell = &grid[Point::new(Line(row as i32), Column(col))];
            cells.push(SnapshotCell::from_alacritty(cell));
        }
    }
    let point = grid.cursor.point;
    let cursor = CursorState {
        col: (point.column.0 as u16).min(cols.saturating_sub(1)),
        row: (point.line.0.max(0) as u16).min(rows.saturating_sub(1)),
        visible: term.mode().contains(TermMode::SHOW_CURSOR),
        shape: CursorShape::from(term.cursor_style().shape),
    };
    ScreenSnapshot {
        cols,
        rows,
        alt_screen: term.mode().contains(TermMode::ALT_SCREEN),
        cells,
        cursor,
        bracketed_paste: term.mode().contains(TermMode::BRACKETED_PASTE),
        title,
        modes: extract_terminal_modes(term),
    }
}
