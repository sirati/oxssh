//! Terminal state mirror and immutable cell-grid snapshots backed by `alacritty_terminal`.
//!
//! Pure Rust, zero locks, cross-platform.

use alacritty_terminal::Term;
use alacritty_terminal::event::{Event, EventListener};
use alacritty_terminal::grid::Dimensions;
use alacritty_terminal::index::{Column, Line, Point};
use alacritty_terminal::term::cell::{Cell, Flags};
use alacritty_terminal::term::{Config, MIN_COLUMNS, MIN_SCREEN_LINES, TermMode};
use alacritty_terminal::vte::ansi::{
    Color as AnsiColor, CursorShape as AnsiCursorShape, NamedColor, Processor,
};
use oxssh_core::WindowSize;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::frame::{DECRQM_2026_ACTIVE_REPLY, DECRQM_2026_IDLE_REPLY, StreamingSignalScanner};

/// Default scrollback history capacity retained by [`TerminalMirror`].
pub const DEFAULT_SCROLLBACK_HISTORY: usize = 10_000;

/// Compact representation of a terminal cell's foreground or background color.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum TermColor {
    /// Terminal's default foreground or background color.
    #[default]
    Default,
    /// Standard 16-color ANSI palette index (`0..=7` normal, `8..=15` bright).
    Named(u8),
    /// 256-color xterm palette index (`38;5;n` / `48;5;n`).
    Indexed(u8),
    /// 24-bit truecolor RGB (`38;2;r;g;b` / `48;2;r;g;b`).
    Rgb(u8, u8, u8),
}

impl TermColor {
    /// Pack this color into a deterministic 32-bit word for fast splitmix64 cell hashing.
    #[inline]
    #[must_use]
    pub const fn pack(self) -> u32 {
        match self {
            Self::Default => 0,
            Self::Named(n) => 1 | ((n as u32) << 2),
            Self::Indexed(n) => 2 | ((n as u32) << 2),
            Self::Rgb(r, g, b) => 3 | ((r as u32) << 8) | ((g as u32) << 16) | ((b as u32) << 24),
        }
    }

    /// Convert an `alacritty_terminal` color into [`TermColor`].
    #[must_use]
    pub fn from_alacritty(color: AnsiColor, is_foreground: bool) -> Self {
        match color {
            AnsiColor::Spec(rgb) => Self::Rgb(rgb.r, rgb.g, rgb.b),
            AnsiColor::Indexed(idx) => Self::Indexed(idx),
            AnsiColor::Named(named) => match named {
                NamedColor::Black | NamedColor::DimBlack => Self::Named(0),
                NamedColor::Red | NamedColor::DimRed => Self::Named(1),
                NamedColor::Green | NamedColor::DimGreen => Self::Named(2),
                NamedColor::Yellow | NamedColor::DimYellow => Self::Named(3),
                NamedColor::Blue | NamedColor::DimBlue => Self::Named(4),
                NamedColor::Magenta | NamedColor::DimMagenta => Self::Named(5),
                NamedColor::Cyan | NamedColor::DimCyan => Self::Named(6),
                NamedColor::White | NamedColor::DimWhite => Self::Named(7),
                NamedColor::BrightBlack => Self::Named(8),
                NamedColor::BrightRed => Self::Named(9),
                NamedColor::BrightGreen => Self::Named(10),
                NamedColor::BrightYellow => Self::Named(11),
                NamedColor::BrightBlue => Self::Named(12),
                NamedColor::BrightMagenta => Self::Named(13),
                NamedColor::BrightCyan => Self::Named(14),
                NamedColor::BrightWhite => Self::Named(15),
                NamedColor::Foreground
                | NamedColor::BrightForeground
                | NamedColor::DimForeground
                    if is_foreground =>
                {
                    Self::Default
                }
                NamedColor::Background if !is_foreground => Self::Default,
                NamedColor::Foreground
                | NamedColor::BrightForeground
                | NamedColor::DimForeground
                | NamedColor::Background
                | NamedColor::Cursor => Self::Default,
            },
        }
    }
}

/// Compact `Copy` representation of a cell's colors and SGR graphic attributes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct CellStyle {
    pub fg: TermColor,
    pub bg: TermColor,
    pub bold: bool,
    pub dim: bool,
    pub italic: bool,
    pub underline: bool,
    pub double_underline: bool,
    pub curly_underline: bool,
    pub blink: bool,
    pub inverse: bool,
    pub hidden: bool,
    pub strikeout: bool,
}

impl CellStyle {
    /// Pack the 10 boolean SGR attributes into a compact `u16` bitmask.
    #[inline]
    #[must_use]
    pub const fn pack_flags(&self) -> u16 {
        (self.bold as u16)
            | ((self.dim as u16) << 1)
            | ((self.italic as u16) << 2)
            | ((self.underline as u16) << 3)
            | ((self.double_underline as u16) << 4)
            | ((self.curly_underline as u16) << 5)
            | ((self.blink as u16) << 6)
            | ((self.inverse as u16) << 7)
            | ((self.hidden as u16) << 8)
            | ((self.strikeout as u16) << 9)
    }

    /// Returns `true` when all colors and attributes are in their default reset state.
    #[must_use]
    pub const fn is_default(&self) -> bool {
        matches!(self.fg, TermColor::Default)
            && matches!(self.bg, TermColor::Default)
            && !self.bold
            && !self.dim
            && !self.italic
            && !self.underline
            && !self.double_underline
            && !self.curly_underline
            && !self.blink
            && !self.inverse
            && !self.hidden
            && !self.strikeout
    }

    /// Extract style attributes from an `alacritty_terminal` grid cell.
    #[must_use]
    pub fn from_alacritty(cell: &Cell) -> Self {
        let flags = cell.flags;
        Self {
            fg: TermColor::from_alacritty(cell.fg, true),
            bg: TermColor::from_alacritty(cell.bg, false),
            bold: flags.contains(Flags::BOLD),
            dim: flags.contains(Flags::DIM),
            italic: flags.contains(Flags::ITALIC),
            underline: flags.contains(Flags::UNDERLINE),
            double_underline: flags.contains(Flags::DOUBLE_UNDERLINE),
            curly_underline: flags.contains(Flags::UNDERCURL),
            blink: false,
            inverse: flags.contains(Flags::INVERSE),
            hidden: flags.contains(Flags::HIDDEN),
            strikeout: flags.contains(Flags::STRIKEOUT),
        }
    }
}

/// Single cell within a [`ScreenSnapshot`], including double-width glyph tracking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SnapshotCell {
    pub ch: char,
    pub style: CellStyle,
    /// True for the trailing placeholder cell immediately right of a double-width glyph.
    pub wide_spacer: bool,
    /// True for the primary (left) cell of a double-width glyph (CJK, fullwidth, emoji).
    pub wide: bool,
}

impl Default for SnapshotCell {
    fn default() -> Self {
        Self {
            ch: ' ',
            style: CellStyle::default(),
            wide_spacer: false,
            wide: false,
        }
    }
}

impl SnapshotCell {
    /// Returns `true` if this cell is an unstyled blank space with no wide-char flags.
    #[inline]
    #[must_use]
    pub const fn is_blank_default(&self) -> bool {
        self.ch == ' ' && self.style.is_default() && !self.wide && !self.wide_spacer
    }

    /// Fast deterministic 64-bit splitmix64 cell hash (zero SipHash overhead).
    #[inline]
    #[must_use]
    pub const fn fast_hash(&self) -> u64 {
        let a = (self.ch as u64)
            | ((self.style.pack_flags() as u64) << 24)
            | ((self.wide as u64) << 40)
            | ((self.wide_spacer as u64) << 41);
        let b = (self.style.fg.pack() as u64) | ((self.style.bg.pack() as u64) << 32);
        let mut x = a ^ b.rotate_left(29).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        x ^= x >> 30;
        x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x ^= x >> 27;
        x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^ (x >> 31)
    }

    /// Approximate ANSI wire byte cost to emit a single cell change (excluding cursor motion).
    #[inline]
    #[must_use]
    pub const fn approx_emit_bytes(&self, prev_style_differs: bool) -> i32 {
        let ch_bytes = self.ch.len_utf8() as i32;
        if !prev_style_differs {
            return ch_bytes;
        }
        let fg_bytes = match self.style.fg {
            TermColor::Default | TermColor::Named(_) => 3,
            TermColor::Indexed(_) => 9,
            TermColor::Rgb(_, _, _) => 15,
        };
        let bg_bytes = match self.style.bg {
            TermColor::Default | TermColor::Named(_) => 3,
            TermColor::Indexed(_) => 9,
            TermColor::Rgb(_, _, _) => 15,
        };
        ch_bytes + 4 + (fg_bytes + bg_bytes) / 2
    }

    /// Build a [`SnapshotCell`] from an `alacritty_terminal` cell.
    #[must_use]
    pub fn from_alacritty(cell: &Cell) -> Self {
        let wide = cell.flags.contains(Flags::WIDE_CHAR);
        let wide_spacer = cell.flags.contains(Flags::WIDE_CHAR_SPACER);
        // Normalize tab/null placeholder cells to space so diff output never emits raw C0 controls.
        let ch = if wide_spacer || cell.c == '\t' || cell.c == '\0' {
            ' '
        } else {
            cell.c
        };
        Self {
            ch,
            style: CellStyle::from_alacritty(cell),
            wide_spacer,
            wide,
        }
    }
}

/// Terminal cursor visual shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum CursorShape {
    #[default]
    Block,
    Underline,
    Beam,
    HollowBlock,
    Hidden,
}

impl From<AnsiCursorShape> for CursorShape {
    fn from(shape: AnsiCursorShape) -> Self {
        match shape {
            AnsiCursorShape::Block => Self::Block,
            AnsiCursorShape::Underline => Self::Underline,
            AnsiCursorShape::Beam => Self::Beam,
            AnsiCursorShape::HollowBlock => Self::HollowBlock,
            AnsiCursorShape::Hidden => Self::Hidden,
        }
    }
}

/// Visible cursor coordinates, visibility flag, and shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CursorState {
    pub col: u16,
    pub row: u16,
    pub visible: bool,
    pub shape: CursorShape,
}

impl Default for CursorState {
    fn default() -> Self {
        Self {
            col: 0,
            row: 0,
            visible: true,
            shape: CursorShape::Block,
        }
    }
}

/// Interactive terminal input, mouse tracking, scroll, and keyboard protocol modes
/// preserved end-to-end across double-sided [`ScreenDiffEngine`] frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TerminalModes {
    /// DECCKM (`?1h/l`): application cursor keys (`\x1bOA`..`\x1bOD`).
    #[serde(default)]
    pub app_cursor: bool,
    /// DECNKM (`ESC =` / `ESC >`): application keypad mode.
    #[serde(default)]
    pub app_keypad: bool,
    /// X10/VT200 mouse click & wheel reporting (`?1000h/l`).
    #[serde(default)]
    pub mouse_click: bool,
    /// Button-event mouse drag & wheel reporting (`?1002h/l`).
    #[serde(default)]
    pub mouse_drag: bool,
    /// Any-event mouse motion/hover reporting (`?1003h/l`).
    #[serde(default)]
    pub mouse_motion: bool,
    /// Focus in/out reporting (`?1004h/l`).
    #[serde(default)]
    pub focus_in_out: bool,
    /// UTF-8 extended mouse coordinates (`?1005h/l`).
    #[serde(default)]
    pub utf8_mouse: bool,
    /// SGR extended mouse coordinates (`?1006h/l`).
    #[serde(default)]
    pub sgr_mouse: bool,
    /// Alternate-screen scroll wheel -> Up/Down arrow translation (`?1007h/l`).
    #[serde(default = "default_true")]
    pub alternate_scroll: bool,
    /// Kitty keyboard protocol flags (`CSI = flags ; 1 u`), 5-bit mask.
    #[serde(default)]
    pub kitty_keyboard_flags: u8,
}

const fn default_true() -> bool {
    true
}

impl Default for TerminalModes {
    fn default() -> Self {
        Self {
            app_cursor: false,
            app_keypad: false,
            mouse_click: false,
            mouse_drag: false,
            mouse_motion: false,
            focus_in_out: false,
            utf8_mouse: false,
            sgr_mouse: false,
            alternate_scroll: true,
            kitty_keyboard_flags: 0,
        }
    }
}

impl TerminalModes {
    /// Returns `true` when any mouse tracking mode (`?1000`, `?1002`, `?1003`) is active.
    #[inline]
    #[must_use]
    pub const fn any_mouse(&self) -> bool {
        self.mouse_click || self.mouse_drag || self.mouse_motion
    }
}

/// Complete immutable snapshot of a virtual terminal's visible viewport and key modes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScreenSnapshot {
    pub cols: u16,
    pub rows: u16,
    pub alt_screen: bool,
    pub cells: Vec<SnapshotCell>,
    pub cursor: CursorState,
    pub bracketed_paste: bool,
    pub title: Option<String>,
    #[serde(default)]
    pub modes: TerminalModes,
}

impl ScreenSnapshot {
    /// Construct a freshly cleared primary-screen snapshot of dimensions `cols x rows`.
    #[must_use]
    pub fn blank(cols: u16, rows: u16) -> Self {
        let count = usize::from(cols) * usize::from(rows);
        Self {
            cols,
            rows,
            alt_screen: false,
            cells: vec![SnapshotCell::default(); count],
            cursor: CursorState::default(),
            bracketed_paste: false,
            title: None,
            modes: TerminalModes::default(),
        }
    }

    /// Borrow the cell at `(col, row)`, returning `None` if out of bounds.
    #[must_use]
    pub fn cell(&self, col: u16, row: u16) -> Option<&SnapshotCell> {
        if col >= self.cols || row >= self.rows {
            return None;
        }
        let idx = usize::from(row) * usize::from(self.cols) + usize::from(col);
        self.cells.get(idx)
    }

    /// Mutably borrow the cell at `(col, row)`, returning `None` if out of bounds.
    #[must_use]
    pub fn cell_mut(&mut self, col: u16, row: u16) -> Option<&mut SnapshotCell> {
        if col >= self.cols || row >= self.rows {
            return None;
        }
        let idx = usize::from(row) * usize::from(self.cols) + usize::from(col);
        self.cells.get_mut(idx)
    }

    /// Borrow a full row slice of cells, returning `None` if `row >= self.rows`.
    #[must_use]
    pub fn row_cells(&self, row: u16) -> Option<&[SnapshotCell]> {
        if row >= self.rows {
            return None;
        }
        let cols = usize::from(self.cols);
        let start = usize::from(row) * cols;
        self.cells.get(start..start + cols)
    }

    /// Mutably borrow a full row slice of cells, returning `None` if `row >= self.rows`.
    #[must_use]
    pub fn row_cells_mut(&mut self, row: u16) -> Option<&mut [SnapshotCell]> {
        if row >= self.rows {
            return None;
        }
        let cols = usize::from(self.cols);
        let start = usize::from(row) * cols;
        self.cells.get_mut(start..start + cols)
    }

    /// Extract a trimmed text representation of `row` (skipping wide-char spacers).
    #[must_use]
    pub fn row_text(&self, row: u16) -> String {
        let Some(cells) = self.row_cells(row) else {
            return String::new();
        };
        let mut s = String::with_capacity(cells.len());
        for cell in cells {
            if !cell.wide_spacer {
                s.push(cell.ch);
            }
        }
        s.trim_end().to_owned()
    }

    /// Compute a fast 64-bit splitmix64 content hash for a single row slice.
    ///
    /// Includes column position mixing so horizontal shifts change the row hash reliably.
    #[inline]
    #[must_use]
    pub fn hash_row_slice(row: &[SnapshotCell]) -> u64 {
        let mut h = 0xcbf2_9ce4_8422_2325u64 ^ (row.len() as u64);
        for (c, cell) in row.iter().enumerate() {
            if !cell.is_blank_default() {
                h ^= cell.fast_hash().wrapping_add((c as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15));
                h = h.rotate_left(13).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            }
        }
        h
    }

    /// Compute the 64-bit content hash for row `row` (returns `0` if out of bounds).
    #[must_use]
    pub fn row_hash(&self, row: u16) -> u64 {
        self.row_cells(row).map_or(0, Self::hash_row_slice)
    }

    /// Compute 64-bit per-row content hashes for every visible row for O(1) unchanged-row skipping.
    #[must_use]
    pub fn compute_row_hashes(&self) -> Vec<u64> {
        let cols = usize::from(self.cols);
        let rows = usize::from(self.rows);
        let mut out = Vec::with_capacity(rows);
        for r in 0..rows {
            out.push(Self::hash_row_slice(&self.cells[r * cols..(r + 1) * cols]));
        }
        out
    }
}

/// Grid dimensions adapter implementing `alacritty_terminal::grid::Dimensions`.
#[derive(Debug, Clone, Copy)]
struct GridSize {
    columns: usize,
    screen_lines: usize,
}

impl Dimensions for GridSize {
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

/// Lock-free title event listener forwarding OSC title updates over an unbounded MPSC channel.
#[derive(Clone)]
struct TitleEventListener {
    tx: mpsc::UnboundedSender<Option<String>>,
}

impl EventListener for TitleEventListener {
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

/// Clamp `WindowSize` into safe `alacritty_terminal` bounds (`cols >= 2`, `rows >= 1`).
#[inline]
fn clamp_window_size(size: WindowSize) -> (u16, u16) {
    let cols = (size.cols as usize).clamp(MIN_COLUMNS, usize::from(u16::MAX)) as u16;
    let rows = (size.rows as usize).clamp(MIN_SCREEN_LINES, usize::from(u16::MAX)) as u16;
    (cols, rows)
}

/// Headless virtual terminal emulator tracking visible grid, scrollback, cursor, and modes.
///
/// Built on `alacritty_terminal::Term` + `vte::ansi::Processor` with zero locks.
/// Also tracks DEC Mode 2026 (`?2026h`/`?2026l`) and queues `DECRQM ?2026$p` replies
/// (`\x1b[?2026;2$y` when idle, `\x1b[?2026;1$y` when active) so modern TUIs
/// (Neovim, `btop`, `helix`, `kakoune`, `fzf`, `ratatui`) automatically enable Synchronized Output.
pub struct TerminalMirror {
    term: Term<TitleEventListener>,
    parser: Processor,
    signal_scanner: StreamingSignalScanner,
    pending_pty_replies: Vec<Vec<u8>>,
    cols: u16,
    rows: u16,
    title: Option<String>,
    title_rx: mpsc::UnboundedReceiver<Option<String>>,
}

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
        if sig.has_decrqm_2026 {
            let reply = if sig.decrqm_2026_was_active {
                DECRQM_2026_ACTIVE_REPLY
            } else {
                DECRQM_2026_IDLE_REPLY
            };
            self.pending_pty_replies.push(reply.to_vec());
        }
        self.parser.advance(&mut self.term, bytes);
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

    /// Extract up to `max_lines` lines of scrollback above the visible viewport
    /// in chronological order (oldest first, newest right above row 0).
    #[must_use]
    pub fn scrollback_lines(&self, max_lines: usize) -> Vec<String> {
        if max_lines == 0 {
            return Vec::new();
        }
        let grid = self.term.grid();
        let history = grid.history_size();
        if history == 0 {
            return Vec::new();
        }
        let count = history.min(max_lines);
        let cols = grid.columns();
        let mut out = Vec::with_capacity(count);
        for line_idx in -(count as i32)..0 {
            let line = Line(line_idx);
            let mut text = String::with_capacity(cols);
            for col in 0..cols {
                let cell = &grid[Point::new(line, Column(col))];
                if cell
                    .flags
                    .intersects(Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER)
                {
                    continue;
                }
                if cell.c == '\t' || cell.c == '\0' {
                    text.push(' ');
                } else {
                    text.push(cell.c);
                }
                if let Some(zw) = cell.zerowidth() {
                    for &c in zw {
                        text.push(c);
                    }
                }
            }
            out.push(text.trim_end().to_owned());
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn size(cols: u32, rows: u32) -> WindowSize {
        WindowSize {
            cols,
            rows,
            pixel_width: 0,
            pixel_height: 0,
        }
    }

    #[test]
    fn terminal_mirror_is_send() {
        fn assert_send<T: Send>() {}
        assert_send::<TerminalMirror>();
    }

    #[test]
    fn basic_text_colors_and_flags() {
        let mut term = TerminalMirror::new(size(40, 10));
        term.feed(
            b"\x1b[1;3;4;31;48;2;10;20;30mHi\x1b[0m \x1b[4:2;38;5;208m2x\x1b[4:3m~\x1b[0m",
        );

        let snap = term.snapshot();
        let h = snap.cell(0, 0).expect("cell (0,0)");
        assert_eq!(h.ch, 'H');
        assert!(h.style.bold);
        assert!(h.style.italic);
        assert!(h.style.underline);
        assert_eq!(h.style.fg, TermColor::Named(1));
        assert_eq!(h.style.bg, TermColor::Rgb(10, 20, 30));

        let two = snap.cell(3, 0).expect("cell (3,0)");
        assert_eq!(two.ch, '2');
        assert!(two.style.double_underline);
        assert!(!two.style.underline);
        assert_eq!(two.style.fg, TermColor::Indexed(208));

        let tilde = snap.cell(5, 0).expect("cell (5,0)");
        assert_eq!(tilde.ch, '~');
        assert!(tilde.style.curly_underline);
        assert!(!tilde.style.double_underline);
    }

    #[test]
    fn wide_cjk_chars_set_wide_and_spacer_flags() {
        let mut term = TerminalMirror::new(size(20, 5));
        term.feed("A中B".as_bytes());

        let snap = term.snapshot();
        assert_eq!(snap.cell(0, 0).unwrap().ch, 'A');
        assert!(!snap.cell(0, 0).unwrap().wide);

        let cjk = snap.cell(1, 0).unwrap();
        assert_eq!(cjk.ch, '中');
        assert!(cjk.wide);
        assert!(!cjk.wide_spacer);

        let spacer = snap.cell(2, 0).unwrap();
        assert_eq!(spacer.ch, ' ');
        assert!(!spacer.wide);
        assert!(spacer.wide_spacer);

        let b = snap.cell(3, 0).unwrap();
        assert_eq!(b.ch, 'B');
        assert!(!b.wide);
        assert!(!b.wide_spacer);
        assert_eq!(snap.cursor.col, 4);
    }

    #[test]
    fn scrollback_lines_extracted_in_chronological_order() {
        let mut term = TerminalMirror::new(size(40, 4));
        for i in 1..=10 {
            term.feed(format!("line-{i}\r\n").as_bytes());
        }
        let scrollback = term.scrollback_lines(5);
        assert_eq!(scrollback.len(), 5);
        // After 10 lines + trailing CRLF on a 4-row screen:
        // rows 0..3 hold line-8, line-9, line-10, ""
        // scrollback holds line-1..=line-7, so last 5 are line-3..=line-7.
        assert_eq!(
            scrollback,
            vec!["line-3", "line-4", "line-5", "line-6", "line-7"]
        );
    }

    #[test]
    fn alt_screen_title_and_bracketed_paste_tracking() {
        let mut term = TerminalMirror::new(size(40, 10));
        assert!(!term.is_alt_screen());
        term.feed(b"\x1b]2;oxssh-session\x07\x1b[?2004h\x1b[?1049h\x1b[6 q\x1b[?25l");

        let snap = term.snapshot();
        assert!(snap.alt_screen);
        assert!(snap.bracketed_paste);
        assert_eq!(snap.title.as_deref(), Some("oxssh-session"));
        assert!(!snap.cursor.visible);
        assert_eq!(snap.cursor.shape, CursorShape::Beam);

        term.feed(b"\x1b[?1049l\x1b[?2004l\x1b[?25h");
        let snap2 = term.snapshot();
        assert!(!snap2.alt_screen);
        assert!(!snap2.bracketed_paste);
        assert!(snap2.cursor.visible);
    }
}
