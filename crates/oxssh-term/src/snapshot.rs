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
    self, Attr, CharsetIndex, Color as AnsiColor, CursorShape as AnsiCursorShape, CursorStyle,
    Handler, Hyperlink, KeyboardModes, KeyboardModesApplyBehavior, LineClearMode, ModifyOtherKeys,
    NamedColor, PrivateMode, Processor, Rgb, ScpCharPath, ScpUpdateMode, StandardCharset,
    TabulationClearMode,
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

/// Visible cursor coordinates, visibility flag, and shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CursorState {
    pub col: u16,
    pub row: u16,
    pub visible: bool,
    pub shape: CursorShape,
}

/// Interactive terminal input, mouse tracking, scroll, and keyboard protocol modes
/// preserved end-to-end across double-sided [`crate::diff::ScreenDiffEngine`] frames.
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

/// Grid dimensions adapter implementing `alacritty_terminal::grid::Dimensions`.
#[derive(Debug, Clone, Copy)]
struct GridSize {
    columns: usize,
    screen_lines: usize,
}

/// Lock-free title event listener forwarding OSC title updates over an unbounded MPSC channel.
#[derive(Clone)]
struct TitleEventListener {
    tx: mpsc::UnboundedSender<Option<String>>,
}

// A small resize message can otherwise request billions of cells.
pub(crate) const MAX_SCREEN_CELLS: usize = 1 << 20;
pub(crate) const MAX_SCREEN_AXIS: u16 = 4096;
const MAX_PENDING_REPLIES: usize = 256;

/// Primary-screen event & monotonic scrollback telemetry tracked inside [`TerminalMirror`].
#[derive(Debug, Clone, Copy)]
struct PrimaryTracker {
    scroll_top: usize,
    scroll_bottom: usize,
    primary_scroll_total: u64,
    primary_clear_epoch: u64,
    primary_clear_saved_epoch: u64,
    primary_abs_cup_epoch: u64,
    pending_home_before_clear: bool,
    just_cleared_primary: bool,
}

/// Zero-overhead `vte::ansi::Handler` wrapper forwarding every ANSI event to
/// `alacritty_terminal::Term` while observing primary-screen scrolling, explicit clears,
/// and absolute viewport positioning (`CUP`/`HVP`/`VPA`/`DECSTBM`).
struct MirrorObserver<'a> {
    term: &'a mut Term<TitleEventListener>,
    tracker: &'a mut PrimaryTracker,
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
    primary_tracker: PrimaryTracker,
    cols: u16,
    rows: u16,
    title: Option<String>,
    title_rx: mpsc::UnboundedReceiver<Option<String>>,
}

#[cfg(test)]
mod tests;

mod cell_style;
mod snapshot_cell;
mod term_color;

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

mod terminal_modes;
use terminal_modes::*;
mod screen_snapshot;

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

mod unicode_char_width;
pub(crate) use unicode_char_width::*;
mod mirror_observer;
mod terminal_mirror_new;
mod terminal_mirror_scrollback_lines;
