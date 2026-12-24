//! Pure, zero-lock terminal mouse/CPR input splitter and floating-overlay interaction router
//! for `~?` modal popups and `~S` draggable connection statistics HUDs.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use oxssh_term::{FloatingOverlay, OverlayHit, OverlayKind, OverlayRect, TerminalModes};

/// Lock-free terminal teardown flags shared with the outer `Enter ~.` disconnect handler so
/// emergency disconnects never leave mouse tracking (`?1002`/`?1006`), temporary alt-screen
/// (`?1049`), or whole-screen reverse video (`?5`) enabled on the user's local terminal.
pub struct OverlayCleanupFlags {
    disable_mouse_drag: AtomicBool,
    disable_sgr_mouse: AtomicBool,
    leave_alt_screen: AtomicBool,
    show_cursor: AtomicBool,
    revert_screen_invert: AtomicBool,
}

/// Decoded SGR (`CSI < b;x;y M/m`) or legacy X10 (`CSI M cb cx cy`) mouse event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMouseEvent {
    pub btn: u16,
    /// 0-based viewport column.
    pub col: u16,
    /// 0-based viewport row.
    pub row: u16,
    pub is_release: bool,
    /// Exact original wire bytes for lossless click-through forwarding to remote apps.
    pub raw: Vec<u8>,
}

/// Token extracted by [`OverlayInputSplitter`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputToken {
    /// Ordinary keyboard bytes (including lone `Esc`, arrows, typing, escape sequences).
    Keys(Vec<u8>),
    /// Parsed SGR or X10 mouse event.
    Mouse(ParsedMouseEvent),
    /// Focus in (`\x1b[I`) or focus out (`\x1b[O`).
    FocusEvent(Vec<u8>),
    /// Local terminal Cursor Position Report (`\x1b[row;colR`, converted to 0-based).
    CprReply { row: u16, col: u16, raw: Vec<u8> },
}

/// Streaming input splitter active only while a floating overlay is open or awaiting a local CPR.
///
/// Never delays a lone `0x1b` (`Esc`) keypress; only buffers genuinely incomplete `\x1b[<...`,
/// `\x1b[M...`, or awaited `\x1b[digits;digits` CPR sequences split across read boundaries.
#[derive(Debug, Default)]
pub struct OverlayInputSplitter {
    pending: Vec<u8>,
}

enum SeqParse<T> {
    Complete(T, usize),
    Incomplete,
    Invalid,
}

/// Action returned when routing a mouse event against an open draggable `StatsHud`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HudMouseAction {
    /// Clicked the `[x]` close button — dismiss the HUD immediately.
    Close,
    /// Dragged the HUD to a new 0-based screen top-left `(col, row)`.
    MoveTo { col: u16, row: u16 },
    /// Consumed by the HUD (body click, drag release, or mouse event over non-mouse shell).
    Consume,
    /// User clicked outside the title bar or scrolled on a non-mouse shell: disable temporary
    /// HUD mouse capture so native terminal scrollback (e.g. macOS Terminal.app) resumes.
    ReleaseCapture,
    /// Outside the HUD on a mouse-aware remote app (`btop`/`htop`/`vim`) — forward verbatim.
    ForwardToRemote(Vec<u8>),
}

/// Drag & click-release state machine for the floating `StatsHud`.
#[derive(Debug, Default)]
pub struct OverlayDragState {
    /// Grab offset `(col - hud.col, row - hud.row)` while the user is dragging the HUD.
    dragging_offset: Option<(u16, u16)>,
    /// Suppress the matching button-up release right after closing via `[x]` so it doesn't leak.
    suppress_next_release: bool,
}

#[cfg(test)]
mod alert_overlay_tests;
#[cfg(test)]
mod tests;

mod alert_overlay;
pub use alert_overlay::*;
mod legacy_alert;
pub use legacy_alert::*;
mod overlay_cleanup_flags;

impl ParsedMouseEvent {
    #[inline]
    #[must_use]
    pub const fn is_wheel(&self) -> bool {
        (self.btn & 64) != 0
    }

    #[inline]
    #[must_use]
    pub const fn is_motion(&self) -> bool {
        (self.btn & 32) != 0
    }

    #[inline]
    #[must_use]
    pub const fn is_left_press(&self) -> bool {
        !self.is_release && !self.is_motion() && !self.is_wheel() && (self.btn & 0b11) == 0
    }

    #[inline]
    #[must_use]
    pub const fn is_any_button_click(&self) -> bool {
        !self.is_release && !self.is_motion() && !self.is_wheel() && (self.btn & 0b11) != 3
    }
}

mod overlay_drag_state;
mod overlay_input_splitter;
pub use overlay_drag_state::*;
