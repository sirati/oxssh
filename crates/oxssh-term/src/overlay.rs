//! Pure, zero-lock floating overlay compositor for `oxssh-term`.
//!
//! Renders modal help popups (`~?`) and draggable live connection-statistics HUDs (`~S`)
//! directly onto a [`ScreenSnapshot`] while preserving every background cell outside the
//! overlay rectangle and maintaining split wide-character hygiene along box edges.

use crate::snapshot::{CellStyle, ScreenSnapshot, SnapshotCell, TermColor};

/// Minimum terminal width (in columns) required to render a floating overlay.
pub const MIN_OVERLAY_COLS: u16 = 12;

/// Kind of floating client-side overlay composited onto the terminal viewport.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverlayKind {
    /// Centered modal help/status popup (`~?`), dismissed on any keystroke or `[x]` click.
    HelpModal,
    /// Persistent draggable live connection statistics HUD (`~S`), dismissed via `[x]` or `~S`.
    StatsHud,
    /// Centered non-destructive alert popup rendered in-place with typing pass-through until idle.
    AlertModal,
}

/// Concrete 0-based rectangle occupied by an active floating overlay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OverlayRect {
    pub col: u16,
    pub row: u16,
    pub width: u16,
    pub height: u16,
    /// Inclusive start column of the clickable `[x]` close control on `self.row`.
    pub close_col_start: u16,
    /// Exclusive end column of the clickable `[x]` close control on `self.row`.
    pub close_col_end: u16,
    /// `true` when rendered as a compact 1-line badge due to tight vertical space.
    pub compact_single_line: bool,
}

/// Hit-test classification for a 0-based `(col, row)` coordinate against an [`OverlayRect`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverlayHit {
    Outside,
    CloseButton,
    TitleBar,
    Body,
}

/// Declarative content and anchor for a floating client-side terminal overlay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloatingOverlay {
    pub kind: OverlayKind,
    pub title: String,
    pub lines: Vec<String>,
    /// Optional footer hint drawn along the bottom border.
    pub footer: Option<String>,
    /// Compact 1-line summary used when fewer than 3 safe vertical rows are available.
    pub compact_line: Option<String>,
    /// Optional explicit top-left anchor `(col, row)` in 0-based shadow coordinates.
    pub anchor: Option<(u16, u16)>,
    /// When `true`, temporarily enables client-side drag/SGR mouse tracking (`?1002h`/`?1006h`)
    /// even if the remote shell does not request mouse reporting. When `false`, the overlay never
    /// turns on mouse reporting (preserving native terminal scrollback on macOS Terminal.app) and
    /// only shows `[x]` / accepts mouse clicks when the remote app already has mouse enabled.
    pub capture_mouse: bool,
}

#[cfg(test)]
mod tests;

impl OverlayRect {
    /// Classify a 0-based `(col, row)` coordinate relative to this overlay rectangle.
    #[must_use]
    pub const fn hit_test(&self, col: u16, row: u16) -> OverlayHit {
        if col < self.col
            || col >= self.col.saturating_add(self.width)
            || row < self.row
            || row >= self.row.saturating_add(self.height)
        {
            return OverlayHit::Outside;
        }
        if row == self.row && col >= self.close_col_start && col < self.close_col_end {
            return OverlayHit::CloseButton;
        }
        if row == self.row {
            return OverlayHit::TitleBar;
        }
        OverlayHit::Body
    }

    /// Shift this rectangle's coordinates into screen space by adding `row_offset`.
    #[must_use]
    pub const fn offset_rows(&self, row_offset: u16) -> Self {
        Self {
            row: self.row.saturating_add(row_offset),
            ..*self
        }
    }
}

mod wrap;
use wrap::*;
mod floating_overlay;
use floating_overlay::*;
mod compose_snapshot_with_overlay;
pub use compose_snapshot_with_overlay::*;
