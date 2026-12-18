//! Server-side double-sided virtual terminal buffer and minimal ANSI diff engine.
//!
//! Collapses arbitrary bursts of PTY output inside a [`TerminalMirror`] and emits the
//! shortest ANSI escape sequence that transforms the client's last-confirmed screen
//! into the current visible screen, including:
//! - Fuzzy vertical scroll-region detection (`DECSTBM` + `SU`/`SD` + `\x1b[r`) even when
//!   cells inside the shifting band mutate in place (`htop`/`btop`),
//! - Within-row horizontal shift detection (`ICH` `\x1b[<n>@` / `DCH` `\x1b[<n>P`),
//! - Strict byte-length cost guards comparing motion-compensated output against plain cell diffs,
//! - Double-sided 2D rectangular block motion frames ([`ScreenDiffEngine::render_motion_frame`]).
//!
//! Pure Rust, `#![forbid(unsafe_code)]`, zero locks, cross-platform.

use std::fmt::Write as _;

use oxssh_core::WindowSize;

use crate::motion::{
    MotionDiffFrame, MotionWorkspace, apply_block_copies, detect_block_copies_with_workspace,
    tier1_heckel_vertical_scroll_bands,
};
use crate::passthrough::AnsiPassthroughExtractor;
use crate::snapshot::{
    CellStyle, CursorShape, ScreenSnapshot, SnapshotCell, TermColor, TerminalMirror, TerminalModes,
};

/// Synchronized Output begin sequence (DEC Private Mode 2026).
pub const SYNC_OUTPUT_BEGIN: &[u8] = b"\x1b[?2026h";
/// Synchronized Output end sequence (DEC Private Mode 2026).
pub const SYNC_OUTPUT_END: &[u8] = b"\x1b[?2026l";

/// Chunk width (in cells) used for fast row fingerprinting during vertical scroll detection.
const ROW_CHUNK_WIDTH: usize = 4;
/// Maximum vertical scroll bands applied within a single frame.
const MAX_VERTICAL_SCROLL_BANDS: usize = 4;
/// Maximum horizontal shift distance tested for `ICH` / `DCH` per row.
const MAX_HORIZ_SHIFT: usize = 16;
/// Maximum primary-screen scrollback lines emitted in a single coalesced frame
/// (protects congested links from multi-megabyte floods while preserving full
/// scrollback on normal commands like `seq 1 1000`, `ls -la`, `git log`, `nixos-rebuild`).
const MAX_PRIMARY_SCROLL_DELTA_LINES: usize = 2000;

/// Metadata snapshot (modes, cursor visibility/shape, title) for primary-screen diffs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PrimaryMeta {
    pub cursor_visible: bool,
    pub cursor_shape: CursorShape,
    pub bracketed_paste: bool,
    pub modes: TerminalModes,
    pub title: Option<String>,
}

/// Rendering options for [`render_primary_scroll_preserving_diff`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct PrimaryDiffOpts<'a> {
    pub viewport_rows: usize,
    pub synchronized_output: bool,
    pub enable_horizontal_shift: bool,
    pub wrap_cursor_hide: bool,
    pub force_unknown_style: bool,
    pub force_reanchor_col: bool,
    pub emit_all_modes: bool,
    /// Optional prefix emitted inside sync/cursor-hide brackets (e.g. `\x1b[?1049l`,
    /// `\x1b[m\x1b[2J\x1b[H`, `\x1b[3J`).
    pub prefix: &'a [u8],
    /// When `true`, `prefix` explicitly cleared the screen and homed the cursor to `(0, 0)`
    /// with default SGR (e.g. remote `clear` `\x1b[m\x1b[2J\x1b[H`).
    pub prefix_resets_cursor: bool,
    /// When `true`, `prefix` leaves SGR/wrap state unknown (e.g. `\x1b[?1049l`).
    pub prefix_invalidates_style: bool,
}

/// Primary-screen epoch changes observed since the previous emitted frame.
#[derive(Debug, Clone, Copy)]
struct PrimaryEpochDelta {
    curr_scroll: u64,
    curr_clear: u64,
    curr_clear_saved: u64,
    curr_abs_cup: u64,
    saw_clear: bool,
    saw_clear_saved: bool,
    saw_abs_cup: bool,
}

/// Detected vertical scroll band `[top..=bottom]` shifting by `delta` rows.
///
/// - `delta < 0`: content moved UP by `(-delta)` rows (`SU`: `\x1b[<k>S`).
/// - `delta > 0`: content moved DOWN by `delta` rows (`SD`: `\x1b[<k>T`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct VerticalScrollBand {
    top: u16,
    bottom: u16,
    delta: i32,
}

/// Server-side double-sided terminal buffer and minimal ANSI / 2D motion diff encoder.
///
/// Feeds every PTY byte into an internal [`TerminalMirror`] so congested links or
/// high-rate TUIs collapse all intermediate frames into the latest visible grid,
/// emitting only the minimal ANSI delta on [`Self::render_diff`] or compact 2D
/// block-motion frames on [`Self::render_motion_frame`].
pub struct ScreenDiffEngine {
    mirror: TerminalMirror,
    passthrough: AnsiPassthroughExtractor,
    last_sent: Option<ScreenSnapshot>,
    last_row_hashes: Vec<u64>,
    saved_primary_sent: Option<ScreenSnapshot>,
    last_primary_scroll_total: u64,
    last_primary_max_line: u64,
    last_primary_clear_epoch: u64,
    last_primary_clear_saved_epoch: u64,
    last_primary_abs_cup_epoch: u64,
    primary_abs_mode: bool,
    saved_primary_scroll_total: u64,
    saved_primary_max_line: u64,
    saved_primary_abs_mode: bool,
    motion_ws: MotionWorkspace,
    dirty_bytes_since_emit: usize,
    raw_bytes_in: u64,
    diff_bytes_out: u64,
    synchronized_output: bool,
    needs_clear: bool,
}

/// Horizontal within-row shift (`ICH` right shift or `DCH` left shift).
#[derive(Debug, Clone, Copy)]
enum HorizontalShift {
    Insert { col: usize, count: usize },
    Delete { col: usize, count: usize },
}

/// Helper to check whether two snapshots match cell-for-cell (used in tests).
#[cfg(test)]
pub(crate) fn assert_snapshots_equal(server: &ScreenSnapshot, client: &ScreenSnapshot) {
    assert_eq!(server.cols, client.cols, "cols mismatch");
    assert_eq!(server.rows, client.rows, "rows mismatch");
    assert_eq!(server.alt_screen, client.alt_screen, "alt_screen mismatch");
    assert_eq!(
        server.bracketed_paste, client.bracketed_paste,
        "bracketed_paste mismatch"
    );
    assert_eq!(server.modes, client.modes, "terminal modes mismatch");
    assert_eq!(server.title, client.title, "title mismatch");
    assert_eq!(server.cursor, client.cursor, "cursor mismatch");

    for row in 0..server.rows {
        for col in 0..server.cols {
            let s = server.cell(col, row).unwrap();
            let c = client.cell(col, row).unwrap();
            assert_eq!(
                s, c,
                "cell mismatch at (col={col}, row={row}): server={s:?}, client={c:?}"
            );
        }
    }
}

#[cfg(test)]
mod tests;

mod active_max_row;
pub(crate) use active_max_row::*;
mod primary;
mod screen_diff_engine_compression_ratio;
mod screen_diff_engine_new;
mod screen_diff_engine_render_full_resync_motion_frame;
mod screen_diff_engine_render_motion_frame;
mod screen_diff_engine_render_primary_stream_delta;
pub(crate) use primary::*;
mod render_primary_scroll_preserving_diff;
use render_primary_scroll_preserving_diff::*;
mod render_ansi_diff_between_opts;
pub(crate) use render_ansi_diff_between_opts::*;
mod detect_vertical_scroll_bands;
use detect_vertical_scroll_bands::*;
mod scroll;
use scroll::*;
mod detect_row_horizontal_shift;
use detect_row_horizontal_shift::*;
mod emit_grid_diff_rows;
use emit_grid_diff_rows::*;
mod emit;
pub(crate) use emit::*;
mod emit_cursor_move;
pub(crate) use emit_cursor_move::*;
mod emit_single_row_diff_relative;
use emit_single_row_diff_relative::*;
mod emit_support;
pub(crate) use emit_support::*;
mod sgr;
pub use sgr::*;
