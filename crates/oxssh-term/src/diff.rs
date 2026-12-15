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
    motion_ws: MotionWorkspace,
    dirty_bytes_since_emit: usize,
    raw_bytes_in: u64,
    diff_bytes_out: u64,
    synchronized_output: bool,
    needs_clear: bool,
}

impl ScreenDiffEngine {
    /// Create a new diff engine for a terminal of size `size`.
    ///
    /// Synchronized Output (`\x1b[?2026h` ... `\x1b[?2026l`) is enabled by default
    /// for multi-cell updates so modern terminals render frames atomically.
    #[must_use]
    pub fn new(size: WindowSize) -> Self {
        Self {
            mirror: TerminalMirror::new(size),
            passthrough: AnsiPassthroughExtractor::new(),
            last_sent: None,
            last_row_hashes: Vec::new(),
            saved_primary_sent: None,
            motion_ws: MotionWorkspace::new(),
            dirty_bytes_since_emit: 0,
            raw_bytes_in: 0,
            diff_bytes_out: 0,
            synchronized_output: true,
            needs_clear: false,
        }
    }

    /// Builder toggle for wrapping multi-cell updates in Synchronized Output (`?2026h`/`?2026l`).
    #[must_use]
    pub fn with_synchronized_output(mut self, enabled: bool) -> Self {
        self.synchronized_output = enabled;
        self
    }

    /// Enable or disable Synchronized Output (`\x1b[?2026h` ... `\x1b[?2026l`) wrapping.
    pub fn set_synchronized_output(&mut self, enabled: bool) {
        self.synchronized_output = enabled;
    }

    /// Returns whether Synchronized Output wrapping is enabled.
    #[must_use]
    pub const fn synchronized_output(&self) -> bool {
        self.synchronized_output
    }

    /// Feed raw PTY output bytes into the internal terminal mirror and streaming
    /// escape-sequence passthrough extractor.
    pub fn feed_pty_output(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        self.mirror.feed(bytes);
        self.passthrough.feed(bytes);
        self.dirty_bytes_since_emit = self.dirty_bytes_since_emit.saturating_add(bytes.len());
        self.raw_bytes_in = self.raw_bytes_in.saturating_add(bytes.len() as u64);
    }

    /// Resize the internal terminal mirror and schedule a clean repaint on the next diff.
    pub fn resize(&mut self, size: WindowSize) {
        let old_cols = self.mirror.cols();
        let old_rows = self.mirror.rows();
        self.mirror.resize(size);
        if self.mirror.cols() != old_cols || self.mirror.rows() != old_rows {
            self.last_sent = None;
            self.last_row_hashes.clear();
            self.saved_primary_sent = None;
            self.needs_clear = true;
        }
    }

    /// Cached per-row splitmix64 content hashes for the last emitted shadow snapshot.
    #[must_use]
    pub fn last_row_hashes(&self) -> &[u64] {
        &self.last_row_hashes
    }

    /// Borrow the underlying [`TerminalMirror`].
    #[must_use]
    pub const fn mirror(&self) -> &TerminalMirror {
        &self.mirror
    }

    /// Number of raw PTY bytes ingested since the last diff or resync was emitted.
    #[must_use]
    pub const fn dirty_bytes_since_emit(&self) -> usize {
        self.dirty_bytes_since_emit
    }

    /// Total raw PTY bytes ingested over the lifetime of this engine.
    #[must_use]
    pub const fn raw_bytes_in(&self) -> u64 {
        self.raw_bytes_in
    }

    /// Total compressed ANSI diff / motion / resync bytes emitted over the lifetime of this engine.
    #[must_use]
    pub const fn diff_bytes_out(&self) -> u64 {
        self.diff_bytes_out
    }

    /// Telemetry compression ratio (`raw_bytes_in / diff_bytes_out`).
    ///
    /// Returns `1.0` before any bytes are processed, or `raw_bytes_in as f64` if
    /// input was completely collapsed to zero output bytes.
    #[must_use]
    pub fn compression_ratio(&self) -> f64 {
        if self.diff_bytes_out == 0 {
            if self.raw_bytes_in == 0 {
                1.0
            } else {
                self.raw_bytes_in as f64
            }
        } else {
            self.raw_bytes_in as f64 / self.diff_bytes_out as f64
        }
    }

    /// Compute the minimal universal ANSI byte sequence transforming the last-sent screen
    /// into the mirror's current visible state.
    ///
    /// Automatically detects fuzzy vertical scroll bands (`DECSTBM` + `SU`/`SD`) and
    /// within-row horizontal shifts (`ICH`/`DCH`), emitting them strictly when total
    /// output bytes beat plain cell-by-cell diffing.
    ///
    /// Returns `None` if nothing visible changed since the previous emission.
    pub fn render_diff(&mut self) -> Option<Vec<u8>> {
        let current = self.mirror.snapshot();
        self.dirty_bytes_since_emit = 0;

        if !self.needs_clear {
            if let Some(prev) = &self.last_sent {
                if *prev == current {
                    let pt = self.passthrough.take_pending();
                    if pt.is_empty() {
                        return None;
                    }
                    self.diff_bytes_out = self.diff_bytes_out.saturating_add(pt.len() as u64);
                    return Some(pt);
                }
            } else if current == ScreenSnapshot::blank(current.cols, current.rows) {
                self.last_sent = Some(current);
                let pt = self.passthrough.take_pending();
                if pt.is_empty() {
                    return None;
                }
                self.diff_bytes_out = self.diff_bytes_out.saturating_add(pt.len() as u64);
                return Some(pt);
            }
        }

        let cols = current.cols;
        let rows = current.rows;

        let mut out = match self.last_sent.take() {
            Some(prev) if !self.needs_clear && prev.cols == cols && prev.rows == rows => {
                let saved_ref = self.saved_primary_sent.as_ref();
                let rendered = render_ansi_diff_between(
                    &prev,
                    &current,
                    saved_ref,
                    self.synchronized_output,
                    true,
                    true,
                );
                if prev.alt_screen != current.alt_screen {
                    if current.alt_screen {
                        self.saved_primary_sent = Some(prev);
                    } else {
                        self.saved_primary_sent = None;
                    }
                }
                rendered
            }
            _ => {
                let clear_first = self.needs_clear;
                self.needs_clear = false;
                if current.alt_screen {
                    self.saved_primary_sent = Some(ScreenSnapshot::blank(cols, rows));
                } else {
                    self.saved_primary_sent = None;
                }
                if clear_first {
                    render_full_clear_and_paint(&current, self.synchronized_output)
                } else {
                    let blank = ScreenSnapshot::blank(cols, rows);
                    render_ansi_diff_between(
                        &blank,
                        &current,
                        None,
                        self.synchronized_output,
                        false,
                        true,
                    )
                }
            }
        };

        let passthrough = self.passthrough.take_pending();
        if !passthrough.is_empty() {
            out.extend_from_slice(&passthrough);
        }

        self.diff_bytes_out = self.diff_bytes_out.saturating_add(out.len() as u64);
        self.last_row_hashes = current.compute_row_hashes();
        self.last_sent = Some(current);

        if out.is_empty() { None } else { Some(out) }
    }

    /// Compute a double-sided 2D motion-compensated [`MotionDiffFrame`] using `D4_unified_sota`
    /// transforming the last-sent shadow screen into the mirror's current visible state.
    ///
    /// Detects arbitrary 2D rectangular block copies (full-width scrolls via Tier 1 Heckel,
    /// plus sub-width split panes, diagonal floating dialogs, and RGB sparklines via Tier 2
    /// L2-resident stride-2 smart shingles + Hough voting + byte-cost Union-Find + negative-valley
    /// splitting) behind a fast RDO cost guard so output wire bytes never exceed plain ANSI diffing.
    ///
    /// Returns `None` if nothing visible changed since the previous emission.
    pub fn render_motion_frame(&mut self) -> Option<MotionDiffFrame> {
        let current = self.mirror.snapshot();
        self.dirty_bytes_since_emit = 0;

        if !self.needs_clear {
            if let Some(prev) = &self.last_sent {
                if *prev == current {
                    let passthrough_ansi = self.passthrough.take_pending();
                    if passthrough_ansi.is_empty() {
                        return None;
                    }
                    let frame = MotionDiffFrame {
                        full_resync: false,
                        cols: current.cols,
                        rows: current.rows,
                        is_alt_screen: current.alt_screen,
                        block_copies: Vec::new(),
                        residual_ansi: Vec::new(),
                        passthrough_ansi,
                    };
                    self.diff_bytes_out =
                        self.diff_bytes_out.saturating_add(frame.encoded_len() as u64);
                    return Some(frame);
                }
            } else if current == ScreenSnapshot::blank(current.cols, current.rows) {
                self.last_row_hashes = current.compute_row_hashes();
                let passthrough_ansi = self.passthrough.take_pending();
                if passthrough_ansi.is_empty() {
                    self.last_sent = Some(current);
                    return None;
                }
                let frame = MotionDiffFrame {
                    full_resync: true,
                    cols: current.cols,
                    rows: current.rows,
                    is_alt_screen: current.alt_screen,
                    block_copies: Vec::new(),
                    residual_ansi: Vec::new(),
                    passthrough_ansi,
                };
                self.diff_bytes_out =
                    self.diff_bytes_out.saturating_add(frame.encoded_len() as u64);
                self.last_sent = Some(current);
                return Some(frame);
            }
        }

        let cols = current.cols;
        let rows = current.rows;

        let mut frame = match self.last_sent.take() {
            Some(prev) if !self.needs_clear && prev.cols == cols && prev.rows == rows => {
                if prev.alt_screen != current.alt_screen {
                    let residual_ansi = render_ansi_diff_between(
                        &prev,
                        &current,
                        self.saved_primary_sent.as_ref(),
                        false,
                        true,
                        false,
                    );
                    if current.alt_screen {
                        self.saved_primary_sent = Some(prev);
                    } else {
                        self.saved_primary_sent = None;
                    }
                    MotionDiffFrame {
                        full_resync: false,
                        cols,
                        rows,
                        is_alt_screen: current.alt_screen,
                        block_copies: Vec::new(),
                        residual_ansi,
                        passthrough_ansi: Vec::new(),
                    }
                } else {
                    let (ops, total_est_savings) =
                        detect_block_copies_with_workspace(&mut self.motion_ws, &prev, &current);

                    if ops.is_empty() {
                        let plain_ansi =
                            render_ansi_diff_between(&prev, &current, None, false, true, false);
                        MotionDiffFrame {
                            full_resync: false,
                            cols,
                            rows,
                            is_alt_screen: current.alt_screen,
                            block_copies: Vec::new(),
                            residual_ansi: plain_ansi,
                            passthrough_ansi: Vec::new(),
                        }
                    } else {
                        let after_copies = apply_block_copies(&prev, &ops);
                        let residual_ansi = render_ansi_diff_between(
                            &after_copies,
                            &current,
                            None,
                            false,
                            false,
                            false,
                        );
                        let motion_frame = MotionDiffFrame {
                            full_resync: false,
                            cols,
                            rows,
                            is_alt_screen: current.alt_screen,
                            block_copies: ops,
                            residual_ansi,
                            passthrough_ansi: Vec::new(),
                        };

                        // Fast RDO cost guard: decisively large savings (>= 128 B) commit directly;
                        // borderline frames compare exact wire bytes against plain ANSI fallback.
                        if total_est_savings >= 128 {
                            motion_frame
                        } else {
                            let plain_ansi =
                                render_ansi_diff_between(&prev, &current, None, false, true, false);
                            let plain_frame = MotionDiffFrame {
                                full_resync: false,
                                cols,
                                rows,
                                is_alt_screen: current.alt_screen,
                                block_copies: Vec::new(),
                                residual_ansi: plain_ansi,
                                passthrough_ansi: Vec::new(),
                            };
                            if motion_frame.encoded_len() < plain_frame.encoded_len() {
                                motion_frame
                            } else {
                                plain_frame
                            }
                        }
                    }
                }
            }
            _ => {
                self.needs_clear = false;
                if current.alt_screen {
                    self.saved_primary_sent = Some(ScreenSnapshot::blank(cols, rows));
                } else {
                    self.saved_primary_sent = None;
                }
                let blank = ScreenSnapshot::blank(cols, rows);
                let residual_ansi =
                    render_ansi_diff_between(&blank, &current, None, false, false, false);
                MotionDiffFrame {
                    full_resync: true,
                    cols,
                    rows,
                    is_alt_screen: current.alt_screen,
                    block_copies: Vec::new(),
                    residual_ansi,
                    passthrough_ansi: Vec::new(),
                }
            }
        };

        frame.passthrough_ansi = if frame.full_resync {
            self.passthrough.render_resync_and_take_pending()
        } else {
            self.passthrough.take_pending()
        };

        let wire_len = frame.encoded_len();
        self.diff_bytes_out = self.diff_bytes_out.saturating_add(wire_len as u64);
        self.last_row_hashes = current.compute_row_hashes();
        self.last_sent = Some(current);
        Some(frame)
    }

    /// Render a complete self-contained full-resync [`MotionDiffFrame`] including
    /// all active custom modes and any queued passthrough escape sequences.
    pub fn render_full_resync_motion_frame(&mut self) -> MotionDiffFrame {
        let prev_sync = self.synchronized_output;
        self.synchronized_output = false;
        let residual_ansi = self.render_full_resync_inner(0, false);
        self.synchronized_output = prev_sync;
        let passthrough_ansi = self.passthrough.render_resync_and_take_pending();
        MotionDiffFrame {
            full_resync: true,
            cols: self.mirror.cols(),
            rows: self.mirror.rows(),
            is_alt_screen: self.mirror.is_alt_screen(),
            block_copies: Vec::new(),
            residual_ansi,
            passthrough_ansi,
        }
    }

    /// Render a complete self-contained resync stream (optionally prepending up to
    /// `include_scrollback_lines` of scrollback history above the viewport) for
    /// seamless client reconnects after outages or ring buffer truncation.
    pub fn render_full_resync(&mut self, include_scrollback_lines: usize) -> Vec<u8> {
        self.render_full_resync_inner(include_scrollback_lines, true)
    }

    fn render_full_resync_inner(
        &mut self,
        include_scrollback_lines: usize,
        include_passthrough: bool,
    ) -> Vec<u8> {
        let current = self.mirror.snapshot();
        self.dirty_bytes_since_emit = 0;
        self.needs_clear = false;

        let mut out =
            Vec::with_capacity(usize::from(current.cols) * usize::from(current.rows) + 256);

        if self.synchronized_output {
            out.extend_from_slice(SYNC_OUTPUT_BEGIN);
        }

        // Reset SGR and hide cursor during repaint.
        out.extend_from_slice(b"\x1b[m\x1b[?25l");

        if current.alt_screen {
            out.extend_from_slice(b"\x1b[?1049h\x1b[2J\x1b[H");
            self.saved_primary_sent = Some(ScreenSnapshot::blank(current.cols, current.rows));
        } else {
            // Ensure primary screen is active.
            out.extend_from_slice(b"\x1b[?1049l");
            self.saved_primary_sent = None;

            let scrollback = self.mirror.scrollback_lines(include_scrollback_lines);
            if !scrollback.is_empty() {
                out.extend_from_slice(b"\x1b[2J\x1b[H");
                for line in &scrollback {
                    out.extend_from_slice(line.as_bytes());
                    out.extend_from_slice(b"\r\n");
                }
                // Scroll the emitted history lines above the viewport and clear viewport.
                out.extend_from_slice(b"\x1b[2J\x1b[H");
            } else {
                out.extend_from_slice(b"\x1b[2J\x1b[H");
            }
        }

        let mut cur_pos: Option<(u16, u16)> = Some((0, 0));
        let mut wrap_pending = false;
        let mut cur_style: Option<CellStyle> = Some(CellStyle::default());

        let mut blank = ScreenSnapshot::blank(current.cols, current.rows);
        blank.alt_screen = current.alt_screen;

        emit_grid_diff_rows(
            &mut out,
            &blank,
            &current,
            &mut cur_pos,
            &mut wrap_pending,
            &mut cur_style,
            false,
        );

        // Emit explicit modes so reconnected clients converge completely.
        if current.bracketed_paste {
            out.extend_from_slice(b"\x1b[?2004h");
        } else {
            out.extend_from_slice(b"\x1b[?2004l");
        }
        emit_terminal_modes_full(&mut out, current.modes);

        if let Some(title) = &current.title {
            emit_osc_title(&mut out, title);
        }

        emit_cursor_shape(&mut out, current.cursor.shape);

        if cur_style != Some(CellStyle::default()) {
            out.extend_from_slice(b"\x1b[m");
        }

        emit_cursor_move(
            &mut out,
            &mut cur_pos,
            &mut wrap_pending,
            current.cursor.row,
            current.cursor.col,
        );

        if current.cursor.visible {
            out.extend_from_slice(b"\x1b[?25h");
        }

        if self.synchronized_output {
            out.extend_from_slice(SYNC_OUTPUT_END);
        }

        if include_passthrough {
            let pt = self.passthrough.render_resync_and_take_pending();
            if !pt.is_empty() {
                out.extend_from_slice(&pt);
            }
        }

        self.diff_bytes_out = self.diff_bytes_out.saturating_add(out.len() as u64);
        self.last_row_hashes = current.compute_row_hashes();
        self.last_sent = Some(current);
        out
    }
}

/// Render a full screen clear + non-blank cell repaint for `current` (used after resize/resync).
pub(crate) fn render_full_clear_and_paint(
    current: &ScreenSnapshot,
    synchronized_output: bool,
) -> Vec<u8> {
    let cols = current.cols;
    let rows = current.rows;
    let mut out = Vec::with_capacity(usize::from(cols) * usize::from(rows) + 128);

    if synchronized_output {
        out.extend_from_slice(SYNC_OUTPUT_BEGIN);
    }
    out.extend_from_slice(b"\x1b[m\x1b[?25l");
    if current.alt_screen {
        out.extend_from_slice(b"\x1b[?1049h\x1b[2J\x1b[H");
    } else {
        out.extend_from_slice(b"\x1b[?1049l\x1b[2J\x1b[H");
    }

    let mut cur_pos: Option<(u16, u16)> = Some((0, 0));
    let mut wrap_pending = false;
    let mut cur_style: Option<CellStyle> = Some(CellStyle::default());

    let mut blank = ScreenSnapshot::blank(cols, rows);
    blank.alt_screen = current.alt_screen;

    emit_grid_diff_rows(
        &mut out,
        &blank,
        current,
        &mut cur_pos,
        &mut wrap_pending,
        &mut cur_style,
        false,
    );

    if current.bracketed_paste {
        out.extend_from_slice(b"\x1b[?2004h");
    } else {
        out.extend_from_slice(b"\x1b[?2004l");
    }
    emit_terminal_modes_full(&mut out, current.modes);
    if let Some(title) = &current.title {
        emit_osc_title(&mut out, title);
    }
    emit_cursor_shape(&mut out, current.cursor.shape);
    if cur_style != Some(CellStyle::default()) {
        out.extend_from_slice(b"\x1b[m");
    }
    emit_cursor_move(
        &mut out,
        &mut cur_pos,
        &mut wrap_pending,
        current.cursor.row,
        current.cursor.col,
    );
    if current.cursor.visible {
        out.extend_from_slice(b"\x1b[?25h");
    }
    if synchronized_output {
        out.extend_from_slice(SYNC_OUTPUT_END);
    }
    out
}

/// Core ANSI diff generator transforming same-sized `prev` into `current`.
///
/// When `enable_motion` is `true`, detects fuzzy vertical scroll regions (`DECSTBM`+`DL`/`IL`)
/// and horizontal shifts (`ICH`/`DCH`) and strictly chooses the shorter complete byte stream
/// between motion-compensated and plain cell-by-cell diffing.
pub(crate) fn render_ansi_diff_between(
    prev: &ScreenSnapshot,
    current: &ScreenSnapshot,
    saved_primary: Option<&ScreenSnapshot>,
    synchronized_output: bool,
    enable_motion: bool,
    wrap_cursor_hide: bool,
) -> Vec<u8> {
    render_ansi_diff_between_opts(
        prev,
        current,
        saved_primary,
        synchronized_output,
        enable_motion,
        wrap_cursor_hide,
        false,
    )
}

pub(crate) fn render_ansi_diff_between_opts(
    prev: &ScreenSnapshot,
    current: &ScreenSnapshot,
    saved_primary: Option<&ScreenSnapshot>,
    synchronized_output: bool,
    enable_motion: bool,
    wrap_cursor_hide: bool,
    force_unknown_style: bool,
) -> Vec<u8> {
    if prev == current && !force_unknown_style {
        return Vec::new();
    }
    let cols = current.cols;
    let rows = current.rows;

    let prev_cursor_visible = prev.cursor.visible;
    let prev_cursor_shape = prev.cursor.shape;
    let prev_bracketed_paste = prev.bracketed_paste;
    let prev_modes = prev.modes;
    let prev_title = prev.title.as_deref();

    let mut base_cur_pos: Option<(u16, u16)> = if force_unknown_style {
        None
    } else {
        Some((prev.cursor.row, prev.cursor.col))
    };
    let mut base_cur_style: Option<CellStyle> = if force_unknown_style {
        None
    } else {
        Some(CellStyle::default())
    };
    let mut prefix = Vec::with_capacity(32);
    let mut force_sync = false;

    let owned_effective: Option<ScreenSnapshot>;
    let effective_prev: &ScreenSnapshot = if prev.alt_screen != current.alt_screen {
        force_sync = true;
        base_cur_pos = None;
        base_cur_style = None;
        if current.alt_screen {
            prefix.extend_from_slice(b"\x1b[?1049h");
            let mut blank_alt = ScreenSnapshot::blank(cols, rows);
            blank_alt.alt_screen = true;
            owned_effective = Some(blank_alt);
            owned_effective.as_ref().expect("set above")
        } else {
            prefix.extend_from_slice(b"\x1b[?1049l");
            match saved_primary {
                Some(saved) if saved.cols == cols && saved.rows == rows => saved,
                _ => {
                    prefix.extend_from_slice(b"\x1b[m\x1b[2J\x1b[H");
                    base_cur_pos = Some((0, 0));
                    base_cur_style = Some(CellStyle::default());
                    owned_effective = Some(ScreenSnapshot::blank(cols, rows));
                    owned_effective.as_ref().expect("set above")
                }
            }
        }
    } else {
        prev
    };

    let changed_cells = count_changed_cells(effective_prev, current);
    let use_sync = synchronized_output && (changed_cells > 1 || force_sync);
    let hide_during_paint =
        wrap_cursor_hide && (changed_cells > 1 || force_sync) && prev_cursor_visible;
    let emitted_cursor_visible = if hide_during_paint {
        false
    } else {
        prev_cursor_visible
    };

    // Helper closure building the body + trailing modes/cursor for either plain or motion path.
    let build_tail = |body: &mut Vec<u8>,
                      cur_pos: &mut Option<(u16, u16)>,
                      wrap_pending: &mut bool,
                      cur_style: &mut Option<CellStyle>| {
        if prev_bracketed_paste != current.bracketed_paste {
            if current.bracketed_paste {
                body.extend_from_slice(b"\x1b[?2004h");
            } else {
                body.extend_from_slice(b"\x1b[?2004l");
            }
        }
        emit_terminal_modes_diff(body, prev_modes, current.modes);
        if prev_title != current.title.as_deref()
            && let Some(title) = &current.title
        {
            emit_osc_title(body, title);
        }
        if prev_cursor_shape != current.cursor.shape {
            emit_cursor_shape(body, current.cursor.shape);
        }
        if *cur_style != Some(CellStyle::default()) {
            body.extend_from_slice(b"\x1b[m");
        }
        emit_cursor_move(
            body,
            cur_pos,
            wrap_pending,
            current.cursor.row,
            current.cursor.col,
        );
        if emitted_cursor_visible != current.cursor.visible {
            if current.cursor.visible {
                body.extend_from_slice(b"\x1b[?25h");
            } else {
                body.extend_from_slice(b"\x1b[?25l");
            }
        }
    };

    // Candidate 1: Plain row-by-row diff (with per-row ICH/DCH cost-guarded if `enable_motion`).
    let mut plain_body = Vec::with_capacity(changed_cells.saturating_mul(2) + 48);
    let mut p_pos = base_cur_pos;
    let mut p_wrap = false;
    let mut p_style = base_cur_style;
    if changed_cells > 0 {
        emit_grid_diff_rows(
            &mut plain_body,
            effective_prev,
            current,
            &mut p_pos,
            &mut p_wrap,
            &mut p_style,
            enable_motion,
        );
    }
    build_tail(&mut plain_body, &mut p_pos, &mut p_wrap, &mut p_style);

    // Candidate 2: Fuzzy vertical scroll-region (`DECSTBM` + `SU`/`SD`) + residual diff.
    let chosen_body = if enable_motion
        && prev.alt_screen == current.alt_screen
        && changed_cells >= 16
        && rows >= 4
    {
        let bands = detect_vertical_scroll_bands(effective_prev, current);
        if !bands.is_empty() {
            let mut motion_body = Vec::with_capacity(plain_body.len());
            let mut m_pos = base_cur_pos;
            let mut m_wrap = false;
            let mut m_style = base_cur_style;
            let mut shadow = effective_prev.clone();

            emit_vertical_scroll_bands(
                &mut motion_body,
                &mut shadow,
                &bands,
                &mut m_pos,
                &mut m_wrap,
                &mut m_style,
            );
            emit_grid_diff_rows(
                &mut motion_body,
                &shadow,
                current,
                &mut m_pos,
                &mut m_wrap,
                &mut m_style,
                true,
            );
            build_tail(&mut motion_body, &mut m_pos, &mut m_wrap, &mut m_style);

            // Strict cost guard: only emit scroll motion when total bytes are strictly smaller!
            if motion_body.len() < plain_body.len() {
                motion_body
            } else {
                plain_body
            }
        } else {
            plain_body
        }
    } else {
        plain_body
    };

    let mut out = Vec::with_capacity(prefix.len() + chosen_body.len() + 32);
    if use_sync {
        out.extend_from_slice(SYNC_OUTPUT_BEGIN);
    }
    if hide_during_paint {
        out.extend_from_slice(b"\x1b[?25l");
    }
    out.extend_from_slice(&prefix);
    out.extend_from_slice(&chosen_body);
    if use_sync {
        out.extend_from_slice(SYNC_OUTPUT_END);
    }
    out
}

/// Count how many cells differ between two same-sized snapshots.
fn count_changed_cells(prev: &ScreenSnapshot, curr: &ScreenSnapshot) -> usize {
    prev.cells
        .iter()
        .zip(curr.cells.iter())
        .filter(|(a, b)| a != b)
        .count()
}

/// Count differing cells between two equal-length rows.
#[inline]
fn diff_row_cells(a: &[SnapshotCell], b: &[SnapshotCell]) -> usize {
    a.iter().zip(b.iter()).filter(|(x, y)| x != y).count()
}

/// Count non-default-blank cells in a row.
#[inline]
fn count_row_non_blank(row: &[SnapshotCell]) -> usize {
    row.iter().filter(|c| !c.is_blank_default()).count()
}

/// Compute 4-cell non-blank chunk fingerprints for a row using splitmix64 cell hashes.
fn compute_row_chunks(row: &[SnapshotCell]) -> Vec<Option<u64>> {
    let chunks = row.len() / ROW_CHUNK_WIDTH;
    let mut out = Vec::with_capacity(chunks);
    for idx in 0..chunks {
        let base = idx * ROW_CHUNK_WIDTH;
        let slice = &row[base..base + ROW_CHUNK_WIDTH];
        if slice.iter().all(SnapshotCell::is_blank_default) {
            out.push(None);
        } else {
            let mut h = slice[0].fast_hash();
            for cell in &slice[1..] {
                h = h.rotate_left(13) ^ cell.fast_hash();
            }
            out.push(Some(h));
        }
    }
    out
}

/// Detect non-overlapping contiguous vertical scroll bands `[top..=bottom]` with shift `delta`
/// (`1 <= |delta| <= height / 2`), running Tier 1 whole-row Heckel fast path (< 20 us) first
/// before falling back to fuzzy chunked Kadane (`>= 50%` non-blank matching cells).
fn detect_vertical_scroll_bands(
    prev: &ScreenSnapshot,
    curr: &ScreenSnapshot,
) -> Vec<VerticalScrollBand> {
    let cols = usize::from(curr.cols);
    let rows = usize::from(curr.rows);
    if cols < 4 || rows < 4 {
        return Vec::new();
    }

    // Tier 1 (< 20 us): Whole-row Heckel/Histogram scroll fast path using splitmix64 row hashes.
    let prev_row_hashes = prev.compute_row_hashes();
    let curr_row_hashes = curr.compute_row_hashes();
    let heckel_bands =
        tier1_heckel_vertical_scroll_bands(prev, curr, &prev_row_hashes, &curr_row_hashes);
    if !heckel_bands.is_empty() {
        return heckel_bands
            .into_iter()
            .map(|(top, bottom, delta)| VerticalScrollBand { top, bottom, delta })
            .collect();
    }

    let prev_rows: Vec<&[SnapshotCell]> = (0..rows)
        .map(|r| &prev.cells[r * cols..(r + 1) * cols])
        .collect();
    let curr_rows: Vec<&[SnapshotCell]> = (0..rows)
        .map(|r| &curr.cells[r * cols..(r + 1) * cols])
        .collect();

    // O(1) unchanged-row skip via precomputed row hashes.
    let raw_row_diffs: Vec<usize> = (0..rows)
        .map(|r| {
            if prev_row_hashes[r] == curr_row_hashes[r] && prev_rows[r] == curr_rows[r] {
                0
            } else {
                diff_row_cells(prev_rows[r], curr_rows[r])
            }
        })
        .collect();
    let prev_non_blank: Vec<usize> = (0..rows).map(|r| count_row_non_blank(prev_rows[r])).collect();
    let curr_non_blank: Vec<usize> = (0..rows).map(|r| count_row_non_blank(curr_rows[r])).collect();

    let prev_chunks: Vec<Vec<Option<u64>>> = prev_rows.iter().map(|r| compute_row_chunks(r)).collect();
    let curr_chunks: Vec<Vec<Option<u64>>> = curr_rows.iter().map(|r| compute_row_chunks(r)).collect();

    let max_shift = (rows / 2).max(1);

    // Step 1: Fast chunk-fingerprint ranking of candidate vertical shifts `delta`.
    let mut shift_scores: Vec<(i32, u32)> = Vec::with_capacity(max_shift * 2);
    for k in 1..=max_shift {
        // Scroll UP (`delta = -(k as i32)`): `prev[r + k]` -> `curr[r]`.
        let mut up_hits = 0u32;
        for dst_r in 0..(rows - k) {
            if raw_row_diffs[dst_r] == 0 {
                continue;
            }
            let src_c = &prev_chunks[dst_r + k];
            let dst_c = &curr_chunks[dst_r];
            for (a, b) in src_c.iter().zip(dst_c.iter()) {
                if a.is_some() && a == b {
                    up_hits += 1;
                }
            }
        }
        if up_hits > 0 || k <= 6 {
            shift_scores.push((-(k as i32), up_hits));
        }

        // Scroll DOWN (`delta = k as i32`): `prev[r - k]` -> `curr[r]`.
        let mut down_hits = 0u32;
        for dst_r in k..rows {
            if raw_row_diffs[dst_r] == 0 {
                continue;
            }
            let src_c = &prev_chunks[dst_r - k];
            let dst_c = &curr_chunks[dst_r];
            for (a, b) in src_c.iter().zip(dst_c.iter()) {
                if a.is_some() && a == b {
                    down_hits += 1;
                }
            }
        }
        if down_hits > 0 || k <= 6 {
            shift_scores.push((k as i32, down_hits));
        }
    }

    shift_scores.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.abs().cmp(&b.0.abs())));
    shift_scores.truncate(12);

    // Step 2: Greedily select highest-saving non-overlapping bands using Kadane's algorithm.
    let mut used = vec![false; rows];
    let mut bands: Vec<VerticalScrollBand> = Vec::new();

    for _ in 0..MAX_VERTICAL_SCROLL_BANDS {
        let mut best_band: Option<(VerticalScrollBand, i32)> = None;

        for &(delta, _) in &shift_scores {
            let k = delta.unsigned_abs() as usize;
            if k == 0 || k * 2 > rows {
                continue;
            }

            let candidate = if delta < 0 {
                find_best_scroll_up_band(
                    &prev_rows,
                    &curr_rows,
                    &raw_row_diffs,
                    &prev_non_blank,
                    &curr_non_blank,
                    &used,
                    k,
                )
            } else {
                find_best_scroll_down_band(
                    &prev_rows,
                    &curr_rows,
                    &raw_row_diffs,
                    &prev_non_blank,
                    &curr_non_blank,
                    &used,
                    k,
                )
            };

            if let Some((band, savings)) = candidate
                && best_band.is_none_or(|(_, best_s)| savings > best_s)
            {
                best_band = Some((band, savings));
            }
        }

        let Some((band, _)) = best_band else {
            break;
        };
        for slot in &mut used[usize::from(band.top)..=usize::from(band.bottom)] {
            *slot = true;
        }
        bands.push(band);
    }

    bands.sort_by_key(|b| b.top);
    bands
}

fn find_best_scroll_up_band(
    prev_rows: &[&[SnapshotCell]],
    curr_rows: &[&[SnapshotCell]],
    raw_row_diffs: &[usize],
    prev_non_blank: &[usize],
    curr_non_blank: &[usize],
    used: &[bool],
    k: usize,
) -> Option<(VerticalScrollBand, i32)> {
    let rows = curr_rows.len();
    if k >= rows {
        return None;
    }

    // Kadane's algorithm over `dst_r in 0..(rows - k)` for `prev[dst_r + k]` -> `curr[dst_r]`.
    let mut cur_start = 0usize;
    let mut cur_sum = 0i32;
    let mut best_sum = 0i32;
    let mut best_range: Option<(usize, usize)> = None;

    for dst_r in 0..(rows - k) {
        let src_r = dst_r + k;
        let gain = if used[dst_r] || used[src_r] {
            -100_000
        } else {
            let shifted_diff = diff_row_cells(prev_rows[src_r], curr_rows[dst_r]);
            raw_row_diffs[dst_r] as i32 - shifted_diff as i32
        };

        if cur_sum + gain <= 0 {
            cur_sum = 0;
            cur_start = dst_r + 1;
        } else {
            cur_sum += gain;
            if cur_sum > best_sum {
                best_sum = cur_sum;
                best_range = Some((cur_start, dst_r));
            }
        }
    }

    let (d_start, d_end) = best_range?;
    let top = d_start;
    let bottom = d_end + k;
    let height = bottom - top + 1;
    if bottom >= rows || k > height / 2 {
        return None;
    }
    if used[top..=bottom].iter().any(|&u| u) {
        return None;
    }

    // Verify >= 50% non-blank cell similarity across shifted rows and total band savings.
    let mut matched_non_blank = 0usize;
    let mut total_non_blank = 0usize;
    let mut total_savings = 0i32;

    for dst_r in top..=(bottom - k) {
        let src_r = dst_r + k;
        let mut shifted_diff = 0usize;
        for (a, b) in prev_rows[src_r].iter().zip(curr_rows[dst_r].iter()) {
            if a == b {
                if !b.is_blank_default() {
                    matched_non_blank += 1;
                }
            } else {
                shifted_diff += 1;
            }
        }
        total_non_blank += prev_non_blank[src_r].max(curr_non_blank[dst_r]);
        total_savings += raw_row_diffs[dst_r] as i32 - shifted_diff as i32;
    }

    // Account for the `k` newly blanked rows at the bottom of the scroll region.
    for r in (bottom - k + 1)..=bottom {
        total_savings += raw_row_diffs[r] as i32 - curr_non_blank[r] as i32;
    }

    if total_non_blank == 0
        || matched_non_blank < 8
        || matched_non_blank * 2 < total_non_blank
        || total_savings <= 12
    {
        return None;
    }

    Some((
        VerticalScrollBand {
            top: top as u16,
            bottom: bottom as u16,
            delta: -(k as i32),
        },
        total_savings,
    ))
}

fn find_best_scroll_down_band(
    prev_rows: &[&[SnapshotCell]],
    curr_rows: &[&[SnapshotCell]],
    raw_row_diffs: &[usize],
    prev_non_blank: &[usize],
    curr_non_blank: &[usize],
    used: &[bool],
    k: usize,
) -> Option<(VerticalScrollBand, i32)> {
    let rows = curr_rows.len();
    if k >= rows {
        return None;
    }

    // Kadane's algorithm over `dst_r in k..rows` for `prev[dst_r - k]` -> `curr[dst_r]`.
    let mut cur_start = k;
    let mut cur_sum = 0i32;
    let mut best_sum = 0i32;
    let mut best_range: Option<(usize, usize)> = None;

    for dst_r in k..rows {
        let src_r = dst_r - k;
        let gain = if used[dst_r] || used[src_r] {
            -100_000
        } else {
            let shifted_diff = diff_row_cells(prev_rows[src_r], curr_rows[dst_r]);
            raw_row_diffs[dst_r] as i32 - shifted_diff as i32
        };

        if cur_sum + gain <= 0 {
            cur_sum = 0;
            cur_start = dst_r + 1;
        } else {
            cur_sum += gain;
            if cur_sum > best_sum {
                best_sum = cur_sum;
                best_range = Some((cur_start, dst_r));
            }
        }
    }

    let (d_start, d_end) = best_range?;
    let top = d_start - k;
    let bottom = d_end;
    let height = bottom - top + 1;
    if k > height / 2 {
        return None;
    }
    if used[top..=bottom].iter().any(|&u| u) {
        return None;
    }

    let mut matched_non_blank = 0usize;
    let mut total_non_blank = 0usize;
    let mut total_savings = 0i32;

    for dst_r in (top + k)..=bottom {
        let src_r = dst_r - k;
        let mut shifted_diff = 0usize;
        for (a, b) in prev_rows[src_r].iter().zip(curr_rows[dst_r].iter()) {
            if a == b {
                if !b.is_blank_default() {
                    matched_non_blank += 1;
                }
            } else {
                shifted_diff += 1;
            }
        }
        total_non_blank += prev_non_blank[src_r].max(curr_non_blank[dst_r]);
        total_savings += raw_row_diffs[dst_r] as i32 - shifted_diff as i32;
    }

    // Account for the `k` newly blanked rows at the top of the scroll region.
    for r in top..(top + k) {
        total_savings += raw_row_diffs[r] as i32 - curr_non_blank[r] as i32;
    }

    if total_non_blank == 0
        || matched_non_blank < 8
        || matched_non_blank * 2 < total_non_blank
        || total_savings <= 12
    {
        return None;
    }

    Some((
        VerticalScrollBand {
            top: top as u16,
            bottom: bottom as u16,
            delta: k as i32,
        },
        total_savings,
    ))
}

/// Emit universal VT102 `DECSTBM` + `CUP(top, 0)` + `DL`/`IL` (`\x1b[{k}M`/`\x1b[{k}L`)
/// (+ explicit 1-based `\x1b[1;{rows}r` reset) for `bands` and apply the exact matching
/// scroll transform to `shadow`.
///
/// Uses `DL`/`IL` instead of `CSI Ps S`/`CSI Ps T` (`SU`/`SD`) because macOS `Apple_Terminal`
/// (`nsterm`) has well-known quirks with `SU`/`SD` inside `DECSTBM` scrolling regions, whereas
/// `DECSTBM` + `DL`/`IL` is universally supported by VT102, xterm, `Apple_Terminal`, Ghostty,
/// iTerm2, Alacritty, Kitty, WezTerm, Windows Terminal, tmux, and screen.
fn emit_vertical_scroll_bands(
    out: &mut Vec<u8>,
    shadow: &mut ScreenSnapshot,
    bands: &[VerticalScrollBand],
    cur_pos: &mut Option<(u16, u16)>,
    wrap_pending: &mut bool,
    cur_style: &mut Option<CellStyle>,
) {
    if bands.is_empty() {
        return;
    }

    // Ensure default background color (BCE) so newly revealed rows are blank default spaces.
    if cur_style.is_none_or(|s| s.bg != TermColor::Default) {
        emit_sgr_diff(out, cur_style, CellStyle::default());
    }

    let cols = usize::from(shadow.cols);
    let rows = shadow.rows;
    let mut changed_margins = false;

    for &band in bands {
        let full_screen = band.top == 0 && band.bottom + 1 == rows;
        if !full_screen {
            let mut seq = String::with_capacity(12);
            let _ = write!(seq, "\x1b[{};{}r", band.top + 1, band.bottom + 1);
            out.extend_from_slice(seq.as_bytes());
            *cur_pos = Some((0, 0));
            *wrap_pending = false;
            changed_margins = true;
        } else if changed_margins {
            let mut reset = String::with_capacity(12);
            let _ = write!(reset, "\x1b[1;{rows}r");
            out.extend_from_slice(reset.as_bytes());
            *cur_pos = Some((0, 0));
            *wrap_pending = false;
            changed_margins = false;
        }

        // Position cursor at `(band.top, 0)` so `DL`/`IL` operates strictly inside `[top..=bottom]`.
        emit_cursor_move(out, cur_pos, wrap_pending, band.top, 0);

        let k = band.delta.unsigned_abs() as usize;
        if band.delta < 0 {
            if k == 1 {
                out.extend_from_slice(b"\x1b[M");
            } else {
                let mut seq = String::with_capacity(8);
                let _ = write!(seq, "\x1b[{k}M");
                out.extend_from_slice(seq.as_bytes());
            }
            apply_scroll_up_shadow(shadow, cols, usize::from(band.top), usize::from(band.bottom), k);
        } else {
            if k == 1 {
                out.extend_from_slice(b"\x1b[L");
            } else {
                let mut seq = String::with_capacity(8);
                let _ = write!(seq, "\x1b[{k}L");
                out.extend_from_slice(seq.as_bytes());
            }
            apply_scroll_down_shadow(shadow, cols, usize::from(band.top), usize::from(band.bottom), k);
        }
    }

    if changed_margins {
        // Explicit 1-based reset (`\x1b[1;{rows}r`) avoids WezTerm #8300/#8353 omitted-param quirks.
        let mut reset = String::with_capacity(12);
        let _ = write!(reset, "\x1b[1;{rows}r");
        out.extend_from_slice(reset.as_bytes());
        *cur_pos = Some((0, 0));
        *wrap_pending = false;
    }
}

fn apply_scroll_up_shadow(
    shadow: &mut ScreenSnapshot,
    cols: usize,
    top: usize,
    bottom: usize,
    k: usize,
) {
    let height = bottom - top + 1;
    let shift = k.min(height);
    for r in top..=(bottom - shift) {
        let src_start = (r + shift) * cols;
        let dst_start = r * cols;
        shadow
            .cells
            .copy_within(src_start..src_start + cols, dst_start);
    }
    for r in (bottom - shift + 1)..=bottom {
        let start = r * cols;
        shadow.cells[start..start + cols].fill(SnapshotCell::default());
    }
}

fn apply_scroll_down_shadow(
    shadow: &mut ScreenSnapshot,
    cols: usize,
    top: usize,
    bottom: usize,
    k: usize,
) {
    let height = bottom - top + 1;
    let shift = k.min(height);
    for r in ((top + shift)..=bottom).rev() {
        let src_start = (r - shift) * cols;
        let dst_start = r * cols;
        shadow
            .cells
            .copy_within(src_start..src_start + cols, dst_start);
    }
    for r in top..(top + shift) {
        let start = r * cols;
        shadow.cells[start..start + cols].fill(SnapshotCell::default());
    }
}

/// Horizontal within-row shift (`ICH` right shift or `DCH` left shift).
#[derive(Debug, Clone, Copy)]
enum HorizontalShift {
    Insert { col: usize, count: usize },
    Delete { col: usize, count: usize },
}

/// Detect whether an `ICH` (`\x1b[<n>@`) or `DCH` (`\x1b[<n>P`) at the first differing column
/// substantially reduces the number of changed cells on a single-width row.
fn detect_row_horizontal_shift(
    prev_row: &[SnapshotCell],
    curr_row: &[SnapshotCell],
) -> Option<HorizontalShift> {
    let cols = curr_row.len();
    if cols < 8 {
        return None;
    }
    // Safety guard: skip ICH/DCH on rows containing wide glyphs to avoid bisecting double-width cells.
    if prev_row.iter().any(|c| c.wide || c.wide_spacer)
        || curr_row.iter().any(|c| c.wide || c.wide_spacer)
    {
        return None;
    }

    let first_diff = prev_row
        .iter()
        .zip(curr_row.iter())
        .position(|(a, b)| a != b)?;

    let plain_diffs = diff_row_cells(&prev_row[first_diff..], &curr_row[first_diff..]);
    if plain_diffs < 6 {
        return None;
    }

    let max_n = MAX_HORIZ_SHIFT.min(cols.saturating_sub(first_diff + 1));
    if max_n == 0 {
        return None;
    }

    let mut best: Option<(HorizontalShift, usize)> = None;

    for n in 1..=max_n {
        // Test ICH (right shift by `n` at `first_diff`).
        let mut ich_diffs = 0usize;
        for cell in &curr_row[first_diff..first_diff + n] {
            if !cell.is_blank_default() {
                ich_diffs += 1;
            }
        }
        for c in (first_diff + n)..cols {
            if prev_row[c - n] != curr_row[c] {
                ich_diffs += 1;
            }
        }
        if ich_diffs + 5 <= plain_diffs && best.is_none_or(|(_, d)| ich_diffs < d) {
            best = Some((
                HorizontalShift::Insert {
                    col: first_diff,
                    count: n,
                },
                ich_diffs,
            ));
        }

        // Test DCH (left shift by `n` at `first_diff`, strictly requiring `first_diff + n < cols`).
        let mut dch_diffs = 0usize;
        for c in first_diff..(cols - n) {
            if prev_row[c + n] != curr_row[c] {
                dch_diffs += 1;
            }
        }
        for cell in &curr_row[(cols - n)..cols] {
            if !cell.is_blank_default() {
                dch_diffs += 1;
            }
        }
        if dch_diffs + 5 <= plain_diffs && best.is_none_or(|(_, d)| dch_diffs < d) {
            best = Some((
                HorizontalShift::Delete {
                    col: first_diff,
                    count: n,
                },
                dch_diffs,
            ));
        }
    }

    best.map(|(op, _)| op)
}

/// Emit minimal row-by-row ANSI deltas transforming `prev` into `curr`.
///
/// When `enable_horizontal_shift` is `true`, each changed single-width row also tests
/// `ICH`/`DCH` and commits it strictly when the emitted bytes for that row are shorter.
fn emit_grid_diff_rows(
    out: &mut Vec<u8>,
    prev: &ScreenSnapshot,
    curr: &ScreenSnapshot,
    cur_pos: &mut Option<(u16, u16)>,
    wrap_pending: &mut bool,
    cur_style: &mut Option<CellStyle>,
    enable_horizontal_shift: bool,
) {
    let cols = usize::from(curr.cols);
    let rows = curr.rows;

    for row in 0..rows {
        let Some(prev_row) = prev.row_cells(row) else {
            continue;
        };
        let Some(curr_row) = curr.row_cells(row) else {
            continue;
        };
        if prev_row == curr_row {
            continue;
        }

        if enable_horizontal_shift
            && let Some(shift_op) = detect_row_horizontal_shift(prev_row, curr_row)
        {
            // Compare plain row bytes vs (ICH/DCH + residual) bytes with strict per-row cost guard.
            let mut plain_buf = Vec::with_capacity(cols);
            let mut p_pos = *cur_pos;
            let mut p_wrap = *wrap_pending;
            let mut p_style = *cur_style;
            emit_single_row_diff(
                &mut plain_buf,
                row,
                prev_row,
                curr_row,
                &mut p_pos,
                &mut p_wrap,
                &mut p_style,
            );

            let mut shift_buf = Vec::with_capacity(plain_buf.len());
            let mut s_pos = *cur_pos;
            let mut s_wrap = *wrap_pending;
            let mut s_style = *cur_style;
            let mut shifted_prev = prev_row.to_vec();

            match shift_op {
                HorizontalShift::Insert { col, count } => {
                    emit_cursor_move(&mut shift_buf, &mut s_pos, &mut s_wrap, row, col as u16);
                    if s_style.is_none_or(|s| s.bg != TermColor::Default) {
                        emit_sgr_diff(&mut shift_buf, &mut s_style, CellStyle::default());
                    }
                    if count == 1 {
                        shift_buf.extend_from_slice(b"\x1b[@");
                    } else {
                        let mut seq = String::with_capacity(8);
                        let _ = write!(seq, "\x1b[{count}@");
                        shift_buf.extend_from_slice(seq.as_bytes());
                    }
                    shifted_prev.copy_within(col..(cols - count), col + count);
                    shifted_prev[col..col + count].fill(SnapshotCell::default());
                }
                HorizontalShift::Delete { col, count } => {
                    emit_cursor_move(&mut shift_buf, &mut s_pos, &mut s_wrap, row, col as u16);
                    if s_style.is_none_or(|s| s.bg != TermColor::Default) {
                        emit_sgr_diff(&mut shift_buf, &mut s_style, CellStyle::default());
                    }
                    if count == 1 {
                        shift_buf.extend_from_slice(b"\x1b[P");
                    } else {
                        let mut seq = String::with_capacity(8);
                        let _ = write!(seq, "\x1b[{count}P");
                        shift_buf.extend_from_slice(seq.as_bytes());
                    }
                    shifted_prev.copy_within((col + count)..cols, col);
                    shifted_prev[(cols - count)..cols].fill(SnapshotCell::default());
                }
            }

            emit_single_row_diff(
                &mut shift_buf,
                row,
                &shifted_prev,
                curr_row,
                &mut s_pos,
                &mut s_wrap,
                &mut s_style,
            );

            if shift_buf.len() < plain_buf.len() {
                out.extend_from_slice(&shift_buf);
                *cur_pos = s_pos;
                *wrap_pending = s_wrap;
                *cur_style = s_style;
            } else {
                out.extend_from_slice(&plain_buf);
                *cur_pos = p_pos;
                *wrap_pending = p_wrap;
                *cur_style = p_style;
            }
            continue;
        }

        emit_single_row_diff(out, row, prev_row, curr_row, cur_pos, wrap_pending, cur_style);
    }
}

/// Emit minimal cell-span updates (plus `\x1b[K` erase-to-EOL and wide-char safety) for a single row.
fn emit_single_row_diff(
    out: &mut Vec<u8>,
    row: u16,
    prev_row: &[SnapshotCell],
    curr_row: &[SnapshotCell],
    cur_pos: &mut Option<(u16, u16)>,
    wrap_pending: &mut bool,
    cur_style: &mut Option<CellStyle>,
) {
    let cols = curr_row.len();

    // Find where the trailing span of default-background blank spaces starts in `curr_row`.
    let mut blank_tail_start = cols;
    while blank_tail_start > 0 && curr_row[blank_tail_start - 1].is_blank_default() {
        blank_tail_start -= 1;
    }

    // Check if erasing to EOL (`\x1b[K`) is profitable for dirty cells inside the blank tail.
    let mut el_col: Option<usize> = None;
    if blank_tail_start < cols {
        let mut first_dirty: Option<usize> = None;
        let mut last_dirty: usize = 0;
        for c in blank_tail_start..cols {
            if prev_row[c] != curr_row[c] {
                if first_dirty.is_none() {
                    first_dirty = Some(c);
                }
                last_dirty = c;
            }
        }
        if let Some(first) = first_dirty {
            // `\x1b[K` is 3 bytes; emit it whenever clearing >= 3 columns or tail runs to EOL.
            if last_dirty - first + 1 >= 3 {
                el_col = Some(first);
            }
        }
    }

    let scan_limit = el_col.unwrap_or(cols);
    let mut col: usize = 0;
    let mut force_rewrite = false;

    while col < scan_limit {
        let target = curr_row[col];
        let old = prev_row[col];
        let must_write = force_rewrite;
        force_rewrite = false;

        if target.wide && col + 1 < cols {
            let next_target = curr_row[col + 1];
            let next_old = prev_row[col + 1];
            if next_target.wide_spacer {
                // Normal intact double-width glyph pair (col, col + 1).
                if !must_write && target == old && next_target == next_old {
                    col += 2;
                    continue;
                }
                emit_cursor_move(out, cur_pos, wrap_pending, row, col as u16);
                emit_sgr_diff(out, cur_style, target.style);
                emit_safe_char(out, target.ch);
                if col + 2 < cols {
                    *cur_pos = Some((row, (col + 2) as u16));
                    *wrap_pending = false;
                } else {
                    *cur_pos = Some((row, (cols - 1) as u16));
                    *wrap_pending = true;
                }
                col += 2;
                continue;
            }

            // Half-erased wide glyph (e.g. server ran EL `\x1b[K` or ECH `\x1b[X` on `col + 1`,
            // leaving `WIDE_CHAR` at `col` and a non-spacer cell at `col + 1`).
            let mut client_has_spacer_at_next = next_old.wide_spacer;
            if must_write || target != old {
                emit_cursor_move(out, cur_pos, wrap_pending, row, col as u16);
                emit_sgr_diff(out, cur_style, target.style);
                emit_safe_char(out, target.ch);
                if col + 2 < cols {
                    *cur_pos = Some((row, (col + 2) as u16));
                    *wrap_pending = false;
                } else {
                    *cur_pos = Some((row, (cols - 1) as u16));
                    *wrap_pending = true;
                }
                client_has_spacer_at_next = true;
            }

            if col + 1 < scan_limit && client_has_spacer_at_next {
                // Strip `WIDE_CHAR_SPACER` at `col + 1` via ECH (`\x1b[X`) without clearing `col`.
                emit_cursor_move(out, cur_pos, wrap_pending, row, (col + 1) as u16);
                if cur_style.is_none_or(|s| s.bg != TermColor::Default) {
                    emit_sgr_diff(out, cur_style, CellStyle::default());
                }
                out.extend_from_slice(b"\x1b[X");
                if next_target.is_blank_default() {
                    col += 2;
                    continue;
                }
                force_rewrite = true;
            }
            col += 1;
            continue;
        }

        if target.wide_spacer {
            // Spacer cells are written automatically when their preceding wide glyph is written.
            col += 1;
            continue;
        }

        if !must_write && target == old {
            col += 1;
            continue;
        }

        emit_cursor_move(out, cur_pos, wrap_pending, row, col as u16);
        emit_sgr_diff(out, cur_style, target.style);
        emit_safe_char(out, target.ch);

        if col + 1 < cols {
            *cur_pos = Some((row, (col + 1) as u16));
            *wrap_pending = false;
        } else {
            *cur_pos = Some((row, (cols - 1) as u16));
            *wrap_pending = true;
        }
        col += 1;
    }

    if let Some(clear_from) = el_col {
        emit_cursor_move(out, cur_pos, wrap_pending, row, clear_from as u16);
        // EL (`\x1b[K`) fills with the current background color (BCE); ensure default bg first.
        if cur_style.is_none_or(|s| s.bg != TermColor::Default) {
            emit_sgr_diff(out, cur_style, CellStyle::default());
        }
        out.extend_from_slice(b"\x1b[K");
    }
}

/// Emit a single printable cell character (defensively replacing raw C0/DEL with space).
pub(crate) fn emit_safe_char(out: &mut Vec<u8>, ch: char) {
    let safe = if ch < ' ' || ch == '\x7f' { ' ' } else { ch };
    let mut buf = [0u8; 4];
    let encoded = safe.encode_utf8(&mut buf);
    out.extend_from_slice(encoded.as_bytes());
}

/// Emit an OSC 2 window title sequence, stripping any embedded control bytes.
fn emit_osc_title(out: &mut Vec<u8>, title: &str) {
    out.extend_from_slice(b"\x1b]2;");
    for ch in title.chars() {
        if !ch.is_control() {
            let mut buf = [0u8; 4];
            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
        }
    }
    out.push(0x07);
}

/// Emit a DECSCUSR cursor shape sequence.
pub(crate) fn emit_cursor_shape(out: &mut Vec<u8>, shape: CursorShape) {
    let seq: &[u8] = match shape {
        CursorShape::Block | CursorShape::HollowBlock | CursorShape::Hidden => b"\x1b[2 q",
        CursorShape::Underline => b"\x1b[4 q",
        CursorShape::Beam => b"\x1b[6 q",
    };
    out.extend_from_slice(seq);
}

/// Emit the shortest safe cursor movement sequence from `cur_pos` to `(target_row, target_col)`.
pub(crate) fn emit_cursor_move(
    out: &mut Vec<u8>,
    cur_pos: &mut Option<(u16, u16)>,
    wrap_pending: &mut bool,
    target_row: u16,
    target_col: u16,
) {
    if *cur_pos == Some((target_row, target_col)) && !*wrap_pending {
        return;
    }

    // Candidate 0: Absolute CUP (`\x1b[row;colH`, with compact VT100 defaults).
    let mut best = String::with_capacity(12);
    match (target_row, target_col) {
        (0, 0) => best.push_str("\x1b[H"),
        (r, 0) => {
            let _ = write!(best, "\x1b[{}H", r + 1);
        }
        (0, c) => {
            let _ = write!(best, "\x1b[1;{}H", c + 1);
        }
        (r, c) => {
            let _ = write!(best, "\x1b[{};{}H", r + 1, c + 1);
        }
    }

    let mut try_candidate = |cand: &str| {
        if cand.len() < best.len() {
            best.clear();
            best.push_str(cand);
        }
    };

    if let Some((cr, cc)) = *cur_pos {
        // `\r` and `\r\n` safely clear xenl pending-wrap on all VT100/ANSI terminals.
        if target_row == cr && target_col == 0 {
            try_candidate("\r");
        } else if target_row == cr.saturating_add(1) && target_col == 0 {
            try_candidate("\r\n");
        }

        if !*wrap_pending {
            let mut scratch = String::with_capacity(12);

            if target_row == cr {
                if target_col < cc {
                    let delta = cc - target_col;
                    if delta <= 3 {
                        scratch.clear();
                        for _ in 0..delta {
                            scratch.push('\x08');
                        }
                        try_candidate(&scratch);
                    } else {
                        scratch.clear();
                        let _ = write!(scratch, "\x1b[{delta}D");
                        try_candidate(&scratch);
                    }
                } else if target_col > cc {
                    let delta = target_col - cc;
                    scratch.clear();
                    if delta == 1 {
                        scratch.push_str("\x1b[C");
                    } else {
                        let _ = write!(scratch, "\x1b[{delta}C");
                    }
                    try_candidate(&scratch);
                }

                // CHA (`\x1b[colG`) can beat CUP on lower rows.
                scratch.clear();
                if target_col == 0 {
                    scratch.push_str("\x1b[G");
                } else {
                    let _ = write!(scratch, "\x1b[{}G", target_col + 1);
                }
                try_candidate(&scratch);
            } else if target_row > cr {
                let dr = target_row - cr;
                if target_col == 0 {
                    if dr <= 3 {
                        scratch.clear();
                        scratch.push('\r');
                        for _ in 0..dr {
                            scratch.push('\n');
                        }
                        try_candidate(&scratch);
                    }
                    scratch.clear();
                    if dr == 1 {
                        scratch.push_str("\x1b[E");
                    } else {
                        let _ = write!(scratch, "\x1b[{dr}E");
                    }
                    try_candidate(&scratch);
                } else if target_col == cc {
                    scratch.clear();
                    if dr == 1 {
                        scratch.push_str("\x1b[B");
                    } else {
                        let _ = write!(scratch, "\x1b[{dr}B");
                    }
                    try_candidate(&scratch);
                }
            } else {
                let dr = cr - target_row;
                if target_col == 0 {
                    scratch.clear();
                    if dr == 1 {
                        scratch.push_str("\x1b[F");
                    } else {
                        let _ = write!(scratch, "\x1b[{dr}F");
                    }
                    try_candidate(&scratch);
                } else if target_col == cc {
                    scratch.clear();
                    if dr == 1 {
                        scratch.push_str("\x1b[A");
                    } else {
                        let _ = write!(scratch, "\x1b[{dr}A");
                    }
                    try_candidate(&scratch);
                }
            }
        }
    }

    out.extend_from_slice(best.as_bytes());
    *cur_pos = Some((target_row, target_col));
    *wrap_pending = false;
}

/// Emit explicit full terminal input/mouse/scroll/keyboard mode state for full resyncs.
fn emit_terminal_modes_full(out: &mut Vec<u8>, modes: TerminalModes) {
    out.extend_from_slice(if modes.app_cursor { b"\x1b[?1h" } else { b"\x1b[?1l" });
    out.extend_from_slice(if modes.app_keypad { b"\x1b=" } else { b"\x1b>" });

    if modes.mouse_motion {
        out.extend_from_slice(b"\x1b[?1003h");
    } else if modes.mouse_drag {
        out.extend_from_slice(b"\x1b[?1002h");
    } else if modes.mouse_click {
        out.extend_from_slice(b"\x1b[?1000h");
    } else {
        out.extend_from_slice(b"\x1b[?1000l\x1b[?1002l\x1b[?1003l");
    }

    if modes.sgr_mouse {
        out.extend_from_slice(b"\x1b[?1006h");
    } else if modes.utf8_mouse {
        out.extend_from_slice(b"\x1b[?1005h");
    } else {
        out.extend_from_slice(b"\x1b[?1006l\x1b[?1005l");
    }

    out.extend_from_slice(if modes.focus_in_out {
        b"\x1b[?1004h"
    } else {
        b"\x1b[?1004l"
    });
    out.extend_from_slice(if modes.alternate_scroll {
        b"\x1b[?1007h"
    } else {
        b"\x1b[?1007l"
    });
    if modes.kitty_keyboard_flags != 0 {
        let mut seq = String::with_capacity(12);
        let _ = write!(seq, "\x1b[={};1u", modes.kitty_keyboard_flags);
        out.extend_from_slice(seq.as_bytes());
    }
}

/// Emit minimal incremental terminal input/mouse/scroll/keyboard mode deltas.
fn emit_terminal_modes_diff(out: &mut Vec<u8>, prev: TerminalModes, curr: TerminalModes) {
    if prev == curr {
        return;
    }
    if prev.app_cursor != curr.app_cursor {
        out.extend_from_slice(if curr.app_cursor { b"\x1b[?1h" } else { b"\x1b[?1l" });
    }
    if prev.app_keypad != curr.app_keypad {
        out.extend_from_slice(if curr.app_keypad { b"\x1b=" } else { b"\x1b>" });
    }

    if (prev.mouse_click, prev.mouse_drag, prev.mouse_motion)
        != (curr.mouse_click, curr.mouse_drag, curr.mouse_motion)
    {
        if prev.mouse_click && !curr.mouse_click {
            out.extend_from_slice(b"\x1b[?1000l");
        }
        if prev.mouse_drag && !curr.mouse_drag {
            out.extend_from_slice(b"\x1b[?1002l");
        }
        if prev.mouse_motion && !curr.mouse_motion {
            out.extend_from_slice(b"\x1b[?1003l");
        }
        if curr.mouse_motion {
            out.extend_from_slice(b"\x1b[?1003h");
        } else if curr.mouse_drag {
            out.extend_from_slice(b"\x1b[?1002h");
        } else if curr.mouse_click {
            out.extend_from_slice(b"\x1b[?1000h");
        }
    }

    if (prev.sgr_mouse, prev.utf8_mouse) != (curr.sgr_mouse, curr.utf8_mouse) {
        if prev.sgr_mouse && !curr.sgr_mouse {
            out.extend_from_slice(b"\x1b[?1006l");
        }
        if prev.utf8_mouse && !curr.utf8_mouse {
            out.extend_from_slice(b"\x1b[?1005l");
        }
        if curr.sgr_mouse {
            out.extend_from_slice(b"\x1b[?1006h");
        } else if curr.utf8_mouse {
            out.extend_from_slice(b"\x1b[?1005h");
        }
    }

    if prev.focus_in_out != curr.focus_in_out {
        out.extend_from_slice(if curr.focus_in_out {
            b"\x1b[?1004h"
        } else {
            b"\x1b[?1004l"
        });
    }
    if prev.alternate_scroll != curr.alternate_scroll {
        out.extend_from_slice(if curr.alternate_scroll {
            b"\x1b[?1007h"
        } else {
            b"\x1b[?1007l"
        });
    }
    if prev.kitty_keyboard_flags != curr.kitty_keyboard_flags {
        let mut seq = String::with_capacity(12);
        let _ = write!(seq, "\x1b[={};1u", curr.kitty_keyboard_flags);
        out.extend_from_slice(seq.as_bytes());
    }
}

/// Render a standalone SGR escape sequence establishing `style` from reset.
#[must_use]
pub fn render_cell_style_sgr(style: CellStyle) -> Vec<u8> {
    build_sgr_from_reset(style).into_bytes()
}

/// Render cells `[start_col..end_col)` on `row` of `snap` into a self-contained ANSI
/// byte sequence preserving every cell's exact foreground/background color and SGR
/// attributes, followed by `\x1b[m` if any non-default style was active.
#[must_use]
pub fn render_snapshot_row_range_ansi(
    snap: &ScreenSnapshot,
    row: u16,
    start_col: u16,
    end_col: u16,
) -> Vec<u8> {
    let Some(cells) = snap.row_cells(row) else {
        return Vec::new();
    };
    let start = usize::from(start_col).min(cells.len());
    let end = usize::from(end_col).min(cells.len());
    if start >= end {
        return Vec::new();
    }

    let mut out = Vec::with_capacity((end - start) * 2 + 16);
    let mut cur_style: Option<CellStyle> = Some(CellStyle::default());
    for cell in &cells[start..end] {
        if cell.wide_spacer {
            continue;
        }
        emit_sgr_diff(&mut out, &mut cur_style, cell.style);
        emit_safe_char(&mut out, cell.ch);
    }
    if cur_style != Some(CellStyle::default()) {
        out.extend_from_slice(b"\x1b[m");
    }
    out
}

/// Emit the minimal SGR escape sequence transforming `cur_style` into `target`.
///
/// Compares an incremental SGR delta against a full reset (`\x1b[0;...m`) and
/// emits whichever is fewer bytes (or zero bytes if unchanged).
pub(crate) fn emit_sgr_diff(
    out: &mut Vec<u8>,
    cur_style: &mut Option<CellStyle>,
    target: CellStyle,
) {
    if *cur_style == Some(target) {
        return;
    }

    // Candidate 1: Reset from default + set target attributes.
    let reset_seq = build_sgr_from_reset(target);

    // Candidate 2: Incremental delta from known current style.
    let best = if let Some(prev) = *cur_style {
        let delta_seq = build_sgr_delta(prev, target);
        if delta_seq.len() < reset_seq.len() {
            delta_seq
        } else {
            reset_seq
        }
    } else {
        reset_seq
    };

    out.extend_from_slice(best.as_bytes());
    *cur_style = Some(target);
}

fn push_sgr_param(buf: &mut String, param: &str) {
    if !buf.is_empty() {
        buf.push(';');
    }
    buf.push_str(param);
}

fn push_sgr_color(buf: &mut String, color: TermColor, is_fg: bool) {
    if !buf.is_empty() {
        buf.push(';');
    }
    match color {
        TermColor::Default => buf.push_str(if is_fg { "39" } else { "49" }),
        TermColor::Named(n) if n < 8 => {
            let code = if is_fg { 30 + n } else { 40 + n };
            let _ = write!(buf, "{code}");
        }
        TermColor::Named(n) if n < 16 => {
            let code = if is_fg { 90 + (n - 8) } else { 100 + (n - 8) };
            let _ = write!(buf, "{code}");
        }
        TermColor::Named(n) | TermColor::Indexed(n) => {
            let prefix = if is_fg { 38 } else { 48 };
            let _ = write!(buf, "{prefix};5;{n}");
        }
        TermColor::Rgb(r, g, b) => {
            let prefix = if is_fg { 38 } else { 48 };
            let _ = write!(buf, "{prefix};2;{r};{g};{b}");
        }
    }
}

fn build_sgr_from_reset(target: CellStyle) -> String {
    if target.is_default() {
        return "\x1b[m".to_owned();
    }

    let mut params = String::with_capacity(32);
    params.push('0');
    if target.bold {
        push_sgr_param(&mut params, "1");
    }
    if target.dim {
        push_sgr_param(&mut params, "2");
    }
    if target.italic {
        push_sgr_param(&mut params, "3");
    }
    if target.curly_underline {
        push_sgr_param(&mut params, "4:3");
    } else if target.double_underline {
        push_sgr_param(&mut params, "4:2");
    } else if target.underline {
        push_sgr_param(&mut params, "4");
    }
    if target.blink {
        push_sgr_param(&mut params, "5");
    }
    if target.inverse {
        push_sgr_param(&mut params, "7");
    }
    if target.hidden {
        push_sgr_param(&mut params, "8");
    }
    if target.strikeout {
        push_sgr_param(&mut params, "9");
    }
    if target.fg != TermColor::Default {
        push_sgr_color(&mut params, target.fg, true);
    }
    if target.bg != TermColor::Default {
        push_sgr_color(&mut params, target.bg, false);
    }

    format!("\x1b[{params}m")
}

fn build_sgr_delta(prev: CellStyle, target: CellStyle) -> String {
    let mut params = String::with_capacity(32);

    // Use SGR 22 (CancelBoldDim) rather than SGR 21 (which means double-underline on xterm/kitty).
    if (prev.bold && !target.bold) || (prev.dim && !target.dim) {
        push_sgr_param(&mut params, "22");
        if target.bold {
            push_sgr_param(&mut params, "1");
        }
        if target.dim {
            push_sgr_param(&mut params, "2");
        }
    } else {
        if !prev.bold && target.bold {
            push_sgr_param(&mut params, "1");
        }
        if !prev.dim && target.dim {
            push_sgr_param(&mut params, "2");
        }
    }

    if prev.italic != target.italic {
        push_sgr_param(&mut params, if target.italic { "3" } else { "23" });
    }

    let prev_ul = (prev.underline, prev.double_underline, prev.curly_underline);
    let targ_ul = (target.underline, target.double_underline, target.curly_underline);
    if prev_ul != targ_ul {
        if target.curly_underline {
            push_sgr_param(&mut params, "4:3");
        } else if target.double_underline {
            push_sgr_param(&mut params, "4:2");
        } else if target.underline {
            push_sgr_param(&mut params, "4");
        } else {
            push_sgr_param(&mut params, "24");
        }
    }

    if prev.blink != target.blink {
        push_sgr_param(&mut params, if target.blink { "5" } else { "25" });
    }
    if prev.inverse != target.inverse {
        push_sgr_param(&mut params, if target.inverse { "7" } else { "27" });
    }
    if prev.hidden != target.hidden {
        push_sgr_param(&mut params, if target.hidden { "8" } else { "28" });
    }
    if prev.strikeout != target.strikeout {
        push_sgr_param(&mut params, if target.strikeout { "9" } else { "29" });
    }

    if prev.fg != target.fg {
        push_sgr_color(&mut params, target.fg, true);
    }
    if prev.bg != target.bg {
        push_sgr_color(&mut params, target.bg, false);
    }

    format!("\x1b[{params}m")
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
    fn diff_engine_is_send() {
        fn assert_send<T: Send>() {}
        assert_send::<ScreenDiffEngine>();
    }

    #[test]
    fn roundtrip_colors_flags_wide_cjk_and_alt_screen_100_percent_exact() {
        let dims = size(40, 12);
        let mut engine = ScreenDiffEngine::new(dims);
        let mut client = TerminalMirror::new(dims);

        // Frame 1: Rich SGR colors, flags, double/curly underline, CJK wide glyphs, title.
        let frame1 = concat!(
            "\x1b]2;oxssh-diff-test\x07",
            "\x1b[?2004h",
            "\x1b[1;31;44mBoldRedOnBlue\x1b[0m ",
            "\x1b[2;3;4;38;5;208;48;2;12;34;56mDimItalicUL\x1b[0m\r\n",
            "\x1b[4:2;9;92mDoubleULStrike\x1b[4:3;7;103mCurlyInv\x1b[0m\r\n",
            "Wide: \x1b[38;2;255;128;0m日本語テスト\x1b[0m end\r\n",
            "\x1b[8mHidden\x1b[0m \x1b[4 q",
        );
        engine.feed_pty_output(frame1.as_bytes());
        let diff1 = engine.render_diff().expect("frame1 must produce diff");
        assert!(
            diff1.starts_with(SYNC_OUTPUT_BEGIN) && diff1.ends_with(SYNC_OUTPUT_END),
            "multi-cell diff should wrap in Synchronized Output"
        );
        client.feed(&diff1);
        assert_snapshots_equal(&engine.mirror().snapshot(), &client.snapshot());

        // No-op render must return None.
        assert!(engine.render_diff().is_none());

        // Frame 2: Overwrite wide CJK with narrow ASCII and shrink a row tail (must trigger \x1b[K).
        engine.feed_pty_output(b"\x1b[3;1HWide: ASCII\x1b[K\x1b[2;5H\x1b[0mreplaced");
        let diff2 = engine.render_diff().expect("frame2 must produce diff");
        assert!(
            diff2.windows(3).any(|w| w == b"\x1b[K"),
            "shrinking row tail to default spaces should emit EL (\\x1b[K)"
        );
        client.feed(&diff2);
        assert_snapshots_equal(&engine.mirror().snapshot(), &client.snapshot());

        // Frame 3: Enter alt-screen TUI (like vim/htop) with hidden cursor + beam/block changes.
        engine.feed_pty_output(
            b"\x1b[?1049h\x1b[?25l\x1b[1;1H\x1b[7m STATUS BAR - htop \x1b[0m\x1b[5;10H\x1b[32mCPU: 12%\x1b[0m",
        );
        let diff3 = engine.render_diff().expect("frame3 alt-screen diff");
        client.feed(&diff3);
        assert!(client.is_alt_screen());
        assert_snapshots_equal(&engine.mirror().snapshot(), &client.snapshot());

        // Frame 4: Update a single percentage on alt-screen.
        engine.feed_pty_output(b"\x1b[5;15H\x1b[32m99%\x1b[0m");
        let diff4 = engine.render_diff().expect("frame4 small alt-screen update");
        assert!(
            diff4.len() < 40,
            "small delta should be tiny, got {} bytes",
            diff4.len()
        );
        client.feed(&diff4);
        assert_snapshots_equal(&engine.mirror().snapshot(), &client.snapshot());

        // Frame 5: Leave alt-screen back to primary shell and print prompt.
        engine.feed_pty_output(b"\x1b[?1049l\x1b[?25h\x1b[10;1H$ ");
        let diff5 = engine.render_diff().expect("frame5 exit alt-screen");
        client.feed(&diff5);
        assert!(!client.is_alt_screen());
        assert_snapshots_equal(&engine.mirror().snapshot(), &client.snapshot());
    }

    #[test]
    fn htop_fuzzy_vertical_scroll_up_with_mutating_metrics_saves_over_60_percent() {
        // Realistic simulated htop/btop (120x26):
        // - Rows 0..3: CPU/MEM header bars (updating live)
        // - Row 4: static column header
        // - Rows 5..25 (20 rows): varied process rows shifting UP by 3 rows while CPU%/MEM% mutate on EVERY row!
        // - Row 25: static F-key footer
        let dims = size(120, 26);
        let mut engine = ScreenDiffEngine::new(dims);
        let mut client = TerminalMirror::new(dims);

        let users = ["root    ", "sirati  ", "postgres", "systemd ", "www-data"];
        let cmds = [
            "/usr/lib/systemd/systemd --switched-root --system --deserialize=42",
            "/usr/bin/rust-analyzer --log-file /tmp/ra.log --proc-macro-srv",
            "/home/sirati/.nix-profile/bin/cargo test --workspace --release",
            "/usr/bin/python3 -m torch.distributed.run --nproc_per_node=8 train.py",
            "/nix/store/x9a2k8-postgres-16.4/bin/postgres -D /var/lib/pg/data",
            "/usr/bin/qemu-system-x86_64 -enable-kvm -m 16G -smp 8 -drive vm.qcow2",
            "/nix/store/m4f8a1-neovim-0.11/bin/nvim --embed crates/oxssh-term/src/diff.rs",
            "/usr/bin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock",
        ];

        let build_htop = |offset: usize, tick: usize| -> Vec<u8> {
            let mut s = String::with_capacity(6144);
            s.push_str("\x1b[?1049h\x1b[?25l\x1b[H");
            for core in 0..4 {
                let pct = (15 + core * 11) % 99;
                let _ = write!(
                    s,
                    "\x1b[{};1H\x1b[36m  CPU{core} [||||||||||          {pct:2}%]   Mem[||||||      3.2G/16G]\x1b[0m\x1b[K",
                    core + 1
                );
            }
            s.push_str(
                "\x1b[5;1H\x1b[30;42m  PID USER      PRI  NI  VIRT    RES  CPU%  MEM%  Command                                                               \x1b[0m",
            );
            for i in 0..20 {
                let row = 6 + i;
                let pid = 2000 + offset + i;
                let user = users[pid % users.len()];
                let virt = 310 + (pid * 37) % 8500;
                let res = 42 + (pid * 19) % 900;
                let cpu = ((pid * 13 + tick * 17) % 99) as f64 / 10.0;
                let mem = ((pid * 7 + tick * 11) % 49) as f64 / 10.0;
                let cmd = cmds[pid % cmds.len()];
                let _ = write!(
                    s,
                    "\x1b[{row};1H\x1b[0m{pid:5} {user}  20   0 {virt:4}M {res:4}M \x1b[33m{cpu:4.1}%\x1b[0m \x1b[36m{mem:4.1}%\x1b[0m  {cmd} [{:03}]\x1b[K",
                    pid % 997
                );
            }
            s.push_str(
                "\x1b[26;1H\x1b[7mF1Help  F2Setup F3Search F4Filter F5Tree F6SortBy F9Kill F10Quit                                                        \x1b[0m",
            );
            s.into_bytes()
        };

        // Frame 1
        engine.feed_pty_output(&build_htop(0, 0));
        let d1 = engine.render_diff().unwrap();
        client.feed(&d1);
        let snap1 = engine.mirror().snapshot();
        assert_snapshots_equal(&snap1, &client.snapshot());

        // Frame 2: 20 process rows shift UP by 3 while CPU%/MEM%/RES mutate on every row.
        engine.feed_pty_output(&build_htop(3, 1));
        let snap2 = engine.mirror().snapshot();
        let plain_bytes = render_ansi_diff_between(&snap1, &snap2, None, true, false, true);
        let motion_bytes = engine.render_diff().unwrap();

        // Must emit DECSTBM (`\x1b[6;25r`), DL (`\x1b[3M`), and explicit 1-based reset (`\x1b[1;26r`).
        assert!(
            motion_bytes.windows(7).any(|w| w == b"\x1b[6;25r"),
            "expected DECSTBM \\x1b[6;25r in motion diff"
        );
        assert!(
            motion_bytes.windows(4).any(|w| w == b"\x1b[3M"),
            "expected DL \\x1b[3M in motion diff"
        );
        assert!(
            motion_bytes.windows(7).any(|w| w == b"\x1b[1;26r"),
            "expected explicit 1-based DECSTBM reset \\x1b[1;26r in motion diff"
        );

        // Must save > 60% bytes compared to naive cell-by-cell redraw!
        let savings_pct = (1.0 - (motion_bytes.len() as f64 / plain_bytes.len() as f64)) * 100.0;
        assert!(
            savings_pct > 60.0,
            "expected >60% savings on htop fuzzy scroll, got {savings_pct:.1}% (motion={} vs plain={})",
            motion_bytes.len(),
            plain_bytes.len()
        );

        client.feed(&motion_bytes);
        assert_snapshots_equal(&snap2, &client.snapshot());
    }

    #[test]
    fn fuzzy_vertical_scroll_down_and_horizontal_ich_dch_converge_exact() {
        let dims = size(80, 16);
        let mut engine = ScreenDiffEngine::new(dims);
        let mut client = TerminalMirror::new(dims);

        let services = [
            "oxssh-quic-muxer-primary  ",
            "systemd-journald-logger   ",
            "postgres-wal-writer-16    ",
            "rust-analyzer-proc-macro  ",
            "containerd-shim-runc-v2   ",
            "pipewire-media-session    ",
        ];

        // Build 14 varied lines + header/footer, then scroll DOWN by 2 lines with mutating tail digits.
        let build_down = |base: usize, tick: usize| -> Vec<u8> {
            let mut s = String::new();
            s.push_str("\x1b[1;1H=== HEADER ===\x1b[K");
            for i in 0..14 {
                let id = base + i;
                let svc = services[id % services.len()];
                let metric = (id * 3 + tick * 5) % 99;
                let _ = write!(
                    s,
                    "\x1b[{};1Hentry-{id:04} [{svc} slot={:02}] load={metric:02}%\x1b[K",
                    i + 2,
                    (id * 7) % 97
                );
            }
            s.push_str("\x1b[16;1H=== FOOTER ===\x1b[K");
            s.into_bytes()
        };

        engine.feed_pty_output(&build_down(10, 0));
        client.feed(&engine.render_diff().unwrap());
        let before_down = engine.mirror().snapshot();
        assert_snapshots_equal(&before_down, &client.snapshot());

        engine.feed_pty_output(&build_down(8, 1));
        let after_down = engine.mirror().snapshot();
        let plain_down = render_ansi_diff_between(&before_down, &after_down, None, true, false, true);
        let motion_down = engine.render_diff().unwrap();
        assert!(
            motion_down.windows(4).any(|w| w == b"\x1b[2L"),
            "expected IL \\x1b[2L for scroll-down band"
        );
        assert!(motion_down.len() < plain_down.len());
        client.feed(&motion_down);
        assert_snapshots_equal(&after_down, &client.snapshot());

        // Test within-row horizontal insert (`ICH`) and delete (`DCH`).
        engine.feed_pty_output(
            b"\x1b[1;1HThe quick brown fox jumps over the lazy dog across the terminal line\x1b[K",
        );
        client.feed(&engine.render_diff().unwrap());
        assert_snapshots_equal(&engine.mirror().snapshot(), &client.snapshot());

        // Insert "VERY " at column 4 -> shifts 64 chars right -> should emit ICH (`\x1b[5@`)!
        let before_ich = engine.mirror().snapshot();
        engine.feed_pty_output(
            b"\x1b[1;1HThe VERY quick brown fox jumps over the lazy dog across the terminal line\x1b[K",
        );
        let after_ich = engine.mirror().snapshot();
        let plain_ich = render_ansi_diff_between(&before_ich, &after_ich, None, true, false, true);
        let ich_diff = engine.render_diff().unwrap();
        assert!(
            ich_diff.windows(4).any(|w| w == b"\x1b[5@"),
            "expected ICH \\x1b[5@ on horizontal insertion, got {:?}",
            String::from_utf8_lossy(&ich_diff)
        );
        assert!(
            ich_diff.len() * 2 < plain_ich.len(),
            "ICH ({}) should be <50% of plain ({})",
            ich_diff.len(),
            plain_ich.len()
        );
        client.feed(&ich_diff);
        assert_snapshots_equal(&after_ich, &client.snapshot());

        // Delete "VERY " at column 4 -> shifts suffix left -> should emit DCH (`\x1b[5P`)!
        let before_dch = engine.mirror().snapshot();
        engine.feed_pty_output(
            b"\x1b[1;1HThe quick brown fox jumps over the lazy dog across the terminal line\x1b[K",
        );
        let after_dch = engine.mirror().snapshot();
        let plain_dch = render_ansi_diff_between(&before_dch, &after_dch, None, true, false, true);
        let dch_diff = engine.render_diff().unwrap();
        assert!(
            dch_diff.windows(4).any(|w| w == b"\x1b[5P"),
            "expected DCH \\x1b[5P on horizontal deletion, got {:?}",
            String::from_utf8_lossy(&dch_diff)
        );
        assert!(
            dch_diff.len() * 2 < plain_dch.len(),
            "DCH ({}) should be <50% of plain ({})",
            dch_diff.len(),
            plain_dch.len()
        );
        client.feed(&dch_diff);
        assert_snapshots_equal(&after_dch, &client.snapshot());
    }

    #[test]
    fn rightmost_column_and_bottom_right_corner_never_scroll_client() {
        let dims = size(10, 4);
        let mut engine = ScreenDiffEngine::new(dims);
        let mut client = TerminalMirror::new(dims);

        // Fill every single cell including (9, 3) bottom-right corner without scrolling!
        engine.feed_pty_output(
            b"\x1b[1;1H0123456789\x1b[2;1Habcdefghij\x1b[3;1HABCDEFGHIJ\x1b[4;1H!@#$%^&*()",
        );
        let diff = engine.render_diff().expect("full box diff");
        client.feed(&diff);
        assert_snapshots_equal(&engine.mirror().snapshot(), &client.snapshot());

        // Also test wide glyph at cols-2..cols-1 on the bottom row!
        engine.feed_pty_output("\x1b[4;9H漢".as_bytes());
        let diff2 = engine.render_diff().expect("bottom-right wide diff");
        client.feed(&diff2);
        assert_snapshots_equal(&engine.mirror().snapshot(), &client.snapshot());
    }

    #[test]
    fn flood_500_full_screen_redraws_compresses_over_99_percent() {
        let dims = size(80, 24);
        let mut engine = ScreenDiffEngine::new(dims);
        let mut client = TerminalMirror::new(dims);

        // Feed 500 full-screen colored redraws (~1 MB raw ANSI).
        for frame in 0..500u32 {
            let mut raw = String::with_capacity(2400);
            raw.push_str("\x1b[H");
            for row in 0..24u32 {
                let color = 31 + ((frame + row) % 7);
                let _ = write!(
                    raw,
                    "\x1b[{color}mFrame {frame:04} Row {row:02}: {:0<54}\x1b[0m",
                    frame * 31 + row
                );
                if row < 23 {
                    raw.push_str("\r\n");
                }
            }
            engine.feed_pty_output(raw.as_bytes());
        }

        assert!(
            engine.raw_bytes_in() > 900_000,
            "expected ~1MB raw ANSI input, got {}",
            engine.raw_bytes_in()
        );

        let diff = engine.render_diff().expect("final collapsed frame");
        assert!(
            diff.len() < 5_000,
            "expected < 5 KB collapsed diff (99%+ reduction), got {} bytes",
            diff.len()
        );
        assert!(
            engine.compression_ratio() > 180.0,
            "expected >180x compression ratio, got {:.1}x",
            engine.compression_ratio()
        );

        client.feed(&diff);
        assert_snapshots_equal(&engine.mirror().snapshot(), &client.snapshot());
    }

    #[test]
    fn full_resync_recovers_viewport_and_scrollback() {
        let dims = size(40, 6);
        let mut engine = ScreenDiffEngine::new(dims);

        for i in 1..=20 {
            engine.feed_pty_output(format!("history-line-{i:02}\r\n").as_bytes());
        }
        engine.feed_pty_output(b"\x1b[1;32muser@host\x1b[0m:~$ ");

        let resync = engine.render_full_resync(10);

        // Fresh client connects from scratch and consumes only the resync bytes.
        let mut reconnected = TerminalMirror::new(dims);
        reconnected.feed(&resync);

        assert_snapshots_equal(&engine.mirror().snapshot(), &reconnected.snapshot());
        assert_eq!(
            reconnected.scrollback_lines(10),
            engine.mirror().scrollback_lines(10),
            "reconnected client must recover scrollback history lines"
        );
    }

    #[test]
    fn resize_triggers_clean_repaint_matching_new_dimensions() {
        let mut engine = ScreenDiffEngine::new(size(40, 10));
        let mut client = TerminalMirror::new(size(40, 10));

        engine.feed_pty_output(b"Hello before resize\r\nSecond line");
        let d1 = engine.render_diff().unwrap();
        client.feed(&d1);
        assert_snapshots_equal(&engine.mirror().snapshot(), &client.snapshot());

        let new_dims = size(25, 6);
        engine.resize(new_dims);
        client.resize(new_dims);
        engine.feed_pty_output(b"\x1b[1;1HAfter resize 25x6\x1b[K");
        let d2 = engine.render_diff().unwrap();
        client.feed(&d2);
        assert_snapshots_equal(&engine.mirror().snapshot(), &client.snapshot());
    }

    #[test]
    fn synchronized_output_can_be_disabled() {
        let dims = size(20, 4);
        let mut engine = ScreenDiffEngine::new(dims).with_synchronized_output(false);
        let mut client = TerminalMirror::new(dims);

        engine.feed_pty_output(b"Hello World!");
        let diff = engine.render_diff().unwrap();
        assert!(!diff.starts_with(SYNC_OUTPUT_BEGIN));
        assert!(!diff.ends_with(SYNC_OUTPUT_END));

        client.feed(&diff);
        assert_snapshots_equal(&engine.mirror().snapshot(), &client.snapshot());
    }

    #[test]
    fn randomized_100_frame_stress_test_colors_wide_cjk_clears_and_alt_screen() {
        // Deterministic xorshift64 PRNG so failures are 100% reproducible.
        let mut seed: u64 = 0x005E_ED0F_0554_1234;
        let mut next_u64 = || -> u64 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };

        let dims = size(32, 10);
        let mut engine = ScreenDiffEngine::new(dims);
        let mut client = TerminalMirror::new(dims);

        let glyphs: &[char] = &[
            'a', 'Z', '0', ' ', '#', '@', '~', '中', '日', '韓', 'Ａ', 'λ', 'Ж',
        ];
        let shapes = ["\x1b[2 q", "\x1b[4 q", "\x1b[6 q"];

        for frame in 0..100u32 {
            let mut raw = String::new();

            // Occasionally toggle alt-screen or bracketed paste or clear screen.
            if frame % 17 == 5 {
                raw.push_str("\x1b[?1049h");
            } else if frame % 17 == 11 {
                raw.push_str("\x1b[?1049l");
            }
            if frame % 13 == 0 {
                raw.push_str("\x1b[?2004h");
            } else if frame % 13 == 7 {
                raw.push_str("\x1b[?2004l");
            }
            if frame % 19 == 0 {
                raw.push_str("\x1b[0m\x1b[2J\x1b[H");
            }
            if frame % 11 == 0 {
                let _ = write!(raw, "\x1b]2;frame-{frame}\x07");
            }

            // Apply 1..=25 random operations per frame.
            let ops = (next_u64() % 25) + 1;
            for _ in 0..ops {
                match next_u64() % 7 {
                    0..=3 => {
                        let r = (next_u64() % 10) + 1;
                        let c = (next_u64() % 32) + 1;
                        let _ = write!(raw, "\x1b[{r};{c}H");
                        // Random SGR style.
                        raw.push_str("\x1b[0");
                        if next_u64() % 3 == 0 {
                            raw.push_str(";1");
                        }
                        if next_u64() % 4 == 0 {
                            raw.push_str(";2");
                        }
                        if next_u64() % 4 == 0 {
                            raw.push_str(";3");
                        }
                        match next_u64() % 5 {
                            0 => raw.push_str(";4"),
                            1 => raw.push_str(";4:2"),
                            2 => raw.push_str(";4:3"),
                            _ => {}
                        }
                        if next_u64() % 5 == 0 {
                            raw.push_str(";7");
                        }
                        if next_u64() % 6 == 0 {
                            raw.push_str(";8");
                        }
                        if next_u64() % 5 == 0 {
                            raw.push_str(";9");
                        }
                        match next_u64() % 4 {
                            0 => {}
                            1 => {
                                let n = (next_u64() % 16) as u8;
                                let code = if n < 8 { 30 + n } else { 90 + (n - 8) };
                                let _ = write!(raw, ";{code}");
                            }
                            2 => {
                                let idx = (next_u64() % 256) as u8;
                                let _ = write!(raw, ";38;5;{idx}");
                            }
                            _ => {
                                let rr = (next_u64() % 256) as u8;
                                let gg = (next_u64() % 256) as u8;
                                let bb = (next_u64() % 256) as u8;
                                let _ = write!(raw, ";38;2;{rr};{gg};{bb}");
                            }
                        }
                        match next_u64() % 4 {
                            0 => {}
                            1 => {
                                let n = (next_u64() % 16) as u8;
                                let code = if n < 8 { 40 + n } else { 100 + (n - 8) };
                                let _ = write!(raw, ";{code}");
                            }
                            2 => {
                                let idx = (next_u64() % 256) as u8;
                                let _ = write!(raw, ";48;5;{idx}");
                            }
                            _ => {
                                let rr = (next_u64() % 256) as u8;
                                let gg = (next_u64() % 256) as u8;
                                let bb = (next_u64() % 256) as u8;
                                let _ = write!(raw, ";48;2;{rr};{gg};{bb}");
                            }
                        }
                        raw.push('m');

                        let count = (next_u64() % 8) + 1;
                        for _ in 0..count {
                            let ch = glyphs[(next_u64() as usize) % glyphs.len()];
                            raw.push(ch);
                        }
                    }
                    4 => {
                        // Erase to EOL on a random row/col with default bg.
                        let r = (next_u64() % 10) + 1;
                        let c = (next_u64() % 32) + 1;
                        let _ = write!(raw, "\x1b[0m\x1b[{r};{c}H\x1b[K");
                    }
                    5 => {
                        // Toggle cursor visibility and shape.
                        if next_u64() % 2 == 0 {
                            raw.push_str("\x1b[?25h");
                        } else {
                            raw.push_str("\x1b[?25l");
                        }
                        raw.push_str(shapes[(next_u64() as usize) % shapes.len()]);
                    }
                    _ => {
                        // Scroll via CRLF.
                        raw.push_str("\x1b[0m\r\n");
                    }
                }
            }

            engine.feed_pty_output(raw.as_bytes());
            if let Some(diff) = engine.render_diff() {
                client.feed(&diff);
            }
            assert_snapshots_equal(&engine.mirror().snapshot(), &client.snapshot());
        }
    }

    #[test]
    fn mouse_scroll_focus_keypad_and_kitty_modes_roundtrip_via_motion_codec() {
        use crate::motion::ClientScreenDecoder;

        let dims = size(100, 30);
        let mut engine = ScreenDiffEngine::new(dims);
        let mut decoder = ClientScreenDecoder::new(dims);
        let mut local_tty = TerminalMirror::new(dims);

        // Simulate a real local terminal that ALREADY had 15 lines of pre-existing output
        // before `oxssh --screen-diff yes` started!
        for i in 0..15 {
            local_tty.feed(format!("pre-existing local line {i}\r\n").as_bytes());
        }

        // Frame 1: Colored prompt on server (must clear pre-existing local terminal!).
        engine.feed_pty_output(b"@\x1b[32;1mpapa\x1b[0m:\x1b[34;1m~\x1b[0m$ ");
        let mf1 = engine.render_motion_frame().unwrap();
        let out1 = decoder.decode_bytes(&mf1.encode()).unwrap();
        local_tty.feed(&out1);
        assert_snapshots_equal(&engine.mirror().snapshot(), &local_tty.snapshot());

        // Frame 2: TUI (btop/nvim/tmux) enters alt-screen + enables SGR mouse + hover motion
        // + focus events + app cursor + app keypad + alternate scroll off!
        engine.feed_pty_output(
            b"\x1b[?1049h\x1b[?1003h\x1b[?1006h\x1b[?1004h\x1b[?1h\x1b=\x1b[?1007l\x1b[1;1HTUI Ready",
        );
        let mf2 = engine.render_motion_frame().unwrap();
        let out2 = decoder.decode_bytes(&mf2.encode()).unwrap();
        local_tty.feed(&out2);
        let snap2 = local_tty.snapshot();
        assert_snapshots_equal(&engine.mirror().snapshot(), &snap2);
        assert!(snap2.alt_screen);
        assert!(snap2.modes.mouse_motion);
        assert!(snap2.modes.sgr_mouse);
        assert!(snap2.modes.focus_in_out);
        assert!(snap2.modes.app_cursor);
        assert!(snap2.modes.app_keypad);
        assert!(!snap2.modes.alternate_scroll);

        // Frame 3: Switch from any-motion (?1003) to click-only (?1000) + disable focus.
        engine.feed_pty_output(b"\x1b[?1003l\x1b[?1000h\x1b[?1004l");
        let mf3 = engine.render_motion_frame().unwrap();
        let out3 = decoder.decode_bytes(&mf3.encode()).unwrap();
        local_tty.feed(&out3);
        let snap3 = local_tty.snapshot();
        assert_snapshots_equal(&engine.mirror().snapshot(), &snap3);
        assert!(snap3.modes.mouse_click);
        assert!(!snap3.modes.mouse_motion);
        assert!(snap3.modes.sgr_mouse);
        assert!(!snap3.modes.focus_in_out);

        // Frame 4: TUI exits back to primary shell and disables mouse modes.
        engine.feed_pty_output(b"\x1b[?1000l\x1b[?1006l\x1b[?1l\x1b>\x1b[?1007h\x1b[?1049l");
        let mf4 = engine.render_motion_frame().unwrap();
        let out4 = decoder.decode_bytes(&mf4.encode()).unwrap();
        local_tty.feed(&out4);
        let snap4 = local_tty.snapshot();
        assert_snapshots_equal(&engine.mirror().snapshot(), &snap4);
        assert!(!snap4.alt_screen);
        assert!(!snap4.modes.any_mouse());
        assert!(!snap4.modes.sgr_mouse);
        assert!(snap4.modes.alternate_scroll);
        // Verify original colored prompt is STILL green+bold and blue+bold!
        assert_eq!(snap4.cell(1, 0).unwrap().style.fg, TermColor::Named(2));
        assert!(snap4.cell(1, 0).unwrap().style.bold);
        assert_eq!(snap4.cell(6, 0).unwrap().style.fg, TermColor::Named(4));
        assert!(snap4.cell(6, 0).unwrap().style.bold);
    }

    #[test]
    fn client_screen_decoder_stays_synced_across_local_readline_output() {
        use crate::motion::ClientScreenDecoder;

        let dims = size(80, 12);
        let mut engine = ScreenDiffEngine::new(dims);
        let mut decoder = ClientScreenDecoder::new(dims);
        let mut local_tty = TerminalMirror::new(dims);

        engine.feed_pty_output(b"@\x1b[32;1mpapa\x1b[0m:\x1b[34;1m~\x1b[0m$ ");
        let mf1 = engine.render_motion_frame().unwrap();
        local_tty.feed(&decoder.decode_bytes(&mf1.encode()).unwrap());
        assert_snapshots_equal(&engine.mirror().snapshot(), &local_tty.snapshot());

        // Simulate LocalReadline drawing locally (typing `ls` and hitting Enter -> `\r\n`)
        // WITHOUT mutating `decoder.shadow`, only notifying `note_local_output`.
        let local_draw = b"\x1b[10G\x1b[Kls\r\n";
        local_tty.feed(local_draw);
        decoder.note_local_output(local_draw);

        // Now server echoes `ls\r\nfile1  file2\r\n@papa:~$ ` and sends incremental MotionDiffFrame.
        engine.feed_pty_output(b"ls\r\nfile1  file2\r\n@\x1b[32;1mpapa\x1b[0m:\x1b[34;1m~\x1b[0m$ ");
        let mf2 = engine.render_motion_frame().unwrap();
        let out2 = decoder.decode_bytes(&mf2.encode()).unwrap();
        local_tty.feed(&out2);

        // Real local terminal must converge 100% bit-exact (colors + cursor + text)!
        assert_snapshots_equal(&engine.mirror().snapshot(), &local_tty.snapshot());
        assert_eq!(local_tty.snapshot().cell(1, 0).unwrap().style.fg, TermColor::Named(2));
        assert_eq!(local_tty.snapshot().cell(1, 2).unwrap().style.fg, TermColor::Named(2));
    }
}
