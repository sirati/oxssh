use alacritty_terminal::Term;
use alacritty_terminal::event::{Event, EventListener};
use alacritty_terminal::grid::Dimensions;
use alacritty_terminal::index::{Column, Line, Point};
use alacritty_terminal::term::{Config, TermMode};
use alacritty_terminal::vte::ansi::Processor;
use oxssh_core::WindowSize;
use tokio::sync::mpsc;

use crate::motion::ClientScreenDecoder;
use crate::passthrough::AnsiPassthroughExtractor;
use crate::snapshot::{
    CursorShape, CursorState, ScreenSnapshot, SnapshotCell, TerminalModes, clamp_window_size,
    unicode_char_width,
};

mod observer;
mod snapshot;
mod tracker;

use snapshot::{
    ViewportGridSize, ViewportTitleListener, capture_term_snapshot, extract_terminal_modes,
};
use tracker::{ViewportObserver, ViewportStepEffects, ViewportTracker};

/// Lightweight, zero-scrollback (`scrolling_history: 0`), zero-lock viewport mirror for
/// interactive `screen_diff=no` sessions.
///
/// Continuously tracks visible cells, cursor state, alt-screen transitions, and [`TerminalModes`]
/// with minimal RAM (zero scrollback ring buffer). When an in-place overlay (`AlertModal`) opens,
/// [`Self::to_screen_decoder`] initializes a [`ClientScreenDecoder`] from the live viewport and
/// [`Self::feed_with_overlay`] re-composites incoming raw PTY `SessionData` behind the overlay
/// while capturing exact evicted primary rows so zero overlay bytes ever leak into scrollback.
pub struct LocalViewportMirror {
    term: Term<ViewportTitleListener>,
    parser: Processor,
    tracker: ViewportTracker,
    passthrough: Option<AnsiPassthroughExtractor>,
    cols: u16,
    rows: u16,
    title: Option<String>,
    title_rx: mpsc::UnboundedReceiver<Option<String>>,
    primary_relative_mode: bool,
    primary_local_max_line: usize,
    saved_primary: Option<ScreenSnapshot>,
    saved_primary_relative_mode: bool,
    saved_primary_local_max_line: usize,
}

impl LocalViewportMirror {
    /// Create a viewport-only mirror (`scrolling_history: 0`) sized to `size`.
    #[must_use]
    pub fn new(size: WindowSize) -> Self {
        let (cols, rows) = clamp_window_size(size);
        let grid_size = ViewportGridSize {
            columns: usize::from(cols),
            screen_lines: usize::from(rows),
        };
        let config = Config {
            scrolling_history: 0,
            ..Config::default()
        };
        let (tx, title_rx) = mpsc::unbounded_channel();
        let term = Term::new(config, &grid_size, ViewportTitleListener { tx });
        Self {
            term,
            parser: Processor::new(),
            tracker: ViewportTracker::new(usize::from(rows)),
            passthrough: None,
            cols,
            rows,
            title: None,
            title_rx,
            primary_relative_mode: true,
            primary_local_max_line: 0,
            saved_primary: None,
            saved_primary_relative_mode: true,
            saved_primary_local_max_line: 0,
        }
    }

    /// Feed raw PTY stdout bytes while no overlay is open (zero scroll-capture allocation).
    pub fn feed(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let _ = self.advance_bytes(bytes, false);
    }

    /// Feed raw PTY `SessionData` while a floating overlay is active on `decoder` in `screen_diff=no`
    /// mode, returning atomic ANSI bytes that update background cells and scroll real lines cleanly
    /// behind the overlay.
    pub fn feed_with_overlay(&mut self, bytes: &[u8], decoder: &mut ClientScreenDecoder) -> Vec<u8> {
        if bytes.is_empty() {
            return Vec::new();
        }
        let extractor = self
            .passthrough
            .get_or_insert_with(AnsiPassthroughExtractor::new);
        extractor.feed(bytes);
        let passthrough_bytes = extractor.take_pending();

        let effects = self.advance_bytes(bytes, true);
        let next_snap = self.snapshot();
        decoder.apply_local_snapshot_update(
            next_snap,
            effects.scrolled_out,
            effects.saw_explicit_clear,
            effects.saw_clear_saved,
            effects.saw_abs_cup,
            &passthrough_bytes,
        )
    }

    /// Drop the transient passthrough extractor once no overlay is open.
    pub fn end_overlay_tracking(&mut self) {
        self.passthrough = None;
    }

    /// Resize the viewport mirror to `size`.
    pub fn resize(&mut self, size: WindowSize) {
        let (cols, rows) = clamp_window_size(size);
        if cols == self.cols && rows == self.rows {
            return;
        }
        let grid_size = ViewportGridSize {
            columns: usize::from(cols),
            screen_lines: usize::from(rows),
        };
        self.term.resize(grid_size);
        self.cols = cols;
        self.rows = rows;
        self.tracker.on_resize(usize::from(rows));
        self.primary_local_max_line = self
            .primary_local_max_line
            .min(usize::from(rows.saturating_sub(1)));
        self.saved_primary = None;
    }

    /// Current tracked viewport width in columns.
    #[must_use]
    pub const fn cols(&self) -> u16 {
        self.cols
    }

    /// Current tracked viewport height in rows.
    #[must_use]
    pub const fn rows(&self) -> u16 {
        self.rows
    }

    /// Always `0` because [`LocalViewportMirror`] uses `scrolling_history: 0`.
    #[must_use]
    pub fn history_size(&self) -> usize {
        self.term.grid().history_size()
    }

    /// Current interactive terminal modes (`?1000`/`?1002`/`?1003`/`?1006`, focus, kitty keys).
    #[must_use]
    pub fn terminal_modes(&self) -> TerminalModes {
        extract_terminal_modes(&self.term)
    }

    /// Whether the primary screen is currently in scroll-preserving relative mode.
    #[must_use]
    pub const fn primary_relative_mode(&self) -> bool {
        self.primary_relative_mode
    }

    /// Highest logical primary row currently touched on the local primary screen.
    #[must_use]
    pub const fn primary_local_max_line(&self) -> usize {
        self.primary_local_max_line
    }

    /// Capture an immutable [`ScreenSnapshot`] of the current visible viewport.
    #[must_use]
    pub fn snapshot(&self) -> ScreenSnapshot {
        capture_term_snapshot(&self.term, self.cols, self.rows, self.title.clone())
    }

    /// Build a [`ClientScreenDecoder`] primed with the current visible viewport and primary state.
    #[must_use]
    pub fn to_screen_decoder(&self) -> ClientScreenDecoder {
        let is_alt = self.term.mode().contains(TermMode::ALT_SCREEN);
        let primary_max = if is_alt {
            self.saved_primary_local_max_line
        } else {
            self.primary_local_max_line
        };
        let primary_rel = if is_alt {
            self.saved_primary_relative_mode
        } else {
            self.primary_relative_mode
        };
        ClientScreenDecoder::from_local_snapshot_with_saved_primary(
            self.snapshot(),
            self.saved_primary.clone(),
            primary_rel,
            primary_max,
        )
    }

    fn advance_bytes(&mut self, bytes: &[u8], capture_scrolled_out: bool) -> ViewportStepEffects {
        let mut effects = ViewportStepEffects::default();
        let mut obs = ViewportObserver {
            term: &mut self.term,
            tracker: &mut self.tracker,
            cols: self.cols,
            rows: self.rows,
            title: &self.title,
            capture_scrolled_out,
            effects: &mut effects,
            saved_primary: &mut self.saved_primary,
            primary_relative_mode: &mut self.primary_relative_mode,
            primary_local_max_line: &mut self.primary_local_max_line,
            saved_primary_relative_mode: &mut self.saved_primary_relative_mode,
            saved_primary_local_max_line: &mut self.saved_primary_local_max_line,
        };
        self.parser.advance(&mut obs, bytes);
        while let Ok(next_title) = self.title_rx.try_recv() {
            self.title = next_title;
        }
        let is_alt = self.term.mode().contains(TermMode::ALT_SCREEN);
        if !is_alt {
            let cur_row = (self.term.grid().cursor.point.line.0.max(0) as usize)
                .min(usize::from(self.rows.saturating_sub(1)));
            if effects.saw_explicit_clear {
                self.primary_local_max_line = cur_row;
            } else if effects.saw_primary_scroll {
                self.primary_local_max_line = usize::from(self.rows.saturating_sub(1));
            } else {
                self.primary_local_max_line = self
                    .primary_local_max_line
                    .max(cur_row)
                    .min(usize::from(self.rows.saturating_sub(1)));
            }
            if effects.saw_abs_cup {
                self.primary_relative_mode = false;
            } else if !self.primary_relative_mode && effects.saw_primary_scroll {
                self.primary_relative_mode = true;
                self.primary_local_max_line = usize::from(self.rows.saturating_sub(1));
            }
        }
        effects
    }
}
