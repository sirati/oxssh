use super::*;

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
            last_primary_scroll_total: 0,
            last_primary_max_line: 0,
            last_primary_clear_epoch: 0,
            last_primary_clear_saved_epoch: 0,
            last_primary_abs_cup_epoch: 0,
            primary_abs_mode: false,
            saved_primary_scroll_total: 0,
            saved_primary_max_line: 0,
            saved_primary_abs_mode: false,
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

    /// Drain any raw OxSSH private APC / tmux-wrapped extension frames extracted
    /// from PTY output since the last call.
    pub fn take_oxssh_ext_bytes(&mut self) -> Vec<u8> {
        self.passthrough.take_oxssh_ext_bytes()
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
            self.last_primary_scroll_total = self.mirror.primary_scroll_total();
            self.last_primary_max_line = self.last_primary_scroll_total;
            self.last_primary_clear_epoch = self.mirror.primary_clear_epoch();
            self.last_primary_clear_saved_epoch = self.mirror.primary_clear_saved_epoch();
            self.last_primary_abs_cup_epoch = self.mirror.primary_abs_cup_epoch();
            self.needs_clear = true;
        }
    }

    pub(super) fn inspect_primary_epochs(&mut self, current: &ScreenSnapshot) -> PrimaryEpochDelta {
        let curr_scroll = self.mirror.primary_scroll_total();
        let curr_clear = self.mirror.primary_clear_epoch();
        let curr_clear_saved = self.mirror.primary_clear_saved_epoch();
        let curr_abs_cup = self.mirror.primary_abs_cup_epoch();
        let saw_clear = curr_clear != self.last_primary_clear_epoch;
        let saw_clear_saved = curr_clear_saved != self.last_primary_clear_saved_epoch;
        let saw_abs_cup = curr_abs_cup != self.last_primary_abs_cup_epoch;

        if !current.alt_screen {
            if saw_abs_cup {
                self.primary_abs_mode = true;
            } else if self.primary_abs_mode && curr_scroll > self.last_primary_scroll_total {
                // Remote resumed natural linefeed scrolling with no CUP in this frame:
                // switch back to scroll-preserving mode so scrolled lines reach scrollback!
                self.primary_abs_mode = false;
                self.last_primary_max_line = self
                    .last_primary_scroll_total
                    .saturating_add(u64::from(current.rows.saturating_sub(1)));
            }
        }

        PrimaryEpochDelta {
            curr_scroll,
            curr_clear,
            curr_clear_saved,
            curr_abs_cup,
            saw_clear,
            saw_clear_saved,
            saw_abs_cup,
        }
    }

    pub(super) fn commit_primary_epochs(
        &mut self,
        delta: PrimaryEpochDelta,
        new_max_line: Option<u64>,
    ) {
        self.last_primary_scroll_total = delta.curr_scroll;
        self.last_primary_clear_epoch = delta.curr_clear;
        self.last_primary_clear_saved_epoch = delta.curr_clear_saved;
        self.last_primary_abs_cup_epoch = delta.curr_abs_cup;
        if let Some(max_line) = new_max_line {
            self.last_primary_max_line = max_line;
        }
    }
}
