//! Client-side epoch-gated, password-safe speculative local echo predictor.
//!
//! Designed to surpass Mosh and quicsh by combining:
//! - Default-off / RTT+loss-adaptive activation (`PredictiveEchoMode`),
//! - Strict epoch confirmation gating so hidden (`sudo`/`ssh`/`passwd`) and
//!   masked (`*`) password prompts NEVER leak keystrokes locally,
//! - Alt-screen and hidden-cursor suppression for TUIs (`vim`, `htop`, `less`),
//! - Exact confirmed-screen restoration before forwarding real server bytes so
//!   the local terminal always converges 100% accurately with zero visual residue.
//!
//! Pure Rust, zero locks, cross-platform.

use std::collections::{BTreeMap, VecDeque};

use oxssh_core::WindowSize;
use serde::{Deserialize, Serialize};

use crate::diff::{emit_relative_cursor_move_in_viewport, emit_safe_char, emit_sgr_diff};
use crate::snapshot::{CellStyle, ScreenSnapshot, TerminalMirror};

/// Default SRTT threshold (ms) above which [`PredictiveEchoMode::Auto`] activates.
pub const DEFAULT_AUTO_RTT_THRESHOLD_MS: f64 = 30.0;
/// Default packet loss ratio (`0.01` = 1%) above which [`PredictiveEchoMode::Auto`] activates.
pub const DEFAULT_AUTO_LOSS_THRESHOLD: f64 = 0.01;
/// Maximum number of queued unconfirmed speculative operations.
const MAX_PENDING_OPS: usize = 256;

/// Policy controlling when speculative local echo prediction is active.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum PredictiveEchoMode {
    /// Never predict local echo (default).
    #[default]
    Off,
    /// Activate automatically when link latency or loss exceeds thresholds.
    Auto,
    /// Always predict local echo when epoch-confirmed and safe.
    Always,
}

/// Individual speculative terminal editing operation queued while awaiting server confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PredictedOp {
    /// Insert a printable single-width UTF-8 character at the predicted cursor.
    InsertChar {
        input_seq: u64,
        epoch: u64,
        ch: char,
    },
    /// Backspace (`0x7f` / `0x08`) erasing the previous cell on the current line.
    Backspace { input_seq: u64, epoch: u64 },
    /// Move cursor one column left (`\x1b[D`) within the current line.
    MoveLeft { input_seq: u64, epoch: u64 },
    /// Move cursor one column right (`\x1b[C`) within the current edited line.
    MoveRight { input_seq: u64, epoch: u64 },
}

/// Lightweight virtual overlay simulation over an immutable confirmed [`ScreenSnapshot`].
#[derive(Debug, Clone)]
struct SimState {
    cols: u16,
    rows: u16,
    cursor_col: u16,
    cursor_row: u16,
    overlay: BTreeMap<(u16, u16), char>,
}

impl SimState {
    fn from_snapshot(snap: &ScreenSnapshot) -> Self {
        Self {
            cols: snap.cols,
            rows: snap.rows,
            cursor_col: snap.cursor.col,
            cursor_row: snap.cursor.row,
            overlay: BTreeMap::new(),
        }
    }

    fn char_at(&self, base: &ScreenSnapshot, col: u16, row: u16) -> char {
        if let Some(&ch) = self.overlay.get(&(col, row)) {
            ch
        } else {
            base.cell(col, row).map_or(' ', |c| c.ch)
        }
    }

    fn is_wide_at(base: &ScreenSnapshot, col: u16, row: u16) -> bool {
        base.cell(col, row)
            .is_some_and(|c| c.wide || c.wide_spacer)
    }

    fn has_wide_from(base: &ScreenSnapshot, start_col: u16, row: u16) -> bool {
        for c in start_col..base.cols {
            if Self::is_wide_at(base, c, row) {
                return true;
            }
        }
        false
    }

    fn rightmost_nonblank(&self, base: &ScreenSnapshot, start_col: u16, row: u16) -> Option<u16> {
        let mut last = None;
        for c in start_col..self.cols {
            if self.char_at(base, c, row) != ' ' {
                last = Some(c);
            }
        }
        last
    }

    fn row_is_blank(&self, base: &ScreenSnapshot, row: u16) -> bool {
        for c in 0..self.cols {
            if Self::is_wide_at(base, c, row) || self.char_at(base, c, row) != ' ' {
                return false;
            }
        }
        true
    }

    /// Apply a single [`PredictedOp`] to the simulated state. Returns `false` if the
    /// operation cannot be predicted safely (e.g., scrolling required or wide glyphs in path).
    fn apply(&mut self, base: &ScreenSnapshot, op: PredictedOp) -> bool {
        if self.cols < 2 || self.rows < 1 {
            return false;
        }
        match op {
            PredictedOp::InsertChar { ch, .. } => {
                let row = self.cursor_row;
                let col = self.cursor_col;
                if row >= self.rows || col >= self.cols {
                    return false;
                }
                if Self::has_wide_from(base, col, row) {
                    return false;
                }

                match self.rightmost_nonblank(base, col, row) {
                    None => {
                        // Inserting on an empty line tail.
                        self.set_cell(base, col, row, ch);
                        if col + 1 < self.cols {
                            self.cursor_col = col + 1;
                            true
                        } else if row + 1 < self.rows && self.row_is_blank(base, row + 1) {
                            // Clean wrap onto blank next row (never scrolling bottom row).
                            self.cursor_col = 0;
                            self.cursor_row = row + 1;
                            true
                        } else {
                            // Bottom-right corner would require scrolling; abort prediction.
                            self.overlay.remove(&(col, row));
                            false
                        }
                    }
                    Some(last) => {
                        // Mid-line insertion: shift tail right if there is slack before EOL.
                        if last + 1 >= self.cols {
                            return false;
                        }
                        for c in (col..=last).rev() {
                            let shifted = self.char_at(base, c, row);
                            self.set_cell(base, c + 1, row, shifted);
                        }
                        self.set_cell(base, col, row, ch);
                        self.cursor_col = col + 1;
                        true
                    }
                }
            }
            PredictedOp::Backspace { .. } => {
                let row = self.cursor_row;
                let col = self.cursor_col;
                if col == 0 || row >= self.rows {
                    return false;
                }
                if Self::has_wide_from(base, col - 1, row) {
                    return false;
                }
                match self.rightmost_nonblank(base, col, row) {
                    None => {
                        self.cursor_col = col - 1;
                        self.set_cell(base, self.cursor_col, row, ' ');
                        true
                    }
                    Some(last) => {
                        for c in col..=last {
                            let shifted = self.char_at(base, c, row);
                            self.set_cell(base, c - 1, row, shifted);
                        }
                        self.set_cell(base, last, row, ' ');
                        self.cursor_col = col - 1;
                        true
                    }
                }
            }
            PredictedOp::MoveLeft { .. } => {
                if self.cursor_col == 0 {
                    return false;
                }
                if Self::is_wide_at(base, self.cursor_col - 1, self.cursor_row) {
                    return false;
                }
                self.cursor_col -= 1;
                true
            }
            PredictedOp::MoveRight { .. } => {
                if self.cursor_col + 1 >= self.cols {
                    return false;
                }
                if Self::is_wide_at(base, self.cursor_col, self.cursor_row) {
                    return false;
                }
                // Only move right within the existing edited line content.
                if self
                    .rightmost_nonblank(base, self.cursor_col, self.cursor_row)
                    .is_none()
                {
                    return false;
                }
                self.cursor_col += 1;
                true
            }
        }
    }

    fn set_cell(&mut self, base: &ScreenSnapshot, col: u16, row: u16, ch: char) {
        let base_ch = base.cell(col, row).map_or(' ', |c| c.ch);
        if ch == base_ch {
            self.overlay.remove(&(col, row));
        } else {
            self.overlay.insert((col, row), ch);
        }
    }

    /// Check whether `post` matches this simulated state derived from `pre`.
    ///
    /// Allows server-applied syntax highlighting styles on cells inside `self.overlay`
    /// while requiring exact character equality everywhere and exact cursor placement.
    fn matches_snapshot(&self, pre: &ScreenSnapshot, post: &ScreenSnapshot) -> bool {
        if pre.cols != post.cols || pre.rows != post.rows || post.alt_screen {
            return false;
        }
        if post.cursor.col != self.cursor_col || post.cursor.row != self.cursor_row {
            return false;
        }
        for row in 0..post.rows {
            for col in 0..post.cols {
                let Some(pre_cell) = pre.cell(col, row) else {
                    return false;
                };
                let Some(post_cell) = post.cell(col, row) else {
                    return false;
                };
                let expected_ch = self.char_at(pre, col, row);
                if post_cell.ch != expected_ch {
                    return false;
                }
                // Cells untouched by the prediction must remain completely unchanged.
                if !self.overlay.contains_key(&(col, row)) && pre_cell != post_cell {
                    return false;
                }
            }
        }
        true
    }
}

/// Client-side epoch-gated speculative local echo engine.
pub struct LocalEchoPredictor {
    confirmed: TerminalMirror,
    mode: PredictiveEchoMode,
    underline_predictions: bool,
    auto_rtt_threshold_ms: f64,
    auto_loss_threshold: f64,
    epoch: u64,
    epoch_confirmed: bool,
    pending: VecDeque<PredictedOp>,
    /// Printable chars sent in the current unconfirmed epoch, waiting for server echo confirmation.
    unconfirmed_probes: VecDeque<PredictedOp>,
    /// Screen coordinates currently carrying speculative overlays on the local terminal.
    rendered_overlays: Vec<(u16, u16)>,
    /// Exact characters and styles currently drawn at `rendered_overlays`.
    rendered_cells: BTreeMap<(u16, u16), (char, CellStyle)>,
    /// Current speculative cursor position on the local terminal, if displaced from confirmed.
    predicted_cursor: Option<(u16, u16)>,
    /// Whether prediction was active on the most recent user input call.
    last_active: bool,
}

impl LocalEchoPredictor {
    /// Create a new predictor with `PredictiveEchoMode::Off` (safe default) and
    /// 30 ms RTT / 1% loss auto-activation thresholds.
    #[must_use]
    pub fn new(size: WindowSize) -> Self {
        Self {
            confirmed: TerminalMirror::new(size),
            mode: PredictiveEchoMode::Off,
            underline_predictions: true,
            auto_rtt_threshold_ms: DEFAULT_AUTO_RTT_THRESHOLD_MS,
            auto_loss_threshold: DEFAULT_AUTO_LOSS_THRESHOLD,
            epoch: 0,
            epoch_confirmed: false,
            pending: VecDeque::new(),
            unconfirmed_probes: VecDeque::new(),
            rendered_overlays: Vec::new(),
            rendered_cells: BTreeMap::new(),
            predicted_cursor: None,
            last_active: false,
        }
    }

    /// Builder setter for [`PredictiveEchoMode`].
    #[must_use]
    pub fn with_mode(mut self, mode: PredictiveEchoMode) -> Self {
        self.mode = mode;
        self
    }

    /// Change the active [`PredictiveEchoMode`].
    pub fn set_mode(&mut self, mode: PredictiveEchoMode) {
        self.mode = mode;
        if mode == PredictiveEchoMode::Off {
            self.pending.clear();
            self.unconfirmed_probes.clear();
            self.epoch_confirmed = false;
            self.last_active = false;
        }
    }

    /// Current [`PredictiveEchoMode`].
    #[must_use]
    pub const fn mode(&self) -> PredictiveEchoMode {
        self.mode
    }

    /// Builder toggle for dim+underline SGR styling on speculative glyphs.
    #[must_use]
    pub fn with_underline_predictions(mut self, underline: bool) -> Self {
        self.underline_predictions = underline;
        self
    }

    /// Enable or disable dim+underline SGR styling on speculative glyphs.
    pub fn set_underline_predictions(&mut self, underline: bool) {
        self.underline_predictions = underline;
    }

    /// Returns whether speculative glyphs are rendered with dim+underline SGR.
    #[must_use]
    pub const fn underline_predictions(&self) -> bool {
        self.underline_predictions
    }

    /// Builder setter for the `Auto` mode SRTT activation threshold (milliseconds).
    #[must_use]
    pub fn with_auto_rtt_threshold_ms(mut self, threshold_ms: f64) -> Self {
        self.auto_rtt_threshold_ms = threshold_ms.max(0.0);
        self
    }

    /// Update the `Auto` mode SRTT activation threshold (milliseconds).
    pub fn set_auto_rtt_threshold_ms(&mut self, threshold_ms: f64) {
        self.auto_rtt_threshold_ms = threshold_ms.max(0.0);
    }

    /// Current `Auto` mode SRTT activation threshold in milliseconds.
    #[must_use]
    pub const fn auto_rtt_threshold_ms(&self) -> f64 {
        self.auto_rtt_threshold_ms
    }

    /// Builder setter for the `Auto` mode packet loss threshold (e.g. `0.01` for 1%).
    #[must_use]
    pub fn with_auto_loss_threshold(mut self, threshold: f64) -> Self {
        self.auto_loss_threshold = threshold.clamp(0.0, 1.0);
        self
    }

    /// Current prediction epoch counter.
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Whether the current epoch has been confirmed by at least one matching server echo.
    #[must_use]
    pub const fn is_epoch_confirmed(&self) -> bool {
        self.epoch_confirmed
    }

    /// Number of unconfirmed speculative editing operations currently in flight.
    #[must_use]
    pub fn pending_count(&self) -> usize {
        self.pending.len()
    }

    /// Coordinates currently overlaid with speculative glyphs on the local terminal.
    #[must_use]
    pub fn rendered_overlays(&self) -> &[(u16, u16)] {
        &self.rendered_overlays
    }

    /// Borrow the exact server-confirmed [`TerminalMirror`].
    #[must_use]
    pub const fn confirmed(&self) -> &TerminalMirror {
        &self.confirmed
    }

    /// Returns `true` if prediction should activate given current link metrics.
    #[must_use]
    pub fn is_active(&self, srtt_ms: f64, loss_rate: f64) -> bool {
        match self.mode {
            PredictiveEchoMode::Off => false,
            PredictiveEchoMode::Auto => {
                srtt_ms >= self.auto_rtt_threshold_ms || loss_rate >= self.auto_loss_threshold
            }
            PredictiveEchoMode::Always => true,
        }
    }

    /// Process raw user keystroke bytes before sending them to the server.
    ///
    /// Returns immediate ANSI overlay bytes to write to the local terminal right away,
    /// or an empty `Vec` whenever prediction is disabled, gated by an unconfirmed epoch,
    /// or suppressed by alt-screen / hidden cursor.
    pub fn on_user_input(
        &mut self,
        input_seq: u64,
        bytes: &[u8],
        srtt_ms: f64,
        loss_rate: f64,
    ) -> Vec<u8> {
        if bytes.is_empty() || self.mode == PredictiveEchoMode::Off {
            return Vec::new();
        }

        let active = self.is_active(srtt_ms, loss_rate);
        self.last_active = active;

        // Never predict on alternate screen (vim, htop, less, tmux), hidden cursor, or mouse mode.
        if self.confirmed.is_alt_screen()
            || !self.confirmed.cursor().visible
            || self.confirmed.terminal_modes().any_mouse()
        {
            self.bump_epoch_unconfirmed();
            return Vec::new();
        }

        let confirmed_snap = self.confirmed.snapshot();
        let mut sim = SimState::from_snapshot(&confirmed_snap);
        for &op in &self.pending {
            if !sim.apply(&confirmed_snap, op) {
                break;
            }
        }

        let mut i = 0;
        let mut predicted_any = false;

        while i < bytes.len() {
            let b = bytes[i];

            // Escape sequences.
            if b == 0x1b {
                if bytes[i..].starts_with(b"\x1b[D") {
                    i += 3;
                    if self.epoch_confirmed && active && self.pending.len() < MAX_PENDING_OPS {
                        let op = PredictedOp::MoveLeft {
                            input_seq,
                            epoch: self.epoch,
                        };
                        if sim.apply(&confirmed_snap, op) {
                            self.pending.push_back(op);
                            predicted_any = true;
                        }
                    }
                    continue;
                }
                if bytes[i..].starts_with(b"\x1b[C") {
                    i += 3;
                    if self.epoch_confirmed && active && self.pending.len() < MAX_PENDING_OPS {
                        let op = PredictedOp::MoveRight {
                            input_seq,
                            epoch: self.epoch,
                        };
                        if sim.apply(&confirmed_snap, op) {
                            self.pending.push_back(op);
                            predicted_any = true;
                        }
                    }
                    continue;
                }

                // Bare Escape or any non-Left/Right escape sequence: strict epoch barrier.
                self.bump_epoch_unconfirmed();
                break;
            }

            // Backspace / DEL (`0x08` / `0x7f`).
            if b == 0x7f || b == 0x08 {
                i += 1;
                if self.epoch_confirmed && active && self.pending.len() < MAX_PENDING_OPS {
                    let op = PredictedOp::Backspace {
                        input_seq,
                        epoch: self.epoch,
                    };
                    if sim.apply(&confirmed_snap, op) {
                        self.pending.push_back(op);
                        predicted_any = true;
                    } else {
                        self.bump_epoch_unconfirmed();
                    }
                } else if !self.epoch_confirmed {
                    self.unconfirmed_probes.clear();
                }
                continue;
            }

            // Enter (`\r` / `\n`) or any other C0 control key (`< 0x20`, e.g. Ctrl-C, Tab, Ctrl-U).
            if b < 0x20 {
                i += 1;
                self.bump_epoch_unconfirmed();
                continue;
            }

            // Decode next UTF-8 scalar value.
            let Some((ch, char_len)) = decode_next_utf8(&bytes[i..]) else {
                self.bump_epoch_unconfirmed();
                break;
            };
            i += char_len;

            if !is_predictable_char(ch) {
                self.bump_epoch_unconfirmed();
                continue;
            }

            let op = PredictedOp::InsertChar {
                input_seq,
                epoch: self.epoch,
                ch,
            };

            if self.epoch_confirmed && active {
                if self.pending.len() < MAX_PENDING_OPS && sim.apply(&confirmed_snap, op) {
                    self.pending.push_back(op);
                    predicted_any = true;
                } else {
                    // Hit scrolling boundary or unshiftable line: wait cleanly for server.
                    self.bump_epoch_unconfirmed();
                }
            } else {
                // Epoch not yet confirmed (or Auto mode currently below latency/loss threshold):
                // record probe without rendering so matching server echo can confirm the epoch.
                if self.pending.is_empty() && self.unconfirmed_probes.len() < MAX_PENDING_OPS {
                    self.unconfirmed_probes.push_back(op);
                }
            }
        }

        if !predicted_any || !active {
            return Vec::new();
        }

        let active_style = self.confirmed.active_style();
        self.render_overlay_delta(&confirmed_snap, active_style, &sim)
    }

    /// Process confirmed output bytes from the server.
    ///
    /// Restores any speculative overlays back to the exact pre-output confirmed state
    /// before forwarding `bytes`, updates the confirmed mirror, reconciles pending
    /// predictions (confirming epochs or rolling back divergences), and re-renders any
    /// remaining in-flight predictions.
    pub fn on_server_output(&mut self, bytes: &[u8]) -> Vec<u8> {
        if bytes.is_empty() {
            return Vec::new();
        }

        if self.mode == PredictiveEchoMode::Off
            && self.rendered_cells.is_empty()
            && self.predicted_cursor.is_none()
        {
            self.confirmed.feed(bytes);
            return bytes.to_vec();
        }

        let pre_snap = self.confirmed.snapshot();
        let pre_active_style = self.confirmed.active_style();

        let mut out = Vec::with_capacity(bytes.len() + self.rendered_cells.len() * 8 + 32);

        // Step 1: Restore any active speculative overlays back to exact `pre_snap` state
        // so the local terminal matches `self.confirmed` bit-for-bit before real server bytes.
        if !self.rendered_cells.is_empty() || self.predicted_cursor.is_some() {
            self.emit_restore_to_confirmed(&mut out, &pre_snap, pre_active_style);
        }

        // Step 2: Emit exact untouched server bytes and feed them into `self.confirmed`.
        out.extend_from_slice(bytes);
        self.confirmed.feed(bytes);

        let post_snap = self.confirmed.snapshot();

        // If entering alt screen or mode is Off, clear all speculative state immediately.
        if post_snap.alt_screen || self.mode == PredictiveEchoMode::Off {
            self.pending.clear();
            self.unconfirmed_probes.clear();
            self.epoch = self.epoch.wrapping_add(1);
            self.epoch_confirmed = false;
            return out;
        }

        // If the server bytes caused no visible screen/cursor change (e.g., BEL or partial CSI),
        // preserve current epoch & pending queue and re-render any active predictions.
        if pre_snap != post_snap {
            self.reconcile_queues(&pre_snap, &post_snap);
        }

        // Step 3: Re-render any still-unconfirmed in-flight predictions on top of `post_snap`.
        if self.epoch_confirmed
            && self.last_active
            && !self.pending.is_empty()
            && !post_snap.alt_screen
            && post_snap.cursor.visible
        {
            let mut sim = SimState::from_snapshot(&post_snap);
            let mut valid_len = 0;
            for &op in &self.pending {
                if sim.apply(&post_snap, op) {
                    valid_len += 1;
                } else {
                    break;
                }
            }
            self.pending.truncate(valid_len);
            if !self.pending.is_empty() {
                let post_style = self.confirmed.active_style();
                let overlay_bytes = self.render_overlay_delta(&post_snap, post_style, &sim);
                out.extend_from_slice(&overlay_bytes);
            }
        }

        out
    }

    /// Advance the confirmed mirror for local passthrough output (e.g. from
    /// `LocalReadline`), first restoring any active speculative overlay so the
    /// predictor never drifts out of sync with the local terminal.
    pub fn on_local_passthrough(&mut self, bytes: &[u8]) -> Vec<u8> {
        if bytes.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(bytes.len() + self.rendered_cells.len() * 8 + 16);
        if !self.rendered_cells.is_empty() || self.predicted_cursor.is_some() {
            let pre_snap = self.confirmed.snapshot();
            let pre_active_style = self.confirmed.active_style();
            self.emit_restore_to_confirmed(&mut out, &pre_snap, pre_active_style);
        }
        out.extend_from_slice(bytes);
        self.confirmed.feed(bytes);
        self.pending.clear();
        self.unconfirmed_probes.clear();
        self.epoch = self.epoch.wrapping_add(1);
        self.epoch_confirmed = false;
        out
    }

    /// Erase any currently rendered unconfirmed predictive overlay from the terminal
    /// and reset pending predictions cleanly (e.g. when disabling predictive echo live).
    pub fn clear_predictions(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        if !self.rendered_cells.is_empty() || self.predicted_cursor.is_some() {
            let pre_snap = self.confirmed.snapshot();
            let pre_active_style = self.confirmed.active_style();
            self.emit_restore_to_confirmed(&mut out, &pre_snap, pre_active_style);
        }
        self.pending.clear();
        self.unconfirmed_probes.clear();
        self.epoch = self.epoch.wrapping_add(1);
        self.epoch_confirmed = false;
        out
    }

    /// Resize the confirmed terminal mirror and clear all speculative overlays cleanly.
    pub fn on_resize(&mut self, size: WindowSize) {
        self.confirmed.resize(size);
        self.pending.clear();
        self.unconfirmed_probes.clear();
        self.rendered_overlays.clear();
        self.rendered_cells.clear();
        self.predicted_cursor = None;
        self.epoch = self.epoch.wrapping_add(1);
        self.epoch_confirmed = false;
    }

    fn bump_epoch_unconfirmed(&mut self) {
        self.epoch = self.epoch.wrapping_add(1);
        self.epoch_confirmed = false;
        self.unconfirmed_probes.clear();
    }

    /// Reconcile `self.pending` and `self.unconfirmed_probes` against `pre_snap -> post_snap`.
    fn reconcile_queues(&mut self, pre_snap: &ScreenSnapshot, post_snap: &ScreenSnapshot) {
        // First, attempt to match a prefix of active `pending` predictions (longest first).
        if !self.pending.is_empty() {
            if let Some(matched) = find_longest_matching_prefix(&self.pending, pre_snap, post_snap)
            {
                let mut confirmed_printable = false;
                for _ in 0..matched {
                    if let Some(PredictedOp::InsertChar { epoch, .. }) = self.pending.pop_front()
                        && epoch == self.epoch
                    {
                        confirmed_printable = true;
                    }
                }
                if confirmed_printable {
                    self.epoch_confirmed = true;
                }
                return;
            }

            // Server output diverged from pending predictions (e.g., tab completion,
            // shell rewrite, masked `*`, or unsolicited output). Roll back cleanly.
            self.pending.clear();
            self.unconfirmed_probes.clear();
            self.epoch = self.epoch.wrapping_add(1);
            self.epoch_confirmed = false;
            return;
        }

        // Next, check if `unconfirmed_probes` matched (confirms the current epoch!).
        if !self.unconfirmed_probes.is_empty() {
            if let Some(matched) =
                find_longest_matching_prefix(&self.unconfirmed_probes, pre_snap, post_snap)
            {
                let mut confirmed_in_epoch = false;
                for _ in 0..matched {
                    if let Some(PredictedOp::InsertChar { epoch, .. }) =
                        self.unconfirmed_probes.pop_front()
                        && epoch == self.epoch
                    {
                        confirmed_in_epoch = true;
                    }
                }
                if confirmed_in_epoch {
                    self.epoch_confirmed = true;
                }
                return;
            }

            // Server output did not match the user's probed input (e.g., `*` mask or prompt change).
            self.unconfirmed_probes.clear();
            self.epoch = self.epoch.wrapping_add(1);
            self.epoch_confirmed = false;
            return;
        }

        // Unsolicited server output (e.g., `"Password: "` prompt or command output):
        // always increment epoch and lock prediction until a new matching echo occurs.
        self.epoch = self.epoch.wrapping_add(1);
        self.epoch_confirmed = false;
    }

    /// Restore all overlaid cells, cursor position, and active SGR template to `confirmed`.
    fn emit_restore_to_confirmed(
        &mut self,
        out: &mut Vec<u8>,
        pre_snap: &ScreenSnapshot,
        pre_active_style: CellStyle,
    ) {
        let hide_cursor = pre_snap.cursor.visible && !self.rendered_cells.is_empty();
        if hide_cursor {
            out.extend_from_slice(b"\x1b[?25l");
        }

        let mut cur_pos = self
            .predicted_cursor
            .map(|(col, row)| (row, col))
            .or(Some((pre_snap.cursor.row, pre_snap.cursor.col)));
        let mut wrap_pending = false;
        let mut cur_style: Option<CellStyle> = None;

        // Sort coordinates in row-major order for minimal cursor movement.
        let mut coords: Vec<(u16, u16)> = self.rendered_cells.keys().copied().collect();
        coords.sort_by_key(|&(col, row)| (row, col));

        for (col, row) in coords {
            let Some(orig) = pre_snap.cell(col, row) else {
                continue;
            };
            if orig.wide_spacer {
                continue;
            }
            emit_relative_cursor_move_in_viewport(out, &mut cur_pos, &mut wrap_pending, row, col);
            emit_sgr_diff(out, &mut cur_style, orig.style);
            emit_safe_char(out, orig.ch);

            let advance = if orig.wide { 2 } else { 1 };
            if col + advance < pre_snap.cols {
                cur_pos = Some((row, col + advance));
                wrap_pending = false;
            } else {
                cur_pos = Some((row, pre_snap.cols.saturating_sub(1)));
                wrap_pending = true;
            }
        }

        // Restore exact confirmed SGR template and cursor position before server bytes arrive.
        emit_sgr_diff(out, &mut cur_style, pre_active_style);
        emit_relative_cursor_move_in_viewport(
            out,
            &mut cur_pos,
            &mut wrap_pending,
            pre_snap.cursor.row,
            pre_snap.cursor.col,
        );

        if hide_cursor {
            out.extend_from_slice(b"\x1b[?25h");
        }

        self.rendered_cells.clear();
        self.rendered_overlays.clear();
        self.predicted_cursor = None;
    }

    /// Emit incremental ANSI overlay bytes updating the local terminal from `self.rendered_cells`
    /// to the simulated speculative state `sim`.
    fn render_overlay_delta(
        &mut self,
        confirmed_snap: &ScreenSnapshot,
        active_style: CellStyle,
        sim: &SimState,
    ) -> Vec<u8> {
        let mut pred_style = active_style;
        if self.underline_predictions {
            pred_style.dim = true;
            pred_style.underline = true;
        }

        let mut desired: BTreeMap<(u16, u16), (char, CellStyle)> = BTreeMap::new();
        for (&(col, row), &ch) in &sim.overlay {
            let style = if ch == ' ' {
                CellStyle::default()
            } else {
                pred_style
            };
            desired.insert((col, row), (ch, style));
        }

        // Collect all coordinates that changed between previously rendered overlays and `desired`.
        let mut dirty_coords: Vec<(u16, u16)> = Vec::new();
        for &coord in self.rendered_cells.keys() {
            if !desired.contains_key(&coord) {
                dirty_coords.push(coord);
            }
        }
        for (&coord, &val) in &desired {
            if self.rendered_cells.get(&coord) != Some(&val) {
                dirty_coords.push(coord);
            }
        }
        dirty_coords.sort_by_key(|&(col, row)| (row, col));
        dirty_coords.dedup();

        let target_cursor = (sim.cursor_col, sim.cursor_row);
        if dirty_coords.is_empty() && self.predicted_cursor == Some(target_cursor) {
            return Vec::new();
        }

        let mut out = Vec::with_capacity(dirty_coords.len() * 8 + 16);
        let mut cur_pos = self
            .predicted_cursor
            .map(|(col, row)| (row, col))
            .or(Some((confirmed_snap.cursor.row, confirmed_snap.cursor.col)));
        let mut wrap_pending = false;
        let mut cur_style: Option<CellStyle> = None;

        for (col, row) in dirty_coords {
            let (ch, style) = match desired.get(&(col, row)) {
                Some(&(c, s)) => (c, s),
                None => match confirmed_snap.cell(col, row) {
                    Some(orig) => (orig.ch, orig.style),
                    None => continue,
                },
            };

            emit_relative_cursor_move_in_viewport(&mut out, &mut cur_pos, &mut wrap_pending, row, col);
            emit_sgr_diff(&mut out, &mut cur_style, style);
            emit_safe_char(&mut out, ch);

            if col + 1 < confirmed_snap.cols {
                cur_pos = Some((row, col + 1));
                wrap_pending = false;
            } else {
                cur_pos = Some((row, confirmed_snap.cols.saturating_sub(1)));
                wrap_pending = true;
            }
        }

        // Restore the confirmed active SGR style after speculative draw.
        if cur_style.is_some() && cur_style != Some(active_style) {
            emit_sgr_diff(&mut out, &mut cur_style, active_style);
        }

        emit_relative_cursor_move_in_viewport(
            &mut out,
            &mut cur_pos,
            &mut wrap_pending,
            sim.cursor_row,
            sim.cursor_col,
        );

        self.rendered_cells = desired;
        self.rendered_overlays = self.rendered_cells.keys().copied().collect();
        self.predicted_cursor = Some(target_cursor);
        out
    }
}

/// Find the longest non-empty prefix `1..=queue.len()` whose simulated state on `pre`
/// matches `post`.
fn find_longest_matching_prefix(
    queue: &VecDeque<PredictedOp>,
    pre: &ScreenSnapshot,
    post: &ScreenSnapshot,
) -> Option<usize> {
    let mut sim = SimState::from_snapshot(pre);
    let mut longest_match: Option<usize> = None;

    for (idx, &op) in queue.iter().enumerate() {
        if !sim.apply(pre, op) {
            break;
        }
        if sim.matches_snapshot(pre, post) {
            longest_match = Some(idx + 1);
        }
    }

    longest_match
}

/// Decode the first valid UTF-8 scalar value at the start of `bytes`.
fn decode_next_utf8(bytes: &[u8]) -> Option<(char, usize)> {
    let max_len = bytes.len().min(4);
    for len in 1..=max_len {
        if let Ok(s) = std::str::from_utf8(&bytes[..len]) {
            let ch = s.chars().next()?;
            return Some((ch, ch.len_utf8()));
        }
    }
    None
}

/// Returns `true` for printable single-width ASCII, Latin, Greek, and Cyrillic characters
/// that can be predicted without ambiguity about glyph display width.
fn is_predictable_char(ch: char) -> bool {
    if ch.is_control() {
        return false;
    }
    matches!(
        ch,
        '\u{0020}'..='\u{007E}'
            | '\u{00A0}'..='\u{00AC}'
            | '\u{00AE}'..='\u{02AF}'
            | '\u{0370}'..='\u{03FF}'
            | '\u{0400}'..='\u{0482}'
            | '\u{048A}'..='\u{052F}'
            | '\u{1E00}'..='\u{1EFF}'
            | '\u{1F00}'..='\u{1FFF}'
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff::assert_snapshots_equal;

    fn size(cols: u32, rows: u32) -> WindowSize {
        WindowSize {
            cols,
            rows,
            pixel_width: 0,
            pixel_height: 0,
        }
    }

    #[test]
    fn predictor_is_send_and_defaults_to_off() {
        fn assert_send<T: Send>() {}
        assert_send::<LocalEchoPredictor>();

        assert_eq!(PredictiveEchoMode::default(), PredictiveEchoMode::Off);
        let predictor = LocalEchoPredictor::new(size(80, 24));
        assert_eq!(predictor.mode(), PredictiveEchoMode::Off);
    }

    #[test]
    fn mode_off_emits_zero_bytes_on_input() {
        let dims = size(80, 24);
        let mut pred = LocalEchoPredictor::new(dims);
        let _ = pred.on_server_output(b"$ ");
        assert!(pred.on_user_input(1, b"h", 200.0, 0.10).is_empty());
        let _ = pred.on_server_output(b"h");
        assert!(pred.on_user_input(2, b"ello", 200.0, 0.10).is_empty());
        assert_eq!(pred.pending_count(), 0);
    }

    #[test]
    fn mode_auto_silent_when_fast_and_activates_on_latency_or_loss() {
        let dims = size(80, 24);
        let mut pred = LocalEchoPredictor::new(dims).with_mode(PredictiveEchoMode::Auto);
        let mut client = TerminalMirror::new(dims);

        // Prompt arrives -> confirm epoch with 'a'.
        client.feed(&pred.on_server_output(b"$ "));
        assert!(pred.on_user_input(1, b"a", 5.0, 0.0).is_empty());
        client.feed(&pred.on_server_output(b"a"));
        assert!(pred.is_epoch_confirmed());

        // Fast link (5ms RTT, 0% loss): must stay completely silent!
        assert!(
            pred.on_user_input(2, b"b", 5.0, 0.0).is_empty(),
            "Auto mode must stay silent at 5ms RTT / 0% loss"
        );
        client.feed(&pred.on_server_output(b"b"));
        assert!(pred.is_epoch_confirmed());

        // High latency (80ms RTT, 0% loss): must activate immediately!
        let overlay = pred.on_user_input(3, b"c", 80.0, 0.0);
        assert!(
            !overlay.is_empty(),
            "Auto mode must activate at 80ms RTT"
        );
        client.feed(&overlay);
        assert_eq!(client.snapshot().cell(4, 0).unwrap().ch, 'c');
        client.feed(&pred.on_server_output(b"c"));
        assert_snapshots_equal(&pred.confirmed().snapshot(), &client.snapshot());

        // Low latency but high packet loss (5ms RTT, 3% loss): must activate immediately!
        let overlay_loss = pred.on_user_input(4, b"d", 5.0, 0.03);
        assert!(
            !overlay_loss.is_empty(),
            "Auto mode must activate at 3% packet loss"
        );
        client.feed(&overlay_loss);
        assert_eq!(client.snapshot().cell(5, 0).unwrap().ch, 'd');
        client.feed(&pred.on_server_output(b"d"));
        assert_snapshots_equal(&pred.confirmed().snapshot(), &client.snapshot());
    }

    #[test]
    fn password_prompt_emits_zero_predicted_bytes() {
        let dims = size(80, 24);
        let mut pred = LocalEchoPredictor::new(dims).with_mode(PredictiveEchoMode::Always);
        let mut client = TerminalMirror::new(dims);

        // First establish a confirmed epoch on a normal shell prompt so we prove
        // the Password prompt reliably re-locks the epoch gate!
        client.feed(&pred.on_server_output(b"$ "));
        assert!(pred.on_user_input(1, b"s", 100.0, 0.0).is_empty());
        client.feed(&pred.on_server_output(b"s"));
        assert!(pred.is_epoch_confirmed());
        client.feed(&pred.on_user_input(2, b"udo ls\r", 100.0, 0.0));
        assert!(!pred.is_epoch_confirmed());

        // Server prints "Password: " -> unsolicited server output locks epoch gate.
        client.feed(&pred.on_server_output(b"udo ls\r\nPassword: "));
        assert!(!pred.is_epoch_confirmed());

        // User types password "s3cr3t\r" char-by-char -> ZERO bytes may ever be predicted!
        for (idx, &byte) in b"s3cr3t\r".iter().enumerate() {
            let emitted = pred.on_user_input(10 + idx as u64, &[byte], 150.0, 0.05);
            assert!(
                emitted.is_empty(),
                "password character {:?} leaked local echo: {:?}",
                byte as char,
                emitted
            );
        }
        assert!(pred.rendered_overlays().is_empty());

        // Also test masked `*` password prompt: server echoes `*` for each char -> ZERO leakage!
        client.feed(&pred.on_server_output(b"\r\nPIN: "));
        for (idx, &byte) in b"9482".iter().enumerate() {
            let emitted = pred.on_user_input(20 + idx as u64, &[byte], 150.0, 0.05);
            assert!(emitted.is_empty(), "masked password must never predict");
            client.feed(&pred.on_server_output(b"*"));
            assert!(!pred.is_epoch_confirmed());
        }
        assert_snapshots_equal(&pred.confirmed().snapshot(), &client.snapshot());
    }

    #[test]
    fn confirmed_echo_flow_with_backspace_converges_with_zero_residue() {
        let dims = size(80, 24);
        let mut pred = LocalEchoPredictor::new(dims)
            .with_mode(PredictiveEchoMode::Auto)
            .with_underline_predictions(true);
        let mut client = TerminalMirror::new(dims);

        // Prompt arrives.
        client.feed(&pred.on_server_output(b"$ "));

        // First char 'h' probes epoch (not locally echoed yet).
        assert!(pred.on_user_input(1, b"h", 80.0, 0.0).is_empty());
        assert!(!pred.is_epoch_confirmed());

        // Server echoes 'h' -> epoch confirmed!
        client.feed(&pred.on_server_output(b"h"));
        assert!(pred.is_epoch_confirmed());
        assert_snapshots_equal(&pred.confirmed().snapshot(), &client.snapshot());

        // User types "ello" -> immediate speculative local echo!
        let echo_ello = pred.on_user_input(2, b"ello", 80.0, 0.0);
        assert!(!echo_ello.is_empty(), "must immediately echo 'ello'");
        client.feed(&echo_ello);
        assert_eq!(client.snapshot().row_text(0), "$ hello");
        assert!(client.snapshot().cell(3, 0).unwrap().style.underline);
        assert_eq!(client.cursor().col, 7);

        // User presses Backspace -> immediate local erase of 'o'!
        let echo_bs = pred.on_user_input(3, b"\x7f", 80.0, 0.0);
        assert!(!echo_bs.is_empty(), "backspace must update local terminal immediately");
        client.feed(&echo_bs);
        assert_eq!(client.snapshot().row_text(0), "$ hell");
        assert_eq!(client.cursor().col, 6);

        // Server echoes "ell" -> confirmed cleanly with zero underline/char residue!
        let srv_out = pred.on_server_output(b"ell");
        client.feed(&srv_out);

        assert_eq!(pred.pending_count(), 0);
        assert!(pred.rendered_overlays().is_empty());
        assert!(pred.is_epoch_confirmed());
        assert_eq!(client.snapshot().row_text(0), "$ hell");
        assert!(!client.snapshot().cell(3, 0).unwrap().style.underline);
        assert_snapshots_equal(&pred.confirmed().snapshot(), &client.snapshot());
    }

    #[test]
    fn divergence_rollback_on_tab_completion_converges_100_percent() {
        let dims = size(80, 24);
        let mut pred = LocalEchoPredictor::new(dims)
            .with_mode(PredictiveEchoMode::Always)
            .with_underline_predictions(true);
        let mut client = TerminalMirror::new(dims);

        // Confirm epoch with initial command prefix.
        client.feed(&pred.on_server_output(b"$ "));
        assert!(pred.on_user_input(1, b" ", 80.0, 0.0).is_empty());
        client.feed(&pred.on_server_output(b" "));
        assert!(pred.is_epoch_confirmed());

        // User types "ls" -> locally predicted with underline.
        let local = pred.on_user_input(2, b"ls", 80.0, 0.0);
        assert!(!local.is_empty());
        client.feed(&local);
        assert_eq!(client.snapshot().row_text(0), "$  ls");
        assert!(client.snapshot().cell(3, 0).unwrap().style.underline);

        // Server responds with tab-completed "lsblk" instead of just "ls".
        let srv = pred.on_server_output(b"lsblk");
        client.feed(&srv);

        assert_eq!(pred.pending_count(), 0);
        assert!(pred.rendered_overlays().is_empty());
        assert_eq!(client.snapshot().row_text(0), "$  lsblk");
        assert!(!client.snapshot().cell(3, 0).unwrap().style.underline);
        assert_snapshots_equal(&pred.confirmed().snapshot(), &client.snapshot());
    }

    #[test]
    fn alt_screen_suppresses_all_prediction() {
        let dims = size(80, 24);
        let mut pred = LocalEchoPredictor::new(dims).with_mode(PredictiveEchoMode::Always);
        let mut client = TerminalMirror::new(dims);

        // Confirm epoch on primary screen first.
        client.feed(&pred.on_server_output(b"$ "));
        let _ = pred.on_user_input(1, b"v", 80.0, 0.0);
        client.feed(&pred.on_server_output(b"v"));
        assert!(pred.is_epoch_confirmed());

        // Enter alt-screen (vim / htop / less).
        client.feed(&pred.on_server_output(b"\x1b[?1049h"));
        assert!(pred.confirmed().is_alt_screen());
        assert!(!pred.is_epoch_confirmed());

        // Even if server prints matching chars inside alt screen, predictor emits ZERO bytes!
        assert!(pred.on_user_input(2, b"i", 100.0, 0.05).is_empty());
        client.feed(&pred.on_server_output(b"i"));
        assert!(pred.on_user_input(3, b"hello", 100.0, 0.05).is_empty());
        assert!(pred.rendered_overlays().is_empty());
    }

    #[test]
    fn left_right_cursor_movement_utf8_and_wrap_prediction() {
        let dims = size(10, 4);
        let mut pred = LocalEchoPredictor::new(dims)
            .with_mode(PredictiveEchoMode::Always)
            .with_underline_predictions(false);
        let mut client = TerminalMirror::new(dims);

        // Confirm epoch with Greek/Cyrillic/Latin prompt.
        client.feed(&pred.on_server_output(b"> "));
        assert!(pred.on_user_input(1, "α".as_bytes(), 80.0, 0.0).is_empty());
        client.feed(&pred.on_server_output("α".as_bytes()));
        assert!(pred.is_epoch_confirmed());

        // Type "βγ" + Left arrow + insert "Д" + Right arrow -> "> αβДγ".
        let o1 = pred.on_user_input(2, "βγ".as_bytes(), 80.0, 0.0);
        client.feed(&o1);
        assert_eq!(client.snapshot().row_text(0), "> αβγ");
        assert_eq!(client.cursor().col, 5);

        let o2 = pred.on_user_input(3, b"\x1b[D", 80.0, 0.0);
        client.feed(&o2);
        assert_eq!(client.cursor().col, 4);

        let o3 = pred.on_user_input(4, "Д".as_bytes(), 80.0, 0.0);
        client.feed(&o3);
        assert_eq!(client.snapshot().row_text(0), "> αβДγ");
        assert_eq!(client.cursor().col, 5);

        let o4 = pred.on_user_input(5, b"\x1b[C", 80.0, 0.0);
        client.feed(&o4);
        assert_eq!(client.cursor().col, 6);

        // Continue typing across column 9 to wrap cleanly onto row 1!
        let o5 = pred.on_user_input(6, b"12345", 80.0, 0.0);
        client.feed(&o5);
        assert_eq!(client.snapshot().row_text(0), "> αβДγ1234");
        assert_eq!(client.snapshot().row_text(1), "5");
        assert_eq!(client.cursor().row, 1);
        assert_eq!(client.cursor().col, 1);

        // Server catches up with the final edited line.
        let srv = pred.on_server_output("βДγ12345".as_bytes());
        client.feed(&srv);
        assert_snapshots_equal(&pred.confirmed().snapshot(), &client.snapshot());
    }

    #[test]
    fn preserves_active_server_sgr_template_across_prediction_restore() {
        let dims = size(40, 6);
        let mut pred = LocalEchoPredictor::new(dims)
            .with_mode(PredictiveEchoMode::Always)
            .with_underline_predictions(true);
        let mut client = TerminalMirror::new(dims);

        // Server leaves active SGR foreground green (`\x1b[32m`).
        client.feed(&pred.on_server_output(b"\x1b[32m$ "));
        let _ = pred.on_user_input(1, b"o", 80.0, 0.0);
        client.feed(&pred.on_server_output(b"o"));
        assert!(pred.is_epoch_confirmed());

        // Predict 'k' (overlay resets SGR at end of draw).
        let local = pred.on_user_input(2, b"k", 80.0, 0.0);
        client.feed(&local);

        // Server echoes plain 'k' expecting active SGR to STILL be green!
        let srv = pred.on_server_output(b"k");
        client.feed(&srv);

        assert_snapshots_equal(&pred.confirmed().snapshot(), &client.snapshot());
        assert_eq!(
            client.snapshot().cell(3, 0).unwrap().style.fg,
            crate::snapshot::TermColor::Named(2),
            "server active green SGR must be restored before forwarding server bytes"
        );
    }

    #[test]
    fn partial_in_flight_echoes_and_split_pty_backspace_reconcile_cleanly() {
        let dims = size(60, 8);
        let mut pred = LocalEchoPredictor::new(dims)
            .with_mode(PredictiveEchoMode::Always)
            .with_underline_predictions(true);
        let mut client = TerminalMirror::new(dims);

        client.feed(&pred.on_server_output(b"$ "));
        assert!(pred.on_user_input(1, b"h", 90.0, 0.0).is_empty());
        client.feed(&pred.on_server_output(b"h"));
        assert!(pred.is_epoch_confirmed());

        // Type "ello!" + backspace (so net predicted line is "$ hello").
        client.feed(&pred.on_user_input(2, b"ello!", 90.0, 0.0));
        client.feed(&pred.on_user_input(3, b"\x7f", 90.0, 0.0));
        assert_eq!(client.snapshot().row_text(0), "$ hello");
        assert_eq!(pred.pending_count(), 6);

        // Partial server echo 1: "el" arrives while "lo!" + BS are still in flight.
        client.feed(&pred.on_server_output(b"el"));
        assert_eq!(pred.pending_count(), 4);
        assert_eq!(client.snapshot().row_text(0), "$ hello");
        // 'e', 'l' confirmed (no underline); 'l', 'o' still speculative (underlined).
        assert!(!client.snapshot().cell(3, 0).unwrap().style.underline);
        assert!(!client.snapshot().cell(4, 0).unwrap().style.underline);
        assert!(client.snapshot().cell(5, 0).unwrap().style.underline);
        assert!(client.snapshot().cell(6, 0).unwrap().style.underline);

        // Partial server echo 2: "lo!" arrives; only Backspace remains in flight.
        client.feed(&pred.on_server_output(b"lo!"));
        assert_eq!(pred.pending_count(), 1);
        assert_eq!(client.snapshot().row_text(0), "$ hello");

        // Final server echo 3: "\x08 \x08" confirms Backspace.
        client.feed(&pred.on_server_output(b"\x08 \x08"));
        assert_eq!(pred.pending_count(), 0);
        assert!(pred.rendered_overlays().is_empty());
        assert!(pred.is_epoch_confirmed());
        assert_snapshots_equal(&pred.confirmed().snapshot(), &client.snapshot());
    }

    #[test]
    fn syntax_highlighted_shell_echo_confirms_without_false_rollback() {
        let dims = size(60, 8);
        let mut pred = LocalEchoPredictor::new(dims)
            .with_mode(PredictiveEchoMode::Always)
            .with_underline_predictions(true);
        let mut client = TerminalMirror::new(dims);

        client.feed(&pred.on_server_output(b"> "));
        let _ = pred.on_user_input(1, b"g", 80.0, 0.0);
        client.feed(&pred.on_server_output(b"\x1b[32mg\x1b[0m"));
        assert!(pred.is_epoch_confirmed());

        client.feed(&pred.on_user_input(2, b"it", 80.0, 0.0));
        assert_eq!(client.snapshot().row_text(0), "> git");

        client.feed(&pred.on_server_output(b"\x1b[1;32mit\x1b[0m"));
        assert_eq!(pred.pending_count(), 0);
        assert!(pred.is_epoch_confirmed());
        assert_snapshots_equal(&pred.confirmed().snapshot(), &client.snapshot());
    }

    #[test]
    fn ctrl_escape_up_arrow_and_bottom_row_scroll_lock_epoch() {
        let dims = size(6, 2);
        let mut pred = LocalEchoPredictor::new(dims).with_mode(PredictiveEchoMode::Always);
        let mut client = TerminalMirror::new(dims);

        client.feed(&pred.on_server_output(b"$ "));
        let _ = pred.on_user_input(1, b"a", 80.0, 0.0);
        client.feed(&pred.on_server_output(b"a"));
        assert!(pred.is_epoch_confirmed());

        // Ctrl-C (`0x03`) locks epoch immediately.
        let epoch_before = pred.epoch();
        assert!(pred.on_user_input(2, b"\x03", 80.0, 0.0).is_empty());
        assert!(!pred.is_epoch_confirmed());
        assert!(pred.epoch() > epoch_before);

        // Re-confirm, then test Up arrow (`\x1b[A`) locks epoch and does not leak '[' or 'A'.
        let _ = pred.on_user_input(3, b"b", 80.0, 0.0);
        client.feed(&pred.on_server_output(b"b"));
        assert!(pred.is_epoch_confirmed());
        assert!(pred.on_user_input(4, b"\x1b[A", 80.0, 0.0).is_empty());
        assert!(!pred.is_epoch_confirmed());
        assert!(pred.on_user_input(5, b"z", 80.0, 0.0).is_empty());

        // Move to bottom row col 5 (bottom-right corner of 6x2 grid): typing must NOT scroll!
        client.feed(&pred.on_server_output(b"\x1b[2;5H"));
        let _ = pred.on_user_input(6, b"x", 80.0, 0.0);
        client.feed(&pred.on_server_output(b"x"));
        assert!(pred.is_epoch_confirmed());
        assert_eq!(pred.confirmed().cursor().col, 5);
        assert_eq!(pred.confirmed().cursor().row, 1);
        assert!(
            pred.on_user_input(7, b"y", 80.0, 0.0).is_empty(),
            "bottom-right cell would scroll and must not be predicted"
        );
        assert!(!pred.is_epoch_confirmed());

        // Resize clears state cleanly.
        pred.on_resize(size(20, 5));
        assert_eq!(pred.pending_count(), 0);
        assert!(pred.rendered_overlays().is_empty());
        assert!(!pred.is_epoch_confirmed());
    }
}
