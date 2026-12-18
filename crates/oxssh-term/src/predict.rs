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

#[cfg(test)]
mod tests;

mod find_longest_matching_prefix;
mod local_echo_predictor_new;
mod local_echo_predictor_on_resize;
mod local_echo_predictor_on_user_input;
mod sim_state;
use find_longest_matching_prefix::*;
