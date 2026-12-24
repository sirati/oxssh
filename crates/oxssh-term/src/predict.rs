//! Client-side epoch-gated, password-safe speculative local echo predictor.
//!
//! Combines:
//! - Default-off / RTT+loss+glitch-adaptive activation (`PredictiveEchoMode`) with hysteresis,
//! - Strict epoch confirmation gating and `CorrectNoCredit` so hidden (`sudo`/`ssh`/`passwd`)
//!   and masked (`*`) password prompts never leak keystrokes locally,
//! - Alt-screen, hidden-cursor, mouse-mode, and paste suppression,
//! - Exact confirmed-screen restoration before forwarding real server bytes so
//!   the local terminal always converges accurately with zero visual residue.
//!
//! Pure Rust, zero locks, cross-platform.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Instant;

use oxssh_core::WindowSize;
use serde::{Deserialize, Serialize};

use crate::diff::{
    SYNC_OUTPUT_BEGIN, SYNC_OUTPUT_END, emit_relative_cursor_move_in_viewport, emit_safe_char,
    emit_sgr_diff,
};
use crate::snapshot::{CellStyle, ScreenSnapshot, TerminalMirror, unicode_char_width};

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
    /// Activate automatically when link latency, loss, or echo stalls exceed thresholds.
    Auto,
    /// Always predict local echo when epoch-confirmed and safe.
    Always,
}

/// Individual speculative terminal editing operation queued while awaiting server confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PredictedOp {
    /// Insert a printable UTF-8 character (width 1 or 2) at the predicted cursor.
    InsertChar {
        input_seq: u64,
        epoch: u64,
        ch: char,
        sent_ms: u64,
    },
    /// Backspace (`0x7f` / `0x08`) erasing the previous character on the current line.
    Backspace {
        input_seq: u64,
        epoch: u64,
        sent_ms: u64,
    },
    /// Forward delete (`\x1b[3~`) erasing the character under the cursor on the current line.
    DeleteChar {
        input_seq: u64,
        epoch: u64,
        sent_ms: u64,
    },
    /// Move cursor one character left (`\x1b[D` / `\x1bOD`) within the current line.
    MoveLeft {
        input_seq: u64,
        epoch: u64,
        sent_ms: u64,
    },
    /// Move cursor one character right (`\x1b[C` / `\x1bOC`) within the current edited line.
    MoveRight {
        input_seq: u64,
        epoch: u64,
        sent_ms: u64,
    },
}

impl PredictedOp {
    pub(super) const fn sent_ms(self) -> u64 {
        match self {
            Self::InsertChar { sent_ms, .. }
            | Self::Backspace { sent_ms, .. }
            | Self::DeleteChar { sent_ms, .. }
            | Self::MoveLeft { sent_ms, .. }
            | Self::MoveRight { sent_ms, .. } => sent_ms,
        }
    }
}

/// Simulated cell value tracked in [`SimState`] overlays (supports width-1 and width-2 CJK).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct SimCell {
    pub(super) ch: char,
    pub(super) wide: bool,
    pub(super) wide_spacer: bool,
}

impl SimCell {
    pub(super) const SPACE: Self = Self {
        ch: ' ',
        wide: false,
        wide_spacer: false,
    };

    pub(super) const fn single(ch: char) -> Self {
        Self {
            ch,
            wide: false,
            wide_spacer: false,
        }
    }

    pub(super) const fn wide_head(ch: char) -> Self {
        Self {
            ch,
            wide: true,
            wide_spacer: false,
        }
    }

    pub(super) const fn wide_spacer() -> Self {
        Self {
            ch: ' ',
            wide: false,
            wide_spacer: true,
        }
    }
}

/// Lightweight virtual overlay simulation over an immutable confirmed [`ScreenSnapshot`].
#[derive(Debug, Clone)]
struct SimState {
    cols: u16,
    rows: u16,
    cursor_col: u16,
    cursor_row: u16,
    overlay: BTreeMap<(u16, u16), SimCell>,
    touched_rows: BTreeSet<u16>,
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
    /// Exact cells and styles currently drawn at `rendered_overlays`.
    rendered_cells: BTreeMap<(u16, u16), (SimCell, CellStyle)>,
    /// Current speculative cursor position on the local terminal, if displaced from confirmed.
    predicted_cursor: Option<(u16, u16)>,
    /// Whether prediction was active on the most recent user input call.
    last_active: bool,
    /// `true` when mouse tracking on the local terminal was enabled solely by a client-side
    /// floating overlay (not by the remote application), so predictive echo stays active.
    overlay_mouse_only: bool,
    /// `true` when a downstream nested hop explicitly signaled a non-echoable or full-screen
    /// mode (e.g. target password prompt, alt-screen, hidden cursor, or mouse mode).
    external_suppress: bool,
    activation: activation::ActivationState,
    input_decoder: input_parser::InputDecoder,
    clock_origin: Instant,
}

#[cfg(test)]
mod tests;

mod activation;
mod find_longest_matching_prefix;
mod input_parser;
mod local_echo_predictor_new;
mod local_echo_predictor_on_resize;
mod local_echo_predictor_on_user_input;
mod overlay_sync;
mod password_prompt;
mod reconcile;
mod sim_state;
use find_longest_matching_prefix::*;
use input_parser::DecodedInput;
pub use password_prompt::{is_password_prompt_snapshot, is_password_prompt_text};
