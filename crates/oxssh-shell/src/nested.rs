//! Nested OxSSH & tmux geometry / viewport discovery and dual-opt-in relay state.
//!
//! Supports:
//! - Tmux / pane detection via dimension comparison and CSI `18t` text-area reports,
//! - Deterministic full-width/height ASCII marker discovery grids scanned inside an
//!   outer [`oxssh_term::TerminalMirror`] to recover exact `(col, row, cols, rows)`
//!   coordinates even inside split tmux panes,
//! - Adaptive history caps based on link [`BandwidthTier`],
//! - Strict dual opt-in gating (`outer_opt_in && inner_opt_in`) before forwarding
//!   nested history, completion caches, or screen diffs upstream.
//!
//! Pure Rust, zero locks, `#![forbid(unsafe_code)]`.

use std::fmt::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use oxssh_core::{OxError, Result};
use oxssh_term::{SYNC_OUTPUT_BEGIN, SYNC_OUTPUT_END, ScreenSnapshot, TerminalMirror};
use serde::{Deserialize, Serialize};

use crate::ansi_proto::{AnsiExtMessage, MAX_ANSI_FRAME_BYTES};

/// Maximum nested OxSSH relay hop depth to prevent routing loops.
pub const MAX_NESTED_HOP_DEPTH: u8 = 16;

/// CSI query asking the terminal emulator to report its visible text area size
/// in characters (`\x1b[8;<rows>;<cols>t`).
pub const CSI_REPORT_TEXT_AREA_SIZE: &[u8] = b"\x1b[18t";

/// Escape sequence restoring the inner terminal after a discovery grid probe completes.
pub const DISCOVERY_GRID_RESTORE: &[u8] = b"\x1b[?2026h\x1b[?1049l\x1b8\x1b[?2026l";

/// Coarse link quality tier used to adapt history sync limits and speculative probing.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum BandwidthTier {
    /// High RTT (> 250 ms) or high loss (> 5%); cap initial history tightly.
    Slow,
    /// Moderate RTT (50..=250 ms) or moderate loss (1%..=5%).
    #[default]
    Medium,
    /// Low RTT (< 50 ms) and low loss (< 1%); allow full client-requested history.
    Fast,
}

/// Resolved rectangular viewport occupied by an inner OxSSH client inside an
/// outer terminal (full-screen or a tmux/multiplexer pane).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NestedViewport {
    /// 0-indexed left column inside the outer terminal.
    pub col: u16,
    /// 0-indexed top row inside the outer terminal.
    pub row: u16,
    /// Viewport width in columns.
    pub cols: u16,
    /// Viewport height in rows.
    pub rows: u16,
    /// `true` when the inner client occupies the entire outer terminal `(0, 0, outer_cols, outer_rows)`.
    pub full_screen: bool,
}

/// Outbound messages emitted by [`NestedRelayState::handle_inner_message`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NestedRelayAction {
    /// Messages to send back down to the inner nested client.
    pub reply_to_inner: Vec<AnsiExtMessage>,
    /// Messages to relay upstream toward the first (outermost) client.
    pub forward_upstream: Vec<AnsiExtMessage>,
}

/// Intermediate-hop state machine governing nested OxSSH viewport discovery and
/// end-to-end relay.
///
/// Enforces the dual opt-in invariant: relay/passthrough ONLY activates when
/// BOTH the outer client->server session (`outer_opt_in`) AND the nested inner
/// client (`inner_opt_in`) have explicitly opted in.
#[derive(Debug, Clone)]
pub struct NestedRelayState {
    outer_opt_in: bool,
    inner_opt_in: bool,
    inner_shell_assist_opt_in: bool,
    outer_cols: u16,
    outer_rows: u16,
    session_nonce: Option<u64>,
    hop_depth: u8,
    viewport: Option<NestedViewport>,
    is_tmux_suspected: bool,
    pending_probe: Option<(u32, u16, u16)>,
    max_history: usize,
    bandwidth_tier: BandwidthTier,
    last_forwarded_generation: u64,
}

#[cfg(test)]
mod tests;

mod nested_viewport;
pub use nested_viewport::*;
mod detect_viewport_in_snapshot;
pub use detect_viewport_in_snapshot::*;
mod nested_relay_state;
