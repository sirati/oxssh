//! Private unused ECMA-48 APC ANSI extension protocol (`\x1b_OXSSH1;...`)
//! with optional tmux DCS passthrough encoding/decoding, IEEE CRC32 integrity
//! verification, strict payload size bounds, and streaming interception.
//!
//! Pure Rust, zero locks, `#![forbid(unsafe_code)]`.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use oxssh_core::{OxError, Result};
use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::nested::{BandwidthTier, NestedViewport};
use crate::probe::{CompletionCandidate, ShellKind};

/// Current wire version for the private OxSSH ECMA-48 APC extension protocol.
pub const ANSI_EXT_PROTOCOL_VERSION: u8 = 1;

/// ECMA-48 Application Program Command (APC) header for OxSSH frames.
///
/// Unused by existing terminals or protocols (Kitty graphics uses `\x1b_G`,
/// tmux uses DCS `\x1bPtmux;`, OSC namespaces are crowded) and silently ignored
/// by compliant terminal emulators.
pub const APC_PREFIX: &[u8] = b"\x1b_OXSSH1;";

/// ECMA-48 String Terminator (`ESC \`).
pub const APC_ST: &[u8] = b"\x1b\\";

/// Tmux DCS passthrough prefix (`ESC P tmux ;`).
pub const TMUX_DCS_PREFIX: &[u8] = b"\x1bPtmux;";

/// Strict upper bound on raw encoded frame size to prevent OOM or accidental
/// buffering of malformed terminal output (256 KiB).
pub const MAX_ANSI_FRAME_BYTES: usize = 256 * 1024;

/// Maximum allowed nesting depth when unwrapping tmux DCS passthrough wrappers.
pub const MAX_TMUX_WRAP_DEPTH: usize = 8;

/// Default number of recent history entries emitted by `.bashrc`/`.zshrc` hooks
/// on each prompt so slow links do not stall.
pub const DEFAULT_HOOK_RECENT_HISTORY: usize = 5;

/// Messages carried inside `\x1b_OXSSH1;<base64url-no-pad>;<crc32-hex>\x1b\\`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AnsiExtMessage {
    /// Emitted by an inner OxSSH client to advertise opt-in capabilities and size.
    ClientBeacon {
        protocol_version: u8,
        session_nonce: u64,
        advertised_cols: u16,
        advertised_rows: u16,
        shell_assist_opt_in: bool,
        nested_passthrough_opt_in: bool,
        hop_depth: u8,
    },
    /// Emitted by an outer OxSSH server acknowledging a nested client beacon.
    ServerAck {
        session_nonce: u64,
        outer_opt_in: bool,
        outer_cols: u16,
        outer_rows: u16,
        is_tmux_suspected: bool,
        request_grid_probe: bool,
        max_history: usize,
        bandwidth_tier: BandwidthTier,
    },
    /// Marks the start of a deterministic viewport discovery grid render.
    GridProbeBegin {
        session_nonce: u64,
        probe_id: u32,
        cols: u16,
        rows: u16,
    },
    /// Marks the completion of a deterministic viewport discovery grid render.
    GridProbeEnd { session_nonce: u64, probe_id: u32 },
    /// Reports the exact resolved nested viewport bounding box on the outer screen.
    ViewportResolved {
        session_nonce: u64,
        viewport: NestedViewport,
    },
    /// Lightweight per-prompt notification from a `.bashrc`/`.zshrc` shell hook.
    ShellHookHello {
        shell: ShellKind,
        shell_binary_path: Option<String>,
        cwd: Option<String>,
        prompt_epoch: u64,
        recent_history: Vec<String>,
    },
    /// Server request to the shell hook for full history and rich completions.
    ShellHookRequestFull {
        max_history: usize,
        include_completions: bool,
    },
    /// Synchronized command history batch (full or incremental).
    HistorySync {
        epoch: u64,
        total_available: usize,
        entries: Vec<String>,
        incremental: bool,
    },
    /// Client request for older history entries preceding the `before_offset` newest entries
    /// already cached locally (maintains a proactive lookahead buffer while scrolling Up).
    HistoryPageRequest { before_offset: usize, limit: usize },
    /// Server response containing older history entries (oldest-first) immediately preceding
    /// `before_offset` from the end of the remote history.
    HistoryPage {
        total_available: usize,
        before_offset: usize,
        entries: Vec<String>,
    },
    /// Speculative or on-demand completion cache entry for a typed prefix.
    CompletionCacheUpdate {
        prefix: String,
        level: u8,
        is_filepath: bool,
        candidates: Vec<CompletionCandidate>,
        exhausted: bool,
    },
    /// Encapsulated ANSI screen diff from a nested final server to relay upstream.
    NestedScreenDiff {
        hop_depth: u8,
        viewport: NestedViewport,
        generation: u64,
        full_resync: bool,
        ansi_diff_b64: String,
    },
    /// Link quality hint used to adapt history limits and speculative probing.
    LinkMetricsHint {
        rtt_ms: u32,
        loss_ppm: u32,
        bandwidth_tier: BandwidthTier,
    },
    /// Server-side foreground shell status update.
    ///
    /// When `active == false` (for example after launching `ssh`, `vim`, `btop`,
    /// `docker`, or `python` on the remote host), the client immediately suspends
    /// `LocalReadline` so every keystroke passes natively to the foreground program.
    ShellAssistStatus { active: bool, shell: ShellKind },
}

/// Classification of a partial unwrapped tmux DCS body against OxSSH frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TmuxInnerMatch {
    /// Confirmed to be an OXSSH1 APC frame (possibly nested inside tmux DCS layers).
    Confirmed,
    /// Still a valid partial prefix; keep buffering.
    Partial,
    /// Definitely NOT an OXSSH1 frame (e.g. OSC 52 or Kitty graphics); pass through.
    Mismatch,
}

/// Internal streaming state for [`AnsiExtStreamParser`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParserState {
    /// Normal terminal byte stream.
    Ground,
    /// Saw initial `0x1b` (ESC).
    Esc,
    /// Matching `\x1b_OXSSH1;` prefix.
    ApcMatchPrefix,
    /// Inside matched `\x1b_OXSSH1;` payload.
    ApcPayload,
    /// Saw `0x1b` inside `ApcPayload`, expecting `\\` for ST.
    ApcEsc,
    /// Draining an oversized `\x1b_OXSSH1;` frame until ST or non-payload byte.
    ApcOversizedDrain,
    /// Saw `0x1b` while draining an oversized APC frame.
    ApcOversizedDrainEsc,
    /// Matching `\x1bPtmux;` prefix.
    DcsMatchPrefix,
    /// Inside `\x1bPtmux;` checking whether inner sequence is `OXSSH1`.
    DcsBody,
    /// Saw `0x1b` inside `DcsBody` (`\x1b\x1b` = escaped ESC, `\x1b\\` = end).
    DcsEsc,
    /// Draining an oversized OXSSH tmux DCS frame until unescaped `\x1b\\`.
    DcsOversizedDrain,
    /// Saw `0x1b` inside `DcsOversizedDrain`.
    DcsOversizedDrainEsc,
}

/// Streaming byte-by-byte parser that extracts OxSSH APC frames (and optional
/// tmux DCS passthrough-wrapped APC frames) from a terminal byte stream.
///
/// When `intercept_enabled` is `false` (the default), all bytes pass through
/// completely untouched with zero side effects.
#[derive(Debug, Clone)]
pub struct AnsiExtStreamParser {
    intercept_enabled: bool,
    state: ParserState,
    pending_raw: Vec<u8>,
    dcs_inner: Vec<u8>,
    dcs_confirmed_oxssh: bool,
    malformed_frames: u64,
    oversized_frames: u64,
}

#[cfg(test)]
mod tests;

mod classify_oxssh_tmux_inner;
pub use classify_oxssh_tmux_inner::*;
mod ansi_ext_stream_parser_new;
mod ansi_ext_stream_parser_step;
