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
    GridProbeEnd {
        session_nonce: u64,
        probe_id: u32,
    },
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
    ShellAssistStatus {
        active: bool,
        shell: ShellKind,
    },
}

/// Pure-Rust IEEE 802.3 CRC-32 (`0xEDB88320` reflected polynomial).
#[must_use]
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Encode an [`AnsiExtMessage`] into a raw ECMA-48 APC frame:
/// `\x1b_OXSSH1;<base64url-no-pad>;<crc32-hex>\x1b\\`.
pub fn encode_apc_frame(msg: &AnsiExtMessage) -> Result<Vec<u8>> {
    let json = serde_json::to_vec(msg)
        .map_err(|e| OxError::Protocol(format!("failed to serialize ANSI ext message: {e}")))?;
    let b64 = URL_SAFE_NO_PAD.encode(&json);
    let crc = crc32_ieee(b64.as_bytes());
    let total_len = APC_PREFIX.len() + b64.len() + 1 + 8 + APC_ST.len();
    if total_len > MAX_ANSI_FRAME_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: total_len,
            max: MAX_ANSI_FRAME_BYTES,
        });
    }
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(APC_PREFIX);
    out.extend_from_slice(b64.as_bytes());
    out.push(b';');
    out.extend_from_slice(format!("{crc:08x}").as_bytes());
    out.extend_from_slice(APC_ST);
    Ok(out)
}

/// Wrap any escape sequence inside a tmux DCS passthrough envelope
/// (`\x1bPtmux;` + doubled ESC bytes + `\x1b\\`).
#[must_use]
pub fn wrap_tmux_passthrough(inner: &[u8]) -> Vec<u8> {
    let esc_count = inner.iter().filter(|&&b| b == 0x1b).count();
    let mut out = Vec::with_capacity(TMUX_DCS_PREFIX.len() + inner.len() + esc_count + APC_ST.len());
    out.extend_from_slice(TMUX_DCS_PREFIX);
    for &b in inner {
        if b == 0x1b {
            out.push(0x1b);
            out.push(0x1b);
        } else {
            out.push(b);
        }
    }
    out.extend_from_slice(APC_ST);
    out
}

/// Unwrap one layer of tmux DCS passthrough (`\x1bPtmux;...\x1b\\`), undoubling
/// escaped ESC (`\x1b\x1b`) bytes back to single ESC (`\x1b`).
///
/// Returns `None` if the frame is not a valid tmux DCS passthrough envelope or
/// contains an unescaped ESC byte inside the body.
#[must_use]
pub fn unwrap_tmux_passthrough(frame: &[u8]) -> Option<Vec<u8>> {
    let body = frame
        .strip_prefix(TMUX_DCS_PREFIX)?
        .strip_suffix(APC_ST)?;
    let mut out = Vec::with_capacity(body.len());
    let mut i = 0;
    while i < body.len() {
        if body[i] == 0x1b {
            if i + 1 < body.len() && body[i + 1] == 0x1b {
                out.push(0x1b);
                i += 2;
            } else {
                return None;
            }
        } else {
            out.push(body[i]);
            i += 1;
        }
    }
    Some(out)
}

/// Encode an [`AnsiExtMessage`] wrapped in tmux DCS passthrough:
/// `\x1bPtmux;\x1b\x1b_OXSSH1;<base64url-no-pad>;<crc32-hex>\x1b\x1b\\\x1b\\`.
pub fn encode_tmux_passthrough_frame(msg: &AnsiExtMessage) -> Result<Vec<u8>> {
    let inner = encode_apc_frame(msg)?;
    let wrapped = wrap_tmux_passthrough(&inner);
    if wrapped.len() > MAX_ANSI_FRAME_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: wrapped.len(),
            max: MAX_ANSI_FRAME_BYTES,
        });
    }
    Ok(wrapped)
}

/// Decode a complete raw APC frame or tmux DCS passthrough-wrapped APC frame.
pub fn decode_apc_frame(frame: &[u8]) -> Result<AnsiExtMessage> {
    if frame.len() > MAX_ANSI_FRAME_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: frame.len(),
            max: MAX_ANSI_FRAME_BYTES,
        });
    }

    let mut current: std::borrow::Cow<'_, [u8]> = std::borrow::Cow::Borrowed(frame);
    let mut depth = 0usize;
    while current.starts_with(TMUX_DCS_PREFIX) {
        if depth >= MAX_TMUX_WRAP_DEPTH {
            return Err(OxError::Protocol(
                "tmux DCS passthrough nesting exceeds limit".into(),
            ));
        }
        let unwrapped = unwrap_tmux_passthrough(&current)
            .ok_or_else(|| OxError::Protocol("malformed tmux DCS passthrough envelope".into()))?;
        current = std::borrow::Cow::Owned(unwrapped);
        depth += 1;
    }

    let body = current
        .strip_prefix(APC_PREFIX)
        .and_then(|s| s.strip_suffix(APC_ST))
        .ok_or_else(|| OxError::Protocol("missing OXSSH1 APC prefix or ST terminator".into()))?;

    decode_apc_body(body)
}

/// Decode `<base64url-no-pad>;<crc32-hex>` after prefix and ST have been stripped.
fn decode_apc_body(body: &[u8]) -> Result<AnsiExtMessage> {
    let sep = body
        .iter()
        .position(|&b| b == b';')
        .ok_or_else(|| OxError::Protocol("missing CRC separator in APC frame".into()))?;
    let b64_bytes = &body[..sep];
    let crc_bytes = &body[sep + 1..];

    if crc_bytes.len() != 8 {
        return Err(OxError::Protocol(format!(
            "invalid CRC32 hex length: expected 8, got {}",
            crc_bytes.len()
        )));
    }
    let crc_str = std::str::from_utf8(crc_bytes)
        .map_err(|_| OxError::Protocol("non-UTF8 CRC32 hex in APC frame".into()))?;
    let expected_crc = u32::from_str_radix(crc_str, 16)
        .map_err(|_| OxError::Protocol("invalid CRC32 hex digits in APC frame".into()))?;

    let actual_crc = crc32_ieee(b64_bytes);
    if actual_crc != expected_crc {
        return Err(OxError::Protocol(format!(
            "APC CRC32 mismatch: expected {expected_crc:08x}, computed {actual_crc:08x}"
        )));
    }

    let json = URL_SAFE_NO_PAD
        .decode(b64_bytes)
        .map_err(|e| OxError::Protocol(format!("invalid base64url payload in APC frame: {e}")))?;

    serde_json::from_slice(&json)
        .map_err(|e| OxError::Protocol(format!("invalid JSON payload in APC frame: {e}")))
}

#[inline]
const fn is_apc_payload_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b';'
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

fn classify_oxssh_tmux_inner(inner: &[u8], depth: usize) -> TmuxInnerMatch {
    if inner.is_empty() {
        return TmuxInnerMatch::Partial;
    }
    if inner.starts_with(APC_PREFIX) {
        return TmuxInnerMatch::Confirmed;
    }
    if inner.len() < APC_PREFIX.len() && APC_PREFIX.starts_with(inner) {
        return TmuxInnerMatch::Partial;
    }
    if depth >= MAX_TMUX_WRAP_DEPTH {
        return TmuxInnerMatch::Mismatch;
    }
    if inner.len() < TMUX_DCS_PREFIX.len() && TMUX_DCS_PREFIX.starts_with(inner) {
        return TmuxInnerMatch::Partial;
    }
    if let Some(rest) = inner.strip_prefix(TMUX_DCS_PREFIX) {
        let mut nested = Vec::with_capacity(rest.len());
        let mut i = 0;
        while i < rest.len() {
            if rest[i] == 0x1b {
                if i + 1 < rest.len() {
                    if rest[i + 1] == 0x1b {
                        nested.push(0x1b);
                        i += 2;
                    } else if rest[i + 1] == b'\\' {
                        // Valid inner tmux DCS terminator; stop unwrapping this layer.
                        break;
                    } else {
                        return TmuxInnerMatch::Mismatch;
                    }
                } else {
                    // Trailing single ESC may be completed by the next byte.
                    nested.push(0x1b);
                    break;
                }
            } else {
                nested.push(rest[i]);
                i += 1;
            }
        }
        return classify_oxssh_tmux_inner(&nested, depth + 1);
    }
    TmuxInnerMatch::Mismatch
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

impl Default for AnsiExtStreamParser {
    fn default() -> Self {
        Self::new(false)
    }
}

impl AnsiExtStreamParser {
    /// Create a new streaming parser. Interception is disabled unless `intercept_enabled == true`.
    #[must_use]
    pub fn new(intercept_enabled: bool) -> Self {
        Self {
            intercept_enabled,
            state: ParserState::Ground,
            pending_raw: Vec::new(),
            dcs_inner: Vec::new(),
            dcs_confirmed_oxssh: false,
            malformed_frames: 0,
            oversized_frames: 0,
        }
    }

    /// Returns whether APC frame interception is currently enabled.
    #[must_use]
    pub const fn intercept_enabled(&self) -> bool {
        self.intercept_enabled
    }

    /// Enable or disable APC interception, flushing any buffered partial bytes
    /// if disabling mid-sequence.
    pub fn set_intercept_enabled(&mut self, enabled: bool) -> Vec<u8> {
        self.intercept_enabled = enabled;
        if !enabled {
            self.flush_pending()
        } else {
            Vec::new()
        }
    }

    /// Flush any incomplete buffered candidate bytes as clean terminal output
    /// and reset the parser to [`ParserState::Ground`].
    pub fn flush_pending(&mut self) -> Vec<u8> {
        self.state = ParserState::Ground;
        self.dcs_inner.clear();
        self.dcs_confirmed_oxssh = false;
        std::mem::take(&mut self.pending_raw)
    }

    /// Number of malformed or CRC-failed OXSSH frames rejected so far.
    #[must_use]
    pub const fn malformed_frames(&self) -> u64 {
        self.malformed_frames
    }

    /// Number of oversized OXSSH frames aborted so far.
    #[must_use]
    pub const fn oversized_frames(&self) -> u64 {
        self.oversized_frames
    }

    /// Feed a chunk of terminal bytes, returning `(clean_terminal_bytes, decoded_messages)`.
    ///
    /// When `intercept_enabled == false`, returns `(input.to_vec(), Vec::new())` untouched.
    pub fn feed(&mut self, input: &[u8]) -> (Vec<u8>, Vec<AnsiExtMessage>) {
        if !self.intercept_enabled {
            if self.pending_raw.is_empty() {
                return (input.to_vec(), Vec::new());
            }
            let mut out = self.flush_pending();
            out.extend_from_slice(input);
            return (out, Vec::new());
        }

        let mut clean = Vec::with_capacity(input.len());
        let mut messages = Vec::new();

        for &byte in input {
            self.step(byte, &mut clean, &mut messages);
        }

        (clean, messages)
    }

    fn reset_discard(&mut self) {
        self.pending_raw.clear();
        self.dcs_inner.clear();
        self.dcs_confirmed_oxssh = false;
        self.state = ParserState::Ground;
    }

    fn flush_to_clean(&mut self, clean: &mut Vec<u8>) {
        clean.extend_from_slice(&self.pending_raw);
        self.reset_discard();
    }

    fn step(&mut self, byte: u8, clean: &mut Vec<u8>, messages: &mut Vec<AnsiExtMessage>) {
        match self.state {
            ParserState::Ground => {
                if byte == 0x1b {
                    self.pending_raw.clear();
                    self.pending_raw.push(0x1b);
                    self.state = ParserState::Esc;
                } else {
                    clean.push(byte);
                }
            }
            ParserState::Esc => match byte {
                b'_' => {
                    self.pending_raw.push(b'_');
                    self.state = ParserState::ApcMatchPrefix;
                }
                b'P' => {
                    self.pending_raw.push(b'P');
                    self.state = ParserState::DcsMatchPrefix;
                }
                0x1b => {
                    // Emit previous ESC and keep the new ESC pending.
                    clean.push(0x1b);
                }
                other => {
                    clean.push(0x1b);
                    clean.push(other);
                    self.reset_discard();
                }
            },
            ParserState::ApcMatchPrefix => {
                let idx = self.pending_raw.len();
                if idx < APC_PREFIX.len() && byte == APC_PREFIX[idx] {
                    self.pending_raw.push(byte);
                    if self.pending_raw.len() == APC_PREFIX.len() {
                        self.state = ParserState::ApcPayload;
                    }
                } else {
                    // Not an OXSSH APC frame (e.g. Kitty `\x1b_G...`); pass through untouched.
                    self.flush_to_clean(clean);
                    self.step(byte, clean, messages);
                }
            }
            ParserState::ApcPayload => {
                if byte == 0x1b {
                    self.pending_raw.push(0x1b);
                    self.state = ParserState::ApcEsc;
                } else if !is_apc_payload_byte(byte) {
                    // Interrupted or corrupted OXSSH1 frame; drop partial frame and reprocess byte.
                    self.malformed_frames = self.malformed_frames.saturating_add(1);
                    warn!(byte, "aborting malformed OXSSH1 APC frame on illegal byte");
                    self.reset_discard();
                    self.step(byte, clean, messages);
                } else if self.pending_raw.len() + 1 + APC_ST.len() > MAX_ANSI_FRAME_BYTES {
                    self.oversized_frames = self.oversized_frames.saturating_add(1);
                    warn!("aborting oversized OXSSH1 APC frame");
                    self.pending_raw.clear();
                    self.state = ParserState::ApcOversizedDrain;
                } else {
                    self.pending_raw.push(byte);
                }
            }
            ParserState::ApcEsc => {
                if byte == b'\\' {
                    self.pending_raw.push(b'\\');
                    match decode_apc_frame(&self.pending_raw) {
                        Ok(msg) => messages.push(msg),
                        Err(err) => {
                            self.malformed_frames = self.malformed_frames.saturating_add(1);
                            warn!(error = %err, "dropping invalid OXSSH1 APC frame");
                        }
                    }
                    self.reset_discard();
                } else {
                    // Unexpected ESC inside APC payload (e.g. truncated frame followed by CSI).
                    self.malformed_frames = self.malformed_frames.saturating_add(1);
                    warn!("aborting truncated OXSSH1 APC frame before ST");
                    self.reset_discard();
                    // Reprocess the ESC + current byte as a fresh escape sequence.
                    self.pending_raw.push(0x1b);
                    self.state = ParserState::Esc;
                    self.step(byte, clean, messages);
                }
            }
            ParserState::ApcOversizedDrain => {
                if byte == 0x1b {
                    self.state = ParserState::ApcOversizedDrainEsc;
                } else if !is_apc_payload_byte(byte) {
                    self.reset_discard();
                    self.step(byte, clean, messages);
                }
            }
            ParserState::ApcOversizedDrainEsc => {
                if byte == b'\\' {
                    self.reset_discard();
                } else {
                    self.reset_discard();
                    self.pending_raw.push(0x1b);
                    self.state = ParserState::Esc;
                    self.step(byte, clean, messages);
                }
            }
            ParserState::DcsMatchPrefix => {
                let idx = self.pending_raw.len();
                if idx < TMUX_DCS_PREFIX.len() && byte == TMUX_DCS_PREFIX[idx] {
                    self.pending_raw.push(byte);
                    if self.pending_raw.len() == TMUX_DCS_PREFIX.len() {
                        self.dcs_inner.clear();
                        self.dcs_confirmed_oxssh = false;
                        self.state = ParserState::DcsBody;
                    }
                } else {
                    // Non-tmux DCS sequence; pass through untouched.
                    self.flush_to_clean(clean);
                    self.step(byte, clean, messages);
                }
            }
            ParserState::DcsBody => {
                if self.pending_raw.len() + 1 >= MAX_ANSI_FRAME_BYTES {
                    if self.dcs_confirmed_oxssh {
                        self.oversized_frames = self.oversized_frames.saturating_add(1);
                        warn!("aborting oversized tmux-wrapped OXSSH1 frame");
                        self.pending_raw.clear();
                        self.dcs_inner.clear();
                        // This byte may be the first half of the final ST.
                        self.state = if byte == 0x1b {
                            ParserState::DcsOversizedDrainEsc
                        } else {
                            ParserState::DcsOversizedDrain
                        };
                    } else {
                        self.flush_to_clean(clean);
                        self.step(byte, clean, messages);
                    }
                    return;
                }
                self.pending_raw.push(byte);
                if byte == 0x1b {
                    self.state = ParserState::DcsEsc;
                } else {
                    self.dcs_inner.push(byte);
                    if !self.dcs_confirmed_oxssh {
                        match classify_oxssh_tmux_inner(&self.dcs_inner, 0) {
                            TmuxInnerMatch::Confirmed => self.dcs_confirmed_oxssh = true,
                            TmuxInnerMatch::Partial => {}
                            TmuxInnerMatch::Mismatch => {
                                // Normal tmux passthrough (e.g. OSC 52 or Kitty); emit untouched.
                                self.flush_to_clean(clean);
                            }
                        }
                    }
                }
            }
            ParserState::DcsEsc => {
                if byte == 0x1b {
                    if self.pending_raw.len() + 1 >= MAX_ANSI_FRAME_BYTES {
                        if self.dcs_confirmed_oxssh {
                            self.oversized_frames = self.oversized_frames.saturating_add(1);
                            warn!("aborting oversized tmux-wrapped OXSSH1 frame");
                            self.pending_raw.clear();
                            self.dcs_inner.clear();
                            self.state = ParserState::DcsOversizedDrain;
                        } else {
                            self.flush_to_clean(clean);
                            self.step(byte, clean, messages);
                        }
                        return;
                    }
                    // Escaped ESC (`\x1b\x1b`) inside tmux DCS body.
                    self.pending_raw.push(0x1b);
                    self.dcs_inner.push(0x1b);
                    self.state = ParserState::DcsBody;
                    if !self.dcs_confirmed_oxssh {
                        match classify_oxssh_tmux_inner(&self.dcs_inner, 0) {
                            TmuxInnerMatch::Confirmed => self.dcs_confirmed_oxssh = true,
                            TmuxInnerMatch::Partial => {}
                            TmuxInnerMatch::Mismatch => self.flush_to_clean(clean),
                        }
                    }
                } else if byte == b'\\' {
                    // End of outer tmux DCS envelope (`\x1b\\`).
                    self.pending_raw.push(b'\\');
                    if self.dcs_confirmed_oxssh
                        || self.dcs_inner.starts_with(APC_PREFIX)
                        || self.dcs_inner.starts_with(TMUX_DCS_PREFIX)
                    {
                        match decode_apc_frame(&self.pending_raw) {
                            Ok(msg) => messages.push(msg),
                            Err(err) => {
                                self.malformed_frames = self.malformed_frames.saturating_add(1);
                                warn!(error = %err, "dropping invalid tmux-wrapped OXSSH1 frame");
                            }
                        }
                        self.reset_discard();
                    } else {
                        self.flush_to_clean(clean);
                    }
                } else if self.dcs_confirmed_oxssh {
                    // Corrupted ESC inside a confirmed OXSSH tmux frame.
                    self.malformed_frames = self.malformed_frames.saturating_add(1);
                    warn!("aborting malformed tmux-wrapped OXSSH1 frame");
                    self.reset_discard();
                    self.pending_raw.push(0x1b);
                    self.state = ParserState::Esc;
                    self.step(byte, clean, messages);
                } else {
                    self.flush_to_clean(clean);
                    self.step(byte, clean, messages);
                }
            }
            ParserState::DcsOversizedDrain => {
                if byte == 0x1b {
                    self.state = ParserState::DcsOversizedDrainEsc;
                }
            }
            ParserState::DcsOversizedDrainEsc => {
                if byte == 0x1b {
                    self.state = ParserState::DcsOversizedDrain;
                } else if byte == b'\\' {
                    self.reset_discard();
                } else {
                    self.reset_discard();
                    self.pending_raw.push(0x1b);
                    self.state = ParserState::Esc;
                    self.step(byte, clean, messages);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_matches_ieee_standard_check_vector() {
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32_ieee(b""), 0x0000_0000);
    }

    #[test]
    fn apc_roundtrip_all_message_variants() {
        let samples = vec![
            AnsiExtMessage::ClientBeacon {
                protocol_version: ANSI_EXT_PROTOCOL_VERSION,
                session_nonce: 42,
                advertised_cols: 80,
                advertised_rows: 24,
                shell_assist_opt_in: true,
                nested_passthrough_opt_in: true,
                hop_depth: 1,
            },
            AnsiExtMessage::ServerAck {
                session_nonce: 42,
                outer_opt_in: true,
                outer_cols: 120,
                outer_rows: 40,
                is_tmux_suspected: true,
                request_grid_probe: true,
                max_history: 1000,
                bandwidth_tier: BandwidthTier::Fast,
            },
            AnsiExtMessage::GridProbeBegin {
                session_nonce: 42,
                probe_id: 0xDEAD_BEEF,
                cols: 78,
                rows: 30,
            },
            AnsiExtMessage::GridProbeEnd {
                session_nonce: 42,
                probe_id: 0xDEAD_BEEF,
            },
            AnsiExtMessage::ViewportResolved {
                session_nonce: 42,
                viewport: NestedViewport {
                    col: 41,
                    row: 5,
                    cols: 78,
                    rows: 30,
                    full_screen: false,
                },
            },
            AnsiExtMessage::ShellHookHello {
                shell: ShellKind::Bash,
                shell_binary_path: Some("/bin/bash".into()),
                cwd: Some("/home/user".into()),
                prompt_epoch: 7,
                recent_history: vec!["ls -la".into(), "git status".into()],
            },
            AnsiExtMessage::ShellHookRequestFull {
                max_history: 500,
                include_completions: true,
            },
            AnsiExtMessage::HistorySync {
                epoch: 7,
                total_available: 250,
                entries: vec!["cargo test".into()],
                incremental: false,
            },
            AnsiExtMessage::CompletionCacheUpdate {
                prefix: "git ".into(),
                level: 1,
                is_filepath: false,
                candidates: vec![CompletionCandidate {
                    text: "status".into(),
                    description: Some("Show working tree status".into()),
                    is_dir: false,
                    is_filepath: false,
                }],
                exhausted: false,
            },
            AnsiExtMessage::NestedScreenDiff {
                hop_depth: 2,
                viewport: NestedViewport::full(80, 24),
                generation: 99,
                full_resync: false,
                ansi_diff_b64: URL_SAFE_NO_PAD.encode(b"\x1b[1;1Hhello"),
            },
            AnsiExtMessage::LinkMetricsHint {
                rtt_ms: 18,
                loss_ppm: 500,
                bandwidth_tier: BandwidthTier::Fast,
            },
        ];

        for msg in samples {
            let raw = encode_apc_frame(&msg).expect("encode APC");
            assert!(raw.starts_with(APC_PREFIX));
            assert!(raw.ends_with(APC_ST));
            assert_eq!(decode_apc_frame(&raw).expect("decode APC"), msg);

            let tmux = encode_tmux_passthrough_frame(&msg).expect("encode tmux");
            assert!(tmux.starts_with(TMUX_DCS_PREFIX));
            assert!(tmux.ends_with(APC_ST));
            assert_eq!(decode_apc_frame(&tmux).expect("decode tmux"), msg);
        }
    }

    #[test]
    fn one_byte_over_limit_resumes_after_split_terminator() {
        for mut frame in [APC_PREFIX.to_vec(), wrap_tmux_passthrough(APC_PREFIX)] {
            if frame.starts_with(TMUX_DCS_PREFIX) {
                frame.truncate(frame.len() - APC_ST.len());
            }
            frame.resize(MAX_ANSI_FRAME_BYTES - 1, b'a');
            frame.push(0x1b);
            let mut parser = AnsiExtStreamParser::new(true);
            assert_eq!(parser.feed(&frame), (vec![], vec![]));
            assert_eq!(parser.feed(b"\\visible"), (b"visible".to_vec(), vec![]));
            assert_eq!(parser.oversized_frames(), 1);
            assert_eq!(parser.malformed_frames(), 0);
        }
    }

    #[test]
    fn crc_corruption_rejected() {
        let msg = AnsiExtMessage::GridProbeEnd {
            session_nonce: 9,
            probe_id: 1,
        };
        let mut frame = encode_apc_frame(&msg).expect("encode");
        let idx = APC_PREFIX.len() + 2;
        frame[idx] = if frame[idx] == b'A' { b'B' } else { b'A' };
        assert!(decode_apc_frame(&frame).is_err());
    }

    #[test]
    fn streaming_parser_handles_byte_by_byte_and_preserves_other_escapes() {
        let msg1 = AnsiExtMessage::GridProbeBegin {
            session_nonce: 1,
            probe_id: 77,
            cols: 80,
            rows: 24,
        };
        let msg2 = AnsiExtMessage::GridProbeEnd {
            session_nonce: 1,
            probe_id: 77,
        };
        let f1 = encode_apc_frame(&msg1).unwrap();
        let f2 = encode_tmux_passthrough_frame(&msg2).unwrap();

        let kitty_apc = b"\x1b_Ga=T,f=100;AAAA\x1b\\";
        let tmux_osc52 = b"\x1bPtmux;\x1b\x1b]52;c;aGVsbG8=\x07\x1b\\";

        let mut wire = Vec::new();
        wire.extend_from_slice(b"hello ");
        wire.extend_from_slice(kitty_apc);
        wire.extend_from_slice(&f1);
        wire.extend_from_slice(b"\x1b[31mred\x1b[0m");
        wire.extend_from_slice(tmux_osc52);
        wire.extend_from_slice(&f2);
        wire.extend_from_slice(b" world");

        let mut parser = AnsiExtStreamParser::new(true);
        let mut clean_all = Vec::new();
        let mut msgs_all = Vec::new();
        for chunk in wire.chunks(1) {
            let (clean, msgs) = parser.feed(chunk);
            clean_all.extend_from_slice(&clean);
            msgs_all.extend(msgs);
        }

        let mut expected_clean = Vec::new();
        expected_clean.extend_from_slice(b"hello ");
        expected_clean.extend_from_slice(kitty_apc);
        expected_clean.extend_from_slice(b"\x1b[31mred\x1b[0m");
        expected_clean.extend_from_slice(tmux_osc52);
        expected_clean.extend_from_slice(b" world");

        assert_eq!(clean_all, expected_clean);
        assert_eq!(msgs_all, vec![msg1, msg2]);
        assert_eq!(parser.malformed_frames(), 0);
        assert_eq!(parser.oversized_frames(), 0);
    }

    #[test]
    fn disabled_parser_passes_everything_untouched() {
        let msg = AnsiExtMessage::GridProbeEnd {
            session_nonce: 5,
            probe_id: 12,
        };
        let frame = encode_apc_frame(&msg).unwrap();
        let mut parser = AnsiExtStreamParser::new(false);
        let (clean, msgs) = parser.feed(&frame);
        assert_eq!(clean, frame);
        assert!(msgs.is_empty());
    }

    #[test]
    fn oversized_frame_aborts_gracefully() {
        let mut parser = AnsiExtStreamParser::new(true);
        let mut huge = Vec::from(APC_PREFIX);
        huge.resize(MAX_ANSI_FRAME_BYTES + 1024, b'A');
        huge.extend_from_slice(APC_ST);
        huge.extend_from_slice(b"after-huge");

        let (clean, msgs) = parser.feed(&huge);
        assert_eq!(clean, b"after-huge");
        assert!(msgs.is_empty());
        assert_eq!(parser.oversized_frames(), 1);
    }
}
