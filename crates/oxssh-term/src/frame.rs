//! Adaptive 4-tier real-time PTY frame-boundary coalescer (`F4_adaptive_4tier_sota`)
//! and `DECRQM ?2026$p` Synchronized Output responder.
//!
//! Combines four priority tiers in a zero-allocation streaming state machine:
//! 1. **Tier 1 (Explicit Synchronized Output):** DEC Mode 2026 (`\x1b[?2026h` .. `\x1b[?2026l`)
//!    and iTerm2 DCS (`\x1bP=1s\x1b\\` .. `\x1bP=2s\x1b\\`) with Contour's 150 ms watchdog,
//!    500 ms cumulative BSU-extension cap, and Alacritty's 1 MiB byte cap.
//! 2. **Tier 2 (Edge-Triggered `DECTCEM`):** visible-to-hidden `\x1b[?25l` .. `\x1b[?25h`
//!    brackets with a 12 ms self-disarming fallback (`cursor_persistently_hidden`) so apps
//!    that hide the cursor permanently (`htop`, `btop`) never stall after frame 0.
//! 3. **Tier 3 (Interactive Echo Bypass):** Kitty-style `< 1024 B` 0.00 ms bypass when idle
//!    with no clear/home jump and no incomplete escape or UTF-8 tail.
//! 4. **Tier 4 (Scanline + Dual Timer + Jacobson/Karels EWMA):** top-to-bottom cursor sweep
//!    completion, loop-around detection (`FlushPrevThenHold`), Foot dual timer (`T_max = 8.33 ms`,
//!    escalating to `16.67 ms` 60 Hz on sustained floods with immediate `on_user_input()` bypass),
//!    and RFC 6298 EWMA + variance adaptive gap clamped to `[0.5 ms, 4.0 ms]`.
//!
//! Pure Rust, `#![forbid(unsafe_code)]`, zero locks, zero per-chunk heap allocations.

use std::time::{Duration, Instant};

/// `DECRQM` (`\x1b[?2026$p`) reply when DEC Mode 2026 (Synchronized Output) is active (`Set = 1`).
pub const DECRQM_2026_ACTIVE_REPLY: &[u8] = b"\x1b[?2026;1$y";
/// `DECRQM` (`\x1b[?2026$p`) reply when DEC Mode 2026 (Synchronized Output) is idle (`Reset = 2`).
pub const DECRQM_2026_IDLE_REPLY: &[u8] = b"\x1b[?2026;2$y";

/// Contour single-update Synchronized Output watchdog (`150 ms`).
pub const SYNC_2026_WATCHDOG: Duration = Duration::from_millis(150);
/// Cumulative cap when repeated BSUs keep extending a single synchronized update (`500 ms`).
pub const SYNC_2026_CUMULATIVE_CAP: Duration = Duration::from_millis(500);
/// Maximum buffered bytes inside an explicit synchronized update (`1 MiB`).
pub const SYNC_2026_BYTE_CAP: usize = 1_048_576;
/// Self-disarming timeout for edge-triggered `DECTCEM` (`?25l`) brackets (`12 ms`).
pub const DECTCEM_BRACKET_TIMEOUT: Duration = Duration::from_millis(12);
/// Interactive echo bypass chunk threshold (`1024 B`, per Kitty `input_delay` bypass).
pub const INTERACTIVE_BYPASS_MAX_BYTES: usize = 1024;
/// Foot half-frame non-resetting hard ceiling (`8.333 ms`).
pub const DEFAULT_T_MAX_US: u64 = 8_333;
/// 60 Hz sustained flood cadence ceiling (`16.667 ms`).
pub const FLOOD_T_MAX_US: u64 = 16_667;
/// Minimum adaptive quiet-gap duration (`0.5 ms`).
pub const MIN_ADAPTIVE_GAP_US: u64 = 500;
/// Maximum adaptive quiet-gap duration (`4.0 ms`).
pub const MAX_ADAPTIVE_GAP_US: u64 = 4_000;
/// Quiet-gap floor right after `CSI 2 J` / `CSI H` to prevent blank-screen tearing (`2.5 ms`).
pub const CLEAR_HOLD_FLOOR_US: u64 = 2_500;
/// Idle interval after which EWMA and flood state reset (`2.0 s`).
pub const IDLE_REGIME_RESET_US: u64 = 2_000_000;

/// Coalescing decision returned by [`FrameCoalescer`] after inspecting an incoming PTY chunk.
///
/// Recommended session-actor integration:
/// ```ignore
/// match coalescer.on_chunk_at(now, chunk) {
///     FrameDecision::EmitNow => {
///         engine.feed_pty_output(chunk);
///         if let Some(frame) = engine.render_motion_frame() {
///             send(frame);
///         }
///         coalescer.on_flush_at(now);
///     }
///     FrameDecision::FlushPrevThenHold(wait) => {
///         // Emit the completed PREVIOUS frame before feeding the new frame's chunk!
///         if let Some(frame) = engine.render_motion_frame() {
///             send(frame);
///         }
///         engine.feed_pty_output(chunk);
///         arm_timer(now + wait);
///     }
///     FrameDecision::HoldUntil(wait) => {
///         engine.feed_pty_output(chunk);
///         arm_timer(now + wait);
///     }
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameDecision {
    /// Emit a diff frame immediately after feeding the current chunk (0 ms wait).
    EmitNow,
    /// A new frame started via top-home/clear loop-around while a previous frame was open:
    /// flush the completed previous frame BEFORE feeding this chunk, then hold up to `Duration`.
    FlushPrevThenHold(Duration),
    /// Mid-frame chunk: feed bytes into the mirror and hold up to `Duration` before flushing.
    HoldUntil(Duration),
}

/// ANSI frame-boundary signals detected within a single PTY chunk.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ChunkSignals {
    /// Saw `\x1b[?2026h` or iTerm2 DCS `\x1bP=1s\x1b\\`.
    pub has_sync_begin: bool,
    /// Saw `\x1b[?2026l` or iTerm2 DCS `\x1bP=2s\x1b\\`.
    pub has_sync_end: bool,
    /// Synchronized Output mode is still active at the end of this chunk.
    pub sync_active_at_end: bool,
    /// Saw `\x1b[?25l` (cursor hide).
    pub has_cursor_hide: bool,
    /// Saw `\x1b[?25h` (cursor show).
    pub has_cursor_show: bool,
    /// Saw `\x1b[H`, `\x1b[1;1H`, `\x1b[1H`, or `\x1b[2J`.
    pub has_home_or_clear: bool,
    /// Saw `\x1b[?1049h` or `\x1b[?1049l`.
    pub has_alt_toggle: bool,
    /// Saw `DECRQM` Synchronized Output query `\x1b[?2026$p`.
    pub has_decrqm_2026: bool,
    /// Whether DEC Mode 2026 was active at the moment `\x1b[?2026$p` was scanned.
    pub decrqm_2026_was_active: bool,
    /// Buffer ends mid-escape sequence or mid-UTF-8 multi-byte codepoint.
    pub has_incomplete_tail: bool,
    /// Number of complete CSI sequences parsed in this chunk.
    pub csi_count: u32,
    /// Smallest 1-based CUP row seen in this chunk (`u16::MAX` if none).
    pub min_cup_row: u16,
    /// Largest 1-based CUP row seen in this chunk (`0` if none).
    pub max_cup_row: u16,
}

/// Maximum OSC body length tracked for incomplete-tail coalescing (prevents an
/// unterminated OSC from stalling `has_incomplete_tail` indefinitely).
const MAX_OSC_TRACK_LEN: u16 = 4096;

/// Zero-allocation streaming CSI, OSC & iTerm2 DCS scanner handling escape sequences split
/// across arbitrary 4 KiB PTY `read()` boundaries (e.g. `\x1b[?20` + `26l` or split OSC titles).
#[derive(Debug, Clone, Copy)]
pub struct StreamingSignalScanner {
    /// 0 = ground, 1 = ESC, 2 = CSI params, 3 = DCS body, 4 = DCS ESC (awaiting `\`),
    /// 5 = OSC body, 6 = OSC ESC (awaiting `\`)
    state: u8,
    buf: [u8; 16],
    len: u8,
    osc_len: u16,
    /// Authoritative DEC Mode 2026 boolean register (preserved across watchdog expiry for DECRQM).
    sync_mode_2026: bool,
}

/// Adaptive 4-tier PTY frame-boundary coalescer (`F4_adaptive_4tier_sota`).
///
/// Single-owner, zero-lock, zero-allocation hot path. Supports both wall-clock
/// [`Instant`] APIs (`on_chunk_at` / `on_flush_at`) and deterministic microsecond
/// APIs (`on_chunk_us` / `on_flush_us`) for exact simulation and testing.
pub struct FrameCoalescer {
    scanner: StreamingSignalScanner,
    epoch_origin: Instant,

    // Tier 1: Mode 2026 / iTerm2 DCS
    in_sync_2026: bool,
    sync_2026_start_us: u64,
    sync_2026_cumulative_start_us: u64,
    sync_2026_bytes: usize,
    pending_decrqm_reply: Option<&'static [u8]>,

    // Tier 2: Edge-triggered DECTCEM (`?25l` .. `?25h`)
    cursor_hidden: bool,
    dectcem_bracket_active: bool,
    dectcem_bracket_start_us: u64,
    cursor_persistently_hidden: bool,

    // Tier 4: Scanline + Foot dual timer + Jacobson/Karels EWMA
    burst_start_us: Option<u64>,
    last_chunk_us: Option<u64>,
    sweep_active: bool,
    sweep_max_row: u16,
    burst_chunks: u32,
    consecutive_tmax_hits: u8,
    gap_ewma_us: f64,
    gap_var_us: f64,
    screen_rows: u16,
}

#[cfg(test)]
mod tests;

mod classify_csi;
mod streaming_signal_scanner;
use classify_csi::*;
mod frame_coalescer_new;
mod frame_coalescer_on_chunk_us;
