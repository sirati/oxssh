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

impl Default for StreamingSignalScanner {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamingSignalScanner {
    /// Construct a fresh streaming scanner in ground state.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: 0,
            buf: [0; 16],
            len: 0,
            osc_len: 0,
            sync_mode_2026: false,
        }
    }

    /// Current authoritative DEC Mode 2026 boolean state (used for `DECRQM ?2026$p` replies).
    #[must_use]
    pub const fn is_sync_mode_2026_active(&self) -> bool {
        self.sync_mode_2026
    }

    /// Returns the exact `DECRQM` reply bytes (`\x1b[?2026;1$y` when active, `\x1b[?2026;2$y` when idle).
    #[must_use]
    pub const fn decrqm_2026_reply(&self) -> &'static [u8] {
        if self.sync_mode_2026 {
            DECRQM_2026_ACTIVE_REPLY
        } else {
            DECRQM_2026_IDLE_REPLY
        }
    }

    /// Scan `bytes` in a single linear pass, updating internal parser state for split sequences.
    pub fn scan(&mut self, bytes: &[u8]) -> ChunkSignals {
        let mut sig = ChunkSignals {
            min_cup_row: u16::MAX,
            ..Default::default()
        };

        for &b in bytes {
            match self.state {
                0 => {
                    if b == 0x1b {
                        self.state = 1;
                    }
                }
                1 => {
                    if b == b'[' {
                        self.state = 2;
                        self.len = 0;
                    } else if b == b'P' {
                        // DCS (used by iTerm2 Synchronized Updates `\x1bP=1s\x1b\\` / `=2s`).
                        self.state = 3;
                        self.len = 0;
                    } else if b == b']' {
                        // OSC (e.g. prompt window title `\x1b]0;user@host: path\x07`).
                        self.state = 5;
                        self.osc_len = 0;
                    } else if b == 0x1b {
                        self.state = 1;
                    } else {
                        self.state = 0;
                    }
                }
                2 => {
                    if (0x40..=0x7e).contains(&b) {
                        let params = &self.buf[..usize::from(self.len)];
                        sig.csi_count += 1;
                        classify_csi(params, b, &mut self.sync_mode_2026, &mut sig);
                        self.state = 0;
                        self.len = 0;
                    } else if b == 0x1b {
                        self.state = 1;
                        self.len = 0;
                    } else if usize::from(self.len) < self.buf.len() {
                        self.buf[usize::from(self.len)] = b;
                        self.len += 1;
                    } else {
                        self.state = 0;
                        self.len = 0;
                    }
                }
                3 => {
                    if b == 0x1b {
                        self.state = 4;
                    } else if b == 0x07 {
                        self.classify_dcs(&mut sig);
                        self.state = 0;
                        self.len = 0;
                    } else if usize::from(self.len) < self.buf.len() {
                        self.buf[usize::from(self.len)] = b;
                        self.len += 1;
                    }
                }
                4 => {
                    // State 4: ESC inside DCS; expect `\` (ST) to complete DCS.
                    if b == b'\\' {
                        self.classify_dcs(&mut sig);
                        self.state = 0;
                        self.len = 0;
                    } else if b == b'[' {
                        self.state = 2;
                        self.len = 0;
                    } else if b == b']' {
                        self.state = 5;
                        self.osc_len = 0;
                    } else if b == 0x1b {
                        self.state = 1;
                        self.len = 0;
                    } else {
                        self.state = 0;
                        self.len = 0;
                    }
                }
                5 => {
                    // State 5: OSC body; terminated by BEL (`\x07`), ST (`\x1b\\`), CAN/SUB, or cap.
                    if b == 0x07 || b == 0x18 || b == 0x1a {
                        self.state = 0;
                        self.osc_len = 0;
                    } else if b == 0x1b {
                        self.state = 6;
                    } else if self.osc_len < MAX_OSC_TRACK_LEN {
                        self.osc_len += 1;
                    } else {
                        self.state = 0;
                        self.osc_len = 0;
                    }
                }
                _ => {
                    // State 6: ESC inside OSC; expect `\` (ST) to complete OSC.
                    self.osc_len = 0;
                    if b == b'\\' {
                        self.state = 0;
                    } else if b == b'[' {
                        self.state = 2;
                        self.len = 0;
                    } else if b == b'P' {
                        self.state = 3;
                        self.len = 0;
                    } else if b == b']' {
                        self.state = 5;
                    } else if b == 0x1b {
                        self.state = 1;
                    } else {
                        self.state = 0;
                    }
                }
            }
        }

        sig.sync_active_at_end = self.sync_mode_2026;
        sig.has_incomplete_tail = self.state != 0 || ends_with_incomplete_utf8(bytes);
        sig
    }

    #[inline]
    fn classify_dcs(&mut self, sig: &mut ChunkSignals) {
        let body = &self.buf[..usize::from(self.len)];
        if body == b"=1s" {
            sig.has_sync_begin = true;
            self.sync_mode_2026 = true;
        } else if body == b"=2s" {
            sig.has_sync_end = true;
            self.sync_mode_2026 = false;
        }
    }
}

#[inline]
fn classify_csi(params: &[u8], fin: u8, sync_mode_2026: &mut bool, sig: &mut ChunkSignals) {
    if params == b"?2026" {
        if fin == b'h' {
            sig.has_sync_begin = true;
            *sync_mode_2026 = true;
        } else if fin == b'l' {
            sig.has_sync_end = true;
            *sync_mode_2026 = false;
        }
    } else if params == b"?2026$" && fin == b'p' {
        sig.has_decrqm_2026 = true;
        sig.decrqm_2026_was_active = *sync_mode_2026;
    } else if params == b"?25" {
        if fin == b'l' {
            sig.has_cursor_hide = true;
        } else if fin == b'h' {
            sig.has_cursor_show = true;
        }
    } else if params == b"?1049" && (fin == b'h' || fin == b'l') {
        sig.has_alt_toggle = true;
    } else if fin == b'H' || fin == b'f' {
        if params.is_empty()
            || params == b"1;1"
            || params == b"1;"
            || params == b";1"
            || params == b"1"
        {
            sig.has_home_or_clear = true;
            sig.min_cup_row = sig.min_cup_row.min(1);
            sig.max_cup_row = sig.max_cup_row.max(1);
        } else {
            let mut row = 0u16;
            let mut k = 0usize;
            while k < params.len() && params[k].is_ascii_digit() {
                row = row
                    .saturating_mul(10)
                    .saturating_add(u16::from(params[k] - b'0'));
                k += 1;
            }
            if row > 0 {
                if row == 1 {
                    sig.has_home_or_clear = true;
                }
                sig.min_cup_row = sig.min_cup_row.min(row);
                sig.max_cup_row = sig.max_cup_row.max(row);
            }
        }
    } else if fin == b'J' && params == b"2" {
        sig.has_home_or_clear = true;
    }
}

/// Returns `true` if `bytes` ends inside a truncated multi-byte UTF-8 sequence.
#[inline]
fn ends_with_incomplete_utf8(bytes: &[u8]) -> bool {
    let n = bytes.len();
    if n == 0 || bytes[n - 1] < 0x80 {
        return false;
    }
    let check = n.min(4);
    for back in 1..=check {
        let b = bytes[n - back];
        if (b & 0xC0) != 0x80 {
            let expected = if b >= 0xF0 {
                4
            } else if b >= 0xE0 {
                3
            } else if b >= 0xC0 {
                2
            } else {
                1
            };
            return back < expected;
        }
    }
    false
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

impl FrameCoalescer {
    /// Construct a new coalescer for a terminal with `screen_rows` visible rows.
    #[must_use]
    pub fn new(screen_rows: u16) -> Self {
        Self {
            scanner: StreamingSignalScanner::new(),
            epoch_origin: Instant::now(),
            in_sync_2026: false,
            sync_2026_start_us: 0,
            sync_2026_cumulative_start_us: 0,
            sync_2026_bytes: 0,
            pending_decrqm_reply: None,
            cursor_hidden: false,
            dectcem_bracket_active: false,
            dectcem_bracket_start_us: 0,
            cursor_persistently_hidden: false,
            burst_start_us: None,
            last_chunk_us: None,
            sweep_active: false,
            sweep_max_row: 0,
            burst_chunks: 0,
            consecutive_tmax_hits: 0,
            gap_ewma_us: 600.0,
            gap_var_us: 300.0,
            screen_rows: screen_rows.max(1),
        }
    }

    /// Update viewport height after `SIGWINCH` and reset paint-regime statistics cleanly.
    pub fn on_resize(&mut self, screen_rows: u16) {
        self.screen_rows = screen_rows.max(1);
        self.reset_regime();
    }

    /// Reset adaptive EWMA, flood escalation, and persistent-cursor flags (e.g. on alt-screen
    /// switch, resize, or program exit).
    pub fn reset_regime(&mut self) {
        self.cursor_persistently_hidden = false;
        self.dectcem_bracket_active = false;
        self.in_sync_2026 = false;
        self.sync_2026_bytes = 0;
        self.gap_ewma_us = 600.0;
        self.gap_var_us = 300.0;
        self.consecutive_tmax_hits = 0;
    }

    /// Notify the coalescer of interactive user input (such as `Ctrl+C` or keystrokes).
    ///
    /// Immediately clears sustained-flood cadence escalation (`16.67 ms` -> `8.33 ms`) and
    /// returns `true` when an urgent flush of any held non-sync burst is recommended
    /// (for example on `Ctrl+C` `0x03` or while flood pacing is active).
    pub fn on_user_input(&mut self, bytes: &[u8]) -> bool {
        if bytes.is_empty() {
            return false;
        }
        let was_flooding = self.consecutive_tmax_hits >= 3;
        self.consecutive_tmax_hits = 0;
        let is_ctrl_c = bytes.contains(&0x03);
        (is_ctrl_c || was_flooding) && self.burst_start_us.is_some() && !self.in_sync_2026
    }

    /// Current Jacobson/Karels smoothed inter-chunk gap estimate (microseconds).
    #[must_use]
    pub const fn ewma_gap_us(&self) -> f64 {
        self.gap_ewma_us
    }

    /// Current Jacobson/Karels inter-chunk gap mean deviation estimate (microseconds).
    #[must_use]
    pub const fn gap_variance_us(&self) -> f64 {
        self.gap_var_us
    }

    /// Whether DEC Mode 2026 (Synchronized Output) is currently set.
    #[must_use]
    pub const fn is_sync_mode_2026_active(&self) -> bool {
        self.scanner.is_sync_mode_2026_active()
    }

    /// Current `DECRQM ?2026$p` response bytes (`\x1b[?2026;1$y` if active, `\x1b[?2026;2$y` if idle).
    #[must_use]
    pub const fn decrqm_2026_reply(&self) -> &'static [u8] {
        self.scanner.decrqm_2026_reply()
    }

    /// Consume any `DECRQM ?2026$p` reply triggered by the most recent scanned chunk(s).
    #[must_use]
    pub fn take_decrqm_2026_reply(&mut self) -> Option<&'static [u8]> {
        self.pending_decrqm_reply.take()
    }

    /// Inspect an arriving PTY chunk at wall-clock time `now`.
    pub fn on_chunk_at(&mut self, now: Instant, bytes: &[u8]) -> FrameDecision {
        let now_us = now
            .saturating_duration_since(self.epoch_origin)
            .as_micros()
            .min(u64::MAX as u128) as u64;
        self.on_chunk_us(now_us, bytes)
    }

    /// Notify the coalescer that the caller flushed a diff frame at wall-clock time `now`.
    pub fn on_flush_at(&mut self, now: Instant) {
        let now_us = now
            .saturating_duration_since(self.epoch_origin)
            .as_micros()
            .min(u64::MAX as u128) as u64;
        self.on_flush_us(now_us);
    }

    /// Inspect an arriving PTY chunk at monotonic timestamp `now_us` (microseconds).
    pub fn on_chunk_us(&mut self, now_us: u64, bytes: &[u8]) -> FrameDecision {
        let sig = self.scanner.scan(bytes);

        if sig.has_decrqm_2026 {
            self.pending_decrqm_reply = Some(if sig.decrqm_2026_was_active {
                DECRQM_2026_ACTIVE_REPLY
            } else {
                DECRQM_2026_IDLE_REPLY
            });
        }

        // Update Jacobson/Karels RFC 6298 EWMA + variance on intra-frame gaps (< 8.33 ms).
        if let Some(prev_t) = self.last_chunk_us {
            let gap = now_us.saturating_sub(prev_t);
            if gap > 0 && gap < DEFAULT_T_MAX_US && self.burst_start_us.is_some() {
                let sample = gap as f64;
                let err = (sample - self.gap_ewma_us).abs();
                self.gap_var_us = 0.75 * self.gap_var_us + 0.25 * err;
                self.gap_ewma_us = 0.875 * self.gap_ewma_us + 0.125 * sample;
            } else if gap > IDLE_REGIME_RESET_US {
                self.gap_ewma_us = 600.0;
                self.gap_var_us = 300.0;
                self.consecutive_tmax_hits = 0;
            }
        }
        self.last_chunk_us = Some(now_us);

        // Fast regime reset on alt-screen toggle (`?1049h` / `?1049l`).
        if sig.has_alt_toggle {
            self.reset_regime();
        }

        // Tier 1: Explicit DEC Mode 2026 / iTerm2 DCS (`=1s` .. `=2s`).
        if sig.has_sync_begin {
            if !self.in_sync_2026 {
                self.in_sync_2026 = true;
                self.sync_2026_start_us = now_us;
                self.sync_2026_cumulative_start_us = now_us;
                self.sync_2026_bytes = 0;
            } else {
                // Repeated BSU extends single-update watchdog up to the 500 ms cumulative cap.
                self.sync_2026_start_us = now_us;
            }
        }
        if sig.has_sync_end && !sig.sync_active_at_end {
            self.in_sync_2026 = false;
            self.sync_2026_bytes = 0;
            self.dectcem_bracket_active = false;
            self.consecutive_tmax_hits = 0;
            self.reset_burst();
            return FrameDecision::EmitNow;
        }
        if self.in_sync_2026 {
            let _ = self.burst_start_us.get_or_insert(now_us);
            self.burst_chunks = self.burst_chunks.saturating_add(1);
            self.sync_2026_bytes = self.sync_2026_bytes.saturating_add(bytes.len());
            let watchdog_deadline =
                self.sync_2026_start_us.saturating_add(SYNC_2026_WATCHDOG.as_micros() as u64);
            let cumulative_deadline = self
                .sync_2026_cumulative_start_us
                .saturating_add(SYNC_2026_CUMULATIVE_CAP.as_micros() as u64);
            let deadline = watchdog_deadline.min(cumulative_deadline);

            if now_us >= deadline || self.sync_2026_bytes >= SYNC_2026_BYTE_CAP {
                // Watchdog/cap expiry resumes rendering while preserving `scanner.sync_mode_2026`.
                self.in_sync_2026 = false;
                self.sync_2026_bytes = 0;
                self.reset_burst();
                return FrameDecision::EmitNow;
            }
            return FrameDecision::HoldUntil(Duration::from_micros(deadline - now_us));
        }

        // Tier 2: Edge-triggered DECTCEM (`?25l` visible->hidden .. `?25h`) with 12 ms self-disarming cap.
        if sig.has_cursor_hide && !sig.has_cursor_show {
            if !self.cursor_hidden && !self.cursor_persistently_hidden {
                self.dectcem_bracket_active = true;
                self.dectcem_bracket_start_us = now_us;
            }
            self.cursor_hidden = true;
        }
        if sig.has_cursor_show {
            self.cursor_hidden = false;
            self.cursor_persistently_hidden = false;
            if self.dectcem_bracket_active || sig.has_cursor_hide {
                self.dectcem_bracket_active = false;
                self.consecutive_tmax_hits = 0;
                self.reset_burst();
                return FrameDecision::EmitNow;
            }
        }
        if self.dectcem_bracket_active {
            let _ = self.burst_start_us.get_or_insert(now_us);
            self.burst_chunks = self.burst_chunks.saturating_add(1);
            let deadline = self
                .dectcem_bracket_start_us
                .saturating_add(DECTCEM_BRACKET_TIMEOUT.as_micros() as u64);
            if now_us >= deadline {
                self.dectcem_bracket_active = false;
                self.cursor_persistently_hidden = true;
                self.reset_burst();
                return FrameDecision::EmitNow;
            }
            return FrameDecision::HoldUntil(Duration::from_micros(deadline - now_us));
        }

        // Detect top-to-bottom scanline loop-around BEFORE starting a new burst:
        // if an earlier sweep already progressed down the viewport and this chunk jumps back
        // to top-home/clear, flush the completed previous frame BEFORE feeding the new chunk!
        let is_loop_around = self.burst_start_us.is_some()
            && self.sweep_active
            && self.sweep_max_row >= 4
            && (sig.has_home_or_clear
                || (sig.min_cup_row <= 2 && self.sweep_max_row >= (self.screen_rows / 2).max(4)));
        if is_loop_around {
            self.consecutive_tmax_hits = 0;
            self.burst_start_us = Some(now_us);
            self.burst_chunks = 1;
            self.sweep_active = true;
            self.sweep_max_row = sig.max_cup_row;
            let hold_us = self.compute_adaptive_gap_us(true);
            return FrameDecision::FlushPrevThenHold(Duration::from_micros(hold_us));
        }

        let b_start = *self.burst_start_us.get_or_insert(now_us);
        self.burst_chunks = self.burst_chunks.saturating_add(1);

        // Tier 3: Kitty `< 1024 B` 0.00 ms interactive echo bypass (when idle, no home/clear, complete tail).
        if self.burst_chunks == 1
            && bytes.len() < INTERACTIVE_BYPASS_MAX_BYTES
            && !sig.has_home_or_clear
            && !self.sweep_active
            && !sig.has_incomplete_tail
        {
            self.consecutive_tmax_hits = 0;
            self.reset_burst();
            return FrameDecision::EmitNow;
        }

        // Tier 4A: Scanline sweep tracking & bottom-row early commit.
        if sig.has_home_or_clear {
            self.sweep_active = true;
            self.sweep_max_row = sig.max_cup_row;
        } else if self.sweep_active && sig.max_cup_row > self.sweep_max_row {
            self.sweep_max_row = sig.max_cup_row;
        }
        if self.sweep_active
            && self.sweep_max_row >= self.screen_rows
            && bytes.len() < 2048
            && !sig.has_incomplete_tail
        {
            self.consecutive_tmax_hits = 0;
            self.reset_burst();
            return FrameDecision::EmitNow;
        }

        // Tier 4B: Foot Dual Timer + Jacobson/Karels EWMA+variance (`[0.5 ms, 4.0 ms]`).
        let effective_gap = self.compute_adaptive_gap_us(sig.has_home_or_clear && self.burst_chunks == 1);
        let t_max = if self.consecutive_tmax_hits >= 3 {
            FLOOD_T_MAX_US
        } else {
            DEFAULT_T_MAX_US
        };
        let hard_cap = b_start.saturating_add(t_max);
        let deadline = now_us.saturating_add(effective_gap).min(hard_cap);

        if now_us >= hard_cap {
            self.consecutive_tmax_hits = self.consecutive_tmax_hits.saturating_add(1);
            self.reset_burst();
            FrameDecision::EmitNow
        } else {
            FrameDecision::HoldUntil(Duration::from_micros(deadline - now_us))
        }
    }

    /// Notify the coalescer that a flush occurred (either on `EmitNow` or timer expiry).
    pub fn on_flush_us(&mut self, now_us: u64) {
        if self.dectcem_bracket_active {
            self.dectcem_bracket_active = false;
            self.cursor_persistently_hidden = true;
        }
        if let Some(b0) = self.burst_start_us {
            if now_us.saturating_sub(b0) >= DEFAULT_T_MAX_US.saturating_sub(33) {
                self.consecutive_tmax_hits = self.consecutive_tmax_hits.saturating_add(1);
            } else {
                self.consecutive_tmax_hits = 0;
            }
        }
        // Watchdog expiry resumes rendering while leaving `scanner.sync_mode_2026` intact for DECRQM.
        self.in_sync_2026 = false;
        self.sync_2026_bytes = 0;
        self.reset_burst();
    }

    #[inline]
    fn compute_adaptive_gap_us(&self, fresh_clear_or_home: bool) -> u64 {
        let adaptive_gap =
            ((self.gap_ewma_us + 2.5 * self.gap_var_us) as u64).clamp(MIN_ADAPTIVE_GAP_US, MAX_ADAPTIVE_GAP_US);
        if fresh_clear_or_home {
            adaptive_gap.max(CLEAR_HOLD_FLOOR_US)
        } else {
            adaptive_gap
        }
    }

    #[inline]
    fn reset_burst(&mut self) {
        self.burst_start_us = None;
        self.sweep_active = false;
        self.sweep_max_row = 0;
        self.burst_chunks = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_coalescer_is_send() {
        fn assert_send<T: Send>() {}
        assert_send::<FrameCoalescer>();
    }

    #[test]
    fn tier1_mode2026_and_iterm2_dcs_split_across_4k_chunks_with_decrqm() {
        let mut fc = FrameCoalescer::new(60);

        // DECRQM before sync -> Reset (2).
        let _ = fc.on_chunk_us(0, b"\x1b[?2026$p");
        assert_eq!(fc.take_decrqm_2026_reply(), Some(DECRQM_2026_IDLE_REPLY));

        // Split `\x1b[?2026h` across chunk boundary (`\x1b[?20` + `26h`).
        let d0 = fc.on_chunk_us(1_000, b"\x1b[?20");
        assert!(matches!(d0, FrameDecision::HoldUntil(_)));
        let d1 = fc.on_chunk_us(1_200, b"26hhello-frame-body");
        assert!(matches!(d1, FrameDecision::HoldUntil(w) if w == SYNC_2026_WATCHDOG));
        assert!(fc.is_sync_mode_2026_active());

        // DECRQM while sync active -> Set (1).
        let d2 = fc.on_chunk_us(2_000, b"\x1b[?2026$p");
        assert!(matches!(d2, FrameDecision::HoldUntil(_)));
        assert_eq!(fc.take_decrqm_2026_reply(), Some(DECRQM_2026_ACTIVE_REPLY));

        // Split `\x1b[?2026l` across chunk boundary (`\x1b[?20` + `26l`) -> immediate EmitNow!
        let d3 = fc.on_chunk_us(2_400, b"more-body\x1b[?20");
        assert!(matches!(d3, FrameDecision::HoldUntil(_)));
        let d4 = fc.on_chunk_us(2_600, b"26l");
        assert_eq!(d4, FrameDecision::EmitNow);
        assert!(!fc.is_sync_mode_2026_active());

        // iTerm2 DCS `=1s` / `=2s` split across chunks.
        let i0 = fc.on_chunk_us(10_000, b"\x1bP=1s\x1b\\payload-1");
        assert!(matches!(i0, FrameDecision::HoldUntil(_)));
        assert!(fc.is_sync_mode_2026_active());
        let i1 = fc.on_chunk_us(10_300, b"payload-2\x1bP=2s\x1b");
        assert!(matches!(i1, FrameDecision::HoldUntil(_)));
        let i2 = fc.on_chunk_us(10_500, b"\\");
        assert_eq!(i2, FrameDecision::EmitNow);
        assert!(!fc.is_sync_mode_2026_active());
    }

    #[test]
    fn tier1_watchdog_and_1mib_cap_never_stall_and_preserve_decrqm_bit() {
        let mut fc = FrameCoalescer::new(60);

        let d0 = fc.on_chunk_us(0, b"\x1b[?2026hstart");
        assert!(matches!(d0, FrameDecision::HoldUntil(w) if w == SYNC_2026_WATCHDOG));

        // Watchdog expires at 150 ms -> flushes, yet DEC mode 2026 bit stays true until `?2026l`!
        let d1 = fc.on_chunk_us(150_000, b"late");
        assert_eq!(d1, FrameDecision::EmitNow);
        assert!(fc.is_sync_mode_2026_active());
        assert_eq!(fc.decrqm_2026_reply(), DECRQM_2026_ACTIVE_REPLY);

        // Close sync cleanly, then test 1 MiB cap.
        assert_eq!(fc.on_chunk_us(160_000, b"\x1b[?2026l"), FrameDecision::EmitNow);
        assert!(!fc.is_sync_mode_2026_active());

        let big = vec![b'A'; SYNC_2026_BYTE_CAP];
        let _ = fc.on_chunk_us(200_000, b"\x1b[?2026h");
        assert_eq!(fc.on_chunk_us(200_100, &big), FrameDecision::EmitNow);
    }

    #[test]
    fn tier2_edge_triggered_dectcem_and_permanent_hidden_cursor_self_disarm() {
        let mut fc = FrameCoalescer::new(60);

        // Normal bracketed `?25l` .. `?25h` (htop/vim/less): holds mid-frame, emits immediately on `?25h`.
        let h0 = fc.on_chunk_us(0, b"\x1b[?25l\x1b[Hrow1...");
        assert!(matches!(h0, FrameDecision::HoldUntil(w) if w == DECTCEM_BRACKET_TIMEOUT));
        let h1 = fc.on_chunk_us(250, b"row20...");
        assert!(matches!(h1, FrameDecision::HoldUntil(_)));
        let h2 = fc.on_chunk_us(500, b"row60\x1b[?25h");
        assert_eq!(h2, FrameDecision::EmitNow);

        // Permanently hidden cursor TUI: emits `?25l` once, never emits `?25h`.
        let p0 = fc.on_chunk_us(100_000, b"\x1b[?25l\x1b[Hframe1");
        assert!(matches!(p0, FrameDecision::HoldUntil(w) if w == DECTCEM_BRACKET_TIMEOUT));
        // 12ms timeout fires -> flushes and sets `cursor_persistently_hidden = true`.
        fc.on_flush_us(112_000);

        // Next frame has NO `?25h` and another `?25l` -> must NOT arm 12ms hold again (uses fast EWMA gap <= 4ms)!
        let p1 = fc.on_chunk_us(250_000, b"\x1b[?25l\x1b[Hframe2");
        assert!(
            matches!(p1, FrameDecision::HoldUntil(w) if w <= Duration::from_micros(MAX_ADAPTIVE_GAP_US)),
            "persistently hidden cursor must bypass 12ms DECTCEM hold, got {p1:?}"
        );
    }

    #[test]
    fn tier3_interactive_keystrokes_bypass_at_0ms_latency() {
        let mut fc = FrameCoalescer::new(24);
        let mut t = 0u64;
        for b in b"cargo test -p oxssh-term" {
            let decision = fc.on_chunk_us(t, &[*b]);
            assert_eq!(
                decision,
                FrameDecision::EmitNow,
                "single interactive byte {:?} must emit immediately at 0ms latency",
                *b as char
            );
            fc.on_flush_us(t);
            t += 90_000;
        }
    }

    #[test]
    fn tier4_scanline_sweep_loop_around_and_ewma_regime_adaptation() {
        let mut fc = FrameCoalescer::new(24);

        // Frame 1: multi-chunk sweep rows 1..20 without Mode 2026 or DECTCEM.
        let chunk_a = format!("\x1b[H\x1b[1;1H{}\x1b[12;1Hmid", "x".repeat(1200));
        let chunk_b = format!("\x1b[20;1H{}", "y".repeat(1200));
        assert!(matches!(
            fc.on_chunk_us(0, chunk_a.as_bytes()),
            FrameDecision::HoldUntil(_)
        ));
        assert!(matches!(
            fc.on_chunk_us(300, chunk_b.as_bytes()),
            FrameDecision::HoldUntil(_)
        ));

        // Frame 2 starts immediately with `\x1b[H` before quiet timer fires -> FlushPrevThenHold!
        let chunk_next = format!("\x1b[H\x1b[1;1H{}", "z".repeat(1200));
        let loop_dec = fc.on_chunk_us(600, chunk_next.as_bytes());
        assert!(
            matches!(loop_dec, FrameDecision::FlushPrevThenHold(w) if w >= Duration::from_micros(CLEAR_HOLD_FLOOR_US)),
            "loop-around must emit FlushPrevThenHold, got {loop_dec:?}"
        );
        // Bottom row < 2048 B finishes frame 2 immediately!
        let end_dec = fc.on_chunk_us(900, b"\x1b[24;1Hfooter");
        assert_eq!(end_dec, FrameDecision::EmitNow);

        // Slow 2.2 ms script painter -> EWMA adapts upward above 2.2 ms so chunks never tear!
        let mut t = 200_000u64;
        for _ in 0..8 {
            let _ = fc.on_chunk_us(t, chunk_a.as_bytes());
            t += 2_200;
            let _ = fc.on_chunk_us(t, chunk_b.as_bytes());
            t += 2_200;
            let _ = fc.on_chunk_us(t, b"\x1b[24;1Hdone");
            t += 150_000;
        }
        assert!(
            fc.ewma_gap_us() > 1_500.0,
            "EWMA should adapt upward for slow 2.2ms painter, got {:.1} us",
            fc.ewma_gap_us()
        );

        // Alt-screen toggle (program switch) resets regime immediately + Ctrl+C bypasses flood!
        let _ = fc.on_chunk_us(t, b"\x1b[?1049h");
        assert!((fc.ewma_gap_us() - 600.0).abs() < 1.0);

        // Sustained flood escalation -> Ctrl+C priority bypass triggers urgent flush!
        let big = vec![b'F'; 4096];
        let mut ft = t + 10_000;
        for _ in 0..4 {
            let _ = fc.on_chunk_us(ft, &big);
            ft += 9_000;
            fc.on_flush_us(ft);
            ft += 100;
        }
        let _ = fc.on_chunk_us(ft, &big);
        assert!(
            fc.on_user_input(b"\x03"),
            "Ctrl+C must trigger immediate priority bypass during flood pacing"
        );
    }
}
