use super::*;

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
}
