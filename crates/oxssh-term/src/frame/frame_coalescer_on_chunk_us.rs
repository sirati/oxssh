use super::*;

impl FrameCoalescer {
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
            let watchdog_deadline = self
                .sync_2026_start_us
                .saturating_add(SYNC_2026_WATCHDOG.as_micros() as u64);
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
        let effective_gap =
            self.compute_adaptive_gap_us(sig.has_home_or_clear && self.burst_chunks == 1);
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
    pub(super) fn compute_adaptive_gap_us(&self, fresh_clear_or_home: bool) -> u64 {
        let adaptive_gap = ((self.gap_ewma_us + 2.5 * self.gap_var_us) as u64)
            .clamp(MIN_ADAPTIVE_GAP_US, MAX_ADAPTIVE_GAP_US);
        if fresh_clear_or_home {
            adaptive_gap.max(CLEAR_HOLD_FLOOR_US)
        } else {
            adaptive_gap
        }
    }

    #[inline]
    pub(super) fn reset_burst(&mut self) {
        self.burst_start_us = None;
        self.sweep_active = false;
        self.sweep_max_row = 0;
        self.burst_chunks = 0;
    }
}
