use super::*;

impl AlertOverlayState {
    /// Open a new `AlertModal` or stack/update an already-open alert.
    ///
    /// Always emits BEL (`\x07`), triggers a 300 ms reverse-video flash (`\x1b[?5h` -> `\x1b[?5l`)
    /// only when the 10-second cooldown has elapsed, and resets to `PassThrough` with a fresh
    /// 1000 ms idle timer.
    pub fn open_or_update(
        &mut self,
        title: impl Into<String>,
        message: impl Into<String>,
        remote_modes: TerminalModes,
        now: Instant,
        cleanup: &OverlayCleanupFlags,
    ) -> AlertOpenEffect {
        let was_already_open = self.active;
        let incoming_title = title.into();
        let incoming_msg = message.into();
        let new_lines: Vec<String> = incoming_msg
            .split('\n')
            .map(|l| l.trim_end_matches('\r').to_owned())
            .filter(|l| !l.trim().is_empty())
            .collect();

        if !was_already_open {
            self.active = true;
            self.title = if incoming_title.trim().is_empty() {
                "OxSSH Alert".to_owned()
            } else {
                incoming_title
            };
            self.messages = if new_lines.is_empty() {
                vec!["Alert received.".to_owned()]
            } else {
                new_lines
            };
            self.anchor = None;
        } else {
            if !incoming_title.trim().is_empty() {
                self.title = incoming_title;
            }
            if !new_lines.is_empty() {
                self.messages.extend(new_lines);
            }
        }
        if self.messages.len() > MAX_ALERT_LINES {
            let excess = self.messages.len() - MAX_ALERT_LINES;
            self.messages.drain(..excess);
        }

        self.phase = AlertDismissPhase::PassThrough;
        self.pending_esc.clear();
        self.esc_timer_active = false;
        self.esc_gen = self.esc_gen.wrapping_add(1);
        self.idle_gen = self.idle_gen.wrapping_add(1);
        let arm_idle_timer = (self.idle_gen, ALERT_IDLE_DELAY_MS);

        let mut attention_ansi = Vec::with_capacity(ANSI_BEL.len() + ANSI_SCREEN_INVERT_ON.len());
        attention_ansi.extend_from_slice(ANSI_BEL);

        let cooldown_elapsed = self
            .last_flash_at
            .is_none_or(|prev| now.saturating_duration_since(prev) >= ALERT_FLASH_COOLDOWN);
        let arm_flash_timer = if cooldown_elapsed && !self.flash_active {
            self.last_flash_at = Some(now);
            self.flash_active = true;
            self.flash_gen = self.flash_gen.wrapping_add(1);
            cleanup.set_screen_invert(true);
            attention_ansi.extend_from_slice(ANSI_SCREEN_INVERT_ON);
            Some((self.flash_gen, ALERT_FLASH_DURATION_MS))
        } else {
            None
        };

        AlertOpenEffect {
            attention_ansi,
            arm_flash_timer,
            arm_idle_timer,
            overlay: self.build_overlay(remote_modes),
            was_already_open,
        }
    }

    /// Process keyboard bytes while the alert is open.
    pub fn on_key_bytes(&mut self, bytes: &[u8]) -> AlertInputAction {
        if bytes.is_empty() {
            return AlertInputAction::Consumed;
        }
        if !self.active {
            return AlertInputAction::ForwardToRemote {
                bytes: bytes.to_vec(),
                idle_gen_id: self.idle_gen,
                idle_delay_ms: ALERT_IDLE_DELAY_MS,
            };
        }
        match self.phase {
            AlertDismissPhase::PassThrough => {
                if bytes.iter().all(|&b| b == 0x1b) {
                    let room = MAX_PENDING_ESC_BYTES.saturating_sub(self.pending_esc.len());
                    if room > 0 {
                        self.pending_esc
                            .extend_from_slice(&bytes[..bytes.len().min(room)]);
                    }
                    if !self.esc_timer_active {
                        self.esc_timer_active = true;
                        self.esc_gen = self.esc_gen.wrapping_add(1);
                        return AlertInputAction::ArmEscTimer {
                            gen_id: self.esc_gen,
                            delay_ms: ALERT_ESC_HOLD_DELAY_MS,
                        };
                    }
                    AlertInputAction::Consumed
                } else {
                    let mut forward = Vec::with_capacity(self.pending_esc.len() + bytes.len());
                    forward.extend_from_slice(&self.pending_esc);
                    forward.extend_from_slice(bytes);
                    self.pending_esc.clear();
                    if self.esc_timer_active {
                        self.esc_timer_active = false;
                        self.esc_gen = self.esc_gen.wrapping_add(1);
                    }
                    self.idle_gen = self.idle_gen.wrapping_add(1);
                    AlertInputAction::ForwardToRemote {
                        bytes: forward,
                        idle_gen_id: self.idle_gen,
                        idle_delay_ms: ALERT_IDLE_DELAY_MS,
                    }
                }
            }
            AlertDismissPhase::ReadyToDismiss => {
                self.dismiss();
                AlertInputAction::Dismiss {
                    reset_escape_line_start: true,
                }
            }
        }
    }

    /// Handle expiry of a 200 ms standalone/held `Esc` timer.
    pub fn on_esc_timer(&mut self, gen_id: u64) -> AlertTimerAction {
        if !self.active
            || self.phase != AlertDismissPhase::PassThrough
            || !self.esc_timer_active
            || gen_id != self.esc_gen
        {
            return AlertTimerAction::Ignore;
        }
        self.dismiss();
        AlertTimerAction::Dismiss
    }

    /// Handle expiry of a 1000 ms typing-idle timer.
    pub fn on_idle_timer(
        &mut self,
        gen_id: u64,
        remote_modes: TerminalModes,
    ) -> AlertTimerAction {
        if !self.active
            || self.phase != AlertDismissPhase::PassThrough
            || gen_id != self.idle_gen
            || !self.pending_esc.is_empty()
        {
            return AlertTimerAction::Ignore;
        }
        self.phase = AlertDismissPhase::ReadyToDismiss;
        AlertTimerAction::UpdateOverlay(self.build_overlay(remote_modes))
    }

    /// Clear any orphaned `Esc` hold timer state and re-arm the 1000 ms idle timer after a
    /// session event loop restart (e.g. reconnect or transport upgrade dropped the old `event_rx`).
    #[must_use]
    pub fn rearm_after_loop_restart(&mut self) -> Option<(u64, u64)> {
        self.pending_esc.clear();
        if self.esc_timer_active {
            self.esc_timer_active = false;
            self.esc_gen = self.esc_gen.wrapping_add(1);
        }
        if self.active && self.phase == AlertDismissPhase::PassThrough {
            self.idle_gen = self.idle_gen.wrapping_add(1);
            Some((self.idle_gen, ALERT_IDLE_DELAY_MS))
        } else {
            None
        }
    }

    /// Handle expiry of the 300 ms reverse-video flash timer.
    #[must_use]
    pub fn on_flash_timer(
        &mut self,
        gen_id: u64,
        cleanup: &OverlayCleanupFlags,
    ) -> Option<&'static [u8]> {
        if !self.flash_active || gen_id != self.flash_gen {
            return None;
        }
        self.revert_flash_ansi(cleanup)
    }

    /// Revert any active whole-screen reverse-video flash immediately (`\x1b[?5l`), for use on
    /// 300 ms timer expiry, `~^Z` suspend, `~C` command line, or session teardown.
    #[must_use]
    pub fn revert_flash_ansi(&mut self, cleanup: &OverlayCleanupFlags) -> Option<&'static [u8]> {
        let was_active = self.flash_active;
        self.flash_active = false;
        let needed = cleanup.take_screen_invert();
        if was_active {
            self.flash_gen = self.flash_gen.wrapping_add(1);
        }
        if needed {
            Some(ANSI_SCREEN_INVERT_OFF)
        } else {
            None
        }
    }

    /// Route a parsed mouse event against an open `AlertModal`.
    ///
    /// Strictly interactive only when `remote_modes.any_mouse()` is `true`; outside clicks and
    /// wheel scrolls always pass straight through to the remote app.
    pub fn route_mouse(
        &mut self,
        ev: ParsedMouseEvent,
        rect: OverlayRect,
        remote_modes: TerminalModes,
        drag: &mut OverlayDragState,
    ) -> AlertMouseAction {
        if !self.active || !Self::is_mouse_interactive(remote_modes) {
            return AlertMouseAction::ForwardToRemote(ev.raw);
        }
        match drag.route_mouse(ev, rect, remote_modes) {
            HudMouseAction::Close => {
                self.dismiss();
                AlertMouseAction::Close
            }
            HudMouseAction::MoveTo { col, row } => {
                self.anchor = Some((col, row));
                AlertMouseAction::MoveTo { col, row }
            }
            HudMouseAction::Consume | HudMouseAction::ReleaseCapture => AlertMouseAction::Consume,
            HudMouseAction::ForwardToRemote(raw) => AlertMouseAction::ForwardToRemote(raw),
        }
    }
}
