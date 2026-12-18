use super::*;

impl LocalEchoPredictor {
    /// Process raw user keystroke bytes before sending them to the server.
    ///
    /// Returns immediate ANSI overlay bytes to write to the local terminal right away,
    /// or an empty `Vec` whenever prediction is disabled, gated by an unconfirmed epoch,
    /// or suppressed by alt-screen / hidden cursor.
    pub fn on_user_input(
        &mut self,
        input_seq: u64,
        bytes: &[u8],
        srtt_ms: f64,
        loss_rate: f64,
    ) -> Vec<u8> {
        if bytes.is_empty() || self.mode == PredictiveEchoMode::Off {
            return Vec::new();
        }

        let active = self.is_active(srtt_ms, loss_rate);
        self.last_active = active;

        // Never predict on alternate screen (vim, htop, less, tmux), hidden cursor, or mouse mode.
        if self.confirmed.is_alt_screen()
            || !self.confirmed.cursor().visible
            || self.confirmed.terminal_modes().any_mouse()
        {
            self.bump_epoch_unconfirmed();
            return Vec::new();
        }

        let confirmed_snap = self.confirmed.snapshot();
        let mut sim = SimState::from_snapshot(&confirmed_snap);
        for &op in &self.pending {
            if !sim.apply(&confirmed_snap, op) {
                break;
            }
        }

        let mut i = 0;
        let mut predicted_any = false;

        while i < bytes.len() {
            let b = bytes[i];

            // Escape sequences.
            if b == 0x1b {
                if bytes[i..].starts_with(b"\x1b[D") {
                    i += 3;
                    if self.epoch_confirmed && active && self.pending.len() < MAX_PENDING_OPS {
                        let op = PredictedOp::MoveLeft {
                            input_seq,
                            epoch: self.epoch,
                        };
                        if sim.apply(&confirmed_snap, op) {
                            self.pending.push_back(op);
                            predicted_any = true;
                        }
                    }
                    continue;
                }
                if bytes[i..].starts_with(b"\x1b[C") {
                    i += 3;
                    if self.epoch_confirmed && active && self.pending.len() < MAX_PENDING_OPS {
                        let op = PredictedOp::MoveRight {
                            input_seq,
                            epoch: self.epoch,
                        };
                        if sim.apply(&confirmed_snap, op) {
                            self.pending.push_back(op);
                            predicted_any = true;
                        }
                    }
                    continue;
                }

                // Bare Escape or any non-Left/Right escape sequence: strict epoch barrier.
                self.bump_epoch_unconfirmed();
                break;
            }

            // Backspace / DEL (`0x08` / `0x7f`).
            if b == 0x7f || b == 0x08 {
                i += 1;
                if self.epoch_confirmed && active && self.pending.len() < MAX_PENDING_OPS {
                    let op = PredictedOp::Backspace {
                        input_seq,
                        epoch: self.epoch,
                    };
                    if sim.apply(&confirmed_snap, op) {
                        self.pending.push_back(op);
                        predicted_any = true;
                    } else {
                        self.bump_epoch_unconfirmed();
                    }
                } else if !self.epoch_confirmed {
                    self.unconfirmed_probes.clear();
                }
                continue;
            }

            // Enter (`\r` / `\n`) or any other C0 control key (`< 0x20`, e.g. Ctrl-C, Tab, Ctrl-U).
            if b < 0x20 {
                i += 1;
                self.bump_epoch_unconfirmed();
                continue;
            }

            // Decode next UTF-8 scalar value.
            let Some((ch, char_len)) = decode_next_utf8(&bytes[i..]) else {
                self.bump_epoch_unconfirmed();
                break;
            };
            i += char_len;

            if !is_predictable_char(ch) {
                self.bump_epoch_unconfirmed();
                continue;
            }

            let op = PredictedOp::InsertChar {
                input_seq,
                epoch: self.epoch,
                ch,
            };

            if self.epoch_confirmed && active {
                if self.pending.len() < MAX_PENDING_OPS && sim.apply(&confirmed_snap, op) {
                    self.pending.push_back(op);
                    predicted_any = true;
                } else {
                    // Hit scrolling boundary or unshiftable line: wait cleanly for server.
                    self.bump_epoch_unconfirmed();
                }
            } else {
                // Epoch not yet confirmed (or Auto mode currently below latency/loss threshold):
                // record probe without rendering so matching server echo can confirm the epoch.
                if self.pending.is_empty() && self.unconfirmed_probes.len() < MAX_PENDING_OPS {
                    self.unconfirmed_probes.push_back(op);
                }
            }
        }

        if !predicted_any || !active {
            return Vec::new();
        }

        let active_style = self.confirmed.active_style();
        self.render_overlay_delta(&confirmed_snap, active_style, &sim)
    }

    /// Process confirmed output bytes from the server.
    ///
    /// Restores any speculative overlays back to the exact pre-output confirmed state
    /// before forwarding `bytes`, updates the confirmed mirror, reconciles pending
    /// predictions (confirming epochs or rolling back divergences), and re-renders any
    /// remaining in-flight predictions.
    pub fn on_server_output(&mut self, bytes: &[u8]) -> Vec<u8> {
        if bytes.is_empty() {
            return Vec::new();
        }

        if self.mode == PredictiveEchoMode::Off
            && self.rendered_cells.is_empty()
            && self.predicted_cursor.is_none()
        {
            self.confirmed.feed(bytes);
            return bytes.to_vec();
        }

        let pre_snap = self.confirmed.snapshot();
        let pre_active_style = self.confirmed.active_style();

        let mut out = Vec::with_capacity(bytes.len() + self.rendered_cells.len() * 8 + 32);

        // Step 1: Restore any active speculative overlays back to exact `pre_snap` state
        // so the local terminal matches `self.confirmed` bit-for-bit before real server bytes.
        if !self.rendered_cells.is_empty() || self.predicted_cursor.is_some() {
            self.emit_restore_to_confirmed(&mut out, &pre_snap, pre_active_style);
        }

        // Step 2: Emit exact untouched server bytes and feed them into `self.confirmed`.
        out.extend_from_slice(bytes);
        self.confirmed.feed(bytes);

        let post_snap = self.confirmed.snapshot();

        // If entering alt screen or mode is Off, clear all speculative state immediately.
        if post_snap.alt_screen || self.mode == PredictiveEchoMode::Off {
            self.pending.clear();
            self.unconfirmed_probes.clear();
            self.epoch = self.epoch.wrapping_add(1);
            self.epoch_confirmed = false;
            return out;
        }

        // If the server bytes caused no visible screen/cursor change (e.g., BEL or partial CSI),
        // preserve current epoch & pending queue and re-render any active predictions.
        if pre_snap != post_snap {
            self.reconcile_queues(&pre_snap, &post_snap);
        }

        // Step 3: Re-render any still-unconfirmed in-flight predictions on top of `post_snap`.
        if self.epoch_confirmed
            && self.last_active
            && !self.pending.is_empty()
            && !post_snap.alt_screen
            && post_snap.cursor.visible
        {
            let mut sim = SimState::from_snapshot(&post_snap);
            let mut valid_len = 0;
            for &op in &self.pending {
                if sim.apply(&post_snap, op) {
                    valid_len += 1;
                } else {
                    break;
                }
            }
            self.pending.truncate(valid_len);
            if !self.pending.is_empty() {
                let post_style = self.confirmed.active_style();
                let overlay_bytes = self.render_overlay_delta(&post_snap, post_style, &sim);
                out.extend_from_slice(&overlay_bytes);
            }
        }

        out
    }

    /// Advance the confirmed mirror for local passthrough output (e.g. from
    /// `LocalReadline`), first restoring any active speculative overlay so the
    /// predictor never drifts out of sync with the local terminal.
    pub fn on_local_passthrough(&mut self, bytes: &[u8]) -> Vec<u8> {
        if bytes.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(bytes.len() + self.rendered_cells.len() * 8 + 16);
        if !self.rendered_cells.is_empty() || self.predicted_cursor.is_some() {
            let pre_snap = self.confirmed.snapshot();
            let pre_active_style = self.confirmed.active_style();
            self.emit_restore_to_confirmed(&mut out, &pre_snap, pre_active_style);
        }
        out.extend_from_slice(bytes);
        self.confirmed.feed(bytes);
        self.pending.clear();
        self.unconfirmed_probes.clear();
        self.epoch = self.epoch.wrapping_add(1);
        self.epoch_confirmed = false;
        out
    }

    /// Erase any currently rendered unconfirmed predictive overlay from the terminal
    /// and reset pending predictions cleanly (e.g. when disabling predictive echo live).
    pub fn clear_predictions(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        if !self.rendered_cells.is_empty() || self.predicted_cursor.is_some() {
            let pre_snap = self.confirmed.snapshot();
            let pre_active_style = self.confirmed.active_style();
            self.emit_restore_to_confirmed(&mut out, &pre_snap, pre_active_style);
        }
        self.pending.clear();
        self.unconfirmed_probes.clear();
        self.epoch = self.epoch.wrapping_add(1);
        self.epoch_confirmed = false;
        out
    }
}
