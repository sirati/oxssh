use super::*;

impl LocalEchoPredictor {
    /// Process raw user keystroke bytes before sending them to the server.
    pub fn on_user_input(
        &mut self,
        input_seq: u64,
        bytes: &[u8],
        srtt_ms: f64,
        loss_rate: f64,
    ) -> Vec<u8> {
        let now_ms = self.elapsed_ms();
        self.on_user_input_at(input_seq, bytes, srtt_ms, loss_rate, now_ms)
    }

    /// Deterministic-clock variant of [`Self::on_user_input`] using an explicit `now_ms`.
    pub fn on_user_input_at(
        &mut self,
        input_seq: u64,
        bytes: &[u8],
        srtt_ms: f64,
        loss_rate: f64,
        now_ms: u64,
    ) -> Vec<u8> {
        if bytes.is_empty() || self.mode == PredictiveEchoMode::Off {
            return Vec::new();
        }

        self.activation
            .check_pending_glitch(self.oldest_sent_ms(), now_ms);
        self.activation
            .update_metrics(srtt_ms, self.auto_rtt_threshold_ms, !self.pending.is_empty());
        let active = self.is_active(srtt_ms, loss_rate);
        self.last_active = active;

        if self.confirmed.is_alt_screen()
            || !self.confirmed.cursor().visible
            || (self.confirmed.terminal_modes().any_mouse() && !self.overlay_mouse_only)
        {
            self.bump_epoch_unconfirmed();
            return Vec::new();
        }

        let events = self.input_decoder.decode(bytes);
        if events.is_empty() {
            return Vec::new();
        }
        if events.contains(&DecodedInput::PasteSuppress) {
            return self.clear_predictions();
        }

        let confirmed_snap = self.confirmed.snapshot();
        let mut sim = SimState::from_snapshot(&confirmed_snap);
        for &op in &self.pending {
            if !sim.apply(&confirmed_snap, op) {
                break;
            }
        }

        let mut predicted_any = false;
        for event in events {
            match event {
                DecodedInput::MoveLeft => {
                    let op = PredictedOp::MoveLeft {
                        input_seq,
                        epoch: self.epoch,
                        sent_ms: now_ms,
                    };
                    predicted_any |= self.try_queue_op(&confirmed_snap, &mut sim, active, op, false);
                }
                DecodedInput::MoveRight => {
                    let op = PredictedOp::MoveRight {
                        input_seq,
                        epoch: self.epoch,
                        sent_ms: now_ms,
                    };
                    predicted_any |= self.try_queue_op(&confirmed_snap, &mut sim, active, op, false);
                }
                DecodedInput::Backspace => {
                    let op = PredictedOp::Backspace {
                        input_seq,
                        epoch: self.epoch,
                        sent_ms: now_ms,
                    };
                    predicted_any |= self.try_queue_op(&confirmed_snap, &mut sim, active, op, true);
                }
                DecodedInput::DeleteChar => {
                    let op = PredictedOp::DeleteChar {
                        input_seq,
                        epoch: self.epoch,
                        sent_ms: now_ms,
                    };
                    predicted_any |= self.try_queue_op(&confirmed_snap, &mut sim, active, op, true);
                }
                DecodedInput::InsertChar(ch) => {
                    if !is_predictable_char(ch) {
                        self.bump_epoch_unconfirmed();
                        continue;
                    }
                    let op = PredictedOp::InsertChar {
                        input_seq,
                        epoch: self.epoch,
                        ch,
                        sent_ms: now_ms,
                    };
                    if self.epoch_confirmed && active {
                        if self.pending.len() < MAX_PENDING_OPS && sim.apply(&confirmed_snap, op) {
                            self.pending.push_back(op);
                            predicted_any = true;
                        } else {
                            self.bump_epoch_unconfirmed();
                        }
                    } else if self.pending.is_empty()
                        && self.unconfirmed_probes.len() < MAX_PENDING_OPS
                    {
                        self.unconfirmed_probes.push_back(op);
                    }
                }
                DecodedInput::EpochBarrier => self.bump_epoch_unconfirmed(),
                DecodedInput::PasteSuppress => return self.clear_predictions(),
            }
        }

        if !predicted_any || !active {
            return Vec::new();
        }
        let active_style = self.confirmed.active_style();
        let underline = self.activation.should_underline(
            self.mode,
            self.underline_predictions,
            self.pending.front().map(|op| op.sent_ms()),
            now_ms,
        );
        self.render_overlay_delta(&confirmed_snap, active_style, &sim, underline)
    }

    fn try_queue_op(
        &mut self,
        confirmed_snap: &ScreenSnapshot,
        sim: &mut SimState,
        active: bool,
        op: PredictedOp,
        bump_on_fail: bool,
    ) -> bool {
        if self.epoch_confirmed && active && self.pending.len() < MAX_PENDING_OPS {
            if sim.apply(confirmed_snap, op) {
                self.pending.push_back(op);
                return true;
            }
            if bump_on_fail {
                self.bump_epoch_unconfirmed();
            }
        } else if bump_on_fail && !self.epoch_confirmed {
            self.unconfirmed_probes.clear();
        }
        false
    }

    /// Process confirmed output bytes from the server.
    pub fn on_server_output(&mut self, bytes: &[u8]) -> Vec<u8> {
        let now_ms = self.elapsed_ms();
        self.on_server_output_at(bytes, now_ms)
    }

    /// Deterministic-clock variant of [`Self::on_server_output`] using an explicit `now_ms`.
    pub fn on_server_output_at(&mut self, bytes: &[u8], now_ms: u64) -> Vec<u8> {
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

        if !self.rendered_cells.is_empty() || self.predicted_cursor.is_some() {
            self.emit_restore_to_confirmed(&mut out, &pre_snap, pre_active_style);
        }

        out.extend_from_slice(bytes);
        self.confirmed.feed(bytes);
        let post_snap = self.confirmed.snapshot();

        if post_snap.alt_screen || self.mode == PredictiveEchoMode::Off {
            self.pending.clear();
            self.unconfirmed_probes.clear();
            self.epoch = self.epoch.wrapping_add(1);
            self.epoch_confirmed = false;
            return out;
        }

        if pre_snap != post_snap {
            self.reconcile_queues(&pre_snap, &post_snap, now_ms);
        }
        self.activation
            .check_pending_glitch(self.oldest_sent_ms(), now_ms);

        if self.epoch_confirmed
            && self.last_active
            && !self.pending.is_empty()
            && !post_snap.alt_screen
            && (!post_snap.modes.any_mouse() || self.overlay_mouse_only)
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
                let underline = self.activation.should_underline(
                    self.mode,
                    self.underline_predictions,
                    self.pending.front().map(|op| op.sent_ms()),
                    now_ms,
                );
                let overlay_bytes =
                    self.render_overlay_delta(&post_snap, post_style, &sim, underline);
                out.extend_from_slice(&overlay_bytes);
            }
        }
        out
    }

    /// Advance the confirmed mirror for local passthrough output (e.g. from `LocalReadline`).
    pub fn on_local_passthrough(&mut self, bytes: &[u8]) -> Vec<u8> {
        if bytes.is_empty() {
            return Vec::new();
        }
        let mut out = self.clear_predictions();
        out.extend_from_slice(bytes);
        self.confirmed.feed(bytes);
        out
    }

    /// Erase any currently rendered unconfirmed predictive overlay from the terminal
    /// and reset pending predictions cleanly.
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
