use super::*;

impl LocalEchoPredictor {
    /// Reconcile `self.pending` and `self.unconfirmed_probes` against `pre_snap -> post_snap`.
    ///
    /// Ignores unrelated background updates (e.g., status bar or tmux clock on another row),
    /// enforces Mosh's `CorrectNoCredit` rule on blanks/unchanged cells, and feeds confirmation
    /// latency into `self.activation` for `glitch_trigger` activation and repair.
    pub(super) fn reconcile_queues(
        &mut self,
        pre_snap: &ScreenSnapshot,
        post_snap: &ScreenSnapshot,
        now_ms: u64,
    ) {
        if !editing_region_changed(pre_snap, post_snap) {
            return;
        }

        // First, attempt to match a prefix of active `pending` predictions (longest first).
        if !self.pending.is_empty() {
            if let Some(matched) =
                find_longest_matching_prefix(&self.pending, pre_snap, post_snap, self.epoch)
            {
                for _ in 0..matched.count {
                    if let Some(op) = self.pending.pop_front() {
                        self.activation.on_confirmation(op.sent_ms(), now_ms);
                    }
                }
                if matched.has_credit {
                    self.epoch_confirmed = true;
                }
                return;
            }

            // Server output diverged from pending predictions (e.g., tab completion,
            // shell rewrite, masked `*`, or unsolicited output on the editing row). Roll back.
            self.pending.clear();
            self.unconfirmed_probes.clear();
            self.epoch = self.epoch.wrapping_add(1);
            self.epoch_confirmed = false;
            return;
        }

        // Next, check if `unconfirmed_probes` matched (confirms the current epoch if credited).
        if !self.unconfirmed_probes.is_empty() {
            if let Some(matched) = find_longest_matching_prefix(
                &self.unconfirmed_probes,
                pre_snap,
                post_snap,
                self.epoch,
            ) {
                for _ in 0..matched.count {
                    if let Some(op) = self.unconfirmed_probes.pop_front() {
                        self.activation.on_confirmation(op.sent_ms(), now_ms);
                    }
                }
                if matched.has_credit {
                    self.epoch_confirmed = true;
                    // The first echoed byte can arrive while a whole word is
                    // in flight. Its suffix must precede any newer predictions.
                    self.activation
                        .update_metrics(0.0, self.auto_rtt_threshold_ms, true);
                    if self.last_active || self.is_active(0.0, 0.0) {
                        self.last_active = true;
                        self.pending.append(&mut self.unconfirmed_probes);
                    }
                }
                return;
            }

            // Server output did not match the user's probed input (e.g., `*` mask or prompt change).
            self.unconfirmed_probes.clear();
            self.epoch = self.epoch.wrapping_add(1);
            self.epoch_confirmed = false;
            return;
        }

        // Unsolicited server output on the cursor row (e.g., `"Password: "` prompt):
        // increment epoch and lock prediction until a new matching echo occurs.
        self.epoch = self.epoch.wrapping_add(1);
        self.epoch_confirmed = false;
    }
}

/// Returns `true` if the cursor moved or any cell on the cursor row changed between snapshots.
///
/// Updates strictly on other rows (status bars, tmux clocks, background panes) return `false`
/// so in-flight typing predictions are never falsely rolled back.
fn editing_region_changed(pre: &ScreenSnapshot, post: &ScreenSnapshot) -> bool {
    if pre.cols != post.cols || pre.rows != post.rows || pre.cursor != post.cursor {
        return true;
    }
    let row = pre.cursor.row;
    for col in 0..pre.cols {
        if pre.cell(col, row) != post.cell(col, row) {
            return true;
        }
    }
    false
}
