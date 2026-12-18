use super::*;

impl ScreenDiffEngine {
    /// Telemetry compression ratio (`raw_bytes_in / diff_bytes_out`).
    ///
    /// Returns `1.0` before any bytes are processed, or `raw_bytes_in as f64` if
    /// input was completely collapsed to zero output bytes.
    #[must_use]
    pub fn compression_ratio(&self) -> f64 {
        if self.diff_bytes_out == 0 {
            if self.raw_bytes_in == 0 {
                1.0
            } else {
                self.raw_bytes_in as f64
            }
        } else {
            self.raw_bytes_in as f64 / self.diff_bytes_out as f64
        }
    }

    /// Compute the minimal universal ANSI byte sequence transforming the last-sent screen
    /// into the mirror's current visible state.
    ///
    /// Automatically detects fuzzy vertical scroll bands (`DECSTBM` + `SU`/`SD`) and
    /// within-row horizontal shifts (`ICH`/`DCH`), emitting them strictly when total
    /// output bytes beat plain cell-by-cell diffing.
    ///
    /// Returns `None` if nothing visible changed since the previous emission.
    pub fn render_diff(&mut self) -> Option<Vec<u8>> {
        let current = self.mirror.snapshot();
        self.dirty_bytes_since_emit = 0;
        let delta = self.inspect_primary_epochs(&current);
        let primary_stream_event = !current.alt_screen
            && !self.primary_abs_mode
            && (delta.curr_scroll > self.last_primary_scroll_total
                || delta.saw_clear
                || delta.saw_clear_saved);

        if !self.needs_clear && !primary_stream_event {
            if let Some(prev) = &self.last_sent {
                if *prev == current {
                    self.commit_primary_epochs(delta, None);
                    let pt = self.passthrough.take_pending();
                    if pt.is_empty() {
                        return None;
                    }
                    self.diff_bytes_out = self.diff_bytes_out.saturating_add(pt.len() as u64);
                    return Some(pt);
                }
            } else if current == ScreenSnapshot::blank(current.cols, current.rows) {
                self.commit_primary_epochs(delta, Some(delta.curr_scroll));
                self.last_sent = Some(current);
                let pt = self.passthrough.take_pending();
                if pt.is_empty() {
                    return None;
                }
                self.diff_bytes_out = self.diff_bytes_out.saturating_add(pt.len() as u64);
                return Some(pt);
            }
        }

        let cols = current.cols;
        let rows = current.rows;
        let mut new_max_line: Option<u64> = None;

        let mut out = match self.last_sent.take() {
            Some(prev) if !self.needs_clear && prev.cols == cols && prev.rows == rows => {
                if prev.alt_screen != current.alt_screen {
                    if current.alt_screen {
                        let rendered = render_ansi_diff_between(
                            &prev,
                            &current,
                            None,
                            self.synchronized_output,
                            true,
                            true,
                        );
                        self.saved_primary_sent = Some(prev);
                        self.saved_primary_scroll_total = self.last_primary_scroll_total;
                        self.saved_primary_max_line = self.last_primary_max_line;
                        self.saved_primary_abs_mode = self.primary_abs_mode;
                        rendered
                    } else {
                        let saved_primary = self.saved_primary_sent.take();
                        let prev_scroll = self.saved_primary_scroll_total;
                        let prev_max = self.saved_primary_max_line;
                        if !delta.saw_abs_cup {
                            self.primary_abs_mode = self.saved_primary_abs_mode;
                        }
                        if !self.primary_abs_mode {
                            let mut prev_meta = PrimaryMeta::from_snapshot(&prev);
                            // Leaving alt-screen (`?1049l`) resets Kitty keyboard flags.
                            prev_meta.modes.kitty_keyboard_flags = 0;
                            let (rendered, max_abs) = self.render_primary_stream_delta(
                                saved_primary.as_ref(),
                                &prev_meta,
                                prev_scroll,
                                prev_max,
                                &current,
                                delta,
                                self.synchronized_output,
                                true,
                                true,
                                false,
                                true,
                            );
                            new_max_line = Some(max_abs);
                            rendered
                        } else {
                            render_ansi_diff_between(
                                &prev,
                                &current,
                                saved_primary.as_ref(),
                                self.synchronized_output,
                                true,
                                true,
                            )
                        }
                    }
                } else if !current.alt_screen && !self.primary_abs_mode {
                    let prev_meta = PrimaryMeta::from_snapshot(&prev);
                    let (rendered, max_abs) = self.render_primary_stream_delta(
                        Some(&prev),
                        &prev_meta,
                        self.last_primary_scroll_total,
                        self.last_primary_max_line,
                        &current,
                        delta,
                        self.synchronized_output,
                        true,
                        true,
                        false,
                        false,
                    );
                    new_max_line = Some(max_abs);
                    rendered
                } else {
                    let saved_ref = self.saved_primary_sent.as_ref();
                    render_ansi_diff_between(
                        &prev,
                        &current,
                        saved_ref,
                        self.synchronized_output,
                        true,
                        true,
                    )
                }
            }
            _ => {
                let clear_first = self.needs_clear;
                self.needs_clear = false;
                if current.alt_screen {
                    self.saved_primary_sent = Some(ScreenSnapshot::blank(cols, rows));
                    self.saved_primary_scroll_total = delta.curr_scroll;
                    self.saved_primary_max_line = delta.curr_scroll;
                    self.saved_primary_abs_mode = self.primary_abs_mode;
                    if clear_first {
                        render_full_clear_and_paint(&current, self.synchronized_output)
                    } else {
                        let blank = ScreenSnapshot::blank(cols, rows);
                        render_ansi_diff_between(
                            &blank,
                            &current,
                            None,
                            self.synchronized_output,
                            false,
                            true,
                        )
                    }
                } else {
                    self.saved_primary_sent = None;
                    if !self.primary_abs_mode {
                        let prev_meta = PrimaryMeta::default();
                        let (rendered, max_abs) = self.render_primary_stream_delta(
                            None,
                            &prev_meta,
                            self.last_primary_scroll_total,
                            self.last_primary_max_line,
                            &current,
                            delta,
                            self.synchronized_output,
                            false,
                            true,
                            false,
                            false,
                        );
                        new_max_line = Some(max_abs);
                        rendered
                    } else if clear_first {
                        render_full_clear_and_paint(&current, self.synchronized_output)
                    } else {
                        let blank = ScreenSnapshot::blank(cols, rows);
                        render_ansi_diff_between(
                            &blank,
                            &current,
                            None,
                            self.synchronized_output,
                            false,
                            true,
                        )
                    }
                }
            }
        };

        let passthrough = self.passthrough.take_pending();
        if !passthrough.is_empty() {
            out.extend_from_slice(&passthrough);
        }

        self.commit_primary_epochs(delta, new_max_line);
        self.diff_bytes_out = self.diff_bytes_out.saturating_add(out.len() as u64);
        self.last_row_hashes = current.compute_row_hashes();
        self.last_sent = Some(current);

        if out.is_empty() { None } else { Some(out) }
    }
}
