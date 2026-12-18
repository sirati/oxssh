use super::*;

impl ScreenDiffEngine {
    /// Compute a double-sided 2D motion-compensated [`MotionDiffFrame`] using `D4_unified_sota`
    /// transforming the last-sent shadow screen into the mirror's current visible state.
    ///
    /// Considers full-width scrolling and rectangular block copies, then
    /// compares the estimated cost with the plain ANSI diff.
    ///
    /// On the primary screen (when the remote application is not using full-screen absolute
    /// `CUP`/`VPA`/`DECSTBM` viewport addressing), emits scroll-preserving relative ANSI
    /// deltas including newly scrolled-off scrollback lines so the client never emits
    /// destructive `\x1b[2J` clears, absolute `CUP` jumps, or in-place `DL` overwrites.
    ///
    /// Returns `None` if nothing visible changed since the previous emission.
    pub fn render_motion_frame(&mut self) -> Option<MotionDiffFrame> {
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
                    let passthrough_ansi = self.passthrough.take_pending();
                    if passthrough_ansi.is_empty() {
                        return None;
                    }
                    let frame = MotionDiffFrame {
                        full_resync: false,
                        cols: current.cols,
                        rows: current.rows,
                        is_alt_screen: current.alt_screen,
                        block_copies: Vec::new(),
                        residual_ansi: Vec::new(),
                        passthrough_ansi,
                    };
                    self.diff_bytes_out = self
                        .diff_bytes_out
                        .saturating_add(frame.encoded_len() as u64);
                    return Some(frame);
                }
            } else if current == ScreenSnapshot::blank(current.cols, current.rows) {
                self.commit_primary_epochs(delta, Some(delta.curr_scroll));
                self.last_row_hashes = current.compute_row_hashes();
                let passthrough_ansi = self.passthrough.take_pending();
                if passthrough_ansi.is_empty() {
                    self.last_sent = Some(current);
                    return None;
                }
                let frame = MotionDiffFrame {
                    full_resync: true,
                    cols: current.cols,
                    rows: current.rows,
                    is_alt_screen: current.alt_screen,
                    block_copies: Vec::new(),
                    residual_ansi: Vec::new(),
                    passthrough_ansi,
                };
                self.diff_bytes_out = self
                    .diff_bytes_out
                    .saturating_add(frame.encoded_len() as u64);
                self.last_sent = Some(current);
                return Some(frame);
            }
        }

        let cols = current.cols;
        let rows = current.rows;
        let mut new_max_line: Option<u64> = None;

        let mut frame = match self.last_sent.take() {
            Some(prev) if !self.needs_clear && prev.cols == cols && prev.rows == rows => {
                if prev.alt_screen != current.alt_screen {
                    if current.alt_screen {
                        let residual_ansi =
                            render_ansi_diff_between(&prev, &current, None, false, true, false);
                        self.saved_primary_sent = Some(prev);
                        self.saved_primary_scroll_total = self.last_primary_scroll_total;
                        self.saved_primary_max_line = self.last_primary_max_line;
                        self.saved_primary_abs_mode = self.primary_abs_mode;
                        MotionDiffFrame {
                            full_resync: false,
                            cols,
                            rows,
                            is_alt_screen: true,
                            block_copies: Vec::new(),
                            residual_ansi,
                            passthrough_ansi: Vec::new(),
                        }
                    } else {
                        let saved_primary = self.saved_primary_sent.take();
                        let prev_scroll = self.saved_primary_scroll_total;
                        let prev_max = self.saved_primary_max_line;
                        if !delta.saw_abs_cup {
                            self.primary_abs_mode = self.saved_primary_abs_mode;
                        }
                        let residual_ansi = if !self.primary_abs_mode {
                            let mut prev_meta = PrimaryMeta::from_snapshot(&prev);
                            prev_meta.modes.kitty_keyboard_flags = 0;
                            let (rendered, max_abs) = self.render_primary_stream_delta(
                                saved_primary.as_ref(),
                                &prev_meta,
                                prev_scroll,
                                prev_max,
                                &current,
                                delta,
                                false,
                                true,
                                false,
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
                                false,
                                true,
                                false,
                            )
                        };
                        MotionDiffFrame {
                            full_resync: false,
                            cols,
                            rows,
                            is_alt_screen: false,
                            block_copies: Vec::new(),
                            residual_ansi,
                            passthrough_ansi: Vec::new(),
                        }
                    }
                } else if !current.alt_screen && !self.primary_abs_mode {
                    let prev_meta = PrimaryMeta::from_snapshot(&prev);
                    let (residual_ansi, max_abs) = self.render_primary_stream_delta(
                        Some(&prev),
                        &prev_meta,
                        self.last_primary_scroll_total,
                        self.last_primary_max_line,
                        &current,
                        delta,
                        false,
                        true,
                        false,
                        false,
                        false,
                    );
                    new_max_line = Some(max_abs);
                    MotionDiffFrame {
                        full_resync: false,
                        cols,
                        rows,
                        is_alt_screen: false,
                        block_copies: Vec::new(),
                        residual_ansi,
                        passthrough_ansi: Vec::new(),
                    }
                } else {
                    let (ops, total_est_savings) =
                        detect_block_copies_with_workspace(&mut self.motion_ws, &prev, &current);

                    if ops.is_empty() {
                        let plain_ansi =
                            render_ansi_diff_between(&prev, &current, None, false, true, false);
                        MotionDiffFrame {
                            full_resync: false,
                            cols,
                            rows,
                            is_alt_screen: current.alt_screen,
                            block_copies: Vec::new(),
                            residual_ansi: plain_ansi,
                            passthrough_ansi: Vec::new(),
                        }
                    } else {
                        let after_copies = apply_block_copies(&prev, &ops);
                        let residual_ansi = render_ansi_diff_between(
                            &after_copies,
                            &current,
                            None,
                            false,
                            false,
                            false,
                        );
                        let motion_frame = MotionDiffFrame {
                            full_resync: false,
                            cols,
                            rows,
                            is_alt_screen: current.alt_screen,
                            block_copies: ops,
                            residual_ansi,
                            passthrough_ansi: Vec::new(),
                        };

                        // Fast RDO cost guard: decisively large savings (>= 128 B) commit directly;
                        // borderline frames compare exact wire bytes against plain ANSI fallback.
                        if total_est_savings >= 128 {
                            motion_frame
                        } else {
                            let plain_ansi =
                                render_ansi_diff_between(&prev, &current, None, false, true, false);
                            let plain_frame = MotionDiffFrame {
                                full_resync: false,
                                cols,
                                rows,
                                is_alt_screen: current.alt_screen,
                                block_copies: Vec::new(),
                                residual_ansi: plain_ansi,
                                passthrough_ansi: Vec::new(),
                            };
                            if motion_frame.encoded_len() < plain_frame.encoded_len() {
                                motion_frame
                            } else {
                                plain_frame
                            }
                        }
                    }
                }
            }
            _ => {
                self.needs_clear = false;
                if current.alt_screen {
                    self.saved_primary_sent = Some(ScreenSnapshot::blank(cols, rows));
                    self.saved_primary_scroll_total = delta.curr_scroll;
                    self.saved_primary_max_line = delta.curr_scroll;
                    self.saved_primary_abs_mode = self.primary_abs_mode;
                    let blank = ScreenSnapshot::blank(cols, rows);
                    let residual_ansi =
                        render_ansi_diff_between(&blank, &current, None, false, false, false);
                    MotionDiffFrame {
                        full_resync: true,
                        cols,
                        rows,
                        is_alt_screen: true,
                        block_copies: Vec::new(),
                        residual_ansi,
                        passthrough_ansi: Vec::new(),
                    }
                } else {
                    self.saved_primary_sent = None;
                    let residual_ansi = if !self.primary_abs_mode {
                        let prev_meta = PrimaryMeta::default();
                        let (rendered, max_abs) = self.render_primary_stream_delta(
                            None,
                            &prev_meta,
                            self.last_primary_scroll_total,
                            self.last_primary_max_line,
                            &current,
                            delta,
                            false,
                            false,
                            false,
                            false,
                            false,
                        );
                        new_max_line = Some(max_abs);
                        rendered
                    } else {
                        let blank = ScreenSnapshot::blank(cols, rows);
                        render_ansi_diff_between(&blank, &current, None, false, false, false)
                    };
                    MotionDiffFrame {
                        full_resync: true,
                        cols,
                        rows,
                        is_alt_screen: false,
                        block_copies: Vec::new(),
                        residual_ansi,
                        passthrough_ansi: Vec::new(),
                    }
                }
            }
        };

        frame.passthrough_ansi = if frame.full_resync {
            self.passthrough.render_resync_and_take_pending()
        } else {
            self.passthrough.take_pending()
        };

        self.commit_primary_epochs(delta, new_max_line);
        let wire_len = frame.encoded_len();
        self.diff_bytes_out = self.diff_bytes_out.saturating_add(wire_len as u64);
        self.last_row_hashes = current.compute_row_hashes();
        self.last_sent = Some(current);
        Some(frame)
    }
}
