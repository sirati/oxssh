use super::*;

impl ClientScreenDecoder {
    /// Dismiss the active floating overlay and restore every covered cell, cursor state, and
    /// remote mouse-tracking mode losslessly from `self.shadow`.
    pub fn dismiss_overlay(&mut self) -> Vec<u8> {
        let Some(state) = self.active_overlay.take() else {
            return Vec::new();
        };
        match state.mode {
            OverlayRenderMode::InPlace { prev_displayed, .. } => {
                if !self.initialized {
                    self.pending_overlay_resize_repaint = true;
                    if prev_displayed.alt_screen {
                        self.pending_exit_alt_screen = true;
                    }
                    let mut out = Vec::new();
                    if prev_displayed.modes.mouse_drag {
                        out.extend_from_slice(b"\x1b[?1002l");
                    }
                    if prev_displayed.modes.sgr_mouse {
                        out.extend_from_slice(b"\x1b[?1006l");
                    }
                    out.extend_from_slice(b"\x1b[?25h");
                    return out;
                }
                let target = self.shadow.clone();
                self.render_inplace_snapshot_diff(
                    &prev_displayed,
                    &target,
                    self.synchronized_output,
                    false,
                )
            }
            OverlayRenderMode::AltScreenModal {
                displayed,
                saved_primary_before,
                ..
            } => {
                let mut out = Vec::new();
                if self.synchronized_output {
                    out.extend_from_slice(SYNC_OUTPUT_BEGIN);
                }
                // Restore original mouse modes before leaving temporary alt-screen.
                if displayed.modes.mouse_drag && !self.shadow.modes.mouse_drag {
                    out.extend_from_slice(b"\x1b[?1002l");
                }
                if displayed.modes.sgr_mouse && !self.shadow.modes.sgr_mouse {
                    out.extend_from_slice(b"\x1b[?1006l");
                }
                out.extend_from_slice(b"\x1b[?1049l");
                self.pending_exit_alt_screen = false;

                if !self.initialized {
                    out.extend_from_slice(b"\x1b[?25h");
                } else if self.shadow.alt_screen {
                    // Remote entered alt-screen while modal was open: paint remote alt-screen now.
                    out.extend_from_slice(&render_full_clear_and_paint(&self.shadow, false));
                } else if self.shadow != saved_primary_before {
                    if self.primary_relative_mode
                        && saved_primary_before.cols == self.shadow.cols
                        && saved_primary_before.rows == self.shadow.rows
                    {
                        let rows = usize::from(self.shadow.rows);
                        let prev_rows: Vec<&[SnapshotCell]> = (0..rows)
                            .map(|r| saved_primary_before.row_cells(r as u16).expect("valid row"))
                            .collect();
                        let after_rows: Vec<&[SnapshotCell]> = (0..rows)
                            .map(|r| self.shadow.row_cells(r as u16).expect("valid row"))
                            .collect();
                        let prev_cursor_line = usize::from(saved_primary_before.cursor.row);
                        let prev_max = self.primary_local_max_line.max(prev_cursor_line);
                        let prev_meta = PrimaryMeta::from_snapshot(&saved_primary_before);
                        let curr_meta = PrimaryMeta::from_snapshot(&self.shadow);
                        let (diff, new_max) = render_primary_scroll_preserving_diff(
                            &prev_rows,
                            prev_cursor_line,
                            saved_primary_before.cursor.col,
                            prev_max,
                            &prev_meta,
                            &after_rows,
                            usize::from(self.shadow.cursor.row),
                            self.shadow.cursor.col,
                            &curr_meta,
                            PrimaryDiffOpts {
                                viewport_rows: rows,
                                synchronized_output: false,
                                enable_horizontal_shift: false,
                                wrap_cursor_hide: true,
                                force_unknown_style: true,
                                force_reanchor_col: true,
                                emit_all_modes: true,
                                prefix: b"",
                                prefix_resets_cursor: false,
                                prefix_invalidates_style: false,
                            },
                        );
                        self.primary_local_max_line = new_max;
                        out.extend_from_slice(&diff);
                    } else {
                        out.extend_from_slice(&render_primary_viewport_repaint(
                            &self.shadow,
                            false,
                            false,
                        ));
                    }
                } else if self.shadow.cursor.visible {
                    out.extend_from_slice(b"\x1b[?25h");
                }
                if self.synchronized_output {
                    out.extend_from_slice(SYNC_OUTPUT_END);
                }
                out
            }
        }
    }

    /// Return minimal teardown ANSI to disable overlay-activated mouse tracking / temporary
    /// alt-screen if the session terminates abruptly (e.g. `Enter ~.`).
    #[must_use]
    pub fn emergency_teardown_overlay_ansi(&self) -> Vec<u8> {
        let Some(ref state) = self.active_overlay else {
            return Vec::new();
        };
        let mut out = Vec::new();
        match &state.mode {
            OverlayRenderMode::InPlace { prev_displayed, .. } => {
                if prev_displayed.modes.mouse_drag && !self.shadow.modes.mouse_drag {
                    out.extend_from_slice(b"\x1b[?1002l");
                }
                if prev_displayed.modes.sgr_mouse && !self.shadow.modes.sgr_mouse {
                    out.extend_from_slice(b"\x1b[?1006l");
                }
                out.extend_from_slice(b"\x1b[?25h");
            }
            OverlayRenderMode::AltScreenModal { displayed, .. } => {
                if displayed.modes.mouse_drag {
                    out.extend_from_slice(b"\x1b[?1002l");
                }
                if displayed.modes.sgr_mouse {
                    out.extend_from_slice(b"\x1b[?1006l");
                }
                out.extend_from_slice(b"\x1b[?1049l\x1b[?25h");
            }
        }
        out
    }

    /// Record ANSI bytes written directly to the user's local terminal (e.g. by
    /// `LocalReadline`) without mutating the server-authoritative `self.shadow`.
    ///
    /// The next [`Self::decode`] diffs from this tracked local display state to the
    /// new authoritative `self.shadow`, preventing cursor drift, stale characters,
    /// and lost prompt colors.
    pub fn note_local_output(&mut self, ansi_bytes: &[u8]) {
        if ansi_bytes.is_empty() || !self.initialized {
            return;
        }
        if let Some(ActiveOverlayState {
            mode:
                OverlayRenderMode::InPlace {
                    ref mut prev_displayed,
                    ..
                },
            ..
        }) = self.active_overlay
        {
            let mut tmp_saved = self.saved_primary.clone();
            let mut applier = SnapshotAnsiApplier::new(prev_displayed, &mut tmp_saved);
            let mut parser: Processor = Processor::new();
            parser.advance(&mut applier, ansi_bytes);
            applier.finish();
            let saw_clear = applier.saw_explicit_clear;
            let scrolled_len = applier.scrolled_out.len();
            if !prev_displayed.alt_screen && !saw_clear {
                let cur_logical = scrolled_len + usize::from(prev_displayed.cursor.row);
                self.primary_local_max_line = self.primary_local_max_line.max(cur_logical);
            }
            self.local_style_dirty = true;
            return;
        }
        if self.local_display.is_none() {
            self.local_display = Some(self.shadow.clone());
            self.local_saved_primary = self.saved_primary.clone();
            self.local_scrolled_out.clear();
            self.local_cleared_screen = false;
            self.local_parser = Processor::new();
            self.local_style = CellStyle::default();
            self.local_input_needs_wrap = false;
        }
        let Some(display) = self.local_display.as_mut() else {
            return;
        };
        let mut applier = SnapshotAnsiApplier::with_state(
            display,
            &mut self.local_saved_primary,
            self.local_style,
            self.local_input_needs_wrap,
        );
        self.local_parser.advance(&mut applier, ansi_bytes);
        self.local_style = applier.style;
        self.local_input_needs_wrap = applier.input_needs_wrap;
        if applier.saw_explicit_clear {
            self.local_cleared_screen = true;
            self.local_scrolled_out.clear();
        }
        if !applier.scrolled_out.is_empty() {
            self.local_scrolled_out.extend(applier.scrolled_out);
            let limit = scrollback_limit(usize::from(display.cols));
            let excess = self.local_scrolled_out.len().saturating_sub(limit);
            self.local_scrolled_out.drain(..excess);
        }
        if !display.alt_screen && !self.local_cleared_screen {
            let cur_logical = self.local_scrolled_out.len() + usize::from(display.cursor.row);
            self.primary_local_max_line = self.primary_local_max_line.max(cur_logical);
        }
        self.local_style_dirty = true;
    }

    pub(super) fn clear_local_tracking(&mut self) {
        self.local_display = None;
        self.local_saved_primary = None;
        self.local_scrolled_out.clear();
        self.local_cleared_screen = false;
        self.local_parser = Processor::new();
        self.local_style = CellStyle::default();
        self.local_input_needs_wrap = false;
        self.local_style_dirty = false;
    }

    /// Resize the client shadow buffer.
    ///
    /// On alt-screen or absolute viewport mode, forces the next frame to repaint cleanly.
    /// On scroll-preserving primary screen, records `pending_primary_resize_resync` so the
    /// local terminal's already-reflowed lines and scrollback are preserved without clearing
    /// or duplicating rows.
    pub fn resize(&mut self, size: WindowSize) {
        let (cols, rows) = clamp_window_size(size);
        if self.shadow.cols != cols || self.shadow.rows != rows {
            let was_primary_relative =
                self.initialized && !self.shadow.alt_screen && self.primary_relative_mode;
            if self.initialized && self.shadow.alt_screen {
                self.pending_exit_alt_screen = true;
            }
            self.shadow = ScreenSnapshot::blank(cols, rows);
            self.saved_primary = None;
            self.rendered_saved_primary = None;
            self.clear_local_tracking();
            self.pending_primary_resize_resync = was_primary_relative;
            self.initialized = false;
        }
    }

    /// Decode a wire-encoded [`MotionDiffFrame`] and return universal ANSI bytes for the local terminal.
    pub fn decode_bytes(&mut self, bytes: &[u8]) -> Result<Vec<u8>, MotionCodecError> {
        let frame = decode_motion_frame(bytes)?;
        Ok(self.decode(&frame))
    }

    /// Apply a [`MotionDiffFrame`] to the local shadow buffer and emit clean universal ANSI
    /// transforming the user's real local terminal into the exact decoded screen.
    /// Invalid or oversized in-memory frames leave the decoder unchanged.
    pub fn decode(&mut self, frame: &MotionDiffFrame) -> Vec<u8> {
        if !valid_dimensions(frame.cols, frame.rows)
            || frame.block_copies.len() > MAX_BLOCK_COPY_OPS
            || frame
                .block_copies
                .iter()
                .any(|op| !op.in_bounds(frame.cols, frame.rows))
            || frame.residual_ansi.len() > MAX_FRAME_BYTES
            || frame.passthrough_ansi.len() > MAX_FRAME_BYTES
        {
            return Vec::new();
        }
        if let Some(overlay_state) = self.active_overlay.take() {
            return self.decode_with_active_overlay(frame, overlay_state);
        }
        self.decode_without_overlay(frame)
    }
}
