use super::*;

mod incremental;
mod transitions;

/// Effects of applying the server's frame to the authoritative shadow.
/// Local input and overlays only affect how these changes are rendered.
pub(super) struct FrameEffects {
    pub(super) scrolled_out: Vec<Vec<SnapshotCell>>,
    pub(super) saw_abs_cup: bool,
    pub(super) saw_explicit_clear: bool,
    pub(super) saw_clear_saved: bool,
}

impl ClientScreenDecoder {
    pub(super) fn apply_shadow_frame(
        &mut self,
        frame: &MotionDiffFrame,
        dims_changed: bool,
    ) -> FrameEffects {
        if frame.full_resync || dims_changed {
            self.shadow = ScreenSnapshot::blank(frame.cols, frame.rows);
            self.saved_primary = None;
        }
        // Step 1: Execute 2D block copies locally against our shadow buffer.
        if !frame.block_copies.is_empty() && !dims_changed && !frame.full_resync {
            self.shadow = apply_block_copies(&self.shadow, &frame.block_copies);
        }

        // Step 2: Apply `residual_ansi` directly onto `self.shadow` while observing
        // primary-screen scrolled-off rows, explicit clears, and absolute CUP usage.
        let mut scrolled_out: Vec<Vec<SnapshotCell>> = Vec::new();
        let mut saw_abs_cup = false;
        let mut saw_explicit_clear = false;
        let mut saw_clear_saved = false;

        if !frame.residual_ansi.is_empty() {
            let mut applier = SnapshotAnsiApplier::new(&mut self.shadow, &mut self.saved_primary);
            self.parser.advance(&mut applier, &frame.residual_ansi);
            applier.finish();
            scrolled_out = applier.scrolled_out.into();
            saw_abs_cup = applier.saw_abs_cup;
            saw_explicit_clear = applier.saw_explicit_clear;
            saw_clear_saved = applier.saw_clear_saved;
        }
        self.shadow.alt_screen = frame.is_alt_screen;
        self.initialized = true;

        FrameEffects {
            scrolled_out,
            saw_abs_cup,
            saw_explicit_clear,
            saw_clear_saved,
        }
    }

    /// The caller supplies synchronization because overlay restoration and
    /// painting must share one bracket around both operations.
    pub(super) fn repaint_cleared_primary(
        &mut self,
        prev_meta: &PrimaryMeta,
        saw_clear_saved: bool,
        exit_alt: bool,
        synchronized_output: bool,
    ) -> Vec<u8> {
        let rows = usize::from(self.shadow.rows);
        let cols = usize::from(self.shadow.cols);
        let blank_row = vec![SnapshotCell::default(); cols];
        let curr_meta = PrimaryMeta::from_snapshot(&self.shadow);

        let mut prefix = Vec::with_capacity(24);

        if exit_alt {
            prefix.extend_from_slice(b"\x1b[?1049l");
        }
        if saw_clear_saved {
            prefix.extend_from_slice(b"\x1b[3J");
        }
        prefix.extend_from_slice(b"\x1b[m\x1b[2J\x1b[H");
        let prev_rows: Vec<&[SnapshotCell]> = vec![blank_row.as_slice(); rows];
        let after_rows: Vec<&[SnapshotCell]> = (0..rows)
            .map(|r| self.shadow.row_cells(r as u16).expect("valid row"))
            .collect();
        let (bytes, new_max) = render_primary_scroll_preserving_diff(
            &prev_rows,
            0,
            0,
            0,
            prev_meta,
            &after_rows,
            usize::from(self.shadow.cursor.row),
            self.shadow.cursor.col,
            &curr_meta,
            PrimaryDiffOpts {
                viewport_rows: rows,
                synchronized_output,
                enable_horizontal_shift: false,
                wrap_cursor_hide: true,
                force_unknown_style: false,
                force_reanchor_col: false,
                emit_all_modes: false,
                prefix: &prefix,
                prefix_resets_cursor: true,
                prefix_invalidates_style: false,
            },
        );
        self.primary_local_max_line = new_max;
        bytes
    }

    pub(super) fn decode_without_overlay(&mut self, frame: &MotionDiffFrame) -> Vec<u8> {
        let dims_changed = self.shadow.cols != frame.cols || self.shadow.rows != frame.rows;
        let was_initialized = self.initialized;
        let before = self.shadow.clone();
        let before_alt = before.alt_screen;
        let resize_resync = std::mem::take(&mut self.pending_primary_resize_resync);

        let keep_local_for_live_primary_resync = frame.full_resync
            && was_initialized
            && !dims_changed
            && !frame.is_alt_screen
            && self.primary_relative_mode;

        if (frame.full_resync || dims_changed) && !keep_local_for_live_primary_resync {
            self.clear_local_tracking();
        }
        let effects = self.apply_shadow_frame(frame, dims_changed);
        // Step 3: Render universal standard ANSI for the user's real local terminal.
        let mut rendered = if self.shadow.alt_screen {
            // Alternate screen (`btop`, `htop`, `vim`, `less`, `tmux`): full motion-compensated
            // viewport diffing and clean `\x1b[?1049h\x1b[2J\x1b[H` on full resync/resize.
            self.pending_exit_alt_screen = false;
            let had_local = self.local_display.is_some();
            let rendered_from = if !before_alt && was_initialized {
                let saved = self.local_display.take().unwrap_or_else(|| before.clone());
                self.rendered_saved_primary = Some(saved.clone());
                self.saved_primary_local_max_line = self.primary_local_max_line;
                self.saved_primary_relative_mode = self.primary_relative_mode;
                self.clear_local_tracking();
                saved
            } else {
                let from = self.local_display.take().unwrap_or_else(|| before.clone());
                self.local_saved_primary = None;
                self.local_scrolled_out.clear();
                self.local_cleared_screen = false;
                self.local_parser = Processor::new();
                self.local_style = CellStyle::default();
                self.local_input_needs_wrap = false;
                from
            };
            let force_unknown_style = std::mem::take(&mut self.local_style_dirty) || had_local;

            if frame.full_resync || dims_changed || !was_initialized {
                self.clear_local_tracking();
                render_full_clear_and_paint(&self.shadow, self.synchronized_output)
            } else {
                render_ansi_diff_between_opts(
                    &rendered_from,
                    &self.shadow,
                    None,
                    self.synchronized_output,
                    true,
                    true,
                    force_unknown_style,
                )
            }
        } else {
            // Primary screen: preserve pre-SSH screen content and negative-line scrollback!
            let overlay_resize_repaint = std::mem::take(&mut self.pending_overlay_resize_repaint);
            let pending_exit_alt = std::mem::take(&mut self.pending_exit_alt_screen);
            let exit_alt = (before_alt && was_initialized) || pending_exit_alt;
            if before_alt && was_initialized {
                self.primary_relative_mode = self.saved_primary_relative_mode;
            }
            if !frame.block_copies.is_empty() || effects.saw_abs_cup {
                self.primary_relative_mode = false;
            } else if !self.primary_relative_mode && !effects.scrolled_out.is_empty() {
                self.primary_relative_mode = true;
                self.primary_local_max_line = usize::from(before.rows.saturating_sub(1));
            }

            if self.primary_relative_mode {
                if overlay_resize_repaint || pending_exit_alt {
                    self.ever_initialized_primary = true;
                    self.clear_local_tracking();
                    self.rendered_saved_primary = None;
                    self.primary_local_max_line = usize::from(self.shadow.rows.saturating_sub(1));
                    render_primary_viewport_repaint(
                        &self.shadow,
                        self.synchronized_output,
                        exit_alt,
                    )
                } else if (dims_changed && self.ever_initialized_primary)
                    || (resize_resync && self.ever_initialized_primary && !was_initialized)
                {
                    // Window resize on an active primary screen: local terminal already reflowed
                    // its own screen and scrollback; sync shadow & modes without wiping/duplicating.
                    self.clear_local_tracking();
                    self.primary_local_max_line = active_max_row(&self.shadow);
                    render_primary_mode_only_sync(&before, &self.shadow)
                } else if !was_initialized {
                    self.paint_initial_primary(effects)
                } else if before_alt {
                    self.restore_primary(&before, effects)
                } else {
                    self.update_live_primary(&before, frame.full_resync, effects)
                }
            } else {
                // Primary Absolute Viewport Mode (remote app explicitly used `CUP`/`VPA`/`DECSTBM`
                // on primary screen): full 2D motion diffing, repainting in place via `CUP`+`\x1b[K`
                // on resync/resize (never emitting `\x1b[2J` unless remote explicitly cleared).
                self.ever_initialized_primary = true;
                if overlay_resize_repaint
                    || pending_exit_alt
                    || frame.full_resync
                    || dims_changed
                    || !was_initialized
                {
                    self.clear_local_tracking();
                    self.rendered_saved_primary = None;
                    render_primary_viewport_repaint(
                        &self.shadow,
                        self.synchronized_output,
                        exit_alt,
                    )
                } else {
                    let had_local = self.local_display.is_some();
                    let rendered_from = self.local_display.take().unwrap_or(before);
                    self.local_saved_primary = None;
                    self.local_scrolled_out.clear();
                    self.local_cleared_screen = false;
                    self.local_parser = Processor::new();
                    self.local_style = CellStyle::default();
                    self.local_input_needs_wrap = false;
                    let force_unknown_style =
                        std::mem::take(&mut self.local_style_dirty) || had_local;
                    let saved_prim_ref = if before_alt {
                        self.rendered_saved_primary
                            .as_ref()
                            .or(self.saved_primary.as_ref())
                    } else {
                        self.saved_primary.as_ref()
                    };
                    let out = render_ansi_diff_between_opts(
                        &rendered_from,
                        &self.shadow,
                        saved_prim_ref,
                        self.synchronized_output,
                        true,
                        true,
                        force_unknown_style,
                    );
                    if before_alt {
                        self.rendered_saved_primary = None;
                    }
                    out
                }
            }
        };

        // Step 4: Forward any non-grid passthrough sequences (queries, OSC, DCS/Sixel,
        // APC/Kitty graphics, BEL, modifyOtherKeys, custom private/ANSI modes) strictly
        // AFTER grid/cursor sync and outside Synchronized Output brackets so cursor
        // queries (e.g. CPR `CSI 6 n`) and graphics anchor at the exact updated cursor!
        self.append_sanitized_passthrough(&mut rendered, &frame.passthrough_ansi);
        rendered
    }
}
