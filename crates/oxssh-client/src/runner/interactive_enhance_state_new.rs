use super::*;

impl InteractiveEnhanceState {
    pub(super) fn new(opts: &PrimarySessionOptions, size: WindowSize) -> Self {
        let saved_predict_mode = if opts.predictive_echo == PredictiveEchoConfigMode::No {
            PredictiveEchoConfigMode::Auto
        } else {
            opts.predictive_echo
        };
        let is_default_off = !opts.allocate_pty
            || (opts.screen_diff == ScreenDiffMode::No
                && opts.predictive_echo == PredictiveEchoConfigMode::No
                && !opts.shell_assist
                && !opts.nested_terminal_passthrough);

        if is_default_off {
            return Self {
                screen_decoder: None,
                screen_diff_active: false,
                screen_diff_mode: ScreenDiffMode::No,
                predictor: None,
                predict_mode: PredictiveEchoConfigMode::No,
                saved_predict_mode,
                predict_underline: opts.predict_underline,
                predict_threshold_ms: opts.predict_threshold_ms,
                local_readline: None,
                shell_mirror: None,
                shell_mirror_has_output: false,
                shell_assist_enabled: false,
                shell_assist_max_history: opts.shell_assist_max_history,
                nested_passthrough_enabled: false,
                apc_stdin_parser: None,
                nested_session_nonce: 0,
                next_probe_id: 1,
                is_tmux: false,
                beacon_sent: false,
                overlay_cleanup: Arc::new(OverlayCleanupFlags::new()),
                overlay_input: OverlayInputSplitter::new(),
                overlay_drag: OverlayDragState::new(),
                stats_hud_anchor: None,
                pending_cpr_overlay: None,
                overlay_cpr_gen: 0,
                overlay_refresh_ticks: 0,
            };
        }

        let screen_decoder = if opts.screen_diff != ScreenDiffMode::No {
            Some(ClientScreenDecoder::new(size))
        } else {
            None
        };

        let predictor = build_local_echo_predictor(opts, size);

        let local_readline = if opts.shell_assist {
            let term_cols = size.cols.clamp(1, u32::from(u16::MAX)) as u16;
            Some(LocalReadline::new(LocalReadlineConfig {
                enabled: true,
                max_history: opts.shell_assist_max_history,
                term_cols,
                ..LocalReadlineConfig::default()
            }))
        } else {
            None
        };

        // Keep a lightweight mirror ONLY when shell assist is enabled without screen_diff so
        // LocalReadline still auto-suspends cleanly on alt-screen and password prompts.
        let shell_mirror = if opts.shell_assist && screen_decoder.is_none() {
            Some(TerminalMirror::new(size))
        } else {
            None
        };

        let apc_stdin_parser = if opts.nested_terminal_passthrough {
            Some(AnsiExtStreamParser::new(true))
        } else {
            None
        };

        let nested_session_nonce = if opts.nested_terminal_passthrough {
            rand::rng().next_u64()
        } else {
            0
        };

        Self {
            screen_decoder,
            screen_diff_active: false,
            screen_diff_mode: opts.screen_diff,
            predictor,
            predict_mode: opts.predictive_echo,
            saved_predict_mode,
            predict_underline: opts.predict_underline,
            predict_threshold_ms: opts.predict_threshold_ms,
            local_readline,
            shell_mirror,
            shell_mirror_has_output: false,
            shell_assist_enabled: opts.shell_assist,
            shell_assist_max_history: opts.shell_assist_max_history,
            nested_passthrough_enabled: opts.nested_terminal_passthrough,
            apc_stdin_parser,
            nested_session_nonce,
            next_probe_id: 1,
            is_tmux: std::env::var_os("TMUX").is_some(),
            beacon_sent: false,
            overlay_cleanup: Arc::new(OverlayCleanupFlags::new()),
            overlay_input: OverlayInputSplitter::new(),
            overlay_drag: OverlayDragState::new(),
            stats_hud_anchor: None,
            pending_cpr_overlay: None,
            overlay_cpr_gen: 0,
            overlay_refresh_ticks: 0,
        }
    }

    pub(super) fn with_overlay_cleanup(mut self, cleanup: Arc<OverlayCleanupFlags>) -> Self {
        self.overlay_cleanup = cleanup;
        self
    }

    pub(super) fn sync_overlay_cleanup_flags(&self) {
        let Some(ref dec) = self.screen_decoder else {
            self.overlay_cleanup.clear();
            return;
        };
        if !dec.has_active_overlay() {
            self.overlay_cleanup.clear();
            return;
        }
        let remote_modes = dec.snapshot().modes;
        let leave_alt = dec.overlay_uses_alt_screen_modal();
        let disable_drag = leave_alt || (!remote_modes.mouse_drag && !remote_modes.mouse_motion);
        let disable_sgr = leave_alt || !remote_modes.any_mouse();
        let show_cursor = dec.active_overlay_kind() == Some(OverlayKind::HelpModal);
        self.overlay_cleanup
            .update(disable_drag, disable_sgr, leave_alt, show_cursor);
    }

    pub(super) fn can_render_floating_overlay(&self) -> bool {
        self.screen_diff_active
            && self
                .screen_decoder
                .as_ref()
                .is_some_and(ClientScreenDecoder::is_initialized)
    }

    pub(super) fn has_active_overlay(&self) -> bool {
        self.screen_decoder
            .as_ref()
            .is_some_and(ClientScreenDecoder::has_active_overlay)
    }

    pub(super) fn active_overlay_kind(&self) -> Option<OverlayKind> {
        self.screen_decoder
            .as_ref()
            .and_then(ClientScreenDecoder::active_overlay_kind)
    }

    pub(super) fn needs_cpr_for_overlay(&self) -> bool {
        self.screen_diff_active
            && self
                .screen_decoder
                .as_ref()
                .is_some_and(ClientScreenDecoder::needs_cpr_for_overlay)
    }

    fn clear_active_predictions(&mut self) -> Result<()> {
        if let Some(ref mut pred) = self.predictor {
            let clear = pred.clear_predictions();
            if !clear.is_empty() {
                if let Some(ref mut dec) = self.screen_decoder {
                    dec.note_local_output(&clear);
                }
                write_local_stdout(&clear)?;
            }
        }
        Ok(())
    }

    pub(super) fn open_floating_overlay(
        &mut self,
        mut overlay: FloatingOverlay,
        cpr_cursor_row_0based: Option<u16>,
    ) -> Result<bool> {
        if !self.can_render_floating_overlay() {
            return Ok(false);
        }
        self.clear_active_predictions()?;
        if overlay.kind == OverlayKind::StatsHud && overlay.anchor.is_none() {
            overlay.anchor = self.stats_hud_anchor;
        }
        self.overlay_drag.reset();
        self.overlay_refresh_ticks = 0;
        if let Some(ref mut dec) = self.screen_decoder {
            let ansi = dec.show_overlay(overlay, cpr_cursor_row_0based);
            if !ansi.is_empty() {
                write_local_stdout(&ansi)?;
            }
        }
        self.sync_overlay_cleanup_flags();
        Ok(true)
    }

    pub(super) fn update_floating_overlay(&mut self, overlay: FloatingOverlay) -> Result<()> {
        if !self.has_active_overlay() {
            return Ok(());
        }
        self.clear_active_predictions()?;
        if let Some(ref mut dec) = self.screen_decoder {
            let ansi = dec.update_overlay(overlay);
            if !ansi.is_empty() {
                write_local_stdout(&ansi)?;
            }
        }
        self.sync_overlay_cleanup_flags();
        Ok(())
    }

    pub(super) fn move_floating_overlay(&mut self, screen_col: u16, screen_row: u16) -> Result<()> {
        if !self.has_active_overlay() {
            return Ok(());
        }
        if let Some(ref mut dec) = self.screen_decoder {
            let ansi = dec.move_overlay_to(screen_col, screen_row);
            if !ansi.is_empty() {
                write_local_stdout(&ansi)?;
            }
            if dec.active_overlay_kind() == Some(OverlayKind::StatsHud)
                && let Some(rect) = dec.active_overlay_rect_screen()
            {
                self.stats_hud_anchor = Some((rect.col, rect.row));
            }
        }
        Ok(())
    }

    pub(super) fn dismiss_floating_overlay(&mut self) -> Result<()> {
        self.pending_cpr_overlay = None;
        self.overlay_drag.reset();
        self.overlay_input.clear();
        self.overlay_refresh_ticks = 0;
        if let Some(ref mut dec) = self.screen_decoder
            && dec.has_active_overlay()
        {
            let ansi = dec.dismiss_overlay();
            if !ansi.is_empty() {
                write_local_stdout(&ansi)?;
            }
        }
        self.sync_overlay_cleanup_flags();
        Ok(())
    }

    pub(super) fn status_summary(&self) -> String {
        let sd = if self.screen_diff_active {
            "on"
        } else if self.screen_diff_mode == ScreenDiffMode::Auto {
            "auto(standby)"
        } else {
            "off"
        };
        let pr = match self.predict_mode {
            PredictiveEchoConfigMode::No => "off",
            PredictiveEchoConfigMode::Auto => "auto",
            PredictiveEchoConfigMode::Yes => "on",
        };
        let sa = if self.shell_assist_enabled {
            "on"
        } else {
            "off"
        };
        format!("Active terminal features: screen-diff={sd}, predict={pr}, shell-assist={sa}\r\n")
    }
}
