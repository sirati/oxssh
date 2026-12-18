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
                stats_hud_mouse_capture: false,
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
            stats_hud_mouse_capture: false,
        }
    }

    pub(super) fn with_overlay_cleanup(mut self, cleanup: Arc<OverlayCleanupFlags>) -> Self {
        self.overlay_cleanup = cleanup;
        self
    }

    pub(super) fn sync_overlay_cleanup_flags(&mut self) {
        let Some(dec) = self.screen_decoder.as_ref().filter(|d| d.has_active_overlay()) else {
            self.overlay_cleanup.clear();
            if let Some(ref mut pred) = self.predictor {
                pred.set_overlay_mouse_only(false);
            }
            return;
        };
        let leave_alt = dec.overlay_uses_alt_screen_modal();
        let disable_drag = dec.overlay_enabled_mouse_drag();
        let disable_sgr = dec.overlay_enabled_sgr_mouse();
        let show_cursor = dec.active_overlay_kind() == Some(OverlayKind::HelpModal);
        self.overlay_cleanup
            .update(disable_drag, disable_sgr, leave_alt, show_cursor);
        if let Some(ref mut pred) = self.predictor {
            pred.set_overlay_mouse_only(
                (disable_drag || disable_sgr) && !dec.snapshot().modes.any_mouse(),
            );
        }
    }

    pub(super) fn remote_mouse_active(&self) -> bool {
        self.screen_decoder
            .as_ref()
            .is_some_and(|d| d.snapshot().modes.any_mouse())
    }

    fn write_overlay_ansi(&mut self, ansi: &[u8]) -> Result<()> {
        if ansi.is_empty() {
            return Ok(());
        }
        if let Some(ref mut pred) = self.predictor {
            let wrapped = pred.wrap_local_overlay_output(ansi);
            if !wrapped.is_empty() {
                write_local_stdout(&wrapped)?;
            }
        } else {
            write_local_stdout(ansi)?;
        }
        Ok(())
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

    pub(super) fn open_floating_overlay(
        &mut self,
        mut overlay: FloatingOverlay,
        cpr_cursor_row_0based: Option<u16>,
    ) -> Result<bool> {
        if !self.can_render_floating_overlay() {
            return Ok(false);
        }
        if overlay.kind == OverlayKind::StatsHud {
            self.stats_hud_mouse_capture = overlay.capture_mouse;
            if overlay.anchor.is_none() {
                overlay.anchor = self.stats_hud_anchor;
            }
        }
        self.overlay_drag.reset();
        self.overlay_refresh_ticks = 0;
        let ansi = self
            .screen_decoder
            .as_mut()
            .map(|dec| dec.show_overlay(overlay, cpr_cursor_row_0based))
            .unwrap_or_default();
        self.write_overlay_ansi(&ansi)?;
        self.sync_overlay_cleanup_flags();
        Ok(true)
    }

    pub(super) fn update_floating_overlay(&mut self, overlay: FloatingOverlay) -> Result<()> {
        if !self.has_active_overlay() {
            return Ok(());
        }
        let ansi = self
            .screen_decoder
            .as_mut()
            .map(|dec| dec.update_overlay(overlay))
            .unwrap_or_default();
        self.write_overlay_ansi(&ansi)?;
        self.sync_overlay_cleanup_flags();
        Ok(())
    }

    pub(super) fn move_floating_overlay(&mut self, screen_col: u16, screen_row: u16) -> Result<()> {
        if !self.has_active_overlay() {
            return Ok(());
        }
        let ansi = if let Some(ref mut dec) = self.screen_decoder {
            let ansi = dec.move_overlay_to(screen_col, screen_row);
            if dec.active_overlay_kind() == Some(OverlayKind::StatsHud)
                && let Some(rect) = dec.active_overlay_rect_screen()
            {
                self.stats_hud_anchor = Some((rect.col, rect.row));
            }
            ansi
        } else {
            Vec::new()
        };
        self.write_overlay_ansi(&ansi)?;
        Ok(())
    }

    pub(super) fn dismiss_floating_overlay(&mut self) -> Result<()> {
        self.pending_cpr_overlay = None;
        self.overlay_drag.reset();
        self.overlay_input.clear();
        self.overlay_refresh_ticks = 0;
        self.stats_hud_mouse_capture = false;
        let ansi = if let Some(ref mut dec) = self.screen_decoder
            && dec.has_active_overlay()
        {
            dec.dismiss_overlay()
        } else {
            Vec::new()
        };
        self.write_overlay_ansi(&ansi)?;
        if let Some(ref mut rl) = self.local_readline {
            let re_overlay = rl.render_overlay_after_remote_diff();
            if !re_overlay.is_empty() {
                self.write_local_readline_render(&re_overlay)?;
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
