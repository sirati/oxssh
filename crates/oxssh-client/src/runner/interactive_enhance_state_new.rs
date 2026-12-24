use crate::overlay_input::AlertOverlayState;
use oxssh_term::LocalViewportMirror;

use super::*;

impl InteractiveEnhanceState {
    #[cfg(test)]
    pub(super) fn new(opts: &PrimarySessionOptions, size: WindowSize) -> Self {
        let is_tmux = std::env::var_os("TMUX").is_some();
        Self::new_with_end_guard(opts, size, Arc::new(NestedEndGuard::new(is_tmux)))
    }
    pub(super) fn new_with_end_guard(
        opts: &PrimarySessionOptions,
        size: WindowSize,
        nested_end_guard: Arc<NestedEndGuard>,
    ) -> Self {
        let is_tmux = std::env::var_os("TMUX").is_some();
        let saved_predict_mode = if opts.predictive_echo == PredictiveEchoConfigMode::No {
            PredictiveEchoConfigMode::Auto
        } else {
            opts.predictive_echo
        };
        let stdout_sanitizer =
            (opts.allocate_pty || io::stdout().is_terminal()).then(|| AnsiExtStreamParser::new(true));
        let stderr_sanitizer =
            (opts.allocate_pty || io::stderr().is_terminal()).then(|| AnsiExtStreamParser::new(true));
        let probe = should_probe_nested_apc(opts.allocate_pty, opts.nested_terminal_passthrough);
        let is_default_off = !opts.allocate_pty
            || (opts.screen_diff == ScreenDiffMode::No
                && opts.predictive_echo == PredictiveEchoConfigMode::No
                && !opts.shell_assist
                && !opts.nested_terminal_passthrough);

        let screen_decoder = (!is_default_off && opts.screen_diff != ScreenDiffMode::No)
            .then(|| ClientScreenDecoder::new(size));
        let predictor = (!is_default_off)
            .then(|| build_local_echo_predictor(opts, size))
            .flatten();
        let local_readline = (!is_default_off && opts.shell_assist).then(|| {
            let term_cols = size.cols.clamp(1, u32::from(u16::MAX)) as u16;
            LocalReadline::new(LocalReadlineConfig {
                enabled: true,
                max_history: opts.shell_assist_max_history,
                term_cols,
                ..LocalReadlineConfig::default()
            })
        });
        let shell_mirror = (!is_default_off
            && opts.shell_assist
            && opts.screen_diff != ScreenDiffMode::Yes)
            .then(|| TerminalMirror::new(size));
        let nested_client = NestedHopClient::new(probe, is_tmux, size, None, nested_end_guard);

        Self {
            screen_decoder,
            screen_diff_active: false,
            screen_diff_mode: if is_default_off { ScreenDiffMode::No } else { opts.screen_diff },
            server_screen_diff_disabled: false,
            predictor,
            predict_mode: if is_default_off { PredictiveEchoConfigMode::No } else { opts.predictive_echo },
            saved_predict_mode,
            predict_underline: opts.predict_underline,
            predict_threshold_ms: opts.predict_threshold_ms,
            local_readline,
            shell_mirror,
            shell_mirror_has_output: false,
            shell_assist_enabled: !is_default_off && opts.shell_assist,
            server_shell_assist_disabled: false,
            shell_assist_max_history: opts.shell_assist_max_history,
            nested_passthrough_enabled: !is_default_off && opts.nested_terminal_passthrough,
            nested_client,
            nested_downstream: NestedDownstreamState::default(),
            stdout_sanitizer,
            stderr_sanitizer,
            initial_stream_configured: false,
            overlay_cleanup: Arc::new(OverlayCleanupFlags::new()),
            overlay_input: OverlayInputSplitter::new(),
            overlay_drag: OverlayDragState::new(),
            alert_overlay: AlertOverlayState::new(),
            local_viewport_mirror: opts.allocate_pty.then(|| LocalViewportMirror::new(size)),
            alert_last_remote_mouse: false,
            stats_hud_anchor: None,
            pending_cpr_overlay: None,
            overlay_cpr_gen: 0,
            overlay_refresh_ticks: 0,
            stats_hud_mouse_capture: false,
            #[cfg(test)]
            force_stdout_tty_for_test: false,
        }
    }

    pub(super) fn build_predictor(
        &self,
        mode: PredictiveEchoConfigMode,
        size: WindowSize,
    ) -> Option<LocalEchoPredictor> {
        build_local_echo_predictor_from_parts(
            true,
            mode,
            self.predict_underline,
            self.predict_threshold_ms,
            size,
        )
    }

    pub(super) fn with_overlay_cleanup(mut self, cleanup: Arc<OverlayCleanupFlags>) -> Self {
        self.overlay_cleanup = cleanup;
        self
    }

    pub(super) fn sync_overlay_cleanup_flags(&mut self) {
        let Some(dec) = self
            .screen_decoder
            .as_ref()
            .filter(|d| d.has_active_overlay())
        else {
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
        self.current_remote_modes().any_mouse()
    }

    pub(super) fn write_overlay_ansi(&mut self, ansi: &[u8]) -> Result<()> {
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
        !self.nested_client.is_hosted()
            && self.screen_diff_active
            && self.screen_decoder.as_ref().is_some_and(|d| {
                d.is_initialized() && d.snapshot().cols >= oxssh_term::MIN_OVERLAY_COLS
            })
    }

    pub(super) fn has_active_overlay(&self) -> bool {
        self.screen_decoder.as_ref().is_some_and(ClientScreenDecoder::has_active_overlay)
    }

    pub(super) fn active_overlay_kind(&self) -> Option<OverlayKind> {
        self.screen_decoder.as_ref().and_then(ClientScreenDecoder::active_overlay_kind)
    }

    pub(super) fn needs_cpr_for_overlay(&self) -> bool {
        !self.nested_client.is_hosted()
            && self.screen_diff_active
            && self.screen_decoder.as_ref().is_some_and(ClientScreenDecoder::needs_cpr_for_overlay)
    }

    pub(super) fn open_floating_overlay(
        &mut self,
        mut overlay: FloatingOverlay,
        cpr_cursor_row_0based: Option<u16>,
    ) -> Result<bool> {
        if !self.can_render_overlay_kind(overlay.kind) {
            if !self.has_active_overlay() && self.pending_cpr_overlay.is_none() {
                self.clear_dropped_overlay_state();
                self.sync_overlay_cleanup_flags();
            }
            return Ok(false);
        }
        if overlay.kind == OverlayKind::StatsHud {
            self.stats_hud_mouse_capture = overlay.capture_mouse;
            if overlay.anchor.is_none() {
                overlay.anchor = self.stats_hud_anchor;
            }
        }
        if !self.screen_diff_active
            && overlay.kind == OverlayKind::AlertModal
            && !self.has_active_overlay()
            && let Some(ref mirror) = self.local_viewport_mirror
        {
            self.screen_decoder = Some(mirror.to_screen_decoder());
        }
        self.overlay_drag.reset();
        self.overlay_refresh_ticks = 0;
        let ansi = self
            .screen_decoder
            .as_mut()
            .map(|dec| dec.show_overlay(overlay, cpr_cursor_row_0based))
            .unwrap_or_default();
        self.write_overlay_ansi(&ansi)?;
        if !self.has_active_overlay() {
            self.clear_dropped_overlay_state();
            self.sync_overlay_cleanup_flags();
            return Ok(false);
        }
        self.sync_overlay_cleanup_flags();
        Ok(true)
    }

    pub(super) fn update_floating_overlay(&mut self, overlay: FloatingOverlay) -> Result<()> {
        if !self.has_active_overlay() {
            if self.pending_cpr_overlay.is_none() {
                self.clear_dropped_overlay_state();
                self.sync_overlay_cleanup_flags();
            }
            return Ok(());
        }
        let ansi = self
            .screen_decoder
            .as_mut()
            .map(|dec| dec.update_overlay(overlay))
            .unwrap_or_default();
        self.write_overlay_ansi(&ansi)?;
        if !self.has_active_overlay() {
            self.clear_dropped_overlay_state();
        }
        self.sync_overlay_cleanup_flags();
        Ok(())
    }

    pub(super) fn move_floating_overlay(&mut self, screen_col: u16, screen_row: u16) -> Result<()> {
        if !self.has_active_overlay() {
            return Ok(());
        }
        let ansi = if let Some(ref mut dec) = self.screen_decoder {
            let ansi = dec.move_overlay_to(screen_col, screen_row);
            if let Some(rect) = dec.active_overlay_rect_screen() {
                match dec.active_overlay_kind() {
                    Some(OverlayKind::StatsHud) => {
                        self.stats_hud_anchor = Some((rect.col, rect.row));
                    }
                    Some(OverlayKind::AlertModal) => {
                        self.alert_overlay.set_anchor(Some((rect.col, rect.row)));
                    }
                    _ => {}
                }
            }
            ansi
        } else {
            Vec::new()
        };
        self.write_overlay_ansi(&ansi)?;
        if !self.has_active_overlay() {
            self.clear_dropped_overlay_state();
            self.sync_overlay_cleanup_flags();
        }
        Ok(())
    }

    pub(super) fn dismiss_floating_overlay(&mut self) -> Result<()> {
        self.pending_cpr_overlay = None;
        self.overlay_drag.reset();
        self.overlay_input.clear();
        self.overlay_refresh_ticks = 0;
        self.stats_hud_mouse_capture = false;
        self.alert_overlay.dismiss();
        let ansi = if let Some(ref mut dec) = self.screen_decoder
            && dec.has_active_overlay()
        {
            dec.dismiss_overlay()
        } else {
            Vec::new()
        };
        self.write_overlay_ansi(&ansi)?;
        if !self.screen_diff_active {
            self.screen_decoder = None;
        }
        if let Some(ref mut mirror) = self.local_viewport_mirror {
            mirror.end_overlay_tracking();
        }
        if let Some(ref mut rl) = self.local_readline {
            let re_overlay = rl.render_overlay_after_remote_diff();
            if !re_overlay.is_empty() {
                self.write_local_readline_render(&re_overlay)?;
            }
        }
        self.sync_overlay_cleanup_flags();
        Ok(())
    }
}
