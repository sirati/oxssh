//! Pre-launch `OXSSH_NESTED_SOCK` handshake, `oxssh/1` session control negotiation,
//! and interactive `AlertModal` lifecycle helpers.

use oxssh_term::TerminalModes;

use super::*;

impl InteractiveEnhanceState {
    /// Connect to `OXSSH_NESTED_SOCK` (when present) and run the fast (<50 ms) socket
    /// handshake BEFORE sending `ScreenDiffControl`/`ShellAssistConfig`/`ShellRequest`.
    pub(super) async fn prepare_nested_host_before_launch(
        &mut self,
        client: &OxQuicClient,
        opts: &PrimarySessionOptions,
        size: WindowSize,
    ) {
        if !opts.allocate_pty {
            return;
        }
        let m = *client.flaky_metrics().borrow();
        let init_rtt_ms = m.srtt_ms.round().clamp(0.0, 10_000.0) as u32;
        let init_loss_ppm = (m.raw_loss_rate * 1_000_000.0)
            .round()
            .clamp(0.0, 1_000_000.0) as u32;
        let _ = self
            .nested_client
            .on_transport_metrics(init_rtt_ms, init_loss_ppm);

        let caps = client.capabilities();
        self.server_screen_diff_disabled = !caps.screen_diff;
        self.server_shell_assist_disabled = !caps.shell_assist;
        let res = self
            .nested_client
            .connect_socket_and_handshake(
                size,
                self.shell_assist_enabled && caps.shell_assist,
                self.nested_passthrough_enabled,
            )
            .await;
        if res.newly_hosted {
            let _ = self.apply_nested_host_detected();
        }
        if !res.stdout_frames.is_empty() {
            let _ = write_local_stdout(&res.stdout_frames);
        }
    }

    /// Send `ScreenDiffControl`, `ShellAssistConfig`, and `NestedHostConfig` on the session
    /// stream (invoked BEFORE `ShellRequest`/`ExecRequest` on fresh opens, and immediately
    /// on resume/reconnect).
    pub(super) async fn send_stream_controls(
        &mut self,
        client: &OxQuicClient,
        stream: &mut OxSessionStream,
        opts: &PrimarySessionOptions,
        is_reconnect_or_resume: bool,
    ) {
        if !opts.allocate_pty {
            return;
        }
        let caps = client.capabilities();
        self.server_screen_diff_disabled = !caps.screen_diff;
        self.server_shell_assist_disabled = !caps.shell_assist;
        let hosted = self.nested_client.is_hosted();
        let delegate_sd_to_outer = hosted && self.nested_client.outer_screen_diff_active();

        // 1. Deepest-capable ScreenDiff negotiation: suppress only when an upstream hop
        //    already runs ScreenDiff; if upstream disabled ScreenDiff and the user wants it,
        //    cooperate with this deeper server instead.
        if !delegate_sd_to_outer && !self.server_screen_diff_disabled {
            if self.screen_diff_mode == ScreenDiffMode::No
                && hosted
                && self.nested_client.outer_screen_diff_wanted()
            {
                self.screen_diff_mode = ScreenDiffMode::Yes;
            }
            if self.screen_diff_mode != ScreenDiffMode::No {
                let should_enable = match self.screen_diff_mode {
                    ScreenDiffMode::No => false,
                    ScreenDiffMode::Yes => true,
                    ScreenDiffMode::Auto => {
                        if self.screen_diff_active {
                            true
                        } else {
                            let m = *client.flaky_metrics().borrow();
                            m.srtt_ms >= SCREEN_DIFF_AUTO_RTT_MS
                                || m.raw_loss_rate >= SCREEN_DIFF_AUTO_LOSS_RATE
                        }
                    }
                };
                if should_enable {
                    if self.screen_decoder.is_none() {
                        self.screen_decoder = Some(ClientScreenDecoder::new(
                            local_window_size().unwrap_or_default(),
                        ));
                    }
                    if stream
                        .send_screen_diff_control(true, is_reconnect_or_resume)
                        .await
                        .is_ok()
                    {
                        self.screen_diff_active = true;
                        if let Some(ref mut rl) = self.local_readline {
                            rl.set_screen_diff_active(true);
                        }
                    }
                }
            }
        } else {
            self.screen_diff_active = false;
        }

        // 2. Opt-in Bash/Zsh ShellAssist & NestedTerminalPassthrough configuration.
        //    Keep nested passthrough active across disabled intermediate hops so deeper
        //    capable servers can still supply ShellAssist upstream.
        let send_sa = if hosted {
            self.nested_passthrough_enabled && self.nested_client.outer_opt_in()
        } else {
            self.shell_assist_enabled || self.nested_passthrough_enabled
        };
        if send_sa {
            let max_history = self.shell_assist_max_history.min(u32::MAX as usize) as u32;
            let remote_sa = if hosted {
                self.hosted_shell_assist_wanted() && !self.server_shell_assist_disabled
            } else {
                self.shell_assist_enabled && !self.server_shell_assist_disabled
            };
            if hosted && remote_sa {
                self.shell_assist_enabled = true;
                self.sync_nested_shell_assist_opt_in(true);
            } else if hosted && self.shell_assist_enabled {
                self.shell_assist_enabled = false;
                self.sync_nested_shell_assist_opt_in(false);
            }
            let _ = stream
                .send_shell_assist_config(remote_sa, self.nested_passthrough_enabled, max_history)
                .await;

            if remote_sa && let Some(ref mut rl) = self.local_readline {
                rl.set_server_confirmed(true);
            }
        }

        // 2b. Advertise user intent and hosted status so deeper hops coordinate cleanly.
        if self.should_advertise_nested_host_config()
            && let Some(payload) = self.encode_nested_host_config_payload()
        {
            let _ = stream.send_shell_assist_payload(false, payload).await;
        }
        self.initial_stream_configured = true;
    }

    pub(super) fn current_remote_modes(&self) -> TerminalModes {
        if self.screen_diff_active
            && let Some(ref dec) = self.screen_decoder
            && dec.is_initialized()
        {
            dec.snapshot().modes
        } else if let Some(ref mirror) = self.local_viewport_mirror {
            mirror.terminal_modes()
        } else if let Some(ref dec) = self.screen_decoder {
            dec.snapshot().modes
        } else {
            TerminalModes::default()
        }
    }

    pub(super) fn can_render_overlay_kind(&self, kind: OverlayKind) -> bool {
        if self.nested_client.is_hosted() {
            return false;
        }
        match kind {
            OverlayKind::AlertModal if !self.screen_diff_active => self
                .local_viewport_mirror
                .as_ref()
                .map(|m| m.cols() >= oxssh_term::MIN_OVERLAY_COLS)
                .unwrap_or_else(|| {
                    self.screen_decoder.as_ref().is_some_and(|d| {
                        d.is_initialized() && d.snapshot().cols >= oxssh_term::MIN_OVERLAY_COLS
                    })
                }),
            _ => self.can_render_floating_overlay(),
        }
    }

    pub(super) fn needs_cpr_for_overlay_kind(&self, kind: OverlayKind) -> bool {
        if self.nested_client.is_hosted() {
            return false;
        }
        match kind {
            OverlayKind::AlertModal => self
                .screen_decoder
                .as_ref()
                .is_some_and(ClientScreenDecoder::needs_cpr_for_overlay),
            OverlayKind::HelpModal | OverlayKind::StatsHud | _ => self.needs_cpr_for_overlay(),
        }
    }

    pub(super) fn open_alert_overlay(
        &mut self,
        title: impl Into<String>,
        message: impl Into<String>,
        event_tx: &mpsc::Sender<OxSessionEvent>,
    ) -> Result<bool> {
        if !self.can_render_overlay_kind(OverlayKind::AlertModal) {
            return Ok(false);
        }
        if self.has_active_overlay() && self.active_overlay_kind() != Some(OverlayKind::AlertModal) {
            let _ = self.dismiss_floating_overlay();
        }
        if self
            .pending_cpr_overlay
            .as_ref()
            .is_some_and(|o| o.kind != OverlayKind::AlertModal)
        {
            self.pending_cpr_overlay = None;
        }
        if !self.screen_diff_active
            && self.active_overlay_kind() != Some(OverlayKind::AlertModal)
            && self.pending_cpr_overlay.is_none()
            && let Some(ref mirror) = self.local_viewport_mirror
        {
            self.screen_decoder = Some(mirror.to_screen_decoder());
        }
        if !self.screen_decoder.as_ref().is_some_and(|d| {
            d.is_initialized() && d.snapshot().cols >= oxssh_term::MIN_OVERLAY_COLS
        }) {
            if !self.screen_diff_active && !self.has_active_overlay() && self.pending_cpr_overlay.is_none() {
                self.screen_decoder = None;
            }
            return Ok(false);
        }
        let remote_modes = self.current_remote_modes();
        self.alert_last_remote_mouse = remote_modes.any_mouse();
        let eff = self.alert_overlay.open_or_update(
            title,
            message,
            remote_modes,
            Instant::now(),
            &self.overlay_cleanup,
        );
        if !eff.attention_ansi.is_empty() {
            let _ = write_local_stdout(&eff.attention_ansi);
        }
        let (idle_gen, idle_ms) = eff.arm_idle_timer;
        spawn_alert_idle_timer(idle_gen, idle_ms, event_tx);
        if let Some((flash_gen, flash_ms)) = eff.arm_flash_timer {
            spawn_alert_flash_timer(flash_gen, flash_ms, event_tx);
        }
        if eff.was_already_open && self.active_overlay_kind() == Some(OverlayKind::AlertModal) {
            self.update_floating_overlay(eff.overlay)?;
        } else if eff.was_already_open
            && self
                .pending_cpr_overlay
                .as_ref()
                .is_some_and(|o| o.kind == OverlayKind::AlertModal)
        {
            self.pending_cpr_overlay = Some(eff.overlay);
        } else {
            request_open_overlay(self, eff.overlay, event_tx)?;
        }
        Ok(self.has_active_overlay() || self.pending_cpr_overlay.is_some())
    }

    pub(super) fn sync_nested_shell_assist_opt_in(&mut self, shell_assist_opt_in: bool) {
        let size = local_window_size().unwrap_or_default();
        let _ = self.nested_client.refresh_socket_beacon_opt_in(
            size,
            shell_assist_opt_in,
            self.nested_passthrough_enabled,
        );
    }

    pub(super) fn revert_alert_flash(&mut self) {
        if let Some(ansi) = self.alert_overlay.revert_flash_ansi(&self.overlay_cleanup) {
            let _ = write_local_stdout(ansi);
        }
    }

    /// Clear ghost overlay / alert state when a resize (e.g. `cols < 12`) drops an active overlay.
    pub(super) fn clear_dropped_overlay_state(&mut self) {
        self.pending_cpr_overlay = None;
        self.overlay_drag.reset();
        self.overlay_input.clear();
        self.overlay_refresh_ticks = 0;
        self.stats_hud_mouse_capture = false;
        self.alert_overlay.dismiss();
        self.revert_alert_flash();
        if !self.screen_diff_active {
            self.screen_decoder = None;
            if let Some(ref mut mirror) = self.local_viewport_mirror {
                mirror.end_overlay_tracking();
            }
        }
    }
}
