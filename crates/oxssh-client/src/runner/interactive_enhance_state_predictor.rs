use super::*;

impl InteractiveEnhanceState {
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

    #[allow(clippy::too_many_arguments)]
    pub(super) fn apply_live_feature_toggle(
        &mut self,
        feature: EscapeFeature,
        enabled: Option<bool>,
        server_caps: oxssh_proto::Capabilities,
        writer_tx: &mpsc::Sender<SessionWriteCmd>,
        pending_writes: &mut VecDeque<SessionWriteCmd>,
        pending_tab_gen: &mut u64,
        stdin_eof_sent: bool,
    ) -> String {
        let queue_ctrl = |cmd: SessionWriteCmd, pending_writes: &mut VecDeque<SessionWriteCmd>| {
            if stdin_eof_sent {
                return;
            }
            if pending_writes.is_empty() {
                if let Err(mpsc::error::TrySendError::Full(cmd)) = writer_tx.try_send(cmd) {
                    pending_writes.push_back(cmd);
                }
            } else {
                pending_writes.push_back(cmd);
            }
        };

        match feature {
            EscapeFeature::ScreenDiff => {
                let target = enabled.unwrap_or(!self.screen_diff_active);
                if target {
                    if !server_caps.screen_diff {
                        return "\r\n[oxssh: screen-diff not supported by remote server]\r\n"
                            .to_owned();
                    }
                    self.screen_diff_mode = ScreenDiffMode::Yes;
                    if self.screen_decoder.is_none() {
                        self.screen_decoder = Some(ClientScreenDecoder::new(
                            local_window_size().unwrap_or_default(),
                        ));
                    }
                    self.screen_diff_active = true;
                    if let Some(ref mut rl) = self.local_readline {
                        rl.set_screen_diff_active(true);
                    }
                    queue_ctrl(
                        SessionWriteCmd::ScreenDiffControl {
                            enabled: true,
                            request_full_resync: true,
                        },
                        pending_writes,
                    );
                    "\r\n[oxssh: screen-diff buffering ON]\r\n".to_owned()
                } else {
                    let _ = self.dismiss_floating_overlay();
                    self.screen_diff_mode = ScreenDiffMode::No;
                    self.screen_diff_active = false;
                    if let Some(ref mut rl) = self.local_readline {
                        rl.set_screen_diff_active(false);
                    }
                    if self.shell_assist_enabled && self.shell_mirror.is_none() {
                        self.shell_mirror =
                            Some(TerminalMirror::new(local_window_size().unwrap_or_default()));
                    }
                    if server_caps.screen_diff {
                        queue_ctrl(
                            SessionWriteCmd::ScreenDiffControl {
                                enabled: false,
                                request_full_resync: false,
                            },
                            pending_writes,
                        );
                    }
                    "\r\n[oxssh: screen-diff buffering OFF]\r\n".to_owned()
                }
            }
            EscapeFeature::PredictiveEcho => {
                let target = enabled.unwrap_or(self.predictor.is_none());
                if target {
                    let size = local_window_size().unwrap_or_default();
                    let mode = if self.saved_predict_mode == PredictiveEchoConfigMode::No {
                        PredictiveEchoConfigMode::Auto
                    } else {
                        self.saved_predict_mode
                    };
                    self.predict_mode = mode;
                    self.predictor = self.build_predictor(mode, size);
                    format!("\r\n[oxssh: predictive local echo ON ({mode})]\r\n")
                } else {
                    if let Some(ref mut pred) = self.predictor {
                        let clear = pred.clear_predictions();
                        if !clear.is_empty() {
                            let _ = write_local_stdout(&clear);
                        }
                    }
                    self.predictor = None;
                    self.predict_mode = PredictiveEchoConfigMode::No;
                    "\r\n[oxssh: predictive local echo OFF]\r\n".to_owned()
                }
            }
            EscapeFeature::ShellAssist => {
                let target = enabled.unwrap_or(!self.shell_assist_enabled);
                if target {
                    if !server_caps.shell_assist {
                        return "\r\n[oxssh: shell-assist not supported by remote server]\r\n"
                            .to_owned();
                    }
                    let size = local_window_size().unwrap_or_default();
                    let term_cols = size.cols.clamp(1, u32::from(u16::MAX)) as u16;
                    let mut rl = LocalReadline::new(LocalReadlineConfig {
                        enabled: true,
                        max_history: self.shell_assist_max_history,
                        term_cols,
                        ..LocalReadlineConfig::default()
                    });
                    rl.set_server_confirmed(true);
                    rl.set_screen_diff_active(self.screen_diff_active);
                    if let Some(ref dec) = self.screen_decoder
                        && dec.is_initialized()
                    {
                        rl.sync_from_snapshot(dec.snapshot());
                    }
                    self.local_readline = Some(rl);
                    if !self.screen_diff_active && self.shell_mirror.is_none() {
                        self.shell_mirror = Some(TerminalMirror::new(size));
                    }
                    self.shell_assist_enabled = true;
                    let max_history = self.shell_assist_max_history.min(u32::MAX as usize) as u32;
                    queue_ctrl(
                        SessionWriteCmd::ShellAssistConfig {
                            enabled: true,
                            nested_passthrough: self.nested_passthrough_enabled,
                            max_history,
                        },
                        pending_writes,
                    );
                    "\r\n[oxssh: shell-assist history & completion ON]\r\n".to_owned()
                } else {
                    self.shell_assist_enabled = false;
                    self.nested_passthrough_enabled = false;
                    *pending_tab_gen = pending_tab_gen.saturating_add(1);
                    self.local_readline = None;
                    self.shell_mirror = None;
                    self.shell_mirror_has_output = false;
                    self.apc_stdin_parser = None;
                    if server_caps.shell_assist {
                        queue_ctrl(
                            SessionWriteCmd::ShellAssistConfig {
                                enabled: false,
                                nested_passthrough: false,
                                max_history: 0,
                            },
                            pending_writes,
                        );
                    }
                    "\r\n[oxssh: shell-assist history & completion OFF]\r\n".to_owned()
                }
            }
            EscapeFeature::StatsOverlay => {
                // Handled directly in `drive_ox_session_once` where live transport stats exist.
                String::new()
            }
            EscapeFeature::All => {
                let _ = self.dismiss_floating_overlay();
                if let Some(ref mut pred) = self.predictor {
                    let clear = pred.clear_predictions();
                    if !clear.is_empty() {
                        let _ = write_local_stdout(&clear);
                    }
                }
                self.predictor = None;
                self.predict_mode = PredictiveEchoConfigMode::No;
                let was_screen_diff =
                    self.screen_diff_active || self.screen_diff_mode != ScreenDiffMode::No;
                self.screen_diff_mode = ScreenDiffMode::No;
                self.screen_diff_active = false;
                let was_shell_assist = self.shell_assist_enabled || self.nested_passthrough_enabled;
                self.shell_assist_enabled = false;
                self.nested_passthrough_enabled = false;
                *pending_tab_gen = pending_tab_gen.saturating_add(1);
                self.local_readline = None;
                self.shell_mirror = None;
                self.shell_mirror_has_output = false;
                self.apc_stdin_parser = None;
                if was_screen_diff && server_caps.screen_diff {
                    queue_ctrl(
                        SessionWriteCmd::ScreenDiffControl {
                            enabled: false,
                            request_full_resync: false,
                        },
                        pending_writes,
                    );
                }
                if was_shell_assist && server_caps.shell_assist {
                    queue_ctrl(
                        SessionWriteCmd::ShellAssistConfig {
                            enabled: false,
                            nested_passthrough: false,
                            max_history: 0,
                        },
                        pending_writes,
                    );
                }
                "\r\n[oxssh: raw passthrough (screen-diff=off, predict=off, shell-assist=off)]\r\n"
                    .to_owned()
            }
        }
    }
}
