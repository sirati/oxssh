use super::*;

impl InteractiveEnhanceState {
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

        let mut advertise_nested_config = feature != EscapeFeature::StatsOverlay;
        let reply = match feature {
            EscapeFeature::ScreenDiff => {
                let sd_disabled = self.server_screen_diff_disabled || !server_caps.screen_diff;
                self.server_screen_diff_disabled = sd_disabled;
                let target = enabled.unwrap_or(if sd_disabled {
                    self.screen_diff_mode == ScreenDiffMode::No
                } else {
                    !self.screen_diff_active
                });
                if target
                    && self.nested_client.is_hosted()
                    && self.nested_client.outer_screen_diff_active()
                {
                    advertise_nested_config = false;
                    "\r\n[oxssh: screen-diff buffering is delegated to outer OxSSH client]\r\n"
                        .to_owned()
                } else if target
                    && sd_disabled
                    && (self.nested_client.is_hosted() || !self.nested_passthrough_enabled)
                {
                    advertise_nested_config = false;
                    "\r\n[oxssh: screen-diff buffering disabled by server policy]\r\n".to_owned()
                } else if target && sd_disabled {
                    self.screen_diff_mode = ScreenDiffMode::Yes;
                    self.screen_diff_active = false;
                    "\r\n[oxssh: screen-diff buffering ON (waiting for deeper capable hop; disabled by server policy)]\r\n"
                        .to_owned()
                } else if target {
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
                    queue_ctrl(
                        SessionWriteCmd::ScreenDiffControl {
                            enabled: false,
                            request_full_resync: false,
                        },
                        pending_writes,
                    );
                    "\r\n[oxssh: screen-diff buffering OFF]\r\n".to_owned()
                }
            }
            EscapeFeature::PredictiveEcho => {
                let target = enabled.unwrap_or(self.predictor.is_none());
                if target && self.nested_client.is_hosted() {
                    advertise_nested_config = false;
                    "\r\n[oxssh: predictive local echo is delegated to outer OxSSH client]\r\n"
                        .to_owned()
                } else if target {
                    let size = local_window_size().unwrap_or_default();
                    let mode = if self.saved_predict_mode == PredictiveEchoConfigMode::No {
                        PredictiveEchoConfigMode::Auto
                    } else {
                        self.saved_predict_mode
                    };
                    self.predict_mode = mode;
                    let mut pred = self.build_predictor(mode, size);
                    if let Some(ref mut p) = pred
                        && self.nested_downstream.is_externally_suppressed()
                    {
                        let _ = p.set_external_suppress(true);
                    }
                    self.predictor = pred;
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
                let sa_disabled = self.server_shell_assist_disabled || !server_caps.shell_assist;
                self.server_shell_assist_disabled = sa_disabled;
                let target = enabled.unwrap_or(!self.shell_assist_enabled);
                if target && self.nested_client.is_hosted() {
                    advertise_nested_config = false;
                    "\r\n[oxssh: shell-assist local readline is delegated to outer OxSSH client]\r\n"
                        .to_owned()
                } else if target && sa_disabled && !self.nested_passthrough_enabled {
                    advertise_nested_config = false;
                    "\r\n[oxssh: shell-assist disabled by server policy]\r\n".to_owned()
                } else if target && sa_disabled {
                    if self.local_readline.is_none() {
                        self.init_local_readline_for_shell_assist(false);
                    }
                    self.shell_assist_enabled = true;
                    let max_history =
                        self.shell_assist_max_history.min(u32::MAX as usize) as u32;
                    queue_ctrl(
                        SessionWriteCmd::ShellAssistConfig {
                            enabled: false,
                            nested_passthrough: true,
                            max_history,
                        },
                        pending_writes,
                    );
                    "\r\n[oxssh: shell-assist disabled by server policy (waiting for deeper capable hop)]\r\n"
                        .to_owned()
                } else if target {
                    self.init_local_readline_for_shell_assist(true);
                    self.shell_assist_enabled = true;
                    let max_history = self.shell_assist_max_history.min(u32::MAX as usize) as u32;
                    queue_ctrl(
                        SessionWriteCmd::ShellAssistConfig {
                            enabled: !self.server_shell_assist_disabled,
                            nested_passthrough: self.nested_passthrough_enabled,
                            max_history,
                        },
                        pending_writes,
                    );
                    "\r\n[oxssh: shell-assist history & completion ON]\r\n".to_owned()
                } else {
                    self.shell_assist_enabled = false;
                    *pending_tab_gen = pending_tab_gen.saturating_add(1);
                    self.local_readline = None;
                    self.shell_mirror = None;
                    self.shell_mirror_has_output = false;
                    queue_ctrl(
                        SessionWriteCmd::ShellAssistConfig {
                            enabled: false,
                            nested_passthrough: self.nested_passthrough_enabled,
                            max_history: 0,
                        },
                        pending_writes,
                    );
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
                if was_screen_diff {
                    queue_ctrl(
                        SessionWriteCmd::ScreenDiffControl { enabled: false, request_full_resync: false },
                        pending_writes,
                    );
                }
                if was_shell_assist {
                    queue_ctrl(
                        SessionWriteCmd::ShellAssistConfig { enabled: false, nested_passthrough: false, max_history: 0 },
                        pending_writes,
                    );
                }
                "\r\n[oxssh: raw passthrough (screen-diff=off, predict=off, shell-assist=off)]\r\n"
                    .to_owned()
            }
        };
        if advertise_nested_config
            && let Some(payload) = self.encode_nested_host_config_payload()
        {
            queue_ctrl(
                SessionWriteCmd::ShellAssistPayload {
                    compressed_zstd: false,
                    payload,
                },
                pending_writes,
            );
        }
        reply
    }

    pub(super) fn status_summary(&self) -> String {
        let hosted = self.nested_client.is_hosted();
        let sd = if hosted && self.nested_client.outer_screen_diff_active() {
            "delegated(outer)"
        } else if self.screen_diff_active {
            "on"
        } else if self.server_screen_diff_disabled && self.screen_diff_mode != ScreenDiffMode::No {
            "standby(server-disabled)"
        } else if self.screen_diff_mode == ScreenDiffMode::Auto {
            "auto(standby)"
        } else {
            "off"
        };
        let pr = if hosted {
            "delegated(outer)"
        } else {
            match self.predict_mode {
                PredictiveEchoConfigMode::No => "off",
                PredictiveEchoConfigMode::Auto => "auto",
                PredictiveEchoConfigMode::Yes => "on",
            }
        };
        let sa = if hosted {
            if self.shell_assist_enabled
                && self.nested_passthrough_enabled
                && self.nested_client.outer_opt_in()
            {
                "on(relayed)"
            } else {
                "delegated(outer)"
            }
        } else if self.shell_assist_enabled {
            if self.server_shell_assist_disabled
                && !self
                    .local_readline
                    .as_ref()
                    .is_some_and(LocalReadline::is_active)
            {
                "standby(server-disabled)"
            } else {
                "on"
            }
        } else {
            "off"
        };
        format!("Active terminal features: screen-diff={sd}, predict={pr}, shell-assist={sa}\r\n")
    }
}
