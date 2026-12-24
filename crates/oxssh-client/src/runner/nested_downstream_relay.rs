//! Multi-hop downstream message relay and live nested-host transition helpers.

use super::*;

impl InteractiveEnhanceState {
    /// Process nested downstream coordination messages delivered over `ShellAssistPayload`.
    /// Returns `Ok(true)` if handled (not meant for `LocalReadline` history/completion).
    pub(super) fn on_nested_downstream_message(
        &mut self,
        msg: &AnsiExtMessage,
        outer_srtt_ms: f64,
        outer_loss_rate: f64,
    ) -> Result<bool> {
        match msg {
            AnsiExtMessage::NestedSessionBegin {
                session_nonce,
                hop_depth,
                inner_shell_assist,
            } => {
                if *session_nonce == 0
                    || *hop_depth == 0
                    || *session_nonce == self.nested_client.session_nonce()
                {
                    return Ok(true);
                }
                let allowed_sa = *inner_shell_assist
                    && self.nested_passthrough_enabled
                    && (!self.nested_client.is_hosted() || self.nested_client.outer_opt_in());
                if let Some(existing) = self
                    .nested_downstream
                    .hops
                    .iter_mut()
                    .find(|h| h.session_nonce == *session_nonce)
                {
                    existing.hop_depth = *hop_depth;
                    existing.inner_shell_assist = allowed_sa;
                } else if self.nested_downstream.hops.len() < 8 {
                    self.nested_downstream.hops.push(DownstreamHop {
                        session_nonce: *session_nonce,
                        hop_depth: *hop_depth,
                        inner_shell_assist: allowed_sa,
                        rtt_ms: 0.0,
                        loss_rate: 0.0,
                        alt_screen: false,
                        password_prompt: false,
                        cursor_hidden: false,
                        mouse_mode: false,
                    });
                }
                if let Some(ref mut pred) = self.predictor {
                    let restore = pred.on_nested_session_transition();
                    if !restore.is_empty() {
                        write_local_stdout(&restore)?;
                    }
                }
                if !allowed_sa
                    && let Some(ref mut rl) = self.local_readline
                {
                    rl.set_host_shell_active(false);
                }
                let relay_msg = AnsiExtMessage::NestedSessionBegin {
                    session_nonce: *session_nonce,
                    hop_depth: *hop_depth,
                    inner_shell_assist: allowed_sa,
                };
                let relay = self.nested_client.send_upstream_msg(&relay_msg);
                if !relay.is_empty() {
                    write_local_stdout(&relay)?;
                }
                Ok(true)
            }
            AnsiExtMessage::NestedSessionEnd { session_nonce } => {
                let mut matched = false;
                if *session_nonce == 0 {
                    matched = self.nested_downstream.has_active_hop();
                    self.nested_downstream.clear();
                } else if let Some(pos) = self
                    .nested_downstream
                    .hops
                    .iter()
                    .position(|h| h.session_nonce == *session_nonce)
                {
                    matched = true;
                    self.nested_downstream.hops.truncate(pos);
                }
                if matched {
                    let suppressed = self.nested_downstream.is_externally_suppressed();
                    if let Some(ref mut pred) = self.predictor {
                        let restore = pred.on_nested_session_transition();
                        if !restore.is_empty() {
                            write_local_stdout(&restore)?;
                        }
                        let sup_out = pred.set_external_suppress(suppressed);
                        if !sup_out.is_empty() {
                            write_local_stdout(&sup_out)?;
                        }
                    }
                    if self.local_readline.is_some() {
                        if !self.nested_downstream.has_active_hop()
                            && self.server_shell_assist_disabled
                        {
                            self.init_local_readline_for_shell_assist(false);
                        } else if self.nested_downstream.has_non_shell_assist_hop()
                            && let Some(ref mut rl) = self.local_readline
                        {
                            rl.set_host_shell_active(false);
                        }
                    }
                    if self.nested_client.is_hosted() && *session_nonce != 0 {
                        let relay = self.nested_client.send_upstream_msg(msg);
                        if !relay.is_empty() {
                            write_local_stdout(&relay)?;
                        }
                        let own_rtt = outer_srtt_ms.round().clamp(0.0, 10_000.0) as u32;
                        let own_loss =
                            (outer_loss_rate * 1_000_000.0).round().clamp(0.0, 1_000_000.0) as u32;
                        let refresh = self.nested_client.force_emit_metrics(own_rtt, own_loss);
                        if !refresh.is_empty() {
                            write_local_stdout(&refresh)?;
                        }
                    }
                }
                Ok(true)
            }
            AnsiExtMessage::LinkMetricsHint {
                session_nonce,
                rtt_ms,
                loss_ppm,
                bandwidth_tier,
            } => {
                let clamped_rtt = (*rtt_ms).min(10_000);
                let clamped_loss = (*loss_ppm).min(1_000_000);
                let target_hop = match session_nonce {
                    Some(nonce) => self
                        .nested_downstream
                        .hops
                        .iter_mut()
                        .find(|h| h.session_nonce == *nonce),
                    None if !self.nested_client.is_hosted() => self.nested_downstream.hops.last_mut(),
                    None => None,
                };
                if let Some(hop) = target_hop {
                    hop.rtt_ms = f64::from(clamped_rtt);
                    hop.loss_rate = (f64::from(clamped_loss) / 1_000_000.0).clamp(0.0, 1.0);
                    if self.nested_client.is_hosted()
                        && let Some(nonce) = session_nonce
                    {
                        let relay_msg = AnsiExtMessage::LinkMetricsHint {
                            session_nonce: Some(*nonce),
                            rtt_ms: clamped_rtt,
                            loss_ppm: clamped_loss,
                            bandwidth_tier: *bandwidth_tier,
                        };
                        let relay = self.nested_client.send_upstream_msg(&relay_msg);
                        if !relay.is_empty() {
                            write_local_stdout(&relay)?;
                        }
                    }
                }
                Ok(true)
            }
            AnsiExtMessage::NestedTermState {
                session_nonce,
                alt_screen,
                password_prompt,
                cursor_visible,
                mouse_mode,
            } => {
                if let Some(hop) = self
                    .nested_downstream
                    .hops
                    .iter_mut()
                    .find(|h| h.session_nonce == *session_nonce)
                {
                    hop.alt_screen = *alt_screen;
                    hop.password_prompt = *password_prompt;
                    hop.cursor_hidden = !*cursor_visible;
                    hop.mouse_mode = *mouse_mode;
                    let suppressed = self.nested_downstream.is_externally_suppressed();
                    if let Some(ref mut pred) = self.predictor {
                        let restore = pred.set_external_suppress(suppressed);
                        if !restore.is_empty() {
                            write_local_stdout(&restore)?;
                        }
                    }
                    let relay = self.nested_client.send_upstream_msg(msg);
                    if !relay.is_empty() {
                        write_local_stdout(&relay)?;
                    }
                }
                Ok(true)
            }
            AnsiExtMessage::NestedAlert { session_nonce, title, body } => {
                let valid = *session_nonce != 0
                    && self.nested_downstream.hops.iter().any(|h| h.session_nonce == *session_nonce);
                if valid {
                    let t: String = sanitize_alert_text(title).chars().take(256).collect();
                    let b: String = sanitize_alert_text(body).chars().take(2048).collect();
                    if self.nested_client.is_hosted() {
                        let _ = self.nested_client.relay_nested_alert(*session_nonce, t, b);
                    } else if self.nested_downstream.pending_alerts.len() < 16 {
                        self.nested_downstream.pending_alerts.push((t, b));
                    }
                }
                Ok(true)
            }
            _ => Ok(false),
        }
    }
}

pub(super) fn apply_nested_host_transition(
    state: &mut LiveSessionIo<'_>,
    trans: NestedHostTransition,
) {
    if *state.stdin_eof_sent {
        return;
    }
    let mut queue = |cmd: SessionWriteCmd| {
        if state.pending_writes.is_empty() {
            if let Err(mpsc::error::TrySendError::Full(cmd)) = state.writer_tx.try_send(cmd) {
                state.pending_writes.push_back(cmd);
            }
        } else {
            state.pending_writes.push_back(cmd);
        }
    };
    if trans.disable_screen_diff {
        queue(SessionWriteCmd::ScreenDiffControl {
            enabled: false,
            request_full_resync: false,
        });
    } else if trans.enable_screen_diff {
        queue(SessionWriteCmd::ScreenDiffControl {
            enabled: true,
            request_full_resync: true,
        });
    }
    if trans.enable_shell_assist {
        let max_history = state
            .enhance
            .shell_assist_max_history
            .min(u32::MAX as usize) as u32;
        queue(SessionWriteCmd::ShellAssistConfig {
            enabled: true,
            nested_passthrough: state.enhance.nested_passthrough_enabled,
            max_history,
        });
    } else if trans.disable_shell_assist {
        queue(SessionWriteCmd::ShellAssistConfig {
            enabled: false,
            nested_passthrough: state.enhance.nested_passthrough_enabled,
            max_history: 0,
        });
    }
    if trans.send_nested_host_config
        && let Some(payload) = state.enhance.encode_nested_host_config_payload()
    {
        queue(SessionWriteCmd::ShellAssistPayload {
            compressed_zstd: false,
            payload,
        });
    }
}

pub(super) async fn apply_nested_control_result(
    state: &mut LiveSessionIo<'_>,
    res: &NestedStdinResult,
) {
    if res.newly_hosted
        && let Ok(trans) = state.enhance.apply_nested_host_detected()
    {
        apply_nested_host_transition(state, trans);
    } else if res.outer_features_updated {
        let trans = state.enhance.reconcile_nested_outer_features();
        apply_nested_host_transition(state, trans);
    }
    if !res.stdout_frames.is_empty() {
        let _ = write_local_stdout(&res.stdout_frames);
    }
    if res.request_grid_probe {
        state.enhance.run_nested_grid_probe().await;
    }
}

pub(super) fn flush_session_teardown(
    overlay_cleanup: &OverlayCleanupFlags,
    nested_end_guard: &NestedEndGuard,
) {
    let teardown_ansi = overlay_cleanup.take_teardown_ansi();
    if !teardown_ansi.is_empty() {
        let _ = write_local_stdout(&teardown_ansi);
    }
    let nested_end = nested_end_guard.take_end_frame();
    if !nested_end.is_empty() {
        let _ = write_local_stdout(&nested_end);
    }
}
