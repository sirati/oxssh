use super::*;

impl ShellAssistController {
    /// Returns `true` when an inner nested `oxssh` session is currently registered.
    #[must_use]
    pub const fn has_active_nested_session(&self) -> bool {
        self.is_pty && self.nested_relay.has_active_session()
    }

    /// Returns `true` once nested hop state has been synchronized with `SessionHolder`.
    #[must_use]
    pub const fn has_synced_nested_state(&self) -> bool {
        self.nested_state_synced
    }

    /// Allow or disallow server-side `ScreenDiff` on THIS server according to server policy.
    pub fn set_allow_screen_diff(&mut self, allowed: bool) {
        self.allow_screen_diff = allowed;
    }

    /// Returns `true` when server policy permits `ScreenDiff` on this session.
    #[must_use]
    pub const fn allows_screen_diff(&self) -> bool {
        self.allow_screen_diff
    }

    /// Enable or disable local server-side shell probing/helpers on THIS server without
    /// disabling nested coordination or passthrough relay for deeper capable hops.
    pub fn set_allow_local_shell_assist(&mut self, allowed: bool) -> ShellAssistOutputs {
        let mut out = ShellAssistOutputs::default();
        self.allow_local_shell_assist = allowed;
        if !allowed && self.shell_assist_enabled {
            self.shell_assist_enabled = false;
            let probe_actions = self.prober.set_enabled(false);
            self.apply_probe_actions(probe_actions, &mut out);
            out.cancel_settle_timer = true;
        }
        self.nested_relay
            .set_local_shell_assist_active(self.shell_assist_enabled);
        self.push_outer_features_if_subscribed(&mut out);
        out
    }

    /// Record whether THIS server currently provides active `ScreenDiff` compression and
    /// notify any subscribed nested socket hop if availability changed.
    pub fn set_local_screen_diff_active(&mut self, active: bool) -> ShellAssistOutputs {
        let mut out = ShellAssistOutputs::default();
        self.nested_relay.set_local_screen_diff_active(active);
        self.push_outer_features_if_subscribed(&mut out);
        out
    }

    pub(super) fn push_outer_features_if_subscribed(&self, out: &mut ShellAssistOutputs) {
        if let (Some(conn_id), Some(msg)) = (
            self.active_socket_conn_id,
            self.nested_relay.feature_update_for_direct_hop(),
        ) {
            out.nested_socket_replies.push((conn_id, msg));
        }
    }

    /// Update lightweight nested-coordination flags sent by the outer client via `NestedHostConfig`.
    pub fn handle_nested_host_config(
        &mut self,
        predict_active: bool,
        screen_diff_active: bool,
        shell_assist_active: bool,
    ) -> ShellAssistOutputs {
        self.handle_nested_host_config_with_upstream(
            predict_active,
            screen_diff_active,
            shell_assist_active,
            false,
        )
    }

    /// Update nested-coordination flags including whether an upstream hop already provides `ScreenDiff`.
    pub fn handle_nested_host_config_with_upstream(
        &mut self,
        predict_active: bool,
        screen_diff_active: bool,
        shell_assist_active: bool,
        upstream_screen_diff_active: bool,
    ) -> ShellAssistOutputs {
        let mut out = ShellAssistOutputs::default();
        if !self.is_pty {
            return out;
        }
        let prev_coord = self.is_outer_coordination_enabled();
        self.nested_coordination_enabled = predict_active
            || screen_diff_active
            || shell_assist_active
            || upstream_screen_diff_active;
        let intercept = self.is_active();
        let flushed = self.parser.set_intercept_enabled(intercept);
        if !flushed.is_empty() {
            out.clean_pty_bytes.extend_from_slice(&flushed);
        }
        self.nested_relay.set_outer_coordination(intercept);
        self.nested_relay
            .set_upstream_screen_diff_active(upstream_screen_diff_active);
        self.nested_relay
            .set_outer_feature_intent(predict_active, screen_diff_active, shell_assist_active);
        if !prev_coord && self.is_outer_coordination_enabled() {
            out.replay_unacked_nested_beacons = true;
        }
        self.push_outer_features_if_subscribed(&mut out);
        out
    }

    /// Handle inbound `OxMessage::ShellAssistPayload` sent by the client (e.g. `NestedHostConfig`,
    /// `LinkMetricsHint`, or on-demand `HistoryPageRequest` for older history entries).
    pub fn handle_inbound_client_payload(&mut self, msg: AnsiExtMessage) -> ShellAssistOutputs {
        if let AnsiExtMessage::NestedHostConfig {
            predict_active,
            screen_diff_active,
            shell_assist_active,
            upstream_screen_diff_active,
        } = msg
        {
            return self.handle_nested_host_config_with_upstream(
                predict_active,
                screen_diff_active,
                shell_assist_active,
                upstream_screen_diff_active,
            );
        }
        let mut out = ShellAssistOutputs::default();
        if !self.is_active() {
            return out;
        }
        match msg {
            AnsiExtMessage::LinkMetricsHint {
                rtt_ms, loss_ppm, ..
            } => {
                self.update_link_metrics(rtt_ms, loss_ppm);
            }
            AnsiExtMessage::HistoryPageRequest {
                before_offset,
                limit,
            } => {
                let total = self.full_history.len();
                let end = total.saturating_sub(before_offset);
                let start = end.saturating_sub(limit.clamp(1, 500));
                let entries = self.full_history[start..end].to_vec();
                out.upstream_messages.push(AnsiExtMessage::HistoryPage {
                    total_available: total,
                    before_offset,
                    entries,
                });
            }
            _ => {}
        }
        out
    }

    pub(super) async fn resolve_trusted_host_shell_with_histfile(
        &self,
        att: &SessionAttachment,
    ) -> Option<(ShellKind, PathBuf, Option<PathBuf>, Option<PathBuf>)> {
        let fg = att.foreground_process_info().await.ok().flatten()?;
        if !fg.same_namespace {
            return None;
        }
        let fname = fg.exe.file_name().and_then(|s| s.to_str())?;
        let shell = if fname.eq_ignore_ascii_case("bash") {
            ShellKind::Bash
        } else if fname.eq_ignore_ascii_case("zsh") {
            ShellKind::Zsh
        } else {
            return None;
        };
        let canonical = verify_trusted_shell_binary(&fg.exe).ok()?;
        let histfile = read_process_histfile(fg.pid);
        let cwd = fg
            .cwd
            .or_else(|| {
                self.verified_hook_binary
                    .as_ref()
                    .filter(|(kind, path)| *kind == shell && *path == canonical)
                    .and(self.hook_cwd.clone())
            })
            .or_else(|| self.default_cwd.clone());
        Some((shell, canonical, cwd, histfile))
    }

    pub(super) fn apply_probe_actions(
        &self,
        actions: Vec<ProbeAction>,
        out: &mut ShellAssistOutputs,
    ) {
        for act in actions {
            match act {
                ProbeAction::WritePty(bytes) => {
                    out.pty_writes.push(bytes);
                    out.arm_settle_timer = Some(self.settle_timeout);
                }
                ProbeAction::EmitMessage(msg) => {
                    out.upstream_messages.push(msg);
                }
                ProbeAction::ProbeAbortedSlow { rtt_ms } => {
                    debug!(
                        rtt_ms,
                        "opt-in PTY history probe aborted due to high latency"
                    );
                }
                ProbeAction::YieldedToUser => {
                    out.cancel_settle_timer = true;
                }
            }
        }
    }

    pub(super) fn now_ms(&self) -> u64 {
        self.started_at.elapsed().as_millis() as u64
    }
}
