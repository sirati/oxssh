//! Outer-client multi-hop nested downstream stack and host-config coordination helpers (zero locks).

use super::*;

#[derive(Debug, Clone, PartialEq)]
pub(super) struct DownstreamHop {
    pub(super) session_nonce: u64,
    pub(super) hop_depth: u8,
    pub(super) inner_shell_assist: bool,
    pub(super) rtt_ms: f64,
    pub(super) loss_rate: f64,
    pub(super) alt_screen: bool,
    pub(super) password_prompt: bool,
    pub(super) cursor_hidden: bool,
    pub(super) mouse_mode: bool,
}

/// Multi-hop stack of active nested inner `oxssh` sessions relayed from downstream `oxsshd`
/// hops so the outermost client sums every hop's RTT/loss and pops only the exiting hop on exit.
#[derive(Debug, Clone, Default)]
pub(super) struct NestedDownstreamState {
    pub(super) hops: Vec<DownstreamHop>,
    pub(super) pending_alerts: Vec<(String, String)>,
}

impl NestedDownstreamState {
    pub(super) fn clear(&mut self) {
        self.hops.clear();
        self.pending_alerts.clear();
    }

    pub(super) fn has_active_hop(&self) -> bool {
        !self.hops.is_empty()
    }

    pub(super) fn has_non_shell_assist_hop(&self) -> bool {
        self.hops.last().is_some_and(|h| !h.inner_shell_assist)
    }

    pub(super) fn is_externally_suppressed(&self) -> bool {
        self.hops
            .iter()
            .any(|h| h.alt_screen || h.password_prompt || h.cursor_hidden || h.mouse_mode)
    }

    pub(super) fn effective_metrics(&self, outer_srtt_ms: f64, outer_loss_rate: f64) -> (f64, f64) {
        let mut total_srtt = outer_srtt_ms.max(0.0);
        let mut survive = 1.0 - outer_loss_rate.clamp(0.0, 1.0);
        for h in &self.hops {
            total_srtt += h.rtt_ms.max(0.0);
            survive *= 1.0 - h.loss_rate.clamp(0.0, 1.0);
        }
        (total_srtt, (1.0 - survive).clamp(0.0, 1.0))
    }
}

/// Control messages a newly hosted intermediate OxQuic hop must send downstream to its server.
#[derive(Debug, Default, Clone, Copy)]
pub(super) struct NestedHostTransition {
    pub(super) disable_screen_diff: bool,
    pub(super) enable_screen_diff: bool,
    pub(super) enable_shell_assist: bool,
    pub(super) disable_shell_assist: bool,
    pub(super) send_nested_host_config: bool,
}

impl InteractiveEnhanceState {
    /// Returns `true` if this client should decode inbound `OxMessage::ShellAssistPayload` frames.
    pub(super) fn accepts_shell_assist_payload(&self) -> bool {
        self.shell_assist_enabled
            || self.nested_passthrough_enabled
            || self.predictor.is_some()
            || self.screen_diff_mode != ScreenDiffMode::No
            || self.nested_client.is_hosted()
            || self.nested_downstream.has_active_hop()
    }

    /// Returns `true` if any interactive enhancement is active locally.
    pub(super) fn has_any_interactive_enhancement(&self) -> bool {
        self.predictor.is_some()
            || self.screen_diff_active
            || self.screen_diff_mode != ScreenDiffMode::No
            || self.shell_assist_enabled
            || self.nested_passthrough_enabled
    }

    /// Returns `true` if this client should send `NestedHostConfig` downstream so deeper hops
    /// coordinate cleanly across 3+ / 4+ hop chains.
    pub(super) fn should_advertise_nested_host_config(&self) -> bool {
        self.has_any_interactive_enhancement() || self.nested_client.is_hosted()
    }

    pub(super) fn hosted_shell_assist_wanted(&self) -> bool {
        self.nested_client.outer_shell_assist_wanted()
            || (!self.nested_client.outer_features_known && self.shell_assist_enabled)
    }

    /// Encode a `NestedHostConfig` JSON payload for `OxMessage::ShellAssistPayload`.
    pub(super) fn encode_nested_host_config_payload(&self) -> Option<Vec<u8>> {
        let hosted = self.nested_client.is_hosted();
        let dual_sa = hosted
            && self.nested_passthrough_enabled
            && self.nested_client.outer_opt_in()
            && self.hosted_shell_assist_wanted();
        let sd_wanted = if hosted {
            self.screen_diff_active
                || self.screen_diff_mode != ScreenDiffMode::No
                || self.nested_client.outer_screen_diff_wanted()
        } else {
            self.screen_diff_active || self.screen_diff_mode != ScreenDiffMode::No
        };
        let upstream_sd = hosted && self.nested_client.confirmed_outer_screen_diff_active();
        let cfg = AnsiExtMessage::NestedHostConfig {
            predict_active: self.predictor.is_some() || hosted,
            screen_diff_active: sd_wanted,
            shell_assist_active: if hosted {
                dual_sa
            } else {
                self.shell_assist_enabled
            },
            upstream_screen_diff_active: upstream_sd,
        };
        serde_json::to_vec(&cfg).ok()
    }

    /// Effective end-to-end `(srtt_ms, loss_rate)` combining our QUIC hop with all active nested hops.
    pub(super) fn effective_predict_metrics(
        &self,
        outer_srtt_ms: f64,
        outer_loss_rate: f64,
    ) -> (f64, f64) {
        self.nested_downstream
            .effective_metrics(outer_srtt_ms, outer_loss_rate)
    }

    /// Suppress competing local features when an outer `oxsshd` `ServerAck` proves
    /// this `oxssh` instance is running as an intermediate hop, while preserving
    /// deepest-capable `ScreenDiff` cooperation whenever no upstream hop provides it.
    pub(super) fn apply_nested_host_detected(&mut self) -> Result<NestedHostTransition> {
        let _ = self.dismiss_floating_overlay();
        if let Some(ref mut pred) = self.predictor {
            let clear = pred.clear_predictions();
            if !clear.is_empty() {
                write_local_stdout(&clear)?;
            }
        }
        let outer_provides_sd = self.nested_client.outer_screen_diff_active();
        if outer_provides_sd
            && let Some(ref dec) = self.screen_decoder
            && dec.is_initialized()
        {
            let snap = dec.snapshot();
            self.nested_client.seed_mirror_from_snapshot(snap);
            let telemetry = self.nested_client.on_target_snapshot(snap);
            if !telemetry.is_empty() {
                write_local_stdout(&telemetry)?;
            }
        }
        let disable_screen_diff = outer_provides_sd
            && (self.screen_diff_active || self.screen_diff_mode != ScreenDiffMode::No);
        let enable_screen_diff = !outer_provides_sd
            && self.nested_client.outer_screen_diff_wanted()
            && !self.screen_diff_active
            && !self.server_screen_diff_disabled;
        let dual_sa = self.nested_passthrough_enabled && self.nested_client.outer_opt_in();
        let want_remote_sa =
            dual_sa && self.hosted_shell_assist_wanted() && !self.server_shell_assist_disabled;
        let enable_shell_assist = want_remote_sa && !self.shell_assist_enabled;
        let disable_shell_assist = self.shell_assist_enabled && !want_remote_sa;

        self.predictor = None;
        self.local_readline = None;
        self.shell_mirror = None;
        self.shell_mirror_has_output = false;
        if outer_provides_sd {
            self.screen_diff_active = false;
            self.screen_diff_mode = ScreenDiffMode::No;
        } else if enable_screen_diff {
            self.screen_diff_mode = ScreenDiffMode::Yes;
            if self.screen_decoder.is_none() {
                self.screen_decoder = Some(ClientScreenDecoder::new(
                    local_window_size().unwrap_or_default(),
                ));
            }
            self.screen_diff_active = true;
        }
        if enable_shell_assist {
            self.shell_assist_enabled = true;
            self.sync_nested_shell_assist_opt_in(true);
        } else if disable_shell_assist {
            self.shell_assist_enabled = false;
            self.sync_nested_shell_assist_opt_in(false);
        }
        Ok(NestedHostTransition {
            disable_screen_diff,
            enable_screen_diff,
            enable_shell_assist,
            disable_shell_assist,
            send_nested_host_config: true,
        })
    }

    /// Reconcile live `NestedOuterFeatures` updates from an upstream jump host.
    pub(super) fn reconcile_nested_outer_features(&mut self) -> NestedHostTransition {
        if !self.nested_client.is_hosted() {
            return NestedHostTransition::default();
        }
        let mut trans = NestedHostTransition {
            send_nested_host_config: true,
            ..Default::default()
        };
        let disable_local_sd = self.nested_client.outer_screen_diff_active()
            || !self.nested_client.outer_screen_diff_wanted();
        if disable_local_sd {
            if self.screen_diff_active || self.screen_diff_mode != ScreenDiffMode::No {
                if let Some(ref dec) = self.screen_decoder
                    && dec.is_initialized()
                {
                    let snap = dec.snapshot();
                    self.nested_client.seed_mirror_from_snapshot(snap);
                    let telemetry = self.nested_client.on_target_snapshot(snap);
                    if !telemetry.is_empty() {
                        let _ = write_local_stdout(&telemetry);
                    }
                }
                self.screen_diff_active = false;
                self.screen_diff_mode = ScreenDiffMode::No;
                trans.disable_screen_diff = true;
            }
        } else if !self.screen_diff_active && !self.server_screen_diff_disabled {
            self.screen_diff_mode = ScreenDiffMode::Yes;
            if self.screen_decoder.is_none() {
                self.screen_decoder = Some(ClientScreenDecoder::new(
                    local_window_size().unwrap_or_default(),
                ));
            }
            self.screen_diff_active = true;
            trans.enable_screen_diff = true;
        }
        let dual_sa = self.nested_passthrough_enabled && self.nested_client.outer_opt_in();
        let want_remote_sa =
            dual_sa && self.hosted_shell_assist_wanted() && !self.server_shell_assist_disabled;
        if want_remote_sa && !self.shell_assist_enabled {
            self.shell_assist_enabled = true;
            self.sync_nested_shell_assist_opt_in(true);
            trans.enable_shell_assist = true;
        } else if !want_remote_sa && self.shell_assist_enabled {
            self.shell_assist_enabled = false;
            self.sync_nested_shell_assist_opt_in(false);
            trans.disable_shell_assist = true;
        }
        trans
    }

    /// Run the deterministic viewport discovery grid probe when an outer `oxsshd` requests it.
    pub(super) async fn run_nested_grid_probe(&mut self) {
        if !io::stdout().is_terminal() {
            return;
        }
        let session_nonce = self.nested_client.session_nonce();
        let probe_id = self.nested_client.next_probe_id();
        let sz = local_window_size().unwrap_or_default();
        let cols = sz.cols.clamp(1, u32::from(u16::MAX)) as u16;
        let rows = sz.rows.clamp(1, u32::from(u16::MAX)) as u16;

        let begin = AnsiExtMessage::GridProbeBegin {
            session_nonce,
            probe_id,
            cols,
            rows,
        };
        let begin_bytes = self.nested_client.send_upstream_msg(&begin);
        if !begin_bytes.is_empty() {
            let _ = write_local_stdout(&begin_bytes);
        }
        self.overlay_cleanup.set_leave_alt_screen(true);
        let grid = render_discovery_grid(probe_id, cols, rows);
        if !grid.is_empty() {
            let _ = write_local_stdout(&grid);
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
        let end = AnsiExtMessage::GridProbeEnd {
            session_nonce,
            probe_id,
        };
        let end_bytes = self.nested_client.send_upstream_msg(&end);
        if !end_bytes.is_empty() {
            let _ = write_local_stdout(&end_bytes);
        }
        let _ = write_local_stdout(render_discovery_grid_restore());
        self.overlay_cleanup.set_leave_alt_screen(false);
    }

    pub(super) fn finish_nested_client(&mut self) {
        let frame = self.nested_client.take_session_end_frame();
        if !frame.is_empty() {
            let _ = write_local_stdout(&frame);
        }
    }
}
