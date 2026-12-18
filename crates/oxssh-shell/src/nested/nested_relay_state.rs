use super::*;

impl NestedRelayState {
    /// Create a new relay state for an intermediate OxSSH server session.
    ///
    /// Pass `outer_opt_in = false` unless the outer client explicitly opted in.
    #[must_use]
    pub fn new(outer_opt_in: bool, outer_cols: u16, outer_rows: u16, max_history: usize) -> Self {
        Self {
            outer_opt_in,
            inner_opt_in: false,
            inner_shell_assist_opt_in: false,
            outer_cols,
            outer_rows,
            session_nonce: None,
            hop_depth: 0,
            viewport: None,
            is_tmux_suspected: false,
            pending_probe: None,
            max_history,
            bandwidth_tier: BandwidthTier::Medium,
            last_forwarded_generation: 0,
        }
    }

    /// Returns `true` if and only if BOTH outer and inner sessions have opted in
    /// and the hop depth is within [`MAX_NESTED_HOP_DEPTH`].
    #[must_use]
    pub const fn is_relay_active(&self) -> bool {
        self.outer_opt_in && self.inner_opt_in && self.hop_depth <= MAX_NESTED_HOP_DEPTH
    }

    /// Returns `true` if the outer client opted into nested passthrough.
    #[must_use]
    pub const fn outer_opt_in(&self) -> bool {
        self.outer_opt_in
    }

    /// Returns `true` if the detected inner client opted into nested passthrough.
    #[must_use]
    pub const fn inner_opt_in(&self) -> bool {
        self.inner_opt_in
    }

    /// Returns `true` if the detected inner client opted into shell assistance.
    #[must_use]
    pub const fn inner_shell_assist_opt_in(&self) -> bool {
        self.inner_shell_assist_opt_in
    }

    /// Update the outer client's opt-in flag. Disabling clears active relay state.
    pub fn set_outer_opt_in(&mut self, enabled: bool) {
        self.outer_opt_in = enabled;
        if !enabled {
            self.viewport = None;
            self.pending_probe = None;
        }
    }

    /// Update the outer server PTY dimensions; invalidates a previously resolved viewport.
    pub fn update_outer_size(&mut self, cols: u16, rows: u16) {
        if self.outer_cols != cols || self.outer_rows != rows {
            self.outer_cols = cols;
            self.outer_rows = rows;
            self.viewport = None;
        }
    }

    /// Update link metrics and recompute the active [`BandwidthTier`].
    pub fn update_link_metrics(&mut self, rtt_ms: u32, loss_ppm: u32) -> BandwidthTier {
        self.bandwidth_tier = BandwidthTier::from_metrics(rtt_ms, loss_ppm);
        self.bandwidth_tier
    }

    /// Current resolved nested viewport, if discovered.
    #[must_use]
    pub const fn viewport(&self) -> Option<NestedViewport> {
        self.viewport
    }

    /// Whether tmux or a multiplexer pane is suspected based on size mismatch.
    #[must_use]
    pub const fn is_tmux_suspected(&self) -> bool {
        self.is_tmux_suspected
    }

    /// Current nested hop depth advertised by the inner client.
    #[must_use]
    pub const fn hop_depth(&self) -> u8 {
        self.hop_depth
    }

    /// Current effective bandwidth tier.
    #[must_use]
    pub const fn bandwidth_tier(&self) -> BandwidthTier {
        self.bandwidth_tier
    }

    /// Last forwarded [`AnsiExtMessage::NestedScreenDiff`] generation number.
    #[must_use]
    pub const fn last_forwarded_generation(&self) -> u64 {
        self.last_forwarded_generation
    }

    /// Process an [`AnsiExtMessage`] intercepted from the inner PTY output stream.
    ///
    /// Pass `mirror` pointing to this server's outer [`TerminalMirror`] so
    /// [`AnsiExtMessage::GridProbeEnd`] can scan the rendered discovery grid.
    pub fn handle_inner_message(
        &mut self,
        msg: AnsiExtMessage,
        mirror: Option<&TerminalMirror>,
    ) -> NestedRelayAction {
        let mut action = NestedRelayAction::default();

        match msg {
            AnsiExtMessage::ClientBeacon {
                session_nonce,
                advertised_cols,
                advertised_rows,
                shell_assist_opt_in,
                nested_passthrough_opt_in,
                hop_depth,
                ..
            } => {
                let next_hop = hop_depth.saturating_add(1);
                self.session_nonce = Some(session_nonce);
                self.hop_depth = next_hop;
                self.inner_shell_assist_opt_in = shell_assist_opt_in;
                self.inner_opt_in = nested_passthrough_opt_in && next_hop <= MAX_NESTED_HOP_DEPTH;
                self.viewport = None;
                self.pending_probe = None;
                self.is_tmux_suspected = is_tmux_or_pane_suspected(
                    advertised_cols,
                    advertised_rows,
                    self.outer_cols,
                    self.outer_rows,
                );

                let active = self.is_relay_active();
                action.reply_to_inner.push(AnsiExtMessage::ServerAck {
                    session_nonce,
                    outer_opt_in: self.outer_opt_in && next_hop <= MAX_NESTED_HOP_DEPTH,
                    outer_cols: self.outer_cols,
                    outer_rows: self.outer_rows,
                    is_tmux_suspected: self.is_tmux_suspected,
                    request_grid_probe: active,
                    max_history: effective_history_limit(self.bandwidth_tier, self.max_history),
                    bandwidth_tier: self.bandwidth_tier,
                });
            }
            AnsiExtMessage::GridProbeBegin {
                session_nonce,
                probe_id,
                cols,
                rows,
            } => {
                if self.is_relay_active() && self.session_nonce == Some(session_nonce) {
                    self.pending_probe = Some((probe_id, cols, rows));
                }
            }
            AnsiExtMessage::GridProbeEnd {
                session_nonce,
                probe_id,
            } => {
                if self.is_relay_active()
                    && self.session_nonce == Some(session_nonce)
                    && let Some((pending_id, cols, rows)) = self.pending_probe.take()
                    && pending_id == probe_id
                    && let Some(term_mirror) = mirror
                    && let Some(vp) = detect_viewport_in_mirror(term_mirror, probe_id, cols, rows)
                {
                    self.viewport = Some(vp);
                    let resolved = AnsiExtMessage::ViewportResolved {
                        session_nonce,
                        viewport: vp,
                    };
                    action.reply_to_inner.push(resolved.clone());
                    action.forward_upstream.push(resolved);
                }
            }
            AnsiExtMessage::HistorySync { .. }
            | AnsiExtMessage::HistoryPage { .. }
            | AnsiExtMessage::CompletionCacheUpdate { .. } => {
                if self.is_relay_active() && self.inner_shell_assist_opt_in {
                    action.forward_upstream.push(msg);
                }
            }
            AnsiExtMessage::NestedScreenDiff {
                hop_depth,
                viewport,
                generation,
                full_resync,
                ansi_diff_b64,
            } => {
                let next_hop = hop_depth.saturating_add(1);
                if self.is_relay_active() && next_hop <= MAX_NESTED_HOP_DEPTH {
                    let outer = self
                        .viewport
                        .unwrap_or_else(|| NestedViewport::full(self.outer_cols, self.outer_rows));
                    if !viewport.fits_within(outer.cols, outer.rows) {
                        return action;
                    }
                    let mapped_viewport = outer.compose(viewport);
                    self.last_forwarded_generation = generation;
                    action
                        .forward_upstream
                        .push(AnsiExtMessage::NestedScreenDiff {
                            hop_depth: next_hop,
                            viewport: mapped_viewport,
                            generation,
                            full_resync,
                            ansi_diff_b64,
                        });
                }
            }
            AnsiExtMessage::LinkMetricsHint {
                rtt_ms,
                loss_ppm,
                bandwidth_tier,
            } => {
                self.bandwidth_tier =
                    BandwidthTier::from_metrics(rtt_ms, loss_ppm).min(bandwidth_tier);
                if self.is_relay_active() {
                    action
                        .forward_upstream
                        .push(AnsiExtMessage::LinkMetricsHint {
                            rtt_ms,
                            loss_ppm,
                            bandwidth_tier: self.bandwidth_tier,
                        });
                }
            }
            AnsiExtMessage::ViewportResolved { .. }
            | AnsiExtMessage::ServerAck { .. }
            | AnsiExtMessage::ShellHookHello { .. }
            | AnsiExtMessage::ShellHookRequestFull { .. }
            | AnsiExtMessage::HistoryPageRequest { .. }
            | AnsiExtMessage::ShellAssistStatus { .. } => {
                // Handled directly by the local session controller rather than relayed verbatim.
            }
        }

        action
    }
}
