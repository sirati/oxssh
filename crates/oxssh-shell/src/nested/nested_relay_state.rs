use super::*;

impl NestedRelayState {
    /// Create a new relay state for an intermediate OxSSH server session.
    ///
    /// Pass `outer_opt_in = false` unless the outer client explicitly opted in.
    #[must_use]
    pub fn new(outer_opt_in: bool, outer_cols: u16, outer_rows: u16, max_history: usize) -> Self {
        Self {
            outer_opt_in,
            outer_coordination: outer_opt_in,
            inner_opt_in: false,
            inner_shell_assist_opt_in: false,
            outer_cols,
            outer_rows,
            hops: Vec::new(),
            viewport: None,
            is_tmux_suspected: false,
            pending_probe: None,
            max_history,
            bandwidth_tier: BandwidthTier::Medium,
            last_forwarded_generation: 0,
            local_screen_diff_active: None,
            upstream_screen_diff_active: false,
            local_shell_assist_active: None,
            outer_predict_wanted: None,
            outer_screen_diff_wanted: None,
            outer_shell_assist_wanted: None,
            feature_query_seen: false,
            nested_sock_bound: false,
        }
    }

    /// Returns `true` if and only if BOTH outer and inner sessions have opted in
    /// and the active direct hop depth is within [`MAX_NESTED_HOP_DEPTH`].
    #[must_use]
    pub fn is_relay_active(&self) -> bool {
        self.outer_opt_in
            && self.inner_opt_in
            && self
                .hops
                .first()
                .is_some_and(|h| h.hop_depth <= MAX_NESTED_HOP_DEPTH)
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

    /// Returns `true` if the deepest active nested hop opted into shell assistance.
    #[must_use]
    pub fn active_hop_shell_assist_opt_in(&self) -> bool {
        self.hops.last().is_some_and(|h| h.inner_shell_assist)
    }

    /// Record whether THIS server currently provides active `ScreenDiff` to the outer client.
    pub fn set_local_screen_diff_active(&mut self, active: bool) {
        self.local_screen_diff_active = Some(active);
    }

    /// Record whether an upstream hop before THIS server already provides `ScreenDiff`.
    pub fn set_upstream_screen_diff_active(&mut self, active: bool) {
        self.upstream_screen_diff_active = active;
    }

    /// Record whether THIS server currently provides active local `ShellAssist`.
    pub fn set_local_shell_assist_active(&mut self, active: bool) {
        self.local_shell_assist_active = Some(active);
    }

    /// Record the outermost user's feature intent advertised via `NestedHostConfig`.
    pub fn set_outer_feature_intent(&mut self, predict: bool, screen_diff: bool, shell_assist: bool) {
        self.outer_predict_wanted = Some(predict);
        self.outer_screen_diff_wanted = Some(screen_diff);
        self.outer_shell_assist_wanted = Some(shell_assist);
    }

    /// Build a [`AnsiExtMessage::NestedOuterFeatures`] snapshot for `session_nonce`.
    #[must_use]
    pub fn outer_features_message(&self, session_nonce: u64) -> AnsiExtMessage {
        let coord = self.outer_coordination();
        let outer_screen_diff_active =
            self.upstream_screen_diff_active || self.local_screen_diff_active.unwrap_or(coord);
        let outer_screen_diff_wanted = self
            .outer_screen_diff_wanted
            .unwrap_or(self.local_screen_diff_active.unwrap_or(false));
        let outer_predict_active = self.outer_predict_wanted.unwrap_or(coord);
        let outer_shell_assist_active = self.local_shell_assist_active.unwrap_or(false);
        let outer_shell_assist_wanted = self.outer_opt_in
            && self
                .outer_shell_assist_wanted
                .unwrap_or(self.outer_opt_in || outer_shell_assist_active);
        AnsiExtMessage::NestedOuterFeatures {
            session_nonce,
            outer_screen_diff_active,
            outer_screen_diff_wanted,
            outer_predict_active,
            outer_shell_assist_active,
            outer_shell_assist_wanted,
            outer_opt_in: Some(self.outer_opt_in),
        }
    }

    /// Return an updated [`AnsiExtMessage::NestedOuterFeatures`] for the direct socket hop
    /// if it previously sent [`AnsiExtMessage::NestedFeatureQuery`].
    #[must_use]
    pub fn feature_update_for_direct_hop(&self) -> Option<AnsiExtMessage> {
        if !self.feature_query_seen || !self.has_socket_direct_hop() {
            return None;
        }
        self.direct_session_nonce()
            .map(|nonce| self.outer_features_message(nonce))
    }

    /// Returns `true` when the outer client opted into any interactive convenience
    /// coordination (`predict`, `screen-diff`, `shell-assist`, or `nested-passthrough`).
    #[must_use]
    pub const fn outer_coordination(&self) -> bool {
        self.outer_opt_in || self.outer_coordination
    }

    /// Enable or disable lightweight nested coordination telemetry (RTT, terminal state,
    /// lifecycle) without changing the dual-opt-in `outer_opt_in` relay gate.
    pub fn set_outer_coordination(&mut self, enabled: bool) {
        self.outer_coordination = enabled;
    }

    /// Returns `true` when at least one nested inner `oxssh` session is currently registered.
    #[must_use]
    pub const fn has_active_session(&self) -> bool {
        !self.hops.is_empty()
    }

    /// Session nonce of the jump host's direct child `oxssh` hop (bottom of the hop stack).
    #[must_use]
    pub fn direct_session_nonce(&self) -> Option<u64> {
        self.hops.first().map(|h| h.session_nonce)
    }

    /// Returns `true` when the active direct child hop registered over `OXSSH_NESTED_SOCK`.
    #[must_use]
    pub fn has_socket_direct_hop(&self) -> bool {
        self.hops.first().is_some_and(|h| h.via_socket)
    }

    /// Record whether this session has an authenticated `OXSSH_NESTED_SOCK` bound.
    pub fn set_nested_sock_bound(&mut self, bound: bool) {
        self.nested_sock_bound = bound;
    }

    /// Returns `true` when this session has an authenticated `OXSSH_NESTED_SOCK` bound.
    #[must_use]
    pub const fn nested_sock_bound(&self) -> bool {
        self.nested_sock_bound
    }

    /// Read-only view of the active nested hop stack (outermost direct child first).
    #[must_use]
    pub fn hops(&self) -> &[NestedHopRecord] {
        &self.hops
    }

    /// Restore a persisted hop stack (e.g. from `SessionHolder` on reconnect / `--attach`).
    pub fn restore_hops(&mut self, hops: Vec<NestedHopRecord>) {
        self.hops = hops;
        if let Some(first) = self.hops.first() {
            self.inner_shell_assist_opt_in = first.inner_shell_assist;
            self.inner_opt_in = self.outer_opt_in
                && (first.inner_shell_assist || first.inner_nested_passthrough);
            self.feature_query_seen = first.feature_query_seen;
        } else {
            self.inner_opt_in = false;
            self.inner_shell_assist_opt_in = false;
            self.feature_query_seen = false;
        }
        self.viewport = None;
        self.pending_probe = None;
    }

    /// Clear all per-nested-session state and return the ended direct child `session_nonce`, if any.
    pub fn reset_nested_session(&mut self) -> Option<u64> {
        let direct = self.hops.first().map(|h| h.session_nonce);
        self.hops.clear();
        self.inner_opt_in = false;
        self.inner_shell_assist_opt_in = false;
        self.viewport = None;
        self.is_tmux_suspected = false;
        self.pending_probe = None;
        self.feature_query_seen = false;
        direct
    }

    /// Update the outer client's opt-in flag. Disabling clears active relay state.
    pub fn set_outer_opt_in(&mut self, enabled: bool) {
        self.outer_opt_in = enabled;
        if enabled {
            self.outer_coordination = true;
            if let Some(first) = self.hops.first() {
                self.inner_opt_in = first.inner_shell_assist || first.inner_nested_passthrough;
            }
        } else {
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

    /// Current deepest active nested hop depth (0 when no nested session is active).
    #[must_use]
    pub fn hop_depth(&self) -> u8 {
        self.hops.last().map_or(0, |h| h.hop_depth)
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
}
