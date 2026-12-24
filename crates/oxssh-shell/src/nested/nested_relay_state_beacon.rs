use super::*;

impl NestedRelayState {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn handle_client_beacon(
        &mut self,
        session_nonce: u64,
        advertised_cols: u16,
        advertised_rows: u16,
        shell_assist_opt_in: bool,
        nested_passthrough_opt_in: bool,
        hop_depth: u8,
        from_socket: bool,
        action: &mut NestedRelayAction,
    ) {
        if session_nonce == 0 {
            return;
        }
        // When OXSSH_NESTED_SOCK is bound for the session, reject raw PTY ClientBeacon frames
        // unless the outer client explicitly enabled --nested-passthrough APC fallback.
        if !from_socket && self.nested_sock_bound && !self.outer_opt_in {
            return;
        }
        // Refuse to overwrite an active direct hop from untrusted PTY output.
        if !from_socket
            && self
                .direct_session_nonce()
                .is_some_and(|active| active != session_nonce)
        {
            return;
        }
        let next_hop = hop_depth.saturating_add(1);
        if next_hop > MAX_NESTED_HOP_DEPTH {
            return;
        }
        self.inner_shell_assist_opt_in = shell_assist_opt_in;
        self.inner_opt_in = nested_passthrough_opt_in;
        self.viewport = None;
        self.pending_probe = None;
        self.is_tmux_suspected = is_tmux_or_pane_suspected(
            advertised_cols,
            advertised_rows,
            self.outer_cols,
            self.outer_rows,
        );

        let active = self.outer_opt_in && self.inner_opt_in;
        let direct_record = NestedHopRecord {
            session_nonce,
            hop_depth: next_hop,
            inner_shell_assist: active && shell_assist_opt_in,
            inner_nested_passthrough: nested_passthrough_opt_in,
            feature_query_seen: false,
            rtt_ms: None,
            loss_ppm: 0,
            alt_screen: false,
            password_prompt: false,
            cursor_visible: true,
            mouse_mode: false,
            via_socket: from_socket,
        };
        if let Some(first) = self.hops.first_mut()
            && first.session_nonce == session_nonce
        {
            first.hop_depth = next_hop;
            first.inner_shell_assist = direct_record.inner_shell_assist;
            first.inner_nested_passthrough = nested_passthrough_opt_in;
            first.via_socket = from_socket;
        } else {
            self.hops.clear();
            self.hops.push(direct_record);
            self.feature_query_seen = false;
        }

        action.reply_to_inner.push(AnsiExtMessage::ServerAck {
            session_nonce,
            outer_opt_in: self.outer_opt_in,
            outer_cols: self.outer_cols,
            outer_rows: self.outer_rows,
            is_tmux_suspected: self.is_tmux_suspected,
            request_grid_probe: false,
            max_history: effective_history_limit(self.bandwidth_tier, self.max_history),
            bandwidth_tier: self.bandwidth_tier,
        });
        if self.outer_coordination() {
            action
                .forward_upstream
                .push(AnsiExtMessage::NestedSessionBegin {
                    session_nonce,
                    hop_depth: next_hop,
                    inner_shell_assist: active && shell_assist_opt_in,
                });
        }
    }
}
