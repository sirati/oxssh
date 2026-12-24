//! APC fallback beacon, stdin parser flushing, probe timeout, and control-frame handling
//! for [`NestedHopClient`].

use super::*;

impl NestedHopClient {
    /// Connect to `OXSSH_NESTED_SOCK` (when present) and perform a fast (<50 ms) initial
    /// coordination handshake with zero stdin interception and zero stdout APC emission.
    pub(super) async fn connect_socket_and_handshake(
        &mut self,
        size: WindowSize,
        shell_assist_opt_in: bool,
        nested_passthrough_opt_in: bool,
    ) -> NestedStdinResult {
        let mut res = NestedStdinResult::default();
        if self.sock.is_some() {
            return res;
        }
        let Some(sock) = NestedSockClient::connect_from_env().await else {
            return res;
        };
        if self.session_nonce == 0 {
            self.session_nonce = gen_nonzero_nonce();
        }
        self.probe_enabled = true;
        self.apc_probe_closed = true;
        self.pending_stdin_since = None;
        let _ = self.stdin_parser.set_intercept_enabled(false);
        if self.term_mirror.is_none() {
            self.term_mirror = Some(TerminalMirror::new(size));
        }

        let beacon = AnsiExtMessage::ClientBeacon {
            protocol_version: ANSI_EXT_PROTOCOL_VERSION,
            session_nonce: self.session_nonce,
            advertised_cols: size.cols.clamp(1, u32::from(u16::MAX)) as u16,
            advertised_rows: size.rows.clamp(1, u32::from(u16::MAX)) as u16,
            shell_assist_opt_in,
            nested_passthrough_opt_in,
            hop_depth: 0,
        };
        if sock.try_send(beacon) {
            self.beacon_sent = true;
            self.last_beacon_shell_assist_opt_in = shell_assist_opt_in;
            self.beacon_sent_at = Some(Instant::now());
            self.sock = Some(sock);
            if let Some(s) = self.sock.as_mut()
                && let Ok(Some(msg)) = tokio::time::timeout(NESTED_SOCK_HANDSHAKE_WAIT, s.recv()).await
            {
                self.apply_control_message(msg, true, &mut res);
            }
            if self.hosted_by_outer
                && !self.outer_features_known
                && let Some(s) = self.sock.as_mut()
                && let Ok(Some(feat_msg)) =
                    tokio::time::timeout(NESTED_SOCK_HANDSHAKE_WAIT, s.recv()).await
            {
                self.apply_control_message(feat_msg, true, &mut res);
            }
        }
        res
    }

    pub(super) fn emit_beacon_frame(
        &mut self,
        size: WindowSize,
        shell_assist_opt_in: bool,
        nested_passthrough_opt_in: bool,
    ) -> Vec<u8> {
        if !self.probe_enabled || self.beacon_sent || self.sock.is_some() {
            return Vec::new();
        }
        let cols = size.cols.clamp(1, u32::from(u16::MAX)) as u16;
        let rows = size.rows.clamp(1, u32::from(u16::MAX)) as u16;
        let beacon = AnsiExtMessage::ClientBeacon {
            protocol_version: ANSI_EXT_PROTOCOL_VERSION,
            session_nonce: self.session_nonce,
            advertised_cols: cols,
            advertised_rows: rows,
            shell_assist_opt_in,
            nested_passthrough_opt_in,
            hop_depth: 0,
        };
        match encode_nested_frame(&beacon, self.is_tmux) {
            Ok(frame) => {
                self.beacon_sent = true;
                self.last_beacon_shell_assist_opt_in = shell_assist_opt_in;
                self.beacon_sent_at = Some(Instant::now());
                frame
            }
            Err(_) => Vec::new(),
        }
    }

    pub(super) fn filter_stdin(&mut self, raw: &[u8]) -> NestedStdinResult {
        if !self.probe_enabled || self.sock.is_some() || self.apc_probe_closed {
            return NestedStdinResult {
                clean_bytes: raw.to_vec(),
                ..Default::default()
            };
        }
        let (clean_bytes, msgs) = self.stdin_parser.feed(raw);
        let mut res = NestedStdinResult {
            clean_bytes,
            consumed_control_frame: !msgs.is_empty(),
            ..Default::default()
        };
        for msg in msgs {
            self.apply_control_message(msg, false, &mut res);
        }
        if !self.apc_probe_closed && self.stdin_parser.has_pending_bytes() {
            if !self.stdin_parser.is_in_confirmed_frame() {
                self.pending_stdin_since.get_or_insert_with(Instant::now);
            }
        } else {
            self.pending_stdin_since = None;
        }
        res
    }

    pub(super) fn apply_control_message(
        &mut self,
        msg: AnsiExtMessage,
        via_socket: bool,
        res: &mut NestedStdinResult,
    ) {
        match msg {
            AnsiExtMessage::ServerAck {
                session_nonce,
                outer_opt_in,
                request_grid_probe,
                ..
            } if session_nonce == self.session_nonce => {
                let was_hosted = self.hosted_by_outer;
                self.hosted_by_outer = true;
                self.outer_opt_in = outer_opt_in;
                self.sock_dormant_confirmed = false;
                if via_socket {
                    self.end_guard.arm_socket(self.session_nonce);
                } else {
                    self.end_guard.arm(self.session_nonce);
                    self.apc_probe_closed = true;
                    self.pending_stdin_since = None;
                    let tail = self.stdin_parser.set_intercept_enabled(false);
                    res.clean_bytes.extend_from_slice(&tail);
                }
                if !was_hosted {
                    res.newly_hosted = true;
                    if via_socket
                        && let Some(ref sock) = self.sock
                    {
                        let _ = sock.try_send(AnsiExtMessage::NestedFeatureQuery {
                            session_nonce: self.session_nonce,
                        });
                    }
                    if let Some(rtt_ms) = self.measured_rtt_ms {
                        self.push_metrics_frame(
                            rtt_ms,
                            self.measured_loss_ppm,
                            true,
                            &mut res.stdout_frames,
                        );
                    }
                    if let Some(snap) = self.term_mirror.as_ref().map(TerminalMirror::snapshot) {
                        let st = ObservedTermState::from_snapshot(&snap);
                        if st.alt_screen || st.password_prompt || !st.cursor_visible || st.mouse_mode
                        {
                            self.last_term_state = Some(st);
                            self.push_term_state_frame(st, &mut res.stdout_frames);
                        }
                    }
                }
                if request_grid_probe {
                    res.request_grid_probe = true;
                }
            }
            AnsiExtMessage::NestedOuterFeatures {
                session_nonce,
                outer_screen_diff_active,
                outer_screen_diff_wanted,
                outer_predict_active,
                outer_shell_assist_active,
                outer_shell_assist_wanted,
                outer_opt_in,
            } if via_socket && session_nonce == self.session_nonce => {
                self.outer_features_known = true;
                self.outer_screen_diff_active = outer_screen_diff_active;
                self.outer_screen_diff_wanted = outer_screen_diff_wanted;
                self.outer_predict_active = outer_predict_active;
                self.outer_shell_assist_active = outer_shell_assist_active;
                self.outer_shell_assist_wanted = outer_shell_assist_wanted;
                if let Some(opt_in) = outer_opt_in {
                    self.outer_opt_in = opt_in;
                } else if outer_shell_assist_wanted {
                    self.outer_opt_in = true;
                }
                res.outer_features_updated = true;
            }
            AnsiExtMessage::NestedHostConfig {
                predict_active: false,
                screen_diff_active: false,
                shell_assist_active: false,
                ..
            } if via_socket => {
                self.sock_dormant_confirmed = true;
            }
            _ => {}
        }
    }

    pub(super) fn next_timer_deadline(&self) -> Option<Instant> {
        let stdin_dl = if !self.apc_probe_closed && self.sock.is_none() {
            self.pending_stdin_since
                .map(|t| t + Duration::from_millis(NESTED_STDIN_FLUSH_MS))
        } else {
            None
        };
        let probe_dl = if self.probe_enabled
            && self.sock.is_none()
            && !self.apc_probe_closed
            && !self.hosted_by_outer
        {
            self.beacon_sent_at
                .map(|t| t + Duration::from_millis(NESTED_APC_PROBE_TIMEOUT_MS))
        } else {
            None
        };
        let hide_dl = self
            .pending_cursor_hide_since
            .map(|t| t + Duration::from_millis(CURSOR_HIDE_DEBOUNCE_MS));
        [stdin_dl, probe_dl, hide_dl].into_iter().flatten().min()
    }

    pub(super) fn poll_timers(&mut self) -> NestedTimerOutput {
        self.poll_timers_at(Instant::now())
    }

    pub(super) fn poll_timers_at(&mut self, now: Instant) -> NestedTimerOutput {
        let mut out = NestedTimerOutput::default();
        if self.probe_enabled
            && self.sock.is_none()
            && !self.apc_probe_closed
            && !self.hosted_by_outer
            && self.beacon_sent_at.is_some_and(|t| {
                now.saturating_duration_since(t) >= Duration::from_millis(NESTED_APC_PROBE_TIMEOUT_MS)
            })
        {
            self.apc_probe_closed = true;
            self.pending_stdin_since = None;
            out.flushed_stdin
                .extend_from_slice(&self.stdin_parser.set_intercept_enabled(false));
        } else if !self.apc_probe_closed
            && self.sock.is_none()
            && self.pending_stdin_since.is_some_and(|t| {
                now.saturating_duration_since(t) >= Duration::from_millis(NESTED_STDIN_FLUSH_MS)
            })
        {
            self.pending_stdin_since = None;
            out.flushed_stdin
                .extend_from_slice(&self.stdin_parser.flush_pending_if_unconfirmed());
        }

        if let Some(since) = self.pending_cursor_hide_since
            && now.saturating_duration_since(since)
                >= Duration::from_millis(CURSOR_HIDE_DEBOUNCE_MS)
        {
            self.pending_cursor_hide_since = None;
            if let Some(st) = self.pending_cursor_hide_state.take()
                && self.hosted_by_outer
                && self.last_term_state != Some(st)
            {
                self.last_term_state = Some(st);
                self.push_term_state_frame(st, &mut out.stdout_frames);
            }
        }
        out
    }

    /// Relay a runtime alert upstream over `OXSSH_NESTED_SOCK` (never raw PTY APC).
    pub(super) fn send_nested_alert(&self, title: String, body: String) -> bool {
        self.relay_nested_alert(self.session_nonce, title, body)
    }

    /// Forward an already-validated downstream hop alert upstream over `OXSSH_NESTED_SOCK`.
    pub(super) fn relay_nested_alert(&self, session_nonce: u64, title: String, body: String) -> bool {
        if !self.hosted_by_outer || session_nonce == 0 {
            return false;
        }
        let Some(ref sock) = self.sock else {
            return false;
        };
        sock.try_send(AnsiExtMessage::NestedAlert { session_nonce, title, body })
    }
}
