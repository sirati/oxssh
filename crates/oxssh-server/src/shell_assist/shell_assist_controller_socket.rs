use super::*;

impl ShellAssistController {
    /// Snapshot the active nested hop stack for persistence inside `SessionHolder`.
    pub(super) fn persist_hops_snapshot(&self) -> Vec<NestedHopEntry> {
        self.nested_relay
            .hops()
            .iter()
            .map(|h| NestedHopEntry {
                conn_id: if h.via_socket {
                    self.active_socket_conn_id
                } else {
                    None
                },
                session_nonce: h.session_nonce,
                hop_depth: h.hop_depth,
                inner_shell_assist: h.inner_shell_assist,
                inner_nested_passthrough: h.inner_nested_passthrough,
                feature_query_seen: h.feature_query_seen,
                rtt_ms: h.rtt_ms,
                loss_ppm: h.loss_ppm,
                alt_screen: h.alt_screen,
                password_prompt: h.password_prompt,
                cursor_visible: h.cursor_visible,
                mouse_mode: h.mouse_mode,
            })
            .collect()
    }

    /// Re-sync parser interception and outer coordination flags after a nested hop exits.
    pub(super) fn sync_parser_intercept_state(&mut self, out: &mut ShellAssistOutputs) {
        let intercept = self.is_active();
        let flushed = self.parser.set_intercept_enabled(intercept);
        if !flushed.is_empty() {
            out.clean_pty_bytes.extend_from_slice(&flushed);
        }
        self.nested_relay.set_outer_coordination(intercept);
    }

    /// Process a JSON-encoded `AnsiExtMessage` received over the session's `0600` local
    /// Unix socket (`OXSSH_NESTED_SOCK`). Replies ALWAYS travel back over the socket and
    /// NEVER inject bytes into PTY stdin.
    pub async fn handle_nested_socket_message(
        &mut self,
        conn_id: u64,
        raw_json: &[u8],
        att: &SessionAttachment,
    ) -> ShellAssistOutputs {
        let mut out = ShellAssistOutputs::default();
        if !self.is_pty {
            return out;
        }
        let Ok(msg) = serde_json::from_slice::<AnsiExtMessage>(raw_json) else {
            return out;
        };

        // Never let a secondary concurrent socket client hijack an already-active socket hop.
        if self
            .active_socket_conn_id
            .is_some_and(|active| active != conn_id)
            && self.nested_relay.has_active_session()
        {
            if matches!(msg, AnsiExtMessage::ClientBeacon { .. }) {
                out.nested_socket_replies.push((
                    conn_id,
                    AnsiExtMessage::NestedHostConfig {
                        predict_active: false,
                        screen_diff_active: false,
                        shell_assist_active: false,
                        upstream_screen_diff_active: false,
                    },
                ));
            }
            return out;
        }

        // Dormant outer client: immediately notify inner `oxssh` that outer coordination is off
        // so it drops its defer window in <1 ms and keeps local `--predict` active, while
        // keeping the socket open in case outer later toggles `~P` / `~D` / `~H` live.
        if !self.is_outer_coordination_enabled() && !self.nested_relay.has_active_session() {
            if matches!(msg, AnsiExtMessage::ClientBeacon { .. }) {
                out.nested_socket_replies.push((
                    conn_id,
                    AnsiExtMessage::NestedHostConfig {
                        predict_active: false,
                        screen_diff_active: false,
                        shell_assist_active: false,
                        upstream_screen_diff_active: false,
                    },
                ));
            }
            return out;
        }

        self.handle_intercepted_message(msg, Some(conn_id), false, att, &mut out)
            .await;
        out
    }

    /// Handle EOF / disconnect of a local `OXSSH_NESTED_SOCK` client connection.
    pub fn handle_nested_socket_closed(&mut self, conn_id: u64) -> ShellAssistOutputs {
        let mut out = ShellAssistOutputs::default();
        if !self.is_pty || self.active_socket_conn_id != Some(conn_id) {
            return out;
        }
        self.active_socket_conn_id = None;
        self.nested_fg_was_non_shell = false;
        let forward = self.nested_relay.outer_coordination();
        if let Some(session_nonce) = self.nested_relay.reset_nested_session() {
            self.last_host_shell_active = None;
            if forward {
                out.upstream_messages
                    .push(AnsiExtMessage::NestedSessionEnd { session_nonce });
            }
            out.persist_nested_hops = Some(Vec::new());
            self.sync_parser_intercept_state(&mut out);
            if self.shell_assist_enabled {
                out.arm_fg_check_timer = Some(Duration::from_millis(25));
            }
        }
        out
    }

    /// Synchronize active nested hop state from `SessionHolder` on resume / attach / activation.
    ///
    /// Restores active hops without replaying stale `ServerAck`s into PTY stdin, or clears
    /// stale outer client state (`NestedSessionEnd { session_nonce: 0 }`) when no hop remains.
    pub async fn resync_nested_state_from_holder(
        &mut self,
        att: &SessionAttachment,
        is_resumed: bool,
    ) -> ShellAssistOutputs {
        let mut out = ShellAssistOutputs::default();
        self.nested_state_synced = true;
        if !self.is_pty {
            return out;
        }

        let saved = att.get_nested_state().await.unwrap_or_default();
        if saved.is_empty() {
            if self.is_outer_coordination_enabled() {
                out.replay_unacked_nested_beacons = true;
                if is_resumed {
                    out.upstream_messages
                        .push(AnsiExtMessage::NestedSessionEnd { session_nonce: 0 });
                }
            }
            return out;
        }

        // For non-socket (APC fallback) hops, verify the foreground process is still non-shell.
        let host_shell_live = self.resolve_trusted_host_shell(att).await.is_some();
        if saved[0].conn_id.is_none() && host_shell_live {
            out.persist_nested_hops = Some(Vec::new());
            if is_resumed && self.is_outer_coordination_enabled() {
                out.upstream_messages
                    .push(AnsiExtMessage::NestedSessionEnd { session_nonce: 0 });
            }
            return out;
        }

        self.active_socket_conn_id = saved[0].conn_id;
        self.nested_fg_was_non_shell = !host_shell_live;
        self.last_fg_check_ms = self.now_ms();

        let records: Vec<NestedHopRecord> = saved
            .iter()
            .map(|h| {
                NestedHopRecord::from_persisted(
                    h.session_nonce,
                    h.hop_depth,
                    h.inner_shell_assist,
                    h.inner_nested_passthrough,
                    h.feature_query_seen,
                    h.rtt_ms,
                    h.loss_ppm,
                    h.alt_screen,
                    h.password_prompt,
                    h.cursor_visible,
                    h.mouse_mode,
                    h.conn_id.is_some(),
                )
            })
            .collect();
        self.nested_relay.restore_hops(records);
        self.sync_parser_intercept_state(&mut out);
        self.push_outer_features_if_subscribed(&mut out);

        if self.nested_relay.outer_coordination() {
            let allow_sa = self.nested_relay.outer_opt_in();
            for h in &saved {
                out.upstream_messages
                    .push(AnsiExtMessage::NestedSessionBegin {
                        session_nonce: h.session_nonce,
                        hop_depth: h.hop_depth,
                        inner_shell_assist: allow_sa && h.inner_shell_assist,
                    });
                if let Some(rtt_ms) = h.rtt_ms {
                    out.upstream_messages.push(AnsiExtMessage::LinkMetricsHint {
                        session_nonce: Some(h.session_nonce),
                        rtt_ms,
                        loss_ppm: h.loss_ppm,
                        bandwidth_tier: BandwidthTier::from_metrics(rtt_ms, h.loss_ppm),
                    });
                }
                out.upstream_messages
                    .push(AnsiExtMessage::NestedTermState {
                        session_nonce: h.session_nonce,
                        alt_screen: h.alt_screen,
                        password_prompt: h.password_prompt,
                        cursor_visible: h.cursor_visible,
                        mouse_mode: h.mouse_mode,
                    });
            }
        }
        if self.shell_assist_enabled
            && !(self.nested_relay.is_relay_active()
                && self.nested_relay.active_hop_shell_assist_opt_in())
        {
            self.last_host_shell_active = Some(false);
            out.upstream_messages
                .push(AnsiExtMessage::ShellAssistStatus {
                    active: false,
                    shell: ShellKind::Unknown,
                });
        }
        out
    }

    /// Strip historical `OXSSH1` APC frames from replayed `OutputRingBuffer` chunks without
    /// generating any `pty_writes` (no stale `ServerAck` injection) or upstream messages.
    pub fn handle_replayed_pty_output(&mut self, raw_bytes: &[u8]) -> Vec<u8> {
        let (clean, _ignored) = self.replay_sanitizer.feed(raw_bytes);
        if self.is_active() && !clean.is_empty() {
            self.mirror.feed(&clean);
            self.mirror_has_output = true;
        }
        clean
    }

    /// Flush any buffered unconfirmed escape prefix once historical ring replay finishes.
    pub fn finish_replay_sanitizer(&mut self) -> Vec<u8> {
        let flushed = self.replay_sanitizer.flush_pending_if_unconfirmed();
        if self.is_active() && !flushed.is_empty() {
            self.mirror.feed(&flushed);
            self.mirror_has_output = true;
        }
        flushed
    }
}
