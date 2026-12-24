use super::*;

impl NestedRelayState {
    /// Process an [`AnsiExtMessage`] intercepted from the inner PTY output stream.
    ///
    /// Pass `mirror` pointing to this server's outer [`TerminalMirror`] so
    /// [`AnsiExtMessage::GridProbeEnd`] can scan the rendered discovery grid.
    pub fn handle_inner_message(
        &mut self,
        msg: AnsiExtMessage,
        mirror: Option<&TerminalMirror>,
    ) -> NestedRelayAction {
        self.handle_inner_message_from(msg, mirror, false)
    }

    /// Process an [`AnsiExtMessage`] from either the authenticated local Unix socket
    /// (`from_socket == true`) or the fallback PTY APC stream (`from_socket == false`).
    pub fn handle_inner_message_from(
        &mut self,
        msg: AnsiExtMessage,
        mirror: Option<&TerminalMirror>,
        from_socket: bool,
    ) -> NestedRelayAction {
        let mut action = NestedRelayAction::default();

        // Once a direct child hop is coordinated over the authenticated 0600 local socket,
        // ignore all raw PTY APC messages so untrusted remote stdout can never spoof state.
        if !from_socket && self.has_socket_direct_hop() {
            return action;
        }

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
                self.handle_client_beacon(
                    session_nonce,
                    advertised_cols,
                    advertised_rows,
                    shell_assist_opt_in,
                    nested_passthrough_opt_in,
                    hop_depth,
                    from_socket,
                    &mut action,
                );
            }
            AnsiExtMessage::GridProbeBegin {
                session_nonce,
                probe_id,
                cols,
                rows,
            } => {
                if self.is_relay_active() && self.direct_session_nonce() == Some(session_nonce) {
                    self.pending_probe = Some((probe_id, cols, rows));
                }
            }
            AnsiExtMessage::GridProbeEnd {
                session_nonce,
                probe_id,
            } => {
                if self.is_relay_active()
                    && self.direct_session_nonce() == Some(session_nonce)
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
                if self.is_relay_active() && self.active_hop_shell_assist_opt_in() {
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
                session_nonce,
                rtt_ms,
                loss_ppm,
                bandwidth_tier,
            } => {
                let Some(nonce) = session_nonce else {
                    return action;
                };
                let Some(hop) = self.hops.iter_mut().find(|h| h.session_nonce == nonce) else {
                    return action;
                };
                let rtt_ms = rtt_ms.min(10_000);
                let loss_ppm = loss_ppm.min(1_000_000);
                hop.rtt_ms = Some(rtt_ms);
                hop.loss_ppm = loss_ppm;
                self.bandwidth_tier =
                    BandwidthTier::from_metrics(rtt_ms, loss_ppm).min(bandwidth_tier);
                if self.is_relay_active() || self.outer_coordination() {
                    action
                        .forward_upstream
                        .push(AnsiExtMessage::LinkMetricsHint {
                            session_nonce: Some(nonce),
                            rtt_ms,
                            loss_ppm,
                            bandwidth_tier: self.bandwidth_tier,
                        });
                }
            }
            AnsiExtMessage::NestedSessionBegin {
                session_nonce,
                hop_depth,
                inner_shell_assist,
            } => {
                let next_hop = hop_depth.saturating_add(1);
                if session_nonce == 0
                    || self.hops.is_empty()
                    || next_hop <= 1
                    || next_hop > MAX_NESTED_HOP_DEPTH
                    || self.direct_session_nonce() == Some(session_nonce)
                {
                    return action;
                }
                let allowed_sa = self.is_relay_active() && inner_shell_assist;
                if let Some(existing) = self.hops.iter_mut().find(|h| h.session_nonce == session_nonce)
                {
                    existing.hop_depth = next_hop;
                    existing.inner_shell_assist = allowed_sa;
                } else if self.hops.len() < usize::from(MAX_NESTED_HOP_DEPTH) {
                    self.hops.push(NestedHopRecord {
                        session_nonce,
                        hop_depth: next_hop,
                        inner_shell_assist: allowed_sa,
                        inner_nested_passthrough: false,
                        feature_query_seen: false,
                        rtt_ms: None,
                        loss_ppm: 0,
                        alt_screen: false,
                        password_prompt: false,
                        cursor_visible: true,
                        mouse_mode: false,
                        via_socket: from_socket,
                    });
                } else {
                    return action;
                }
                if self.outer_coordination() {
                    action
                        .forward_upstream
                        .push(AnsiExtMessage::NestedSessionBegin {
                            session_nonce,
                            hop_depth: next_hop,
                            inner_shell_assist: allowed_sa,
                        });
                }
            }
            AnsiExtMessage::NestedSessionEnd { session_nonce } => {
                let Some(pos) = self
                    .hops
                    .iter()
                    .position(|h| h.session_nonce == session_nonce)
                else {
                    return action;
                };
                if pos == 0 {
                    self.reset_nested_session();
                } else {
                    self.hops.truncate(pos);
                }
                action
                    .forward_upstream
                    .push(AnsiExtMessage::NestedSessionEnd { session_nonce });
            }
            AnsiExtMessage::NestedTermState {
                session_nonce,
                alt_screen,
                password_prompt,
                cursor_visible,
                mouse_mode,
            } => {
                let Some(hop) = self
                    .hops
                    .iter_mut()
                    .find(|h| h.session_nonce == session_nonce)
                else {
                    return action;
                };
                hop.alt_screen = alt_screen;
                hop.password_prompt = password_prompt;
                hop.cursor_visible = cursor_visible;
                hop.mouse_mode = mouse_mode;
                if self.outer_coordination() {
                    action.forward_upstream.push(AnsiExtMessage::NestedTermState {
                        session_nonce,
                        alt_screen,
                        password_prompt,
                        cursor_visible,
                        mouse_mode,
                    });
                }
            }
            AnsiExtMessage::NestedFeatureQuery { session_nonce } => {
                if from_socket && self.direct_session_nonce() == Some(session_nonce) {
                    self.feature_query_seen = true;
                    if let Some(first) = self.hops.first_mut() {
                        first.feature_query_seen = true;
                    }
                    action
                        .reply_to_inner
                        .push(self.outer_features_message(session_nonce));
                }
            }
            AnsiExtMessage::NestedAlert {
                session_nonce,
                title,
                body,
            } => {
                if from_socket
                    && self.outer_coordination()
                    && self.hops.iter().any(|h| h.session_nonce == session_nonce)
                {
                    let title: String = title.chars().take(256).collect();
                    let body: String = body.chars().take(2048).collect();
                    action.forward_upstream.push(AnsiExtMessage::NestedAlert {
                        session_nonce,
                        title,
                        body,
                    });
                }
            }
            AnsiExtMessage::ViewportResolved { .. }
            | AnsiExtMessage::ServerAck { .. }
            | AnsiExtMessage::ShellHookHello { .. }
            | AnsiExtMessage::ShellHookRequestFull { .. }
            | AnsiExtMessage::HistoryPageRequest { .. }
            | AnsiExtMessage::ShellAssistStatus { .. }
            | AnsiExtMessage::NestedHostConfig { .. }
            | AnsiExtMessage::NestedOuterFeatures { .. } => {
                // Handled directly by the local session controller rather than relayed verbatim.
            }
        }

        action
    }
}
