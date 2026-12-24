use super::*;

impl ShellAssistController {
    pub(super) async fn handle_intercepted_message(
        &mut self,
        msg: AnsiExtMessage,
        socket_conn_id: Option<u64>,
        was_tmux_wrapped: bool,
        att: &SessionAttachment,
        out: &mut ShellAssistOutputs,
    ) {
        let from_socket = socket_conn_id.is_some();
        match msg {
            AnsiExtMessage::ShellHookHello {
                shell,
                shell_binary_path,
                cwd,
                prompt_epoch,
                recent_history,
            } => {
                if !self.shell_assist_enabled
                    || self.nested_relay.has_active_session()
                    || !self
                        .resolve_trusted_host_shell(att)
                        .await
                        .is_some_and(|(kind, _, _)| kind == shell)
                {
                    return;
                }
                self.prober
                    .on_shell_hook_hello(shell, prompt_epoch, &recent_history);
                self.hook_cwd = cwd.as_deref().filter(|s| !s.is_empty()).map(PathBuf::from);

                // Immediately forward the lightweight recent history (up to last 5 items).
                let capped: Vec<String> = if recent_history.len() > DEFAULT_HOOK_RECENT_HISTORY {
                    recent_history[recent_history.len() - DEFAULT_HOOK_RECENT_HISTORY..].to_vec()
                } else {
                    recent_history
                };
                if !capped.is_empty() {
                    for entry in &capped {
                        if let Some(cmd) = entry.split_whitespace().next()
                            && !cmd.is_empty()
                        {
                            self.recent_hook_commands.push(cmd.to_owned());
                            self.history_commands.push(cmd.to_owned());
                        }
                    }
                    if self.recent_hook_commands.len() > self.max_history {
                        let excess = self.recent_hook_commands.len() - self.max_history;
                        self.recent_hook_commands.drain(0..excess);
                    }
                    if self.history_commands.len() > self.max_history {
                        let excess = self.history_commands.len() - self.max_history;
                        self.history_commands.drain(0..excess);
                    }
                    out.upstream_messages.push(AnsiExtMessage::HistorySync {
                        epoch: prompt_epoch,
                        total_available: capped.len(),
                        entries: capped,
                        incremental: true,
                    });
                }

                // STRICT TRUST GATE: verify `shell_binary_path` before ever spawning a helper!
                if let Some(bin_path) = shell_binary_path {
                    match verify_trusted_shell_binary(Path::new(&bin_path)) {
                        Ok(canonical) => {
                            self.verified_hook_binary = Some((shell, canonical.clone()));
                            if !self.full_hook_history_fetched {
                                let histfile = att
                                    .foreground_process_info()
                                    .await
                                    .ok()
                                    .flatten()
                                    .filter(|f| f.same_namespace)
                                    .and_then(|f| read_process_histfile(f.pid));
                                let limit = FULL_HISTORY_LOAD_CAP;
                                match build_trusted_history_command(
                                    shell,
                                    &canonical,
                                    histfile.as_deref(),
                                    limit,
                                ) {
                                    Ok(cmd) => {
                                        self.full_hook_history_fetched = true;
                                        self.initial_probe_started = true;
                                        spawn_trusted_history_task(
                                            cmd,
                                            self.user_home_dir.clone(),
                                            self.user_uid,
                                            self.user_gid,
                                            prompt_epoch,
                                            limit,
                                            self.async_msg_tx.clone(),
                                        );
                                    }
                                    Err(err) => {
                                        warn!(
                                            path = %canonical.display(),
                                            error = %err,
                                            "failed building trusted history command"
                                        );
                                    }
                                }
                            }
                        }
                        Err(err) => {
                            self.verified_hook_binary = None;
                            warn!(
                                path = %bin_path,
                                error = %err,
                                "rejecting untrusted shell_binary_path from ShellHookHello; binary will NOT be executed"
                            );
                        }
                    }
                }
            }
            AnsiExtMessage::ClientBeacon {
                advertised_cols,
                advertised_rows,
                ..
            } => {
                if !from_socket {
                    if (att.has_nested_socket() || self.nested_relay.nested_sock_bound())
                        && !self.nested_passthrough_enabled
                    {
                        // Trusted inner hops coordinate over OXSSH_NESTED_SOCK; reject raw PTY
                        // ClientBeacon frames unless outer explicitly enabled --nested-passthrough.
                        return;
                    }
                    let outer_cols = clamp_u16(u32::from(self.mirror.cols()));
                    let outer_rows = clamp_u16(u32::from(self.mirror.rows()));
                    if was_tmux_wrapped
                        || is_tmux_or_pane_suspected(
                            advertised_cols,
                            advertised_rows,
                            outer_cols,
                            outer_rows,
                        )
                        || fg_is_tmux_or_screen(att).await
                    {
                        // Never inject raw ServerAck APC bytes into tmux/screen PTY stdin.
                        return;
                    }
                }
                self.nested_fg_was_non_shell = self.resolve_trusted_host_shell(att).await.is_none();
                self.last_fg_check_ms = self.now_ms();
                let action = self
                    .nested_relay
                    .handle_inner_message_from(msg, None, from_socket);
                if from_socket && self.nested_relay.has_socket_direct_hop() {
                    self.active_socket_conn_id = socket_conn_id;
                }
                apply_nested_relay_action(action, socket_conn_id, false, out);
                if self.nested_relay.has_active_session() {
                    out.persist_nested_hops = Some(self.persist_hops_snapshot());
                    self.sync_parser_intercept_state(out);
                }
                if self.shell_assist_enabled
                    && !(self.nested_relay.is_relay_active()
                        && self.nested_relay.active_hop_shell_assist_opt_in())
                    && self.last_host_shell_active != Some(false)
                {
                    self.last_host_shell_active = Some(false);
                    out.upstream_messages
                        .push(AnsiExtMessage::ShellAssistStatus {
                            active: false,
                            shell: ShellKind::Unknown,
                        });
                }
            }
            AnsiExtMessage::GridProbeBegin {
                session_nonce,
                probe_id,
                cols,
                rows,
            } => {
                if self.nested_relay.direct_session_nonce() == Some(session_nonce)
                    && (from_socket || !self.nested_relay.has_socket_direct_hop())
                {
                    self.pending_grid_probe = Some((session_nonce, probe_id, cols, rows));
                }
                let action = self
                    .nested_relay
                    .handle_inner_message_from(msg, None, from_socket);
                apply_nested_relay_action(action, socket_conn_id, false, out);
            }
            AnsiExtMessage::GridProbeEnd {
                session_nonce,
                probe_id,
            } => {
                let pending = self.pending_grid_probe.take();
                let snap_mirror = if let Some((p_nonce, p_id, cols, rows)) = pending
                    && p_nonce == session_nonce
                    && p_id == probe_id
                    && let Ok(Some(snap)) = att.snapshot_terminal().await
                    && detect_viewport_in_snapshot(&snap, probe_id, cols, rows).is_some()
                {
                    Some(mirror_from_snapshot(&snap))
                } else {
                    None
                };
                let suppress_pty = !from_socket
                    && (was_tmux_wrapped
                        || self.nested_relay.is_tmux_suspected()
                        || fg_is_tmux_or_screen(att).await);
                let mirror_ref = snap_mirror.as_ref().unwrap_or(&self.mirror);
                let action =
                    self.nested_relay
                        .handle_inner_message_from(msg, Some(mirror_ref), from_socket);
                apply_nested_relay_action(action, socket_conn_id, suppress_pty, out);
            }
            AnsiExtMessage::HistorySync { .. }
            | AnsiExtMessage::HistoryPage { .. }
            | AnsiExtMessage::CompletionCacheUpdate { .. } => {
                if self.nested_relay.has_active_session() {
                    // Nested OxSSH session: strictly obey the dual opt-in gate!
                    let action = self
                        .nested_relay
                        .handle_inner_message_from(msg, None, from_socket);
                    apply_nested_relay_action(action, socket_conn_id, false, out);
                } else if !from_socket
                    && self.shell_assist_enabled
                    && self.prober.is_hook_active()
                    && self.resolve_trusted_host_shell(att).await.is_some()
                {
                    // Direct local `.bashrc`/`.zshrc` hook emission (no nested beacon).
                    out.upstream_messages.push(msg);
                }
            }
            AnsiExtMessage::NestedScreenDiff { .. }
            | AnsiExtMessage::LinkMetricsHint { .. }
            | AnsiExtMessage::NestedSessionBegin { .. }
            | AnsiExtMessage::NestedTermState { .. } => {
                let action = self
                    .nested_relay
                    .handle_inner_message_from(msg, None, from_socket);
                let changed = !action.forward_upstream.is_empty();
                apply_nested_relay_action(action, socket_conn_id, false, out);
                if changed && self.nested_relay.has_active_session() {
                    out.persist_nested_hops = Some(self.persist_hops_snapshot());
                }
            }
            AnsiExtMessage::NestedSessionEnd { session_nonce } => {
                let was_direct = self.nested_relay.direct_session_nonce() == Some(session_nonce);
                let action = self.nested_relay.handle_inner_message_from(msg, None, from_socket);
                if was_direct && !self.nested_relay.has_active_session() {
                    self.nested_fg_was_non_shell = false;
                    self.last_host_shell_active = None;
                    if from_socket {
                        self.active_socket_conn_id = None;
                    }
                    self.sync_parser_intercept_state(out);
                    if self.shell_assist_enabled {
                        out.arm_fg_check_timer = Some(Duration::from_millis(25));
                    }
                }
                let changed = !action.forward_upstream.is_empty();
                apply_nested_relay_action(action, socket_conn_id, false, out);
                if changed {
                    out.persist_nested_hops = Some(self.persist_hops_snapshot());
                }
            }
            AnsiExtMessage::NestedAlert { .. } => {
                let action = self
                    .nested_relay
                    .handle_inner_message_from(msg, None, from_socket);
                apply_nested_relay_action(action, socket_conn_id, false, out);
            }
            AnsiExtMessage::NestedFeatureQuery { .. } => {
                let action = self
                    .nested_relay
                    .handle_inner_message_from(msg, None, from_socket);
                apply_nested_relay_action(action, socket_conn_id, false, out);
                if from_socket && self.nested_relay.has_active_session() {
                    out.persist_nested_hops = Some(self.persist_hops_snapshot());
                }
            }
            AnsiExtMessage::ShellAssistStatus { .. } => {
                if self.nested_relay.is_relay_active()
                    && self.nested_relay.active_hop_shell_assist_opt_in()
                    && (from_socket || !self.nested_relay.has_socket_direct_hop())
                {
                    self.last_host_shell_active = Some(true);
                    out.upstream_messages.push(msg);
                }
            }
            AnsiExtMessage::ServerAck { .. }
            | AnsiExtMessage::ViewportResolved { .. }
            | AnsiExtMessage::ShellHookRequestFull { .. }
            | AnsiExtMessage::HistoryPageRequest { .. }
            | AnsiExtMessage::NestedHostConfig { .. }
            | _ => {
                // Server-to-inner or client-to-server messages are not forwarded from PTY output.
            }
        }
    }
}
