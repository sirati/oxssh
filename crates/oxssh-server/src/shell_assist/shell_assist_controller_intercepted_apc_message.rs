use super::*;

impl ShellAssistController {
    pub(super) async fn handle_intercepted_apc_message(
        &mut self,
        msg: AnsiExtMessage,
        att: &SessionAttachment,
        out: &mut ShellAssistOutputs,
    ) {
        match msg {
            AnsiExtMessage::ShellHookHello {
                shell,
                shell_binary_path,
                cwd,
                prompt_epoch,
                recent_history,
            } => {
                if !self.shell_assist_enabled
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
            AnsiExtMessage::ClientBeacon { .. } => {
                let action = self.nested_relay.handle_inner_message(msg, None);
                apply_nested_relay_action(action, out);
            }
            AnsiExtMessage::GridProbeBegin {
                session_nonce,
                probe_id,
                cols,
                rows,
            } => {
                self.pending_grid_probe = Some((session_nonce, probe_id, cols, rows));
                let action = self.nested_relay.handle_inner_message(msg, None);
                apply_nested_relay_action(action, out);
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
                let mirror_ref = snap_mirror.as_ref().unwrap_or(&self.mirror);
                let action = self
                    .nested_relay
                    .handle_inner_message(msg, Some(mirror_ref));
                apply_nested_relay_action(action, out);
            }
            AnsiExtMessage::HistorySync { .. }
            | AnsiExtMessage::HistoryPage { .. }
            | AnsiExtMessage::CompletionCacheUpdate { .. } => {
                if self.nested_relay.hop_depth() > 0 {
                    // Nested OxSSH session: strictly obey the dual opt-in gate!
                    let action = self.nested_relay.handle_inner_message(msg, None);
                    apply_nested_relay_action(action, out);
                } else if self.shell_assist_enabled
                    && self.prober.is_hook_active()
                    && self.resolve_trusted_host_shell(att).await.is_some()
                {
                    // Direct local `.bashrc`/`.zshrc` hook emission (no nested beacon).
                    out.upstream_messages.push(msg);
                }
            }
            AnsiExtMessage::NestedScreenDiff { .. } | AnsiExtMessage::LinkMetricsHint { .. } => {
                let action = self.nested_relay.handle_inner_message(msg, None);
                apply_nested_relay_action(action, out);
            }
            AnsiExtMessage::ServerAck { .. }
            | AnsiExtMessage::ViewportResolved { .. }
            | AnsiExtMessage::ShellHookRequestFull { .. }
            | AnsiExtMessage::HistoryPageRequest { .. }
            | AnsiExtMessage::ShellAssistStatus { .. } => {
                // Server-to-inner messages are not forwarded upstream.
            }
        }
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
