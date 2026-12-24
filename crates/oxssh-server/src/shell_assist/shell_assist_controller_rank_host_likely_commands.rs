use super::*;

impl ShellAssistController {
    /// Rank up to `limit` most likely commands matching `prefix` using synced host
    /// history frequency/recency plus the system command inventory.
    pub(super) fn rank_host_likely_commands(&self, prefix: &str, limit: usize) -> Vec<String> {
        let mut scores: BTreeMap<&str, usize> = BTreeMap::new();
        for (idx, cmd) in self.history_commands.iter().enumerate() {
            if cmd.starts_with(prefix) {
                let entry = scores.entry(cmd.as_str()).or_insert(0);
                *entry = entry.saturating_add(100 + idx);
            }
        }
        for cmd in &self.known_commands {
            if cmd.starts_with(prefix) {
                scores.entry(cmd.as_str()).or_insert(1);
            }
        }
        let mut ranked: Vec<(&str, usize)> = scores.into_iter().collect();
        ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
        ranked.truncate(limit);
        ranked.into_iter().map(|(c, _)| c.to_owned()).collect()
    }

    pub(super) fn record_prefetched_key(&mut self, cwd: Option<PathBuf>, prefix: String) -> bool {
        let now = self.now_ms();
        let key = (cwd, prefix);
        if let Some(&prev_ms) = self.prefetched_keys.get(&key)
            && now.saturating_sub(prev_ms) < PREFETCH_DEDUP_TTL_MS
        {
            return false;
        }
        if self.prefetched_keys.len() >= MAX_PREFETCH_DEDUP_KEYS {
            self.prefetched_keys.clear();
        }
        self.prefetched_keys.insert(key, now);
        true
    }

    /// Inspect the PTY's live foreground process and notify the client whenever
    /// ownership transitions between a trusted host `bash`/`zsh` (or opted-in nested
    /// OxSSH relay) and another program (such as `ssh`, `vim`, `btop`, `gpu-run`, `docker`).
    pub async fn sync_foreground_shell_status(
        &mut self,
        att: &SessionAttachment,
        force: bool,
    ) -> ShellAssistOutputs {
        let mut out = ShellAssistOutputs::default();
        if !self.is_shell_assist_enabled()
            && (!self.nested_relay.has_active_session() || self.nested_relay.has_socket_direct_hop())
        {
            return out;
        }
        let now = self.now_ms();
        let elapsed = now.saturating_sub(self.last_fg_check_ms);
        let nested_only = !self.is_shell_assist_enabled() && self.nested_relay.has_active_session();
        // Releasing ownership must precede the child's first output. Only
        // reacquiring it (or polling an APC-only nested hop) can wait.
        if !force
            && elapsed < FG_CHECK_MIN_INTERVAL_MS
            && (self.last_host_shell_active == Some(false) || nested_only)
        {
            if self.last_host_shell_active == Some(false)
                || (self.nested_relay.has_active_session()
                    && !self.nested_relay.has_socket_direct_hop())
            {
                let remaining = FG_CHECK_MIN_INTERVAL_MS.saturating_sub(elapsed).max(1);
                out.arm_fg_check_timer = Some(Duration::from_millis(remaining));
            }
            return out;
        }
        self.last_fg_check_ms = now;
        out.cancel_fg_check_timer = true;

        let host_shell = self.resolve_trusted_host_shell(att).await;
        if self.nested_relay.has_active_session() && !self.nested_relay.has_socket_direct_hop() {
            if host_shell.is_none() {
                self.nested_fg_was_non_shell = true;
            } else if self.nested_fg_was_non_shell {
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
                }
            }
        }
        if !self.is_shell_assist_enabled() {
            return out;
        }

        // A shell-looking prompt cannot establish which machine owns its history.
        let (active, shell, cwd) = if self.nested_relay.is_relay_active()
            && self.nested_relay.active_hop_shell_assist_opt_in()
        {
            (true, ShellKind::Unknown, None)
        } else if self.nested_relay.has_active_session() {
            (false, ShellKind::Unknown, None)
        } else if let Some((shell, _bin, cwd)) = host_shell {
            (true, shell, cwd)
        } else {
            (false, ShellKind::Unknown, None)
        };

        if active && cwd.is_some() && cwd != self.last_fg_cwd {
            self.last_fg_cwd = cwd;
            self.prefetched_keys.clear();
        }

        if self.last_host_shell_active != Some(active) {
            self.last_host_shell_active = Some(active);
            out.upstream_messages
                .push(AnsiExtMessage::ShellAssistStatus { active, shell });
        }
        out
    }

    /// Handle raw PTY bytes captured while probe suppression is active so `PtyShellProber`
    /// receives live output AND nested APC beacons arriving during probing are not dropped.
    pub async fn handle_probe_pty_bytes(
        &mut self,
        raw_bytes: &[u8],
        att: &SessionAttachment,
    ) -> ShellAssistOutputs {
        let mut out = ShellAssistOutputs::default();
        if !self.is_shell_assist_enabled() || raw_bytes.is_empty() {
            return out;
        }
        let (clean, messages) = self.parser.feed_tagged(raw_bytes);
        if !clean.is_empty() {
            self.mirror.feed(&clean);
            self.mirror_has_output = true;
            if self.prober.is_probing() {
                self.prober.note_pty_output(self.now_ms());
                out.arm_settle_timer = Some(self.settle_timeout);
            }
        }
        for (msg, was_tmux_wrapped) in messages {
            self.handle_intercepted_message(msg, None, was_tmux_wrapped, att, &mut out)
                .await;
        }
        out
    }

    /// Handle inbound `OxMessage::SessionInput` from the user: immediately abort any
    /// active PTY probe and emit cleanup bytes before forwarding the real keystroke.
    pub fn handle_user_input(&mut self) -> ShellAssistOutputs {
        let mut out = ShellAssistOutputs::default();
        if !self.is_pty || !self.prober.is_probing() {
            return out;
        }
        let actions = self.prober.on_user_input();
        self.apply_probe_actions(actions, &mut out);
        out.cancel_settle_timer = true;
        out.set_probe_suppression = Some(false);
        out
    }

    /// Process raw PTY stdout bytes.
    ///
    /// When dormant (`!is_active()`), returns `raw_bytes` completely unmodified with zero
    /// APC scanning and zero side effects.
    pub async fn handle_pty_output(
        &mut self,
        raw_bytes: &[u8],
        att: &SessionAttachment,
    ) -> ShellAssistOutputs {
        let mut out = ShellAssistOutputs::default();
        if !self.is_active() {
            out.clean_pty_bytes = raw_bytes.to_vec();
            return out;
        }

        let (clean, messages) = self.parser.feed_tagged(raw_bytes);
        if !clean.is_empty() {
            self.mirror.feed(&clean);
            self.mirror_has_output = true;
            if self.prober.is_probing() {
                self.prober.note_pty_output(self.now_ms());
                out.arm_settle_timer = Some(self.settle_timeout);
            }
        }
        out.clean_pty_bytes = clean;

        for (msg, was_tmux_wrapped) in messages {
            self.handle_intercepted_message(msg, None, was_tmux_wrapped, att, &mut out)
                .await;
        }
        out
    }

    /// Run an idle prompt inspection against `att.snapshot_terminal()` and initialize
    /// history + command inventory discovery.
    ///
    /// When the PTY's foreground process is a root-verified host `bash` or `zsh` in the
    /// same namespace, runs out-of-band trusted read-only helpers with ZERO bytes written
    /// to the live PTY. Falls back to output-suppressed `PtyShellProber` only for shells
    /// running inside containers, VMs, or nested plain SSH sessions.
    pub async fn handle_idle_probe_tick(&mut self, att: &SessionAttachment) -> ShellAssistOutputs {
        let mut out = ShellAssistOutputs::default();
        if !self.should_schedule_idle_probe() {
            return out;
        }

        let Ok(Some(snap)) = att.snapshot_terminal().await else {
            return out;
        };
        let info = inspect_prompt(&snap);
        if !info.safe_to_probe {
            debug!(
                alt_screen = info.is_alt_screen,
                password = info.is_password_like,
                repl = info.is_non_shell_repl,
                cursor_visible = info.cursor_visible,
                "skipping opt-in PTY probe on unsafe/non-shell prompt"
            );
            return out;
        }

        self.initial_probe_started = true;

        // Fast zero-PTY-pollution path for trusted host bash/zsh!
        if let Some((shell, canonical, cwd, histfile)) =
            self.resolve_trusted_host_shell_with_histfile(att).await
        {
            self.last_fg_check_ms = self.now_ms();
            out.cancel_fg_check_timer = true;
            self.last_fg_cwd = cwd;
            if self.last_host_shell_active != Some(true) {
                self.last_host_shell_active = Some(true);
                out.upstream_messages
                    .push(AnsiExtMessage::ShellAssistStatus {
                        active: true,
                        shell,
                    });
            }
            let limit = FULL_HISTORY_LOAD_CAP;
            if !self.full_hook_history_fetched
                && let Ok(hist_cmd) =
                    build_trusted_history_command(shell, &canonical, histfile.as_deref(), limit)
            {
                self.full_hook_history_fetched = true;
                spawn_trusted_history_task(
                    hist_cmd,
                    self.user_home_dir.clone(),
                    self.user_uid,
                    self.user_gid,
                    1,
                    limit,
                    self.async_msg_tx.clone(),
                );
            }
            if let Ok(inv_cmd) =
                build_trusted_command_inventory_command(shell, &canonical, MAX_COMMAND_INVENTORY)
            {
                spawn_trusted_completion_task(
                    inv_cmd,
                    self.user_home_dir.clone(),
                    self.user_uid,
                    self.user_gid,
                    String::new(),
                    1,
                    false,
                    MAX_COMMAND_INVENTORY,
                    self.async_msg_tx.clone(),
                );
            }
            return out;
        }

        // Keep native keyboard navigation and search on the foreground PTY.
        // Never re-enable the host cache just because the child printed a prompt.
        self.sync_foreground_shell_status(att, true).await
    }
}
