use super::*;

impl ShellAssistController {
    /// Advance `PtyShellProber` once PTY output settles after an injected probe write.
    pub async fn handle_probe_settle(&mut self, att: &SessionAttachment) -> ShellAssistOutputs {
        let mut out = ShellAssistOutputs::default();
        if !self.is_shell_assist_enabled() {
            return out;
        }
        if !self.mirror_has_output
            && let Ok(Some(snap)) = att.snapshot_terminal().await
        {
            seed_mirror_from_snapshot(&mut self.mirror, &snap);
            self.mirror_has_output = true;
        }

        let actions = self.prober.on_pty_settled(&self.mirror, self.now_ms());
        self.apply_probe_actions(actions, &mut out);

        if !self.prober.is_probing() {
            let next_actions = self.prober.pump_next_probe(&self.mirror);
            self.apply_probe_actions(next_actions, &mut out);
        }
        if !self.prober.is_probing() {
            out.set_probe_suppression = Some(false);
        }
        out
    }

    /// Handle `OxMessage::ShellAssistPrefetch` from the client.
    ///
    /// Enforces hard caps: top-10 likely commands for prefix prefetch, max depth 2 for
    /// subcommands, strict level-1 stop rule for file paths. Uses root-verified out-of-band
    /// host shell helpers whenever available (zero PTY writes!), falling back to
    /// output-suppressed `PtyShellProber` only inside containers/nested SSH.
    pub async fn handle_prefetch(
        &mut self,
        prefix: String,
        is_filepath: bool,
        max_candidates: u16,
        max_depth: u8,
        att: &SessionAttachment,
    ) -> ShellAssistOutputs {
        let mut out = ShellAssistOutputs::default();
        if !self.is_shell_assist_enabled() {
            return out;
        }

        let max_cands = usize::from(max_candidates).clamp(1, MAX_PREFETCH_CANDIDATES);
        let is_path_query = is_filepath || looks_like_filepath_token(&prefix);
        let clamped_level = if is_path_query {
            1
        } else {
            max_depth.clamp(1, MAX_SUBCOMMAND_DEPTH)
        };

        // Prefer root-verified out-of-band shell helper (hook OR live host foreground shell)
        // so typing NEVER injects probe characters into the user's live PTY!
        if let Some((shell, bin_path, cwd)) = self.resolve_trusted_host_shell(att).await {
            self.last_fg_check_ms = self.now_ms();
            out.cancel_fg_check_timer = true;
            if cwd.is_some() && cwd != self.last_fg_cwd {
                self.last_fg_cwd = cwd.clone();
                self.prefetched_keys.clear();
            }
            if self.last_host_shell_active != Some(true) {
                self.last_host_shell_active = Some(true);
                out.upstream_messages
                    .push(AnsiExtMessage::ShellAssistStatus {
                        active: true,
                        shell,
                    });
            }
            if !prefix.contains(' ') && !is_path_query {
                // First-word typing: proactively prefetch level-1 subcommand completions for
                // the top likely commands matching `prefix` so pressing Space+Tab is instant!
                if prefix.len() >= 2 {
                    let top_cmds =
                        self.rank_host_likely_commands(&prefix, MAX_PROACTIVE_PREFIX_COMMANDS);
                    for cmd in top_cmds.into_iter().take(4) {
                        let sub_prefix = format!("{cmd} ");
                        if !self.record_prefetched_key(cwd.clone(), sub_prefix.clone()) {
                            continue;
                        }
                        if let Ok(cmd_spec) = build_trusted_completion_command(
                            shell,
                            &bin_path,
                            cwd.as_deref(),
                            &sub_prefix,
                            MAX_PREFETCH_CANDIDATES,
                        ) {
                            spawn_trusted_completion_task(
                                cmd_spec,
                                self.user_home_dir.clone(),
                                self.user_uid,
                                self.user_gid,
                                sub_prefix,
                                1,
                                false,
                                MAX_PREFETCH_CANDIDATES,
                                self.async_msg_tx.clone(),
                            );
                        }
                    }
                }
                if self.known_commands.is_empty()
                    && self.record_prefetched_key(cwd.clone(), prefix.clone())
                    && let Ok(cmd_spec) = build_trusted_completion_command(
                        shell,
                        &bin_path,
                        cwd.as_deref(),
                        &prefix,
                        max_cands,
                    )
                {
                    spawn_trusted_completion_task(
                        cmd_spec,
                        self.user_home_dir.clone(),
                        self.user_uid,
                        self.user_gid,
                        prefix,
                        1,
                        false,
                        max_cands,
                        self.async_msg_tx.clone(),
                    );
                }
                return out;
            }

            if !self.record_prefetched_key(cwd.clone(), prefix.clone()) {
                return out;
            }
            match build_trusted_completion_command(
                shell,
                &bin_path,
                cwd.as_deref(),
                &prefix,
                max_cands,
            ) {
                Ok(cmd) => {
                    spawn_trusted_completion_task(
                        cmd,
                        self.user_home_dir.clone(),
                        self.user_uid,
                        self.user_gid,
                        prefix,
                        clamped_level,
                        is_path_query,
                        max_cands,
                        self.async_msg_tx.clone(),
                    );
                    return out;
                }
                Err(err) => {
                    warn!(
                        error = %err,
                        binary = %bin_path.display(),
                        "trusted shell completion helper rejected; letting client fall back to remote shell"
                    );
                    out.upstream_messages
                        .push(AnsiExtMessage::CompletionCacheUpdate {
                            prefix,
                            level: clamped_level,
                            is_filepath: is_path_query,
                            candidates: Vec::new(),
                            exhausted: true,
                        });
                    return out;
                }
            }
        }

        // Foreground process is NOT a trusted host shell (e.g. nested `ssh server01`, `docker`,
        // `vim`, `btop`): NEVER inject `\t\t` probes into the live PTY! Tell the client to
        // suspend LocalReadline and hand off any pending Tab directly to the remote program.
        if !self.nested_relay.is_relay_active() {
            self.last_fg_check_ms = self.now_ms();
            out.cancel_fg_check_timer = true;
            if self.last_host_shell_active != Some(false) {
                self.last_host_shell_active = Some(false);
                out.upstream_messages
                    .push(AnsiExtMessage::ShellAssistStatus {
                        active: false,
                        shell: ShellKind::Unknown,
                    });
            }
            out.upstream_messages
                .push(AnsiExtMessage::CompletionCacheUpdate {
                    prefix,
                    level: clamped_level,
                    is_filepath: is_path_query,
                    candidates: Vec::new(),
                    exhausted: true,
                });
        }
        out
    }
}
