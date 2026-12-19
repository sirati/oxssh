use super::*;

impl ShellAssistController {
    /// Construct a new per-session controller.
    ///
    /// When `cfg.shell_assist_enabled == false && cfg.nested_passthrough_enabled == false`
    /// (or `!cfg.is_pty`), the controller is strictly dormant with zero probing or interception.
    pub fn new(cfg: ShellAssistSessionConfig) -> Self {
        let is_pty = cfg.is_pty;
        let shell_assist_enabled = is_pty && cfg.shell_assist_enabled;
        let nested_passthrough_enabled = is_pty && cfg.nested_passthrough_enabled;
        let max_history = cfg.max_history.clamp(1, 50_000);
        let probe_cfg = ProbeConfig {
            max_history,
            max_top_candidates: MAX_PREFETCH_CANDIDATES,
            max_subcommand_depth: MAX_SUBCOMMAND_DEPTH,
            ..ProbeConfig::default()
        };
        let settle_timeout = Duration::from_millis(probe_cfg.settle_timeout_ms.max(1));
        let mut nested_relay = NestedRelayState::new(
            nested_passthrough_enabled,
            clamp_u16(cfg.initial_size.cols),
            clamp_u16(cfg.initial_size.rows),
            max_history,
        );
        match cfg.bandwidth_tier {
            BandwidthTier::Fast => {
                nested_relay.update_link_metrics(10, 0);
            }
            BandwidthTier::Medium => {
                nested_relay.update_link_metrics(100, 0);
            }
            BandwidthTier::Slow => {
                nested_relay.update_link_metrics(400, 0);
            }
        }
        let (async_msg_tx, async_msg_rx) = mpsc::channel(64);
        Self {
            is_pty,
            shell_assist_enabled,
            nested_passthrough_enabled,
            max_history,
            bandwidth_tier: cfg.bandwidth_tier,
            enable_zstd: cfg.enable_zstd,
            default_cwd: cfg.default_cwd,
            user_home_dir: cfg.user_home_dir,
            user_uid: cfg.user_uid,
            user_gid: cfg.user_gid,
            started_at: Instant::now(),
            settle_timeout,
            parser: AnsiExtStreamParser::new(shell_assist_enabled || nested_passthrough_enabled),
            nested_relay,
            prober: PtyShellProber::new(probe_cfg, shell_assist_enabled),
            mirror: TerminalMirror::new(cfg.initial_size),
            mirror_has_output: false,
            initial_probe_started: false,
            pending_grid_probe: None,
            verified_hook_binary: None,
            hook_cwd: None,
            full_hook_history_fetched: false,
            prefetched_keys: HashMap::new(),
            last_host_shell_active: None,
            last_fg_cwd: None,
            last_fg_check_ms: 0,
            history_commands: Vec::new(),
            full_history: Vec::new(),
            recent_hook_commands: Vec::new(),
            known_commands: Vec::new(),
            async_msg_tx,
            async_msg_rx,
        }
    }

    /// Returns `true` when either `ShellAssist` or `NestedTerminalPassthrough` is opted in on a PTY.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.is_pty && (self.shell_assist_enabled || self.nested_passthrough_enabled)
    }

    /// Returns `true` when `ShellAssist` is currently enabled on this PTY session.
    #[must_use]
    pub const fn is_shell_assist_enabled(&self) -> bool {
        self.is_pty && self.shell_assist_enabled
    }

    /// Returns `true` when outer `NestedTerminalPassthrough` is enabled on this PTY session.
    #[must_use]
    pub const fn is_nested_passthrough_enabled(&self) -> bool {
        self.is_pty && self.nested_passthrough_enabled
    }

    /// Returns `true` when BOTH outer and inner nested sessions have opted into relay.
    #[must_use]
    pub const fn is_nested_relay_active(&self) -> bool {
        self.nested_relay.is_relay_active()
    }

    /// Returns `true` if a server-side `PtyShellProber` step is currently in flight.
    #[must_use]
    pub fn is_probing(&self) -> bool {
        self.is_pty && self.prober.is_probing()
    }

    /// Returns `true` if an idle initial PTY probe should be scheduled.
    #[must_use]
    pub fn should_schedule_idle_probe(&self) -> bool {
        self.is_pty
            && self.shell_assist_enabled
            && !self.prober.is_hook_active()
            && !self.prober.is_probing()
            && !self.initial_probe_started
    }

    /// Whether zstd compression is enabled for `OxMessage::ShellAssistPayload`.
    #[must_use]
    pub const fn enable_zstd(&self) -> bool {
        self.enable_zstd
    }

    /// Verified hook binary path, if a `ShellHookHello` reported a trusted system shell.
    #[must_use]
    pub fn verified_hook_binary(&self) -> Option<(ShellKind, &Path)> {
        self.verified_hook_binary
            .as_ref()
            .map(|(k, p)| (*k, p.as_path()))
    }

    /// Receive the next asynchronously computed message from a root-verified helper task.
    pub async fn recv_async_message(&mut self) -> Option<AnsiExtMessage> {
        match self.async_msg_rx.recv().await? {
            AsyncAssistEvent::Wire(msg) => Some(msg),
            AsyncAssistEvent::FullHistory { epoch, entries } => {
                let total_available = entries.len();
                let initial_len = self.max_history.min(total_available);
                let initial_tail = entries[total_available - initial_len..].to_vec();
                self.full_history = entries;
                Some(AnsiExtMessage::HistorySync {
                    epoch,
                    total_available,
                    entries: initial_tail,
                    incremental: false,
                })
            }
        }
    }

    /// Update link metrics and recompute the active [`BandwidthTier`].
    pub fn update_link_metrics(&mut self, rtt_ms: u32, loss_ppm: u32) {
        self.bandwidth_tier = self.nested_relay.update_link_metrics(rtt_ms, loss_ppm);
    }

    /// Handle inbound `OxMessage::ShellAssistConfig` from the client.
    pub fn handle_config(
        &mut self,
        enabled: bool,
        nested_passthrough: bool,
        max_history: u32,
    ) -> ShellAssistOutputs {
        let mut out = ShellAssistOutputs::default();
        if !self.is_pty {
            return out;
        }

        let prev_assist = self.shell_assist_enabled;
        self.shell_assist_enabled = enabled;
        self.nested_passthrough_enabled = nested_passthrough;
        if max_history > 0 {
            self.max_history = (max_history as usize).clamp(1, 50_000);
        }

        let intercept = self.shell_assist_enabled || self.nested_passthrough_enabled;
        let flushed = self.parser.set_intercept_enabled(intercept);
        if !flushed.is_empty() {
            out.clean_pty_bytes.extend_from_slice(&flushed);
        }

        self.nested_relay
            .set_outer_opt_in(self.nested_passthrough_enabled);

        let probe_actions = self.prober.set_enabled(self.shell_assist_enabled);
        self.apply_probe_actions(probe_actions, &mut out);

        if !prev_assist && self.shell_assist_enabled && !self.prober.is_hook_active() {
            self.initial_probe_started = false;
        }
        if !self.shell_assist_enabled {
            self.last_host_shell_active = None;
            self.prefetched_keys.clear();
            out.cancel_settle_timer = true;
            out.cancel_fg_check_timer = true;
        }
        out
    }

    /// Handle terminal resize (`OxMessage::WindowChange`).
    pub fn handle_resize(&mut self, size: WindowSize) {
        if !self.is_pty {
            return;
        }
        self.mirror.resize(size);
        self.nested_relay
            .update_outer_size(clamp_u16(size.cols), clamp_u16(size.rows));
    }

    /// Observe an asynchronously produced message before sending it to the client so
    /// the controller can rank likely commands from real synced history and inventory.
    pub fn observe_async_message(&mut self, msg: &AnsiExtMessage) {
        match msg {
            AnsiExtMessage::HistorySync {
                entries,
                incremental,
                ..
            } => {
                if !incremental {
                    self.history_commands.clear();
                }
                for entry in entries {
                    if let Some(cmd) = entry.split_whitespace().next()
                        && !cmd.is_empty()
                    {
                        self.history_commands.push(cmd.to_owned());
                    }
                }
                if !incremental {
                    for cmd in &self.recent_hook_commands {
                        self.history_commands.push(cmd.clone());
                    }
                }
                if self.history_commands.len() > self.max_history {
                    let excess = self.history_commands.len() - self.max_history;
                    self.history_commands.drain(0..excess);
                }
            }
            AnsiExtMessage::CompletionCacheUpdate {
                prefix, candidates, ..
            } if prefix.is_empty() => {
                self.known_commands = candidates.iter().map(|c| c.text.clone()).collect();
            }
            _ => {}
        }
    }

    /// Resolve a root-verified host shell binary (`bash` or `zsh`) and its live working
    /// directory either from an explicit `.bashrc`/`.zshrc` hook or by inspecting the
    /// PTY's live foreground process group in the same mount/PID namespace.
    ///
    /// Returns `None` whenever the foreground process is NOT a trusted host shell
    /// (e.g. `vim`, `htop`, `ssh`, `docker`, or a shell inside a container/namespace).
    pub(super) async fn resolve_trusted_host_shell(
        &self,
        att: &SessionAttachment,
    ) -> Option<(ShellKind, PathBuf, Option<PathBuf>)> {
        self.resolve_trusted_host_shell_with_histfile(att)
            .await
            .map(|(shell, bin, cwd, _)| (shell, bin, cwd))
    }

    pub(super) async fn resolve_trusted_host_shell_with_histfile(
        &self,
        att: &SessionAttachment,
    ) -> Option<(ShellKind, PathBuf, Option<PathBuf>, Option<PathBuf>)> {
        // A hook authenticates a binary path, not continued ownership of the PTY.
        // In particular, a nested ssh client may now own the same terminal.
        let fg = att.foreground_process_info().await.ok().flatten()?;
        if !fg.same_namespace {
            return None;
        }
        let fname = fg.exe.file_name().and_then(|s| s.to_str())?;
        let shell = if fname.eq_ignore_ascii_case("bash") {
            ShellKind::Bash
        } else if fname.eq_ignore_ascii_case("zsh") {
            ShellKind::Zsh
        } else {
            return None;
        };
        let canonical = verify_trusted_shell_binary(&fg.exe).ok()?;
        let histfile = read_process_histfile(fg.pid);
        let cwd = fg
            .cwd
            .or_else(|| {
                self.verified_hook_binary
                    .as_ref()
                    .filter(|(kind, path)| *kind == shell && *path == canonical)
                    .and(self.hook_cwd.clone())
            })
            .or_else(|| self.default_cwd.clone());
        Some((shell, canonical, cwd, histfile))
    }
}
