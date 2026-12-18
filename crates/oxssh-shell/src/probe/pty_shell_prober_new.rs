use super::*;

impl PtyShellProber {
    /// Create a new prober. `shell_assist_enabled` should default to `false`
    /// until the client explicitly opts in.
    #[must_use]
    pub fn new(config: ProbeConfig, shell_assist_enabled: bool) -> Self {
        Self {
            config,
            shell_assist_enabled,
            shell_kind: ShellKind::Unknown,
            hook_active: false,
            prompt_epoch: 0,
            prompt_prefix: String::new(),
            prompt_row: 0,
            phase: ProbePhase::Idle,
            first_output_ms: None,
            first_probe_rtt_ms: None,
            latency_ok: true,
            collected_up_history: Vec::new(),
            history: Vec::new(),
            command_freq: BTreeMap::new(),
            command_inventory: BTreeSet::new(),
            inventory_queue: VecDeque::new(),
            completion_queue: VecDeque::new(),
            probed_prefixes: BTreeSet::new(),
            fallback_seq: 1,
        }
    }

    /// Returns whether client opt-in shell assistance is enabled.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.shell_assist_enabled
    }

    /// Enable or disable shell assistance. Disabling aborts any active probe.
    pub fn set_enabled(&mut self, enabled: bool) -> Vec<ProbeAction> {
        self.shell_assist_enabled = enabled;
        if !enabled {
            self.on_user_input()
        } else {
            Vec::new()
        }
    }

    /// Returns `true` if a probe is currently in flight against the PTY.
    #[must_use]
    pub fn is_probing(&self) -> bool {
        !matches!(self.phase, ProbePhase::Idle)
    }

    /// Detected shell kind (`Bash`, `Zsh`, or `Unknown`).
    #[must_use]
    pub const fn shell_kind(&self) -> ShellKind {
        self.shell_kind
    }

    /// Measured RTT (ms) of the initial Up-arrow probe, if run.
    #[must_use]
    pub const fn first_probe_rtt_ms(&self) -> Option<u64> {
        self.first_probe_rtt_ms
    }

    /// Returns `true` when a `.bashrc`/`.zshrc` shell hook is active.
    #[must_use]
    pub const fn is_hook_active(&self) -> bool {
        self.hook_active
    }

    /// Harvested command history in chronological order (oldest first, newest last).
    #[must_use]
    pub fn history(&self) -> &[String] {
        &self.history
    }

    /// Discovered command inventory (from `a`..`z` double-tab probing and history).
    #[must_use]
    pub fn command_inventory(&self) -> &BTreeSet<String> {
        &self.command_inventory
    }

    /// Incorporate a [`AnsiExtMessage::ShellHookHello`] received from `.bashrc`/`.zshrc`.
    ///
    /// Marks hook mode active so redundant `a`..`z` TTY probing is skipped.
    pub fn on_shell_hook_hello(
        &mut self,
        shell: ShellKind,
        prompt_epoch: u64,
        recent_history: &[String],
    ) {
        self.hook_active = true;
        if shell != ShellKind::Unknown {
            self.shell_kind = shell;
        }
        self.prompt_epoch = prompt_epoch;
        self.inventory_queue.clear();
        for cmd in recent_history {
            self.record_history_entry(cmd);
        }
    }

    /// Record the timestamp of the first PTY output byte arriving after an injected
    /// probe write so RTT measures actual shell response latency rather than including
    /// the quiet settle window (`settle_timeout_ms`).
    pub fn note_pty_output(&mut self, now_ms: u64) {
        if self.is_probing() && self.first_output_ms.is_none() {
            self.first_output_ms = Some(now_ms);
        }
    }

    /// Immediately abort any in-flight PTY probe and yield to real user input.
    ///
    /// Emits cleanup bytes (`\x07\x15` for completion probes to dismiss any
    /// `Display all N possibilities? (y or n)` pager, or `\x1b>\x15` for history
    /// walks to return Bash/Zsh to the end of history without mutating entries).
    pub fn on_user_input(&mut self) -> Vec<ProbeAction> {
        let prev_phase = std::mem::replace(&mut self.phase, ProbePhase::Idle);
        self.first_output_ms = None;
        if matches!(prev_phase, ProbePhase::Idle) {
            return Vec::new();
        }
        self.collected_up_history.clear();
        let cleanup = match prev_phase {
            ProbePhase::AwaitingFirstUp { .. } | ProbePhase::WalkingHistory { .. } => {
                b"\x1b>\x15".to_vec()
            }
            ProbePhase::ProbingInventory { .. } | ProbePhase::ProbingCompletion { .. } => {
                b"\x07\x15".to_vec()
            }
            ProbePhase::HistoryFallbackRunning { .. } => b"\x03".to_vec(),
            ProbePhase::Idle => Vec::new(),
        };
        vec![ProbeAction::WritePty(cleanup), ProbeAction::YieldedToUser]
    }

    /// Start the initial idle prompt check and Up-arrow latency + history probe.
    pub fn begin_initial_probe(
        &mut self,
        mirror: &TerminalMirror,
        now_ms: u64,
    ) -> Vec<ProbeAction> {
        if !self.shell_assist_enabled || self.is_probing() {
            return Vec::new();
        }
        let snap = mirror.snapshot();
        let info = inspect_prompt(&snap);
        if !info.safe_to_probe {
            return Vec::new();
        }
        if self.shell_kind == ShellKind::Unknown && info.detected_shell_hint != ShellKind::Unknown {
            self.shell_kind = info.detected_shell_hint;
        }
        self.prompt_prefix = info.prompt_prefix;
        self.prompt_row = info.prompt_row;
        self.collected_up_history.clear();
        self.first_output_ms = None;
        self.phase = ProbePhase::AwaitingFirstUp { sent_ms: now_ms };

        vec![ProbeAction::WritePty(b"\x1b[A".to_vec())]
    }

    /// Enqueue `a`..`z` double-tab command inventory probing (only when enabled,
    /// latency is acceptable, and no shell hook is active).
    pub fn enqueue_command_inventory(&mut self) {
        if !self.shell_assist_enabled
            || !self.config.probe_command_inventory
            || self.hook_active
            || !self.latency_ok
        {
            return;
        }
        if self.inventory_queue.is_empty() {
            for letter in b'a'..=b'z' {
                self.inventory_queue.push_back(letter);
            }
        }
    }

    /// Rank up to `config.max_top_candidates` (default 10) most likely commands
    /// matching `prefix` by combining synced history frequency/recency with the
    /// indexed command inventory.
    #[must_use]
    pub fn rank_likely_commands(&self, prefix: &str) -> Vec<String> {
        let mut scores: BTreeMap<String, usize> = BTreeMap::new();

        // History commands: base frequency * 100 + recency bonus.
        for (idx, line) in self.history.iter().enumerate() {
            if let Some(cmd) = line.split_whitespace().next()
                && cmd.starts_with(prefix)
            {
                let freq = self.command_freq.get(cmd).copied().unwrap_or(1);
                let recency = idx + 1;
                let score = freq.saturating_mul(100).saturating_add(recency);
                let entry = scores.entry(cmd.to_owned()).or_insert(0);
                if score > *entry {
                    *entry = score;
                }
            }
        }

        // Command inventory fallback score.
        for cmd in &self.command_inventory {
            if cmd.starts_with(prefix) {
                scores.entry(cmd.clone()).or_insert(1);
            }
        }

        let mut ranked: Vec<(String, usize)> = scores.into_iter().collect();
        ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        ranked.truncate(self.config.max_top_candidates);
        ranked.into_iter().map(|(cmd, _)| cmd).collect()
    }
}
