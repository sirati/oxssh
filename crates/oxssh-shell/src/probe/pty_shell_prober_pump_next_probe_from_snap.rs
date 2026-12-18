use super::*;

impl PtyShellProber {
    pub(super) fn pump_next_probe_from_snap(&mut self, snap: &ScreenSnapshot) -> Vec<ProbeAction> {
        if !self.shell_assist_enabled || self.is_probing() {
            return Vec::new();
        }
        let info = inspect_prompt(snap);
        if !info.safe_to_probe {
            return Vec::new();
        }
        if self.prompt_prefix.is_empty() {
            self.prompt_prefix = info.prompt_prefix;
            self.prompt_row = info.prompt_row;
        }

        if let Some(task) = self.completion_queue.pop_front() {
            let mut bytes = task.prefix.as_bytes().to_vec();
            bytes.extend_from_slice(b"\t\t");
            self.phase = ProbePhase::ProbingCompletion {
                task,
                before_snap: Box::new(snap.clone()),
            };
            return vec![ProbeAction::WritePty(bytes)];
        }

        if !self.hook_active
            && self.latency_ok
            && let Some(letter) = self.inventory_queue.pop_front()
        {
            let bytes = vec![letter, b'\t', b'\t'];
            self.phase = ProbePhase::ProbingInventory {
                letter,
                before_snap: Box::new(snap.clone()),
            };
            return vec![ProbeAction::WritePty(bytes)];
        }

        Vec::new()
    }

    pub(super) fn start_history_fallback(&mut self, now_ms: u64) -> Vec<ProbeAction> {
        let seq = self.fallback_seq;
        self.fallback_seq = self.fallback_seq.wrapping_add(1);
        let sentinel_begin = format!("__OXH_B_{seq}__");
        let sentinel_end = format!("__OXH_E_{seq}__");
        let n = self.config.max_history.max(1);
        // Leading space leverages HISTCONTROL=ignorespace / HIST_IGNORE_SPACE.
        let cmd = match self.shell_kind {
            ShellKind::Zsh => {
                format!(" printf '{sentinel_begin}\\n'; fc -ln -{n}; printf '{sentinel_end}\\n'\r")
            }
            ShellKind::Bash | ShellKind::Unknown => format!(
                " printf '{sentinel_begin}\\n'; HISTTIMEFORMAT='' history {n}; printf '{sentinel_end}\\n'\r"
            ),
        };
        self.phase = ProbePhase::HistoryFallbackRunning {
            sentinel_begin,
            sentinel_end,
            started_ms: now_ms,
        };
        vec![ProbeAction::WritePty(cmd.into_bytes())]
    }

    pub(super) fn finish_up_history_walk(&mut self, _snap: &ScreenSnapshot) -> Vec<ProbeAction> {
        // `collected_up_history` was gathered newest -> oldest; reverse to chronological order.
        let mut chronological: Vec<String> = self.collected_up_history.drain(..).rev().collect();
        dedup_consecutive(&mut chronological);
        self.replace_history(chronological);
        self.prompt_epoch = self.prompt_epoch.saturating_add(1);
        self.phase = ProbePhase::Idle;

        vec![
            ProbeAction::WritePty(b"\x1b>\x15".to_vec()),
            ProbeAction::EmitMessage(AnsiExtMessage::HistorySync {
                epoch: self.prompt_epoch,
                total_available: self.history.len(),
                entries: self.history.clone(),
                incremental: false,
            }),
        ]
    }

    pub(super) fn extract_current_command_line(&self, snap: &ScreenSnapshot) -> String {
        let prompt_end_col = self.prompt_prefix.chars().count() as u16;
        let row = snap.cursor.row;
        let row_pref = raw_row_prefix(snap, row, prompt_end_col);
        if row_pref == self.prompt_prefix {
            return row_text_after_col(snap, row, prompt_end_col);
        }
        // Fallback: strip trimmed prompt prefix if cursor moved to another row.
        let full = snap.row_text(row);
        let trim_pref = self.prompt_prefix.trim_end();
        if !trim_pref.is_empty()
            && let Some(rest) = full.strip_prefix(trim_pref)
        {
            return rest.to_owned();
        }
        String::new()
    }

    pub(super) fn record_history_entry(&mut self, entry: &str) {
        let Some(trimmed) = crate::shell_init::history_command(entry) else {
            return;
        };
        if self.history.last().is_some_and(|last| last == trimmed) {
            return;
        }
        self.history.push(trimmed.to_owned());
        if let Some(cmd) = trimmed.split_whitespace().next() {
            *self.command_freq.entry(cmd.to_owned()).or_insert(0) += 1;
            self.command_inventory.insert(cmd.to_owned());
        }
        if self.history.len() > self.config.max_history {
            let excess = self.history.len() - self.config.max_history;
            self.history.drain(0..excess);
        }
    }

    pub(super) fn replace_history(&mut self, entries: Vec<String>) {
        self.history.clear();
        self.command_freq.clear();
        for entry in entries {
            self.record_history_entry(&entry);
        }
    }
}

pub(super) fn dedup_consecutive(items: &mut Vec<String>) {
    items.dedup();
}

pub(super) fn collect_mirror_lines(mirror: &TerminalMirror) -> Vec<String> {
    let mut lines = mirror.scrollback_lines(4096);
    let snap = mirror.snapshot();
    for r in 0..snap.rows {
        lines.push(snap.row_text(r));
    }
    lines
}

/// Single-owner lock-free Tokio actor driving [`PtyShellProber`] over `mpsc` channels.
pub async fn drive_pty_probe(
    config: ProbeConfig,
    shell_assist_enabled: bool,
    initial_size: WindowSize,
    mut cmd_rx: mpsc::Receiver<ProberDriverCommand>,
    pty_write_tx: mpsc::Sender<Vec<u8>>,
    msg_tx: mpsc::Sender<AnsiExtMessage>,
) {
    let settle_delay = Duration::from_millis(config.settle_timeout_ms.max(1));
    let mut mirror = TerminalMirror::new(initial_size);
    let mut prober = PtyShellProber::new(config, shell_assist_enabled);
    let started = Instant::now();

    let mut settle_pending = false;
    let settle_sleep = tokio::time::sleep(settle_delay);
    tokio::pin!(settle_sleep);

    loop {
        tokio::select! {
            maybe_cmd = cmd_rx.recv() => {
                let Some(cmd) = maybe_cmd else {
                    break;
                };
                let now_ms = started.elapsed().as_millis() as u64;
                let actions = match cmd {
                    ProberDriverCommand::PtyOutput(bytes) => {
                        mirror.feed(&bytes);
                        if prober.is_probing() {
                            prober.note_pty_output(now_ms);
                            settle_pending = true;
                            settle_sleep.as_mut().reset(tokio::time::Instant::now() + settle_delay);
                        }
                        Vec::new()
                    }
                    ProberDriverCommand::UserInput => {
                        settle_pending = false;
                        prober.on_user_input()
                    }
                    ProberDriverCommand::Prefetch(hint) => {
                        prober.enqueue_prefetch(hint);
                        prober.pump_next_probe(&mirror)
                    }
                    ProberDriverCommand::ShellHookHello { shell, prompt_epoch, recent_history } => {
                        prober.on_shell_hook_hello(shell, prompt_epoch, &recent_history);
                        Vec::new()
                    }
                    ProberDriverCommand::Resize(size) => {
                        mirror.resize(size);
                        Vec::new()
                    }
                    ProberDriverCommand::SetEnabled(en) => {
                        if !en {
                            settle_pending = false;
                        }
                        prober.set_enabled(en)
                    }
                    ProberDriverCommand::TriggerInitialProbe => {
                        prober.begin_initial_probe(&mirror, now_ms)
                    }
                    ProberDriverCommand::TriggerCommandInventory => {
                        prober.enqueue_command_inventory();
                        prober.pump_next_probe(&mirror)
                    }
                    ProberDriverCommand::Shutdown => break,
                };
                dispatch_probe_actions(actions, &pty_write_tx, &msg_tx).await;
            }
            () = &mut settle_sleep, if settle_pending => {
                settle_pending = false;
                let now_ms = started.elapsed().as_millis() as u64;
                let mut actions = prober.on_pty_settled(&mirror, now_ms);
                if !prober.is_probing() {
                    actions.extend(prober.pump_next_probe(&mirror));
                }
                dispatch_probe_actions(actions, &pty_write_tx, &msg_tx).await;
            }
        }
    }
}

pub(super) async fn dispatch_probe_actions(
    actions: Vec<ProbeAction>,
    pty_write_tx: &mpsc::Sender<Vec<u8>>,
    msg_tx: &mpsc::Sender<AnsiExtMessage>,
) {
    for action in actions {
        match action {
            ProbeAction::WritePty(bytes) => {
                let _ = pty_write_tx.send(bytes).await;
            }
            ProbeAction::EmitMessage(msg) => {
                let _ = msg_tx.send(msg).await;
            }
            ProbeAction::ProbeAbortedSlow { .. } | ProbeAction::YieldedToUser => {}
        }
    }
}
