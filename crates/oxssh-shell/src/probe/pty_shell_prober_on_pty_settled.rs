use super::*;

impl PtyShellProber {
    /// Advance the state machine when PTY output has settled after the last probe write.
    pub fn on_pty_settled(&mut self, mirror: &TerminalMirror, now_ms: u64) -> Vec<ProbeAction> {
        if !self.shell_assist_enabled {
            return Vec::new();
        }

        let snap = mirror.snapshot();
        if snap.alt_screen {
            self.phase = ProbePhase::Idle;
            return Vec::new();
        }

        let phase = std::mem::replace(&mut self.phase, ProbePhase::Idle);
        let observed_first_ms = self.first_output_ms.take();
        match phase {
            ProbePhase::Idle => self.pump_next_probe_from_snap(&snap),
            ProbePhase::AwaitingFirstUp { sent_ms } => {
                let rtt_ms = observed_first_ms.unwrap_or(now_ms).saturating_sub(sent_ms);
                self.first_probe_rtt_ms = Some(rtt_ms);

                if rtt_ms > self.config.max_step_latency_ms {
                    self.latency_ok = false;
                    let mut actions = vec![
                        ProbeAction::WritePty(b"\x1b>\x15".to_vec()),
                        ProbeAction::ProbeAbortedSlow { rtt_ms },
                    ];
                    if self.config.allow_history_command_fallback {
                        let cmd_actions = self.start_history_fallback(now_ms);
                        actions.extend(cmd_actions);
                    }
                    return actions;
                }

                self.latency_ok = true;
                let recalled = self.extract_current_command_line(&snap);
                if recalled.is_empty() {
                    return self.finish_up_history_walk(&snap);
                }

                self.collected_up_history.push(recalled.clone());
                if self.collected_up_history.len() >= self.config.max_history {
                    return self.finish_up_history_walk(&snap);
                }

                self.first_output_ms = None;
                self.phase = ProbePhase::WalkingHistory {
                    sent_ms: now_ms,
                    started_ms: sent_ms,
                    last_line: recalled,
                };
                vec![ProbeAction::WritePty(b"\x1b[A".to_vec())]
            }
            ProbePhase::WalkingHistory {
                sent_ms,
                started_ms,
                last_line,
            } => {
                let step_rtt = observed_first_ms.unwrap_or(now_ms).saturating_sub(sent_ms);
                let elapsed = now_ms.saturating_sub(started_ms);
                let recalled = self.extract_current_command_line(&snap);

                // Stop at end of history (empty or identical consecutive line),
                // step latency spike, max_history, or overall budget.
                if recalled.is_empty() || recalled == last_line {
                    return self.finish_up_history_walk(&snap);
                }

                self.collected_up_history.push(recalled.clone());

                if self.collected_up_history.len() >= self.config.max_history
                    || step_rtt > self.config.max_step_latency_ms.saturating_mul(3)
                    || elapsed >= self.config.max_history_budget_ms
                {
                    return self.finish_up_history_walk(&snap);
                }

                self.first_output_ms = None;
                self.phase = ProbePhase::WalkingHistory {
                    sent_ms: now_ms,
                    started_ms,
                    last_line: recalled,
                };
                vec![ProbeAction::WritePty(b"\x1b[A".to_vec())]
            }
            ProbePhase::HistoryFallbackRunning {
                sentinel_begin,
                sentinel_end,
                started_ms,
            } => {
                let lines = collect_mirror_lines(mirror);
                if let Some(begin_idx) = lines.iter().position(|l| l.trim() == sentinel_begin)
                    && let Some(rel_end) = lines[begin_idx + 1..]
                        .iter()
                        .position(|l| l.trim() == sentinel_end)
                {
                    let body = lines[begin_idx + 1..begin_idx + 1 + rel_end].join("\n");
                    let parsed = parse_hook_history_output(&body, self.config.max_history);
                    self.replace_history(parsed);
                    self.prompt_epoch = self.prompt_epoch.saturating_add(1);
                    return vec![ProbeAction::EmitMessage(AnsiExtMessage::HistorySync {
                        epoch: self.prompt_epoch,
                        total_available: self.history.len(),
                        entries: self.history.clone(),
                        incremental: false,
                    })];
                }
                if now_ms.saturating_sub(started_ms) < self.config.max_history_budget_ms {
                    self.phase = ProbePhase::HistoryFallbackRunning {
                        sentinel_begin,
                        sentinel_end,
                        started_ms,
                    };
                }
                Vec::new()
            }
            ProbePhase::ProbingInventory {
                letter,
                before_snap,
            } => {
                let sent = format!("{}", letter as char);
                let pager = has_completion_pager_prompt(&snap);
                let cands =
                    parse_tab_completion_output(&before_snap, &snap, &self.prompt_prefix, &sent);
                for cand in cands {
                    let cmd = cand.text.trim_end_matches('/');
                    if !cmd.is_empty() {
                        self.command_inventory.insert(cmd.to_owned());
                    }
                }
                let clear_bytes = if pager {
                    b"n\x07\x15".to_vec()
                } else {
                    b"\x15".to_vec()
                };
                vec![ProbeAction::WritePty(clear_bytes)]
            }
            ProbePhase::ProbingCompletion { task, before_snap } => {
                let pager = has_completion_pager_prompt(&snap);
                let mut cands = parse_tab_completion_output(
                    &before_snap,
                    &snap,
                    &self.prompt_prefix,
                    &task.prefix,
                );
                let clear_bytes = if pager {
                    b"n\x07\x15".to_vec()
                } else {
                    b"\x15".to_vec()
                };

                if self.probed_prefixes.len() >= 4096 {
                    self.probed_prefixes.clear();
                }
                self.probed_prefixes.insert(task.prefix.clone());

                let is_filepath = task.is_filepath_query || looks_like_filepath_list(&cands);
                if let Some(ref filter) = task.filter_token
                    && !filter.is_empty()
                {
                    let filtered: Vec<_> = cands
                        .iter()
                        .filter(|c| c.text.starts_with(filter.as_str()))
                        .cloned()
                        .collect();
                    if !filtered.is_empty() {
                        cands = filtered;
                    }
                }

                let mut actions = vec![ProbeAction::WritePty(clear_bytes)];

                if is_filepath {
                    // File-path stop rule: keep ONLY top N matching candidates and DO NOT recurse!
                    for c in &mut cands {
                        c.is_filepath = true;
                    }
                    cands.truncate(self.config.max_top_candidates);
                    actions.push(ProbeAction::EmitMessage(
                        AnsiExtMessage::CompletionCacheUpdate {
                            prefix: task.prefix,
                            level: task.level,
                            is_filepath: true,
                            candidates: cands,
                            exhausted: true,
                        },
                    ));
                    return actions;
                }

                let can_recurse =
                    task.level < self.config.max_subcommand_depth && task.program.is_some();
                let exhausted = !can_recurse;

                if can_recurse {
                    let prog = task.program.clone().unwrap_or_default();
                    let next_level = task.level.saturating_add(1);
                    for sub in cands.iter().take(self.config.max_top_candidates) {
                        if sub.is_dir
                            || sub.is_filepath
                            || looks_like_filepath_token(&sub.text)
                            || sub.text.starts_with('-')
                        {
                            continue;
                        }
                        let next_prefix = format!("{prog} {} ", sub.text);
                        self.push_unique_completion_task(CompletionProbeTask {
                            prefix: next_prefix,
                            level: next_level,
                            is_filepath_query: false,
                            program: Some(prog.clone()),
                            subcommand: Some(sub.text.clone()),
                            filter_token: None,
                        });
                    }
                }

                actions.push(ProbeAction::EmitMessage(
                    AnsiExtMessage::CompletionCacheUpdate {
                        prefix: task.prefix,
                        level: task.level,
                        is_filepath: false,
                        candidates: cands,
                        exhausted,
                    },
                ));
                actions
            }
        }
    }

    /// Start the next queued completion or command-inventory probe when idle.
    pub fn pump_next_probe(&mut self, mirror: &TerminalMirror) -> Vec<ProbeAction> {
        if !self.shell_assist_enabled || self.is_probing() {
            return Vec::new();
        }
        let snap = mirror.snapshot();
        self.pump_next_probe_from_snap(&snap)
    }
}
