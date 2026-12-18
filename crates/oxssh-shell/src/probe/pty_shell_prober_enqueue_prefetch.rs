use super::*;

impl PtyShellProber {
    /// Queue speculative completion probes derived from a [`PrefetchHint`].
    pub fn enqueue_prefetch(&mut self, hint: PrefetchHint) {
        if !self.shell_assist_enabled {
            return;
        }
        match hint {
            PrefetchHint::PrefixCommands {
                prefix,
                top_commands,
            } => {
                let mut chosen = Vec::new();
                for cmd in top_commands {
                    if !cmd.is_empty() && !chosen.contains(&cmd) {
                        chosen.push(cmd);
                    }
                    if chosen.len() >= self.config.max_top_candidates {
                        break;
                    }
                }
                if chosen.len() < self.config.max_top_candidates {
                    for cmd in self.rank_likely_commands(&prefix) {
                        if !chosen.contains(&cmd) {
                            chosen.push(cmd);
                        }
                        if chosen.len() >= self.config.max_top_candidates {
                            break;
                        }
                    }
                }
                for cmd in chosen {
                    let probe_prefix = format!("{cmd} ");
                    self.push_unique_completion_task(CompletionProbeTask {
                        prefix: probe_prefix,
                        level: 1,
                        is_filepath_query: false,
                        program: Some(cmd),
                        subcommand: None,
                        filter_token: None,
                    });
                }
            }
            PrefetchHint::Subcommands {
                program,
                subcommand,
                prefix,
                level,
            } => {
                let clamped_level = level.max(1);
                if clamped_level > self.config.max_subcommand_depth {
                    return;
                }
                let norm_prefix = if prefix.ends_with(' ') {
                    prefix
                } else {
                    match &subcommand {
                        Some(sub) => format!("{program} {sub} "),
                        None => format!("{program} "),
                    }
                };
                self.push_unique_completion_task(CompletionProbeTask {
                    prefix: norm_prefix,
                    level: clamped_level,
                    is_filepath_query: false,
                    program: Some(program),
                    subcommand,
                    filter_token: None,
                });
            }
            PrefetchHint::FilePath { prefix, token } => {
                // Strictly 1 level, top 10 matching candidates, NEVER recurse.
                self.push_unique_completion_task(CompletionProbeTask {
                    prefix,
                    level: 1,
                    is_filepath_query: true,
                    program: None,
                    subcommand: None,
                    filter_token: Some(token),
                });
            }
        }
    }

    pub(super) fn push_unique_completion_task(&mut self, task: CompletionProbeTask) {
        // These bytes are typed directly into an interactive PTY before Tab.
        if std::iter::once(&task.prefix)
            .chain(task.program.iter())
            .chain(task.subcommand.iter())
            .chain(task.filter_token.iter())
            .any(|value| crate::shell_init::validate_prefix(value).is_err())
            || self.completion_queue.len() >= 256
            || self.probed_prefixes.contains(&task.prefix)
        {
            return;
        }
        if self
            .completion_queue
            .iter()
            .any(|t| t.prefix == task.prefix)
        {
            return;
        }
        self.completion_queue.push_back(task);
    }
}
