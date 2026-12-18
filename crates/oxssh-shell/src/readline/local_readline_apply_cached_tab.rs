use super::*;

impl LocalReadline {
    /// Try to satisfy Tab completion strictly from the local cache + synced history.
    /// Returns `true` if at least one matching candidate was found.
    pub(super) fn try_apply_cached_tab(
        &mut self,
        action: &mut ReadlineAction,
        needs_redraw: &mut bool,
    ) -> bool {
        let before_byte = char_to_byte_idx(&self.line, self.cursor);
        let before_cursor = self.line[..before_byte].to_owned();
        let token = current_token(&before_cursor).to_owned();
        let token_start_byte = before_byte - token.len();

        let mut candidates = self.cache.lookup(&before_cursor);
        // Fallback to first-word commands from synced history if cache empty and on first word.
        if candidates.is_empty() && !before_cursor.contains(char::is_whitespace) {
            let mut seen = std::collections::BTreeSet::new();
            for entry in &self.history {
                if let Some(cmd) = entry.split_whitespace().next()
                    && cmd.starts_with(&token)
                    && seen.insert(cmd.to_owned())
                {
                    candidates.push(CompletionCandidate::new(cmd));
                }
            }
        }

        if candidates.is_empty() {
            return false;
        }

        if candidates.len() == 1 {
            let cand = &candidates[0];
            let mut replacement = cand.text.clone();
            let at_eol = before_byte == self.line.len();
            let next_is_space = self.line[before_byte..].starts_with(' ');
            if !cand.is_dir && (at_eol || !next_is_space) {
                replacement.push(' ');
            }
            self.push_undo();
            self.line
                .replace_range(token_start_byte..before_byte, &replacement);
            self.cursor =
                self.line[..token_start_byte].chars().count() + replacement.chars().count();
            self.last_was_tab = false;
            action.prefetch_hint = self.compute_prefetch_hint();
            *needs_redraw = true;
            return true;
        }

        let lcp = CompletionCache::longest_common_prefix(&candidates);
        if lcp.len() > token.len() && lcp.starts_with(&token) {
            self.push_undo();
            self.line.replace_range(token_start_byte..before_byte, &lcp);
            self.cursor = self.line[..token_start_byte].chars().count() + lcp.chars().count();
            self.last_was_tab = true;
            *needs_redraw = true;
            return true;
        }

        if self.last_was_tab {
            // Double-Tab: render formatted candidate columns locally, then repaint
            // the full colored prompt on the fresh line below!
            let cols =
                CompletionCache::format_candidate_columns(&candidates, self.config.term_cols);
            action.local_render.extend_from_slice(b"\r\n");
            action.local_render.extend_from_slice(cols.as_bytes());
            self.prompt_preserved_on_screen = false;
            self.last_cursor_row_offset = 0;
            self.last_line_wrapped = false;
            self.last_was_tab = false;
            *needs_redraw = true;
        } else {
            self.last_was_tab = true;
            *needs_redraw = true;
        }
        true
    }

    pub(super) fn compute_prefetch_hint(&self) -> Option<PrefetchHint> {
        let before_byte = char_to_byte_idx(&self.line, self.cursor);
        let before = &self.line[..before_byte];
        // Avoid transmitting private command fragments through speculative completion.
        if before.is_empty() || before.starts_with(char::is_whitespace) {
            return None;
        }
        let token = current_token(before);

        // Rule: typing a file path -> prefetch ONLY 1 level, top 10 matching candidates.
        if looks_like_filepath_token(token) {
            let dir_prefix = match token.rfind('/') {
                Some(pos) => token[..=pos].to_owned(),
                None => token.to_owned(),
            };
            return Some(PrefetchHint::FilePath {
                prefix: dir_prefix,
                token: token.to_owned(),
            });
        }

        let words: Vec<&str> = before.split_whitespace().collect();
        let trailing_space = before.ends_with(char::is_whitespace);

        match (words.as_slice(), trailing_space) {
            ([prog], false) => {
                // Typing first word: predict top-10 likely commands from local history.
                let mut freq: BTreeMap<&str, usize> = BTreeMap::new();
                for (idx, h) in self.history.iter().enumerate() {
                    if let Some(cmd) = h.split_whitespace().next()
                        && cmd.starts_with(*prog)
                    {
                        let e = freq.entry(cmd).or_insert(0);
                        *e = e.saturating_add(100 + idx);
                    }
                }
                let mut ranked: Vec<(&str, usize)> = freq.into_iter().collect();
                ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
                ranked.truncate(10);
                Some(PrefetchHint::PrefixCommands {
                    prefix: (*prog).to_owned(),
                    top_commands: ranked.into_iter().map(|(c, _)| c.to_owned()).collect(),
                })
            }
            ([prog], true) => Some(PrefetchHint::Subcommands {
                program: (*prog).to_owned(),
                subcommand: None,
                prefix: format!("{prog} "),
                level: 1,
            }),
            ([prog, sub], false) => Some(PrefetchHint::Subcommands {
                program: (*prog).to_owned(),
                subcommand: Some((*sub).to_owned()),
                prefix: format!("{prog} "),
                level: 1,
            }),
            ([prog, sub], true) | ([prog, sub, ..], _) => Some(PrefetchHint::Subcommands {
                program: (*prog).to_owned(),
                subcommand: Some((*sub).to_owned()),
                prefix: format!("{prog} {sub} "),
                level: 2,
            }),
            _ => None,
        }
    }

    pub(super) fn record_session_command(&mut self, raw_cmd: &str) -> Option<String> {
        let trimmed = history_command(raw_cmd)?;
        push_history_ring(&mut self.session_history, trimmed, self.config.max_history);
        push_history_ring(&mut self.history, trimmed, self.config.max_history);
        Some(trimmed.to_owned())
    }

    pub(super) fn replace_tentative_session_command(&mut self, old: &str, new_cmd: &str) {
        let Some(trimmed) = history_command(new_cmd) else {
            return;
        };
        if self.session_history.last().is_some_and(|last| last == old) {
            self.session_history.pop();
        }
        if self.history.last().is_some_and(|last| last == old) {
            self.history.pop();
        }
        push_history_ring(&mut self.session_history, trimmed, self.config.max_history);
        push_history_ring(&mut self.history, trimmed, self.config.max_history);
    }

    pub(super) fn extract_remote_command_from_snapshot(
        &self,
        snap: &ScreenSnapshot,
    ) -> Option<String> {
        if !self.config.enabled || !self.server_confirmed || !self.host_shell_active {
            return None;
        }
        if snap.alt_screen
            || snap.modes.any_mouse()
            || !snap.cursor.visible
            || snap.rows == 0
            || snap.cols == 0
            || snap.cursor.row >= snap.rows
        {
            return None;
        }
        let known_prefix = self
            .prompt_col
            .map(|_| self.prompt_display.as_str())
            .or(self.last_known_prompt_prefix.as_deref());
        let known_col = self.prompt_col.or(self.last_known_prompt_col);
        extract_command_ending_at_row(snap, snap.cursor.row, known_prefix, known_col, true)
    }

    pub(super) fn reconcile_pending_passthrough_capture(
        &mut self,
        snap: &ScreenSnapshot,
        new_prompt_row: u16,
        pending: &PendingPassthroughCapture,
    ) {
        if new_prompt_row == 0 || snap.alt_screen || snap.modes.any_mouse() || !snap.cursor.visible
        {
            return;
        }
        let allow_generic = pending.prompt_prefix.is_none();
        for r in (0..new_prompt_row).rev() {
            let Some(pcol) = match_prompt_col_on_row(
                snap,
                r,
                pending.prompt_prefix.as_deref(),
                pending.prompt_col,
                allow_generic,
            ) else {
                continue;
            };
            let row_text = snap.row_text(r);
            if is_password_prompt_text(&row_text) || is_non_shell_repl_text(&row_text) {
                return;
            }
            // Extract command from `(r, pcol)` plus any wrapped continuation rows strictly
            // before `new_prompt_row`.
            let mut end_row = r;
            while end_row + 1 < new_prompt_row && row_appears_wrapped(snap, end_row) {
                let next_r = end_row + 1;
                if match_prompt_col_on_row(
                    snap,
                    next_r,
                    pending.prompt_prefix.as_deref(),
                    pending.prompt_col,
                    allow_generic,
                )
                .is_some()
                {
                    break;
                }
                end_row = next_r;
            }
            let raw_cmd = if end_row == r {
                row_raw_after_col(snap, r, pcol)
            } else {
                let mut combined = row_raw_untrimmed_from(snap, r, pcol);
                for mid in (r + 1)..end_row {
                    combined.push_str(&row_raw_untrimmed_from(snap, mid, 0));
                }
                combined.push_str(&row_raw_after_col(snap, end_row, 0));
                combined
            };
            if raw_cmd.is_empty() || raw_cmd.starts_with(char::is_whitespace) {
                return;
            }
            let extracted = raw_cmd.trim_end();
            if extracted.is_empty() {
                return;
            }
            if let Some(ref tent) = pending.tentative {
                if extracted != tent
                    && (extracted.starts_with(tent.as_str()) || same_first_token(tent, extracted))
                {
                    self.replace_tentative_session_command(tent, extracted);
                }
            } else {
                let _ = self.record_session_command(extracted);
            }
            return;
        }
    }
}
