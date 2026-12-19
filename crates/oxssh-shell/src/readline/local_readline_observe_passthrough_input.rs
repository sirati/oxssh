use super::*;

impl LocalReadline {
    /// Observe raw user input bytes passing straight through to the remote shell while
    /// local readline is handed off (`Tab` fallback) or temporarily suspended.
    ///
    /// Resets `handed_off_to_remote` on `Enter`, `Ctrl-C`, or `Ctrl-D`, and captures the
    /// executed command on `Enter` from `snap` (plus post-echo reconciliation on the next
    /// prompt snapshot if trailing keystrokes were still in flight) so Up-arrow and
    /// `Ctrl-R` never miss commands executed on the remote shell.
    pub fn observe_passthrough_input(
        &mut self,
        raw_bytes: &[u8],
        snap: Option<&ScreenSnapshot>,
    ) -> Option<String> {
        if raw_bytes.is_empty() {
            return None;
        }
        // Once the PTY has received a prefix, it owns the whole line. A delayed
        // prompt must never cause a local Ctrl-U + suffix to erase that prefix.
        let boundary = raw_bytes
            .iter()
            .rposition(|b| matches!(b, b'\r' | b'\n' | 3 | 4));
        let tail = &raw_bytes[boundary.map_or(0, |i| i + 1)..];
        let keep_remote = !tail.is_empty() && !self.alt_screen && !self.mouse_mode;
        if raw_bytes.iter().any(|&b| b == 0x03 || b == 0x04) {
            self.handed_off_to_remote = keep_remote;
            self.saw_passthrough_typing = false;
            self.pending_passthrough_capture = None;
            if self.snapshot_prompt_ready.is_some() {
                self.snapshot_prompt_ready = Some(false);
            }
            return None;
        }

        let Some(enter_idx) = raw_bytes.iter().position(|&b| b == b'\r' || b == b'\n') else {
            self.handed_off_to_remote |= keep_remote;
            let snap_safe =
                snap.is_none_or(|s| !s.alt_screen && !s.modes.any_mouse() && s.cursor.visible);
            if self.config.enabled
                && self.server_confirmed
                && self.host_shell_active
                && !self.alt_screen
                && !self.password_mode
                && !self.non_shell_mode
                && !self.mouse_mode
                && snap_safe
            {
                self.saw_passthrough_typing = true;
            }
            return None;
        };

        let was_handed_off = self.handed_off_to_remote;
        let had_typing = self.saw_passthrough_typing || enter_idx > 0;
        self.handed_off_to_remote = keep_remote;
        self.saw_passthrough_typing = false;
        if self.snapshot_prompt_ready.is_some() {
            self.snapshot_prompt_ready = Some(false);
        }

        let snap_unsafe =
            snap.is_some_and(|s| s.alt_screen || s.modes.any_mouse() || !s.cursor.visible);
        if !self.config.enabled
            || !self.server_confirmed
            || !self.host_shell_active
            || self.alt_screen
            || self.password_mode
            || self.non_shell_mode
            || self.mouse_mode
            || snap_unsafe
        {
            self.pending_passthrough_capture = None;
            return None;
        }

        let capture_prompt_prefix = self
            .prompt_col
            .map(|_| self.prompt_display.clone())
            .or_else(|| self.last_known_prompt_prefix.clone());
        let capture_prompt_col = self.prompt_col.or(self.last_known_prompt_col);

        let extracted = snap.and_then(|s| self.extract_remote_command_from_snapshot(s));
        let snap_shows_secret = extracted
            .as_deref()
            .is_some_and(|raw| raw.starts_with(char::is_whitespace));
        let recorded = if snap_shows_secret {
            None
        } else {
            extracted
                .as_deref()
                .and_then(|raw| self.record_session_command(raw))
        };

        let empty_enter_on_ready_prompt = recorded.is_none()
            && !had_typing
            && !was_handed_off
            && snap.is_some_and(|s| inspect_prompt(s).safe_to_probe);

        if !snap_shows_secret
            && !empty_enter_on_ready_prompt
            && (recorded.is_some() || had_typing || was_handed_off)
        {
            self.pending_passthrough_capture = Some(PendingPassthroughCapture {
                prompt_prefix: capture_prompt_prefix,
                prompt_col: capture_prompt_col,
                tentative: recorded.clone(),
            });
        } else {
            self.pending_passthrough_capture = None;
        }

        recorded
    }

    /// Apply a server-sent [`AnsiExtMessage`] (`HistorySync`, `CompletionCacheUpdate`,
    /// or `ShellHookHello`) to update local history and completion caches.
    pub fn apply_server_message(&mut self, msg: &AnsiExtMessage) {
        let _ = self.apply_server_message_with_render(msg);
    }

    /// Apply a server-sent [`AnsiExtMessage`] and, if a deferred `Tab` completion was
    /// waiting on a cache fill for the current edit line, immediately complete and
    /// return the local ANSI render bytes.
    pub fn apply_server_message_with_render(&mut self, msg: &AnsiExtMessage) -> Vec<u8> {
        self.apply_server_message_action(msg, false).local_render
    }

    /// Apply a server-sent [`AnsiExtMessage`] and return a full [`ReadlineAction`].
    ///
    /// If a deferred `Tab` was waiting on a server prefetch and the arrived
    /// `CompletionCacheUpdate` still produced no local match, immediately hands the
    /// line + `\t` off to the underlying remote shell via `wire_bytes` so Tab is never lost.
    pub fn apply_server_message_action(
        &mut self,
        msg: &AnsiExtMessage,
        clear_local_line_on_fallback: bool,
    ) -> ReadlineAction {
        match msg {
            AnsiExtMessage::ShellAssistStatus { active, .. } => {
                self.set_host_shell_active(*active);
                ReadlineAction::default()
            }
            AnsiExtMessage::HistorySync {
                total_available,
                entries,
                incremental,
                ..
            } => {
                if *incremental {
                    for entry in entries {
                        if let Some(trimmed) = history_command(entry) {
                            push_history_ring(
                                &mut self.session_history,
                                trimmed,
                                self.config.max_history,
                            );
                        }
                    }
                } else {
                    self.remote_history_total = (*total_available).max(entries.len());
                    self.remote_history_loaded = entries.len();
                    self.history_page_in_flight = false;
                }
                self.sync_history(entries.clone(), *incremental);
                ReadlineAction::default()
            }
            AnsiExtMessage::HistoryPage {
                total_available,
                before_offset,
                entries,
            } => {
                self.history_page_in_flight = false;
                self.remote_history_total = (*total_available).max(self.remote_history_loaded);
                if !entries.is_empty() && *before_offset == self.remote_history_loaded {
                    self.prepend_older_history(entries);
                }
                ReadlineAction::default()
            }
            AnsiExtMessage::ShellHookHello { recent_history, .. } => {
                for entry in recent_history {
                    if let Some(trimmed) = history_command(entry) {
                        push_history_ring(
                            &mut self.session_history,
                            trimmed,
                            self.config.max_history,
                        );
                    }
                }
                self.sync_history(recent_history.clone(), true);
                ReadlineAction::default()
            }
            AnsiExtMessage::CompletionCacheUpdate { .. } => {
                let updated = self.cache.apply_message(msg);
                if updated
                    && self.is_active()
                    && self.search.is_none()
                    && let Some((ref p_line, p_cursor, p_double)) = self.pending_tab
                    && p_line == &self.line
                    && p_cursor == self.cursor
                {
                    let prev_double = self.last_was_tab;
                    self.last_was_tab = p_double;
                    let mut action = ReadlineAction {
                        handled: true,
                        ..ReadlineAction::default()
                    };
                    let mut needs_redraw = false;
                    if self.try_apply_cached_tab(&mut action, &mut needs_redraw) {
                        self.pending_tab = None;
                        if needs_redraw {
                            let rendered = self.render_line();
                            action.local_render.extend_from_slice(&rendered);
                            self.record_after_render();
                        }
                        return action;
                    }
                    self.last_was_tab = prev_double;
                    // Server answered for this prefix and produced no local match:
                    // immediately pass the current line + Tab through to the remote shell!
                    let before_byte = char_to_byte_idx(&self.line, self.cursor);
                    let before_cursor = &self.line[..before_byte];
                    if self.cache.has_covering_entry(before_cursor) {
                        self.pending_tab = None;
                        self.handoff_line_to_remote_with_tab(
                            &mut action,
                            clear_local_line_on_fallback,
                        );
                        return action;
                    }
                }
                ReadlineAction::default()
            }
            _ => ReadlineAction::default(),
        }
    }

    /// Synchronize command history (full replacement or incremental append).
    ///
    /// Full (`incremental == false`) syncs preserve any locally recorded session
    /// commands not yet flushed to `~/.bash_history` / `~/.zsh_history`, deduplicating
    /// any overlap between the tail of `entries` and the head of `session_history`.
    pub fn sync_history(&mut self, entries: Vec<String>, incremental: bool) {
        if !incremental {
            let mut merged = Vec::with_capacity(entries.len() + self.session_history.len());
            for entry in entries {
                let Some(trimmed) = history_command(&entry) else {
                    continue;
                };
                if merged.last().is_some_and(|last| last == trimmed) {
                    continue;
                }
                merged.push(trimmed.to_owned());
            }
            if !self.session_history.is_empty() {
                let max_overlap = merged.len().min(self.session_history.len());
                let mut overlap = 0usize;
                for k in (1..=max_overlap).rev() {
                    if merged[merged.len() - k..] == self.session_history[..k] {
                        overlap = k;
                        break;
                    }
                }
                for cmd in &self.session_history[overlap..] {
                    if merged.last().is_some_and(|last| last == cmd) {
                        continue;
                    }
                    merged.push(cmd.clone());
                }
            }
            if merged.len() > self.config.max_history {
                let excess = merged.len() - self.config.max_history;
                merged.drain(0..excess);
            }
            self.history = merged;
            if let Some(idx) = self.history_index
                && idx >= self.history.len()
            {
                self.history_index = None;
            }
            self.last_arg_cycle = None;
            return;
        }

        for entry in entries {
            let Some(trimmed) = history_command(&entry) else {
                continue;
            };
            push_history_ring(&mut self.history, trimmed, self.config.max_history);
        }
    }
}
