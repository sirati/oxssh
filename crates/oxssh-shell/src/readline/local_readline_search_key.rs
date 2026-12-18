use super::*;

impl LocalReadline {
    pub(super) fn handle_search_key(
        &mut self,
        key: DecodedKey,
        action: &mut ReadlineAction,
        needs_redraw: &mut bool,
    ) {
        match key {
            DecodedKey::Ctrl(0x12) => {
                // Repeat Ctrl-R: cycle to next older local match, or hand off live search
                // to the remote shell when we run out of local matches.
                let exhausted = self
                    .search
                    .as_ref()
                    .is_some_and(|s| s.matches.is_empty() || s.match_pos + 1 >= s.matches.len());
                if exhausted {
                    if let Some(s) = self.search.take() {
                        let repeats = s.matches.len().min(64);
                        self.handoff_search_to_remote(
                            action,
                            SearchDirection::Reverse,
                            &s.query,
                            repeats,
                        );
                    }
                    *needs_redraw = false;
                } else {
                    if let Some(ref mut s) = self.search {
                        s.direction = SearchDirection::Reverse;
                        s.match_pos += 1;
                    }
                    *needs_redraw = true;
                }
            }
            DecodedKey::Ctrl(0x13) => {
                // Repeat Ctrl-S: cycle forward toward newer match.
                if let Some(ref mut s) = self.search {
                    s.direction = SearchDirection::Forward;
                    if s.match_pos > 0 {
                        s.match_pos -= 1;
                    }
                }
                *needs_redraw = true;
            }
            DecodedKey::Ctrl(0x07) => {
                // Ctrl-G: abort search and restore original draft line & cursor.
                if let Some(s) = self.search.take() {
                    self.line = s.saved_line;
                    self.cursor = s.saved_cursor;
                }
                *needs_redraw = true;
            }
            DecodedKey::Ctrl(0x03) => {
                // Ctrl-C aborts search & resets line, forwarding SIGINT byte.
                self.pending_passthrough_capture = None;
                self.saw_passthrough_typing = false;
                self.reset_edit_buffer();
                if self.snapshot_prompt_ready.is_some() {
                    self.snapshot_prompt_ready = Some(false);
                }
                action.wire_bytes.push(0x03);
                action.local_render.extend_from_slice(b"^C\r\n");
                *needs_redraw = false;
            }
            DecodedKey::Backspace | DecodedKey::Ctrl(0x08) => {
                let next_query = self.search.as_mut().map(|s| {
                    s.query.pop();
                    s.query.clone()
                });
                if let Some(q) = next_query {
                    let matches = self.find_search_matches(&q);
                    if let Some(ref mut s) = self.search {
                        s.matches = matches;
                        s.match_pos = 0;
                    }
                }
                *needs_redraw = true;
            }
            DecodedKey::Char(ch) => {
                let next_query = self.search.as_mut().map(|s| {
                    s.query.push(ch);
                    s.query.clone()
                });
                if let Some(q) = next_query {
                    let matches = self.find_search_matches(&q);
                    if matches.is_empty() && !q.is_empty() {
                        // Local cache miss: seamlessly hand off the live incremental search to
                        // the remote shell so its full history answers the query natively.
                        let dir = self
                            .search
                            .take()
                            .map_or(SearchDirection::Reverse, |s| s.direction);
                        self.handoff_search_to_remote(action, dir, &q, 0);
                        *needs_redraw = false;
                        return;
                    }
                    if let Some(ref mut s) = self.search {
                        s.matches = matches;
                        s.match_pos = 0;
                    }
                }
                *needs_redraw = true;
            }
            DecodedKey::Enter => {
                let accepted = self
                    .search
                    .take()
                    .and_then(|s| {
                        s.current_history_index()
                            .and_then(|idx| self.history.get(idx).cloned())
                            .or(Some(s.saved_line))
                    })
                    .unwrap_or_default();
                let _ = self.record_session_command(&accepted);
                self.pending_passthrough_capture = None;
                self.saw_passthrough_typing = false;
                if accepted.is_empty() {
                    action.wire_bytes.push(b'\r');
                } else {
                    action.wire_bytes.push(0x15);
                    action.wire_bytes.extend_from_slice(accepted.as_bytes());
                    action.wire_bytes.push(b'\r');
                }
                action.local_render.extend_from_slice(b"\r\n");
                self.reset_edit_buffer();
                if self.snapshot_prompt_ready.is_some() {
                    self.snapshot_prompt_ready = Some(false);
                }
                *needs_redraw = false;
            }
            DecodedKey::Escape
            | DecodedKey::Left
            | DecodedKey::Right
            | DecodedKey::Ctrl(0x01)
            | DecodedKey::Ctrl(0x05) => {
                if let Some(s) = self.search.take() {
                    if let Some(idx) = s.current_history_index()
                        && let Some(found) = self.history.get(idx)
                    {
                        self.line = found.clone();
                        self.cursor = self.char_len();
                    } else {
                        self.line = s.saved_line;
                        self.cursor = s.saved_cursor;
                    }
                }
                match key {
                    DecodedKey::Left => self.cursor = self.cursor.saturating_sub(1),
                    DecodedKey::Ctrl(0x01) => self.cursor = 0,
                    DecodedKey::Ctrl(0x05) => self.cursor = self.char_len(),
                    _ => {}
                }
                *needs_redraw = true;
            }
            _ => {
                // Any other navigation key exits search accepting the match.
                if let Some(s) = self.search.take()
                    && let Some(idx) = s.current_history_index()
                    && let Some(found) = self.history.get(idx)
                {
                    self.line = found.clone();
                    self.cursor = self.char_len();
                }
                *needs_redraw = true;
            }
        }
    }

    pub(super) fn handle_tab(&mut self, action: &mut ReadlineAction, needs_redraw: &mut bool) {
        action.prefetch_hint = self.compute_prefetch_hint();
        if self.try_apply_cached_tab(action, needs_redraw) {
            self.pending_tab = None;
            return;
        }
        let before_byte = char_to_byte_idx(&self.line, self.cursor);
        let before_cursor = &self.line[..before_byte];
        if self.cache.has_covering_entry(before_cursor) {
            // The server already answered for this prefix and returned no local matches:
            // hand the command line + Tab directly to the underlying remote shell immediately!
            self.pending_tab = None;
            self.handoff_line_to_remote_with_tab(action, !self.screen_diff_active);
            *needs_redraw = false;
            return;
        }
        // Cache miss with prefetch in flight: record deferred Tab so either the arriving
        // prefetch completes it immediately or the short client fallback timer hands it
        // directly to the underlying remote shell.
        self.pending_tab = Some((self.line.clone(), self.cursor, self.last_was_tab));
        self.last_was_tab = true;
        *needs_redraw = true;
    }

    /// Flush the locally buffered command line + `\t` to the underlying remote shell and
    /// suspend `LocalReadline` until Enter/Ctrl-C/Ctrl-D so native remote completion
    /// (including double-Tab menus and subsequent edits) works seamlessly.
    pub(super) fn handoff_line_to_remote_with_tab(
        &mut self,
        action: &mut ReadlineAction,
        clear_local_line: bool,
    ) {
        if clear_local_line {
            if self.last_cursor_row_offset > 0 {
                let mut up = String::with_capacity(8);
                let _ = write!(up, "\x1b[{}A", self.last_cursor_row_offset);
                action.local_render.extend_from_slice(up.as_bytes());
            }
            if let Some(pcol) = self.prompt_col {
                let mut clear_seq = String::with_capacity(24);
                let _ = write!(clear_seq, "\x1b[{}G\x1b[m\x1b[K", usize::from(pcol) + 1);
                action.local_render.extend_from_slice(clear_seq.as_bytes());
                if self.last_line_wrapped {
                    action.local_render.extend_from_slice(b"\x1b[J");
                }
            }
        }
        let line_chars = self.char_len();
        let trailing_chars = line_chars.saturating_sub(self.cursor);
        if !self.line.is_empty() {
            action.wire_bytes.push(0x15); // Ctrl-U clears any stale remote partial line
            action.wire_bytes.extend_from_slice(self.line.as_bytes());
            for _ in 0..trailing_chars {
                action.wire_bytes.extend_from_slice(b"\x1b[D");
            }
        }
        action.wire_bytes.push(b'\t');
        self.reset_edit_buffer();
        self.handed_off_to_remote = true;
    }

    /// Hand off an active `Ctrl-R`/`Ctrl-S` incremental search to the underlying remote shell
    /// when local history misses or is exhausted, replaying the search trigger, query, and
    /// repeat count directly to remote readline/ZLE.
    pub(super) fn handoff_search_to_remote(
        &mut self,
        action: &mut ReadlineAction,
        direction: SearchDirection,
        query: &str,
        extra_repeats: usize,
    ) {
        if !self.screen_diff_active {
            if self.last_cursor_row_offset > 0 {
                let mut up = String::with_capacity(8);
                let _ = write!(up, "\x1b[{}A", self.last_cursor_row_offset);
                action.local_render.extend_from_slice(up.as_bytes());
            }
            action.local_render.extend_from_slice(b"\r\x1b[m\x1b[K");
            if self.last_line_wrapped {
                action.local_render.extend_from_slice(b"\x1b[J");
            }
        }
        let trigger = match direction {
            SearchDirection::Reverse => 0x12u8,
            SearchDirection::Forward => 0x13u8,
        };
        action.wire_bytes.push(0x15); // Ctrl-U clears any stale remote partial line
        action.wire_bytes.push(trigger);
        action.wire_bytes.extend_from_slice(query.as_bytes());
        for _ in 0..extra_repeats {
            action.wire_bytes.push(trigger);
        }
        self.reset_edit_buffer();
        self.handed_off_to_remote = true;
    }
}
