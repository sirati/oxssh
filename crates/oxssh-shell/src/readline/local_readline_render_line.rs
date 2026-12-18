use super::*;

impl LocalReadline {
    /// Render the current prompt + edit buffer (or incremental search banner)
    /// wrapped in Synchronized Output (`?2026h` / `?2026l`), preserving all
    /// shell prompt ANSI colors and styling.
    #[must_use]
    pub fn render_line(&self) -> Vec<u8> {
        let prompt_len = self
            .prompt_ansi
            .as_ref()
            .map_or(self.prompt_display.len(), Vec::len);
        let mut out = Vec::with_capacity(prompt_len + self.line.len() + 64);
        out.extend_from_slice(SYNC_OUTPUT_BEGIN);

        // If the previous edit wrapped across multiple lines, move back up to the prompt row first.
        if self.last_cursor_row_offset > 0 {
            let mut up = String::with_capacity(8);
            let _ = write!(up, "\x1b[{}A", self.last_cursor_row_offset);
            out.extend_from_slice(up.as_bytes());
        }

        if let Some(ref search) = self.search {
            out.extend_from_slice(b"\r\x1b[m\x1b[2K");
            if self.last_line_wrapped {
                out.extend_from_slice(b"\x1b[J");
            }
            let matched = search
                .current_history_index()
                .and_then(|idx| self.history.get(idx))
                .map(String::as_str);
            let label = match (
                search.direction,
                matched.is_some() || search.query.is_empty(),
            ) {
                (SearchDirection::Reverse, true) => "(reverse-i-search)",
                (SearchDirection::Reverse, false) => "(failed reverse-i-search)",
                (SearchDirection::Forward, true) => "(i-search)",
                (SearchDirection::Forward, false) => "(failed i-search)",
            };
            let shown = matched.unwrap_or(&search.saved_line);
            let banner = format!("{label}'{}': {shown}", search.query);
            out.extend_from_slice(banner.as_bytes());
        } else {
            if self.prompt_preserved_on_screen
                && let Some(pcol) = self.prompt_col
            {
                // Preserve columns `0..pcol` untouched on screen so all shell prompt
                // colors/bold/RGB formatting stay 100% intact with zero flicker!
                let mut goto = String::with_capacity(12);
                let _ = write!(goto, "\x1b[{}G", usize::from(pcol) + 1);
                out.extend_from_slice(goto.as_bytes());
                out.extend_from_slice(b"\x1b[m");
                if self.last_line_wrapped {
                    out.extend_from_slice(b"\x1b[J");
                } else {
                    out.extend_from_slice(b"\x1b[K");
                }
            } else if let Some(ref styled_prompt) = self.prompt_ansi {
                // Prompt row was overwritten (e.g. by Ctrl-R, Ctrl-L, or double-Tab menu):
                // repaint the exact original styled prompt with all ANSI SGR colors intact!
                out.extend_from_slice(b"\r\x1b[m\x1b[2K");
                if self.last_line_wrapped {
                    out.extend_from_slice(b"\x1b[J");
                }
                out.extend_from_slice(styled_prompt);
                out.extend_from_slice(b"\x1b[m");
            } else {
                out.extend_from_slice(b"\r\x1b[m\x1b[2K");
                if self.last_line_wrapped {
                    out.extend_from_slice(b"\x1b[J");
                }
                out.extend_from_slice(self.prompt_display.as_bytes());
            }

            out.extend_from_slice(self.line.as_bytes());

            let term_cols = usize::from(self.config.term_cols.max(1));
            let prompt_w = self.prompt_display_width;
            let cursor_byte = char_to_byte_idx(&self.line, self.cursor);
            let total_abs = prompt_w + str_display_width(&self.line);
            let target_abs = prompt_w + str_display_width(&self.line[..cursor_byte]);

            let end_row = total_abs / term_cols;
            let target_row = target_abs / term_cols;
            let target_col = target_abs % term_cols;

            let mut pos = String::with_capacity(20);
            if end_row > target_row {
                let _ = write!(pos, "\x1b[{}A", end_row - target_row);
            }
            pos.push('\r');
            if target_col > 0 {
                let _ = write!(pos, "\x1b[{target_col}C");
            }
            out.extend_from_slice(pos.as_bytes());
        }

        out.extend_from_slice(SYNC_OUTPUT_END);
        out
    }

    pub(super) fn record_after_render(&mut self) {
        if self.search.is_some() {
            self.prompt_preserved_on_screen = false;
            self.last_cursor_row_offset = 0;
            self.last_line_wrapped = false;
        } else {
            let term_cols = usize::from(self.config.term_cols.max(1));
            let prompt_w = self.prompt_display_width;
            let cursor_byte = char_to_byte_idx(&self.line, self.cursor);
            let total_abs = prompt_w + str_display_width(&self.line);
            let target_abs = prompt_w + str_display_width(&self.line[..cursor_byte]);
            self.last_line_wrapped = total_abs >= term_cols;
            self.last_cursor_row_offset =
                (target_abs / term_cols).min(usize::from(u16::MAX)) as u16;
            self.prompt_preserved_on_screen = self.prompt_col.is_some();
        }
    }

    pub(super) fn clear_edit_buffer_only(&mut self) {
        self.line.clear();
        self.cursor = 0;
        self.history_index = None;
        self.saved_draft.clear();
        self.undo_stack.clear();
        self.search = None;
        self.last_was_tab = false;
        self.pending_tab = None;
        self.last_arg_cycle = None;
        self.last_cursor_row_offset = 0;
        self.last_line_wrapped = false;
    }

    pub(super) fn clear_captured_prompt(&mut self) {
        self.prompt_display = "$ ".to_owned();
        self.prompt_ansi = None;
        self.prompt_col = None;
        self.prompt_display_width = 2;
        self.prompt_preserved_on_screen = false;
    }

    pub(super) fn reset_edit_buffer(&mut self) {
        self.clear_edit_buffer_only();
        self.clear_captured_prompt();
    }

    pub(super) fn char_len(&self) -> usize {
        self.line.chars().count()
    }

    pub(super) fn push_undo(&mut self) {
        let state = (self.line.clone(), self.cursor);
        if self.undo_stack.last() == Some(&state) {
            return;
        }
        self.undo_stack.push(state);
        if self.undo_stack.len() > self.config.max_undo {
            let excess = self.undo_stack.len() - self.config.max_undo;
            self.undo_stack.drain(0..excess);
        }
    }

    pub(super) fn push_kill(&mut self, killed: String) {
        if killed.is_empty() {
            return;
        }
        self.kill_ring.push(killed);
        if self.kill_ring.len() > self.config.max_kill_ring {
            let excess = self.kill_ring.len() - self.config.max_kill_ring;
            self.kill_ring.drain(0..excess);
        }
    }

    pub(super) fn insert_char_at_cursor(&mut self, ch: char) {
        let byte_idx = char_to_byte_idx(&self.line, self.cursor);
        self.line.insert(byte_idx, ch);
        self.cursor += 1;
    }

    pub(super) fn insert_str_at_cursor(&mut self, s: &str) {
        let byte_idx = char_to_byte_idx(&self.line, self.cursor);
        self.line.insert_str(byte_idx, s);
        self.cursor += s.chars().count();
    }

    pub(super) fn backspace_char(&mut self) {
        if self.cursor == 0 {
            return;
        }
        self.push_undo();
        let end_b = char_to_byte_idx(&self.line, self.cursor);
        let start_b = char_to_byte_idx(&self.line, self.cursor - 1);
        self.line.replace_range(start_b..end_b, "");
        self.cursor -= 1;
        self.history_index = None;
    }

    pub(super) fn delete_char_forward(&mut self) {
        let len = self.char_len();
        if self.cursor >= len {
            return;
        }
        self.push_undo();
        let start_b = char_to_byte_idx(&self.line, self.cursor);
        let end_b = char_to_byte_idx(&self.line, self.cursor + 1);
        self.line.replace_range(start_b..end_b, "");
        self.history_index = None;
    }

    pub(super) fn history_prev(&mut self) {
        if self.history.is_empty() {
            return;
        }
        match self.history_index {
            None => {
                self.saved_draft = self.line.clone();
                let idx = self.history.len() - 1;
                self.history_index = Some(idx);
                self.line = self.history[idx].clone();
                self.cursor = self.char_len();
            }
            Some(idx) if idx > 0 => {
                let next = idx - 1;
                self.history_index = Some(next);
                self.line = self.history[next].clone();
                self.cursor = self.char_len();
            }
            Some(_) => {}
        }
    }

    pub(super) fn history_next(&mut self) {
        let Some(idx) = self.history_index else {
            return;
        };
        if idx + 1 < self.history.len() {
            let next = idx + 1;
            self.history_index = Some(next);
            self.line = self.history[next].clone();
            self.cursor = self.char_len();
        } else {
            self.history_index = None;
            self.line = std::mem::take(&mut self.saved_draft);
            self.cursor = self.char_len();
        }
    }

    pub(super) fn kill_backward_word(&mut self) {
        if self.cursor == 0 {
            return;
        }
        let chars: Vec<char> = self.line.chars().collect();
        let mut start = self.cursor;
        while start > 0 && chars[start - 1].is_whitespace() {
            start -= 1;
        }
        while start > 0 && !chars[start - 1].is_whitespace() {
            start -= 1;
        }
        if start == self.cursor {
            return;
        }
        self.push_undo();
        let start_b = char_to_byte_idx(&self.line, start);
        let end_b = char_to_byte_idx(&self.line, self.cursor);
        let killed = self.line[start_b..end_b].to_owned();
        self.line.replace_range(start_b..end_b, "");
        self.cursor = start;
        self.push_kill(killed);
    }
}
