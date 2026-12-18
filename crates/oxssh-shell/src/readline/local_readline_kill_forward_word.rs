use super::*;

impl LocalReadline {
    pub(super) fn kill_forward_word(&mut self) {
        let end = forward_word_pos(&self.line, self.cursor);
        if end <= self.cursor {
            return;
        }
        self.push_undo();
        let start_b = char_to_byte_idx(&self.line, self.cursor);
        let end_b = char_to_byte_idx(&self.line, end);
        let killed = self.line[start_b..end_b].to_owned();
        self.line.replace_range(start_b..end_b, "");
        self.push_kill(killed);
    }

    pub(super) fn kill_to_bol(&mut self) {
        if self.cursor == 0 {
            return;
        }
        self.push_undo();
        let end_b = char_to_byte_idx(&self.line, self.cursor);
        let killed = self.line[..end_b].to_owned();
        self.line.replace_range(..end_b, "");
        self.cursor = 0;
        self.push_kill(killed);
    }

    pub(super) fn kill_to_eol(&mut self) {
        let len = self.char_len();
        if self.cursor >= len {
            return;
        }
        self.push_undo();
        let start_b = char_to_byte_idx(&self.line, self.cursor);
        let killed = self.line[start_b..].to_owned();
        self.line.truncate(start_b);
        self.push_kill(killed);
    }

    pub(super) fn yank(&mut self) {
        let Some(top) = self.kill_ring.last().cloned() else {
            return;
        };
        self.push_undo();
        self.insert_str_at_cursor(&top);
    }

    pub(super) fn transpose_chars(&mut self) {
        let mut chars: Vec<char> = self.line.chars().collect();
        let len = chars.len();
        if len < 2 || self.cursor == 0 {
            return;
        }
        self.push_undo();
        if self.cursor >= len {
            chars.swap(len - 2, len - 1);
            self.cursor = len;
        } else {
            chars.swap(self.cursor - 1, self.cursor);
            self.cursor += 1;
        }
        self.line = chars.into_iter().collect();
    }

    pub(super) fn transpose_words(&mut self) {
        let spans = word_spans(&self.line);
        if spans.len() < 2 {
            return;
        }
        // Choose pair (w1, w2) matching GNU Readline:
        // If cursor is after or inside the last word, swap the final two words;
        // otherwise swap the word preceding cursor and the word at/following cursor.
        let second_idx = match spans.iter().position(|&(_, end)| end > self.cursor) {
            Some(0) => 1,
            Some(i) => i,
            None => spans.len() - 1,
        };
        let first_idx = second_idx - 1;
        let (s1, e1) = spans[first_idx];
        let (s2, e2) = spans[second_idx];

        self.push_undo();
        let chars: Vec<char> = self.line.chars().collect();
        let mut rebuilt = String::with_capacity(self.line.len());
        rebuilt.extend(&chars[..s1]);
        rebuilt.extend(&chars[s2..e2]);
        rebuilt.extend(&chars[e1..s2]);
        rebuilt.extend(&chars[s1..e1]);
        rebuilt.extend(&chars[e2..]);
        self.line = rebuilt;
        self.cursor = e2;
    }

    pub(super) fn insert_last_history_arg(&mut self) {
        if self.history.is_empty() {
            return;
        }

        if let Some((prev_hist_idx, start_char, prev_len)) = self.last_arg_cycle {
            if prev_hist_idx == 0 {
                return;
            }
            // Walk backward to find an earlier history command with at least one token.
            let mut next_idx = prev_hist_idx - 1;
            let found = loop {
                if let Some(arg) = self.history[next_idx].split_whitespace().last() {
                    break Some((next_idx, arg.to_owned()));
                }
                if next_idx == 0 {
                    break None;
                }
                next_idx -= 1;
            };
            if let Some((hist_idx, arg)) = found {
                self.push_undo();
                let start_b = char_to_byte_idx(&self.line, start_char);
                let end_b = char_to_byte_idx(&self.line, start_char + prev_len);
                self.line.replace_range(start_b..end_b, &arg);
                let new_len = arg.chars().count();
                self.cursor = start_char + new_len;
                self.last_arg_cycle = Some((hist_idx, start_char, new_len));
            }
            return;
        }

        // First press: start from the newest history entry.
        let mut idx = self.history.len() - 1;
        let found = loop {
            if let Some(arg) = self.history[idx].split_whitespace().last() {
                break Some((idx, arg.to_owned()));
            }
            if idx == 0 {
                break None;
            }
            idx -= 1;
        };
        if let Some((hist_idx, arg)) = found {
            self.push_undo();
            let start_char = self.cursor;
            let arg_len = arg.chars().count();
            self.insert_str_at_cursor(&arg);
            self.last_arg_cycle = Some((hist_idx, start_char, arg_len));
        }
    }

    pub(super) fn undo(&mut self) {
        if let Some((prev_line, prev_cursor)) = self.undo_stack.pop() {
            self.line = prev_line;
            self.cursor = prev_cursor.min(self.char_len());
        }
    }

    pub(super) fn enter_search(&mut self, direction: SearchDirection) {
        let saved_line = self.line.clone();
        let saved_cursor = self.cursor;
        let matches = self.find_search_matches("");
        self.search = Some(SearchState {
            direction,
            query: String::new(),
            saved_line,
            saved_cursor,
            matches,
            match_pos: 0,
        });
    }

    pub(super) fn find_search_matches(&self, query: &str) -> Vec<usize> {
        // Order newest -> oldest so Ctrl-R walks backward through history naturally.
        self.history
            .iter()
            .enumerate()
            .rev()
            .filter(|(_, entry)| query.is_empty() || entry.contains(query))
            .map(|(idx, _)| idx)
            .collect()
    }
}
