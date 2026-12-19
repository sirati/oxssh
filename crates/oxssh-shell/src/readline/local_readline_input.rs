use super::*;

impl LocalReadline {
    /// Process raw user keystroke bytes from the local terminal.
    ///
    /// When inactive or suspended, returns `handled: false` with the original
    /// `raw_bytes` untouched in `wire_bytes`.
    pub fn handle_input(&mut self, raw_bytes: &[u8]) -> ReadlineAction {
        // Observing Enter can return control to the editor. Forward that key exactly once.
        let delegated = self.handed_off_to_remote;
        if delegated {
            let _ = self.observe_passthrough_input(raw_bytes, None);
        }
        if delegated || !self.is_active() {
            return ReadlineAction {
                wire_bytes: raw_bytes.to_vec(),
                ..ReadlineAction::default()
            };
        }

        let keys = decode_keys(raw_bytes);
        if keys.is_empty() {
            return ReadlineAction {
                handled: true,
                ..ReadlineAction::default()
            };
        }

        let mut action = ReadlineAction {
            handled: true,
            ..ReadlineAction::default()
        };

        let mut needs_redraw = false;
        let mut any_handled = false;

        for key in keys {
            if self.pending_tab.is_some() {
                self.handoff_line_to_remote_with_tab(&mut action, !self.screen_diff_active);
                any_handled = true;
                needs_redraw = false;
            }
            if self.handed_off_to_remote || !self.is_active() {
                let start = action.wire_bytes.len();
                encode_decoded_key(&key, &mut action.wire_bytes);
                let _ = self.observe_passthrough_input(&action.wire_bytes[start..], None);
                continue;
            }
            if self.search.is_some() {
                any_handled = true;
                self.handle_search_key(key, &mut action, &mut needs_redraw);
                continue;
            }

            // Reset Alt-. cycle tracking on any key other than Alt-. / Alt-_.
            if !matches!(key, DecodedKey::Alt('.') | DecodedKey::Alt('_')) {
                self.last_arg_cycle = None;
            }
            if !matches!(key, DecodedKey::Tab) {
                self.last_was_tab = false;
                self.pending_tab = None;
            }

            match key {
                DecodedKey::Char(ch) => {
                    any_handled = true;
                    self.push_undo();
                    self.insert_char_at_cursor(ch);
                    self.history_index = None;
                    needs_redraw = true;
                    action.prefetch_hint = self.compute_prefetch_hint();
                }
                DecodedKey::Enter => {
                    any_handled = true;
                    let committed = self.line.clone();
                    let _ = self.record_session_command(&committed);
                    self.pending_passthrough_capture = None;
                    self.saw_passthrough_typing = false;
                    if committed.is_empty() {
                        action.wire_bytes.push(b'\r');
                    } else {
                        action.wire_bytes.push(0x15); // Ctrl-U clears any stale remote partial line
                        action.wire_bytes.extend_from_slice(committed.as_bytes());
                        action.wire_bytes.push(b'\r');
                    }
                    action.local_render.extend_from_slice(b"\r\n");
                    self.reset_edit_buffer();
                    if self.snapshot_prompt_ready.is_some() {
                        self.snapshot_prompt_ready = Some(false);
                    }
                    needs_redraw = false;
                }
                DecodedKey::Ctrl(0x03) => {
                    // Ctrl-C: cancel current line locally and forward SIGINT byte to remote.
                    any_handled = true;
                    self.pending_passthrough_capture = None;
                    self.saw_passthrough_typing = false;
                    action.wire_bytes.push(0x03);
                    action.local_render.extend_from_slice(b"^C\r\n");
                    self.reset_edit_buffer();
                    if self.snapshot_prompt_ready.is_some() {
                        self.snapshot_prompt_ready = Some(false);
                    }
                    needs_redraw = false;
                }
                DecodedKey::Ctrl(0x04) => {
                    // Ctrl-D: delete char forward if non-empty; forward EOF on empty line.
                    any_handled = true;
                    if self.line.is_empty() {
                        action.wire_bytes.push(0x04);
                        needs_redraw = false;
                    } else {
                        self.delete_char_forward();
                        needs_redraw = true;
                    }
                }
                DecodedKey::Delete => {
                    any_handled = true;
                    self.delete_char_forward();
                    needs_redraw = true;
                }
                DecodedKey::Backspace | DecodedKey::Ctrl(0x08) => {
                    any_handled = true;
                    self.backspace_char();
                    needs_redraw = true;
                    action.prefetch_hint = self.compute_prefetch_hint();
                }
                DecodedKey::Up | DecodedKey::Ctrl(0x10) => {
                    if self.history.is_empty() && self.line.is_empty() {
                        // History has not synced yet (or shell history is empty): forward
                        // Up-arrow / Ctrl-P to the remote shell so history still works!
                        if matches!(key, DecodedKey::Up) {
                            action.wire_bytes.extend_from_slice(b"\x1b[A");
                        } else {
                            action.wire_bytes.push(0x10);
                        }
                    } else {
                        any_handled = true;
                        self.history_prev();
                        if let Some(req) = self.maybe_request_history_page() {
                            action.history_page_request = Some(req);
                        }
                        needs_redraw = true;
                    }
                }
                DecodedKey::Down | DecodedKey::Ctrl(0x0E) => {
                    if self.history.is_empty() && self.line.is_empty() {
                        if matches!(key, DecodedKey::Down) {
                            action.wire_bytes.extend_from_slice(b"\x1b[B");
                        } else {
                            action.wire_bytes.push(0x0E);
                        }
                    } else {
                        any_handled = true;
                        self.history_next();
                        needs_redraw = true;
                    }
                }
                DecodedKey::Ctrl(0x12) => {
                    any_handled = true;
                    if self.history.is_empty() {
                        self.handoff_search_to_remote(&mut action, SearchDirection::Reverse, "", 0);
                        needs_redraw = false;
                    } else {
                        self.enter_search(SearchDirection::Reverse);
                        needs_redraw = true;
                    }
                }
                DecodedKey::Ctrl(0x13) => {
                    any_handled = true;
                    self.enter_search(SearchDirection::Forward);
                    needs_redraw = true;
                }
                DecodedKey::Ctrl(0x07) => {
                    // Ctrl-G outside search: clear bell/noop.
                    any_handled = true;
                    needs_redraw = true;
                }
                DecodedKey::Tab => {
                    any_handled = true;
                    self.handle_tab(&mut action, &mut needs_redraw);
                }
                DecodedKey::Ctrl(0x01) | DecodedKey::Home => {
                    any_handled = true;
                    self.cursor = 0;
                    needs_redraw = true;
                }
                DecodedKey::Ctrl(0x05) | DecodedKey::End => {
                    any_handled = true;
                    self.cursor = self.char_len();
                    needs_redraw = true;
                }
                DecodedKey::Left | DecodedKey::Ctrl(0x02) => {
                    any_handled = true;
                    self.cursor = self.cursor.saturating_sub(1);
                    needs_redraw = true;
                }
                DecodedKey::Right | DecodedKey::Ctrl(0x06) => {
                    any_handled = true;
                    let len = self.char_len();
                    if self.cursor < len {
                        self.cursor += 1;
                    }
                    needs_redraw = true;
                }
                DecodedKey::Alt('b') | DecodedKey::Alt('B') | DecodedKey::CtrlLeft => {
                    any_handled = true;
                    self.cursor = backward_word_pos(&self.line, self.cursor);
                    needs_redraw = true;
                }
                DecodedKey::Alt('f') | DecodedKey::Alt('F') | DecodedKey::CtrlRight => {
                    any_handled = true;
                    self.cursor = forward_word_pos(&self.line, self.cursor);
                    needs_redraw = true;
                }
                DecodedKey::Ctrl(0x17) => {
                    // Ctrl-W: kill backward whitespace-delimited word.
                    any_handled = true;
                    self.kill_backward_word();
                    needs_redraw = true;
                }
                DecodedKey::Alt('d') | DecodedKey::Alt('D') => {
                    // Alt-D: kill forward alphanumeric word.
                    any_handled = true;
                    self.kill_forward_word();
                    needs_redraw = true;
                }
                DecodedKey::Ctrl(0x15) => {
                    // Ctrl-U: kill from cursor to BOL.
                    any_handled = true;
                    self.kill_to_bol();
                    needs_redraw = true;
                }
                DecodedKey::Ctrl(0x0B) => {
                    // Ctrl-K: kill from cursor to EOL.
                    any_handled = true;
                    self.kill_to_eol();
                    needs_redraw = true;
                }
                DecodedKey::Ctrl(0x19) => {
                    // Ctrl-Y: yank from top of kill ring.
                    any_handled = true;
                    self.yank();
                    needs_redraw = true;
                }
                DecodedKey::Ctrl(0x14) => {
                    // Ctrl-T: transpose characters.
                    any_handled = true;
                    self.transpose_chars();
                    needs_redraw = true;
                }
                DecodedKey::Alt('t') | DecodedKey::Alt('T') => {
                    // Alt-T: transpose words.
                    any_handled = true;
                    self.transpose_words();
                    needs_redraw = true;
                }
                DecodedKey::Alt('.') | DecodedKey::Alt('_') => {
                    // Alt-. / Alt-_: insert last arg of previous history command.
                    any_handled = true;
                    self.insert_last_history_arg();
                    needs_redraw = true;
                }
                DecodedKey::Ctrl(0x1F) => {
                    // Ctrl-_: undo.
                    any_handled = true;
                    self.undo();
                    needs_redraw = true;
                }
                DecodedKey::Ctrl(0x0C) => {
                    // Ctrl-L: clear screen & redraw locally with full colored prompt.
                    any_handled = true;
                    self.prompt_preserved_on_screen = false;
                    self.last_cursor_row_offset = 0;
                    self.last_line_wrapped = false;
                    action.local_render.extend_from_slice(b"\x1b[2J\x1b[H");
                    needs_redraw = true;
                }
                DecodedKey::Escape => {
                    // Standalone Escape in normal Emacs mode: no-op.
                    any_handled = true;
                }
                other @ (DecodedKey::Ctrl(_) | DecodedKey::Alt(_) | DecodedKey::Unknown(_)) => {
                    encode_decoded_key(&other, &mut action.wire_bytes);
                }
            }
        }

        action.handled = any_handled;

        if needs_redraw {
            let rendered = self.render_line();
            action.local_render.extend_from_slice(&rendered);
            self.record_after_render();
        }

        action
    }
}
