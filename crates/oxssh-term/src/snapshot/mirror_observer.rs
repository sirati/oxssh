use super::*;

// Most ANSI operations forward directly to the terminal. Cursor and line
// edits also resolve pending primary-screen home/clear sequences, while
// absolute moves tell the tracker to switch to viewport rendering.
macro_rules! forward {
    ($($name:ident($($arg:ident: $ty:ty),*);)*) => {
        $(
            fn $name(&mut self, $($arg: $ty),*) {
                self.term.$name($($arg),*);
            }
        )*
    };
}

macro_rules! track_then_forward {
    ($observe:ident; $($name:ident($($arg:ident: $ty:ty),*);)*) => {
        $(
            fn $name(&mut self, $($arg: $ty),*) {
                if !self.is_alt() {
                    self.tracker.$observe();
                }
                self.term.$name($($arg),*);
            }
        )*
    };
}

impl Handler for MirrorObserver<'_> {
    forward! {
        set_title(title: Option<String>);
        set_cursor_style(style: Option<CursorStyle>);
        set_cursor_shape(shape: AnsiCursorShape);
        identify_terminal(intermediate: Option<char>);
        device_status(arg: usize);
        bell();
        set_horizontal_tabstop();
        save_cursor_position();
        clear_tabs(mode: TabulationClearMode);
        set_tabs(interval: u16);
        terminal_attribute(attr: Attr);
        set_mode(mode: ansi::Mode);
        unset_mode(mode: ansi::Mode);
        report_mode(mode: ansi::Mode);
        report_private_mode(mode: PrivateMode);
        set_keypad_application_mode();
        unset_keypad_application_mode();
        set_active_charset(index: CharsetIndex);
        configure_charset(index: CharsetIndex, charset: StandardCharset);
        set_color(index: usize, color: Rgb);
        dynamic_color_sequence(prefix: String, index: usize, terminator: &str);
        reset_color(index: usize);
        clipboard_store(clipboard: u8, base64: &[u8]);
        clipboard_load(clipboard: u8, terminator: &str);
        push_title();
        pop_title();
        text_area_size_pixels();
        text_area_size_chars();
        set_hyperlink(hyperlink: Option<Hyperlink>);
        report_keyboard_mode();
        push_keyboard_mode(mode: KeyboardModes);
        pop_keyboard_modes(to_pop: u16);
        set_keyboard_mode(mode: KeyboardModes, behavior: KeyboardModesApplyBehavior);
        set_modify_other_keys(mode: ModifyOtherKeys);
        report_modify_other_keys();
        set_scp(char_path: ScpCharPath, update_mode: ScpUpdateMode);
    }

    track_then_forward! {
        flush_pending_home;
        goto_col(col: usize);
        insert_blank(count: usize);
        move_up(rows: usize);
        move_down(rows: usize);
        move_forward(cols: usize);
        move_backward(cols: usize);
        move_down_and_cr(rows: usize);
        move_up_and_cr(rows: usize);
        put_tab(count: u16);
        backspace();
        carriage_return();
        substitute();
        erase_chars(count: usize);
        delete_chars(count: usize);
        move_backward_tabs(count: u16);
        move_forward_tabs(count: u16);
        restore_cursor_position();
        clear_line(mode: LineClearMode);
    }

    track_then_forward! {
        note_abs_cup;
        goto_line(line: i32);
        scroll_down(lines: usize);
        insert_blank_lines(lines: usize);
        decaln();
    }

    fn input(&mut self, c: char) {
        let was_alt = self.is_alt();
        if !was_alt {
            self.tracker.flush_pending_home();
        }
        let before_hist = self.term.grid().history_size();
        let before_line = self.term.grid().cursor.point.line.0.max(0) as usize;
        let before_col = self.term.grid().cursor.point.column.0;
        let before_needs_wrap = self.term.grid().cursor.input_needs_wrap;
        let line_wrap = self.term.mode().contains(TermMode::LINE_WRAP);
        let cols = self.term.grid().columns();
        self.term.input(c);
        let fallback = if !was_alt
            && self.tracker.scroll_top == 0
            && before_line + 1 == self.tracker.scroll_bottom
            && line_wrap
        {
            let w = unicode_char_width(c);
            usize::from(w > 0 && (before_needs_wrap || (w == 2 && before_col + 1 >= cols)))
        } else {
            0
        };
        self.record_scroll_delta(was_alt, before_hist, fallback);
    }

    fn goto(&mut self, line: i32, col: usize) {
        if !self.is_alt() {
            if line <= 0 && col == 0 {
                if self.tracker.just_cleared_primary {
                    self.tracker.just_cleared_primary = false;
                } else if self.tracker.pending_home_before_clear {
                    self.tracker.note_abs_cup();
                } else {
                    self.tracker.pending_home_before_clear = true;
                }
            } else {
                self.tracker.note_abs_cup();
            }
        }
        self.term.goto(line, col);
    }

    fn linefeed(&mut self) {
        let was_alt = self.is_alt();
        if !was_alt {
            self.tracker.flush_pending_home();
        }
        let before_hist = self.term.grid().history_size();
        let before_line = self.term.grid().cursor.point.line.0.max(0) as usize;
        self.term.linefeed();
        let fallback = usize::from(
            !was_alt
                && self.tracker.scroll_top == 0
                && before_line + 1 == self.tracker.scroll_bottom,
        );
        self.record_scroll_delta(was_alt, before_hist, fallback);
    }

    fn newline(&mut self) {
        let was_alt = self.is_alt();
        if !was_alt {
            self.tracker.flush_pending_home();
        }
        let before_hist = self.term.grid().history_size();
        let before_line = self.term.grid().cursor.point.line.0.max(0) as usize;
        self.term.newline();
        let fallback = usize::from(
            !was_alt
                && self.tracker.scroll_top == 0
                && before_line + 1 == self.tracker.scroll_bottom,
        );
        self.record_scroll_delta(was_alt, before_hist, fallback);
    }

    fn scroll_up(&mut self, lines: usize) {
        let was_alt = self.is_alt();
        if !was_alt {
            self.tracker.flush_pending_home();
        }
        let before_hist = self.term.grid().history_size();
        self.term.scroll_up(lines);
        let fallback = if !was_alt && self.tracker.scroll_top == 0 {
            lines.min(self.tracker.scroll_bottom)
        } else {
            0
        };
        self.record_scroll_delta(was_alt, before_hist, fallback);
    }

    fn delete_lines(&mut self, lines: usize) {
        let was_alt = self.is_alt();
        if !was_alt {
            self.tracker.note_abs_cup();
        }
        let before_hist = self.term.grid().history_size();
        let before_line = self.term.grid().cursor.point.line.0.max(0) as usize;
        self.term.delete_lines(lines);
        let fallback = if !was_alt && self.tracker.scroll_top == 0 && before_line == 0 {
            lines.min(self.tracker.scroll_bottom)
        } else {
            0
        };
        self.record_scroll_delta(was_alt, before_hist, fallback);
    }

    fn clear_screen(&mut self, mode: ansi::ClearMode) {
        let was_alt = self.is_alt();
        let before_hist = self.term.grid().history_size();
        if !was_alt {
            match mode {
                ansi::ClearMode::All => {
                    self.tracker.pending_home_before_clear = false;
                    self.tracker.just_cleared_primary = true;
                    self.tracker.primary_clear_epoch =
                        self.tracker.primary_clear_epoch.wrapping_add(1);
                }
                ansi::ClearMode::Saved => {
                    self.tracker.primary_clear_saved_epoch =
                        self.tracker.primary_clear_saved_epoch.wrapping_add(1);
                }
                ansi::ClearMode::Below | ansi::ClearMode::Above => {
                    self.tracker.flush_pending_home();
                }
            }
        }
        let is_clear_all = matches!(mode, ansi::ClearMode::All);
        self.term.clear_screen(mode);
        if is_clear_all {
            self.record_scroll_delta(was_alt, before_hist, 0);
        }
    }

    fn reset_state(&mut self) {
        let rows = self.term.grid().screen_lines();
        self.term.reset_state();
        self.tracker.scroll_top = 0;
        self.tracker.scroll_bottom = rows;
        self.tracker.pending_home_before_clear = false;
        self.tracker.just_cleared_primary = false;
        self.tracker.primary_clear_epoch = self.tracker.primary_clear_epoch.wrapping_add(1);
        self.tracker.primary_clear_saved_epoch =
            self.tracker.primary_clear_saved_epoch.wrapping_add(1);
    }

    fn reverse_index(&mut self) {
        if !self.is_alt() {
            let cur_line = self.term.grid().cursor.point.line.0.max(0) as usize;
            if cur_line <= self.tracker.scroll_top {
                self.tracker.note_abs_cup();
            } else {
                self.tracker.flush_pending_home();
            }
        }
        self.term.reverse_index();
    }

    fn set_private_mode(&mut self, mode: PrivateMode) {
        let was_alt = self.is_alt();
        self.term.set_private_mode(mode);
        if was_alt != self.is_alt() {
            self.tracker.scroll_top = 0;
            self.tracker.scroll_bottom = self.term.grid().screen_lines();
            self.tracker.pending_home_before_clear = false;
            self.tracker.just_cleared_primary = false;
        }
    }

    fn unset_private_mode(&mut self, mode: PrivateMode) {
        let was_alt = self.is_alt();
        self.term.unset_private_mode(mode);
        if was_alt != self.is_alt() {
            self.tracker.scroll_top = 0;
            self.tracker.scroll_bottom = self.term.grid().screen_lines();
            self.tracker.pending_home_before_clear = false;
            self.tracker.just_cleared_primary = false;
        }
    }

    fn set_scrolling_region(&mut self, top: usize, bottom: Option<usize>) {
        let rows = self.term.grid().screen_lines();
        let b = bottom.unwrap_or(rows);
        if top > 0 && top < b {
            self.tracker.scroll_top = (top - 1).min(rows);
            self.tracker.scroll_bottom = b.min(rows);
        }
        if !self.is_alt() {
            self.tracker.note_abs_cup();
        }
        self.term.set_scrolling_region(top, bottom);
    }
}
