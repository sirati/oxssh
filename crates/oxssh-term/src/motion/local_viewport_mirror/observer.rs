use alacritty_terminal::vte::ansi::{
    self, Attr, CharsetIndex, CursorShape as AnsiCursorShape, CursorStyle, Handler, Hyperlink,
    KeyboardModes, KeyboardModesApplyBehavior, LineClearMode, ModifyOtherKeys, NamedPrivateMode,
    PrivateMode, Rgb, ScpCharPath, ScpUpdateMode, StandardCharset, TabulationClearMode,
};

use super::*;

macro_rules! forward_only {
    ($($name:ident($($arg:ident: $ty:ty),*);)*) => {
        $(
            fn $name(&mut self, $($arg: $ty),*) {
                self.term.$name($($arg),*);
            }
        )*
    };
}

macro_rules! flush_then_forward {
    ($($name:ident($($arg:ident: $ty:ty),*);)*) => {
        $(
            fn $name(&mut self, $($arg: $ty),*) {
                if !self.is_alt() {
                    self.flush_pending_home();
                }
                self.term.$name($($arg),*);
                self.note_primary_cursor_row();
            }
        )*
    };
}

macro_rules! abs_then_forward {
    ($($name:ident($($arg:ident: $ty:ty),*);)*) => {
        $(
            fn $name(&mut self, $($arg: $ty),*) {
                if !self.is_alt() {
                    self.note_abs_cup();
                }
                self.term.$name($($arg),*);
            }
        )*
    };
}

impl Handler for ViewportObserver<'_> {
    forward_only! {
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

    flush_then_forward! {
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

    abs_then_forward! {
        goto_line(line: i32);
        scroll_down(lines: usize);
        insert_blank_lines(lines: usize);
        delete_lines(lines: usize);
        decaln();
    }

    fn input(&mut self, c: char) {
        if !self.is_alt() {
            self.flush_pending_home();
            let rows = self.term.grid().screen_lines();
            let cols = self.term.grid().columns();
            let before_line = self.term.grid().cursor.point.line.0.max(0) as usize;
            let before_col = self.term.grid().cursor.point.column.0;
            let before_needs_wrap = self.term.grid().cursor.input_needs_wrap;
            let line_wrap = self.term.mode().contains(TermMode::LINE_WRAP);
            let w = unicode_char_width(c);
            if self.tracker.scroll_top == 0
                && self.tracker.scroll_bottom == rows
                && before_line + 1 == rows
                && line_wrap
                && w > 0
                && (before_needs_wrap || (w == 2 && before_col + 1 >= cols))
            {
                self.capture_top_rows(1);
            }
        }
        self.term.input(c);
        self.note_primary_cursor_row();
    }

    fn goto(&mut self, line: i32, col: usize) {
        if !self.is_alt() {
            if line <= 0 && col == 0 {
                if self.tracker.just_cleared_primary {
                    self.tracker.just_cleared_primary = false;
                } else if self.tracker.pending_home_before_clear {
                    self.note_abs_cup();
                } else {
                    self.tracker.pending_home_before_clear = true;
                }
            } else {
                self.note_abs_cup();
            }
        }
        self.term.goto(line, col);
    }

    fn linefeed(&mut self) {
        if !self.is_alt() {
            self.flush_pending_home();
            let rows = self.term.grid().screen_lines();
            let before_line = self.term.grid().cursor.point.line.0.max(0) as usize;
            if self.tracker.scroll_top == 0
                && self.tracker.scroll_bottom == rows
                && before_line + 1 == rows
            {
                self.capture_top_rows(1);
            }
        }
        self.term.linefeed();
        self.note_primary_cursor_row();
    }

    fn newline(&mut self) {
        if !self.is_alt() {
            self.flush_pending_home();
            let rows = self.term.grid().screen_lines();
            let before_line = self.term.grid().cursor.point.line.0.max(0) as usize;
            if self.tracker.scroll_top == 0
                && self.tracker.scroll_bottom == rows
                && before_line + 1 == rows
            {
                self.capture_top_rows(1);
            }
        }
        self.term.newline();
        self.note_primary_cursor_row();
    }

    fn scroll_up(&mut self, lines: usize) {
        if !self.is_alt() {
            self.flush_pending_home();
            let rows = self.term.grid().screen_lines();
            if self.tracker.scroll_top == 0 && self.tracker.scroll_bottom == rows {
                self.capture_top_rows(lines.min(rows));
            }
        }
        self.term.scroll_up(lines);
    }

    fn clear_screen(&mut self, mode: ansi::ClearMode) {
        if !self.is_alt() {
            match mode {
                ansi::ClearMode::All => {
                    self.tracker.pending_home_before_clear = false;
                    self.tracker.just_cleared_primary = true;
                    self.effects.saw_explicit_clear = true;
                    self.effects.scrolled_out.clear();
                    *self.primary_local_max_line = 0;
                }
                ansi::ClearMode::Saved => {
                    self.effects.saw_clear_saved = true;
                }
                ansi::ClearMode::Below | ansi::ClearMode::Above => {
                    self.flush_pending_home();
                }
            }
        }
        self.term.clear_screen(mode);
    }

    fn reset_state(&mut self) {
        let rows = self.term.grid().screen_lines();
        self.term.reset_state();
        self.tracker.on_resize(rows);
        self.effects.saw_explicit_clear = true;
        self.effects.saw_clear_saved = true;
        self.effects.scrolled_out.clear();
        *self.primary_local_max_line = 0;
    }

    fn reverse_index(&mut self) {
        if !self.is_alt() {
            let cur_line = self.term.grid().cursor.point.line.0.max(0) as usize;
            if cur_line <= self.tracker.scroll_top {
                self.note_abs_cup();
            } else {
                self.flush_pending_home();
            }
        }
        self.term.reverse_index();
    }

    fn set_private_mode(&mut self, mode: PrivateMode) {
        let was_alt = self.is_alt();
        let pre_alt_snap = (!was_alt
            && matches!(
                mode,
                PrivateMode::Named(NamedPrivateMode::SwapScreenAndSetRestoreCursor)
            ))
        .then(|| capture_term_snapshot(self.term, self.cols, self.rows, self.title.clone()));
        self.term.set_private_mode(mode);
        let now_alt = self.is_alt();
        if !was_alt && now_alt {
            *self.saved_primary = pre_alt_snap;
            *self.saved_primary_relative_mode = *self.primary_relative_mode;
            *self.saved_primary_local_max_line = *self.primary_local_max_line;
            self.tracker.on_resize(self.term.grid().screen_lines());
        }
    }

    fn unset_private_mode(&mut self, mode: PrivateMode) {
        let was_alt = self.is_alt();
        self.term.unset_private_mode(mode);
        let now_alt = self.is_alt();
        if was_alt && !now_alt {
            *self.primary_relative_mode = *self.saved_primary_relative_mode;
            *self.primary_local_max_line = *self.saved_primary_local_max_line;
            *self.saved_primary = None;
            self.tracker.on_resize(self.term.grid().screen_lines());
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
            self.note_abs_cup();
        }
        self.term.set_scrolling_region(top, bottom);
    }
}
