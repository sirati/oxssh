use super::*;

mod editing;
mod modes;

impl Handler for SnapshotAnsiApplier<'_> {
    fn set_title(&mut self, title: Option<String>) {
        self.snap.title = title;
    }

    fn set_cursor_style(&mut self, style: Option<CursorStyle>) {
        self.snap.cursor.shape = style
            .map(|s| CursorShape::from(s.shape))
            .unwrap_or(CursorShape::Block);
    }

    fn set_cursor_shape(&mut self, shape: AnsiCursorShape) {
        self.snap.cursor.shape = CursorShape::from(shape);
    }

    fn input(&mut self, c: char) {
        if !self.snap.alt_screen {
            self.flush_pending_home();
        }
        let width = unicode_char_width(c);
        if width == 0 {
            return;
        }
        if self.input_needs_wrap {
            self.wrapline();
        }
        let cols = self.cols();
        let mut row = usize::from(self.snap.cursor.row);
        let mut col = usize::from(self.snap.cursor.col);

        if width == 1 {
            self.write_cell(row, col, c, false, false);
            if col + 1 < cols {
                self.snap.cursor.col = (col + 1) as u16;
            } else {
                self.input_needs_wrap = true;
            }
        } else {
            if col + 1 >= cols {
                self.write_cell(row, col, ' ', false, false);
                self.wrapline();
                row = usize::from(self.snap.cursor.row);
                col = usize::from(self.snap.cursor.col);
            }
            if col + 1 < cols {
                self.write_cell(row, col, c, true, false);
                self.write_cell(row, col + 1, ' ', false, true);
                if col + 2 < cols {
                    self.snap.cursor.col = (col + 2) as u16;
                } else {
                    self.snap.cursor.col = (cols - 1) as u16;
                    self.input_needs_wrap = true;
                }
            }
        }
    }

    fn goto(&mut self, line: i32, col: usize) {
        if !self.snap.alt_screen {
            if line <= 0 && col == 0 {
                if self.just_cleared_primary {
                    self.just_cleared_primary = false;
                } else if self.pending_home_before_clear {
                    self.pending_home_before_clear = false;
                    self.saw_abs_cup = true;
                } else {
                    self.pending_home_before_clear = true;
                }
            } else {
                self.pending_home_before_clear = false;
                self.just_cleared_primary = false;
                self.saw_abs_cup = true;
            }
        }
        self.set_cursor_pos(line, col);
    }

    fn goto_line(&mut self, line: i32) {
        if !self.snap.alt_screen {
            self.pending_home_before_clear = false;
            self.just_cleared_primary = false;
            self.saw_abs_cup = true;
        }
        let col = usize::from(self.snap.cursor.col);
        self.set_cursor_pos(line, col);
    }

    fn goto_col(&mut self, col: usize) {
        if !self.snap.alt_screen {
            self.flush_pending_home();
        }
        let row = i32::from(self.snap.cursor.row);
        self.set_cursor_pos(row, col);
    }

    fn move_up(&mut self, rows: usize) {
        if !self.snap.alt_screen {
            self.flush_pending_home();
        }
        let r = i32::from(self.snap.cursor.row) - rows as i32;
        let c = usize::from(self.snap.cursor.col);
        self.set_cursor_pos(r, c);
    }

    fn move_down(&mut self, rows: usize) {
        if !self.snap.alt_screen {
            self.flush_pending_home();
        }
        let r = i32::from(self.snap.cursor.row) + rows as i32;
        let c = usize::from(self.snap.cursor.col);
        self.set_cursor_pos(r, c);
    }

    fn move_forward(&mut self, cols: usize) {
        if !self.snap.alt_screen {
            self.flush_pending_home();
        }
        let max_col = self.cols().saturating_sub(1);
        let c = usize::from(self.snap.cursor.col)
            .saturating_add(cols)
            .min(max_col);
        self.snap.cursor.col = c as u16;
        self.input_needs_wrap = false;
    }

    fn move_backward(&mut self, cols: usize) {
        if !self.snap.alt_screen {
            self.flush_pending_home();
        }
        let c = usize::from(self.snap.cursor.col).saturating_sub(cols);
        self.snap.cursor.col = c as u16;
        self.input_needs_wrap = false;
    }

    fn move_down_and_cr(&mut self, rows: usize) {
        if !self.snap.alt_screen {
            self.flush_pending_home();
        }
        let r = i32::from(self.snap.cursor.row) + rows as i32;
        self.set_cursor_pos(r, 0);
    }

    fn move_up_and_cr(&mut self, rows: usize) {
        if !self.snap.alt_screen {
            self.flush_pending_home();
        }
        let r = i32::from(self.snap.cursor.row) - rows as i32;
        self.set_cursor_pos(r, 0);
    }

    fn backspace(&mut self) {
        if !self.snap.alt_screen {
            self.flush_pending_home();
        }
        if self.snap.cursor.col > 0 {
            self.snap.cursor.col -= 1;
            self.input_needs_wrap = false;
        }
    }

    fn carriage_return(&mut self) {
        if !self.snap.alt_screen {
            self.flush_pending_home();
        }
        self.snap.cursor.col = 0;
        self.input_needs_wrap = false;
    }

    fn linefeed(&mut self) {
        if !self.snap.alt_screen {
            self.flush_pending_home();
        }
        let row = usize::from(self.snap.cursor.row);
        if row + 1 == self.scroll_end {
            self.scroll_up_region(self.scroll_start, self.scroll_end, 1);
        } else if row + 1 < self.rows() {
            self.snap.cursor.row = (row + 1) as u16;
        }
    }

    fn newline(&mut self) {
        self.carriage_return();
        self.linefeed();
    }

    fn scroll_up(&mut self, lines: usize) {
        if !self.snap.alt_screen {
            self.flush_pending_home();
        }
        self.scroll_up_region(self.scroll_start, self.scroll_end, lines);
    }

    fn scroll_down(&mut self, lines: usize) {
        if !self.snap.alt_screen {
            self.pending_home_before_clear = false;
            self.just_cleared_primary = false;
            self.saw_abs_cup = true;
        }
        self.scroll_down_region(self.scroll_start, self.scroll_end, lines);
    }

    fn insert_blank(&mut self, count: usize) {
        self.apply_insert_blank(count);
    }

    fn insert_blank_lines(&mut self, lines: usize) {
        self.apply_insert_blank_lines(lines);
    }

    fn delete_lines(&mut self, lines: usize) {
        self.apply_delete_lines(lines);
    }

    fn delete_chars(&mut self, count: usize) {
        self.apply_delete_chars(count);
    }

    fn erase_chars(&mut self, count: usize) {
        self.apply_erase_chars(count);
    }

    fn clear_line(&mut self, mode: LineClearMode) {
        self.apply_clear_line(mode);
    }

    fn clear_screen(&mut self, mode: ClearMode) {
        self.apply_clear_screen(mode);
    }

    fn set_scrolling_region(&mut self, top: usize, bottom: Option<usize>) {
        self.apply_set_scrolling_region(top, bottom);
    }

    fn terminal_attribute(&mut self, attr: Attr) {
        self.apply_terminal_attribute(attr);
    }

    fn set_keypad_application_mode(&mut self) {
        self.apply_set_keypad_application_mode();
    }

    fn unset_keypad_application_mode(&mut self) {
        self.apply_unset_keypad_application_mode();
    }

    fn set_keyboard_mode(&mut self, mode: KeyboardModes, behavior: KeyboardModesApplyBehavior) {
        self.apply_set_keyboard_mode(mode, behavior);
    }

    fn set_private_mode(&mut self, mode: PrivateMode) {
        self.apply_set_private_mode(mode);
    }

    fn unset_private_mode(&mut self, mode: PrivateMode) {
        self.apply_unset_private_mode(mode);
    }
}
