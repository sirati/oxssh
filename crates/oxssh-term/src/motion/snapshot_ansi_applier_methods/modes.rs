use super::*;

impl SnapshotAnsiApplier<'_> {
    pub(super) fn apply_terminal_attribute(&mut self, attr: Attr) {
        match attr {
            Attr::Reset => self.style = CellStyle::default(),
            Attr::Bold => self.style.bold = true,
            Attr::Dim => self.style.dim = true,
            Attr::Italic => self.style.italic = true,
            Attr::Underline => {
                self.style.underline = true;
                self.style.double_underline = false;
                self.style.curly_underline = false;
            }
            Attr::DoubleUnderline => {
                self.style.underline = false;
                self.style.double_underline = true;
                self.style.curly_underline = false;
            }
            Attr::Undercurl => {
                self.style.underline = false;
                self.style.double_underline = false;
                self.style.curly_underline = true;
            }
            Attr::CancelUnderline => {
                self.style.underline = false;
                self.style.double_underline = false;
                self.style.curly_underline = false;
            }
            Attr::BlinkSlow | Attr::BlinkFast => self.style.blink = true,
            Attr::CancelBlink => self.style.blink = false,
            Attr::Reverse => self.style.inverse = true,
            Attr::CancelReverse => self.style.inverse = false,
            Attr::Hidden => self.style.hidden = true,
            Attr::CancelHidden => self.style.hidden = false,
            Attr::Strike => self.style.strikeout = true,
            Attr::CancelStrike => self.style.strikeout = false,
            Attr::CancelBold => self.style.bold = false,
            Attr::CancelBoldDim => {
                self.style.bold = false;
                self.style.dim = false;
            }
            Attr::CancelItalic => self.style.italic = false,
            Attr::Foreground(c) => self.style.fg = TermColor::from_alacritty(c, true),
            Attr::Background(c) => self.style.bg = TermColor::from_alacritty(c, false),
            _ => {}
        }
    }

    pub(super) fn apply_set_keypad_application_mode(&mut self) {
        self.snap.modes.app_keypad = true;
    }

    pub(super) fn apply_unset_keypad_application_mode(&mut self) {
        self.snap.modes.app_keypad = false;
    }

    pub(super) fn apply_set_keyboard_mode(
        &mut self,
        mode: KeyboardModes,
        behavior: KeyboardModesApplyBehavior,
    ) {
        let bits = mode.bits() & 0x1F;
        match behavior {
            KeyboardModesApplyBehavior::Replace => self.snap.modes.kitty_keyboard_flags = bits,
            KeyboardModesApplyBehavior::Union => self.snap.modes.kitty_keyboard_flags |= bits,
            KeyboardModesApplyBehavior::Difference => self.snap.modes.kitty_keyboard_flags &= !bits,
        }
    }

    pub(super) fn apply_set_private_mode(&mut self, mode: PrivateMode) {
        let PrivateMode::Named(named) = mode else {
            return;
        };
        match named {
            NamedPrivateMode::ShowCursor => self.snap.cursor.visible = true,
            NamedPrivateMode::BracketedPaste => self.snap.bracketed_paste = true,
            NamedPrivateMode::CursorKeys => self.snap.modes.app_cursor = true,
            NamedPrivateMode::ReportMouseClicks => {
                self.snap.modes.mouse_click = true;
                self.snap.modes.mouse_drag = false;
                self.snap.modes.mouse_motion = false;
            }
            NamedPrivateMode::ReportCellMouseMotion => {
                self.snap.modes.mouse_click = false;
                self.snap.modes.mouse_drag = true;
                self.snap.modes.mouse_motion = false;
            }
            NamedPrivateMode::ReportAllMouseMotion => {
                self.snap.modes.mouse_click = false;
                self.snap.modes.mouse_drag = false;
                self.snap.modes.mouse_motion = true;
            }
            NamedPrivateMode::ReportFocusInOut => self.snap.modes.focus_in_out = true,
            NamedPrivateMode::SgrMouse => {
                self.snap.modes.sgr_mouse = true;
                self.snap.modes.utf8_mouse = false;
            }
            NamedPrivateMode::Utf8Mouse => {
                self.snap.modes.utf8_mouse = true;
                self.snap.modes.sgr_mouse = false;
            }
            NamedPrivateMode::AlternateScroll => self.snap.modes.alternate_scroll = true,
            NamedPrivateMode::SwapScreenAndSetRestoreCursor if !self.snap.alt_screen => {
                *self.saved_primary = Some(self.snap.clone());
                self.snap.cells.fill(SnapshotCell::default());
                self.snap.alt_screen = true;
                self.snap.modes.kitty_keyboard_flags = 0;
                self.input_needs_wrap = false;
                self.pending_home_before_clear = false;
                self.just_cleared_primary = false;
                self.scroll_start = 0;
                self.scroll_end = self.rows();
            }
            _ => {}
        }
    }

    pub(super) fn apply_unset_private_mode(&mut self, mode: PrivateMode) {
        let PrivateMode::Named(named) = mode else {
            return;
        };
        match named {
            NamedPrivateMode::ShowCursor => self.snap.cursor.visible = false,
            NamedPrivateMode::BracketedPaste => self.snap.bracketed_paste = false,
            NamedPrivateMode::CursorKeys => self.snap.modes.app_cursor = false,
            NamedPrivateMode::ReportMouseClicks => self.snap.modes.mouse_click = false,
            NamedPrivateMode::ReportCellMouseMotion => self.snap.modes.mouse_drag = false,
            NamedPrivateMode::ReportAllMouseMotion => self.snap.modes.mouse_motion = false,
            NamedPrivateMode::ReportFocusInOut => self.snap.modes.focus_in_out = false,
            NamedPrivateMode::SgrMouse => self.snap.modes.sgr_mouse = false,
            NamedPrivateMode::Utf8Mouse => self.snap.modes.utf8_mouse = false,
            NamedPrivateMode::AlternateScroll => self.snap.modes.alternate_scroll = false,
            NamedPrivateMode::SwapScreenAndSetRestoreCursor if self.snap.alt_screen => {
                if let Some(saved) = self.saved_primary.take()
                    && saved.cols == self.snap.cols
                    && saved.rows == self.snap.rows
                {
                    self.snap.cells = saved.cells;
                    self.snap.cursor.col = saved.cursor.col;
                    self.snap.cursor.row = saved.cursor.row;
                }
                self.snap.alt_screen = false;
                self.snap.modes.kitty_keyboard_flags = 0;
                self.input_needs_wrap = false;
                self.pending_home_before_clear = false;
                self.just_cleared_primary = false;
                self.scrolled_out.clear();
                self.scroll_start = 0;
                self.scroll_end = self.rows();
            }
            _ => {}
        }
    }
}
