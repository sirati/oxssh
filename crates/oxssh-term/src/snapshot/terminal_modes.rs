use super::*;

impl Default for CursorState {
    fn default() -> Self {
        Self {
            col: 0,
            row: 0,
            visible: true,
            shape: CursorShape::Block,
        }
    }
}

pub(super) const fn default_true() -> bool {
    true
}

impl Default for TerminalModes {
    fn default() -> Self {
        Self {
            app_cursor: false,
            app_keypad: false,
            mouse_click: false,
            mouse_drag: false,
            mouse_motion: false,
            focus_in_out: false,
            utf8_mouse: false,
            sgr_mouse: false,
            alternate_scroll: true,
            kitty_keyboard_flags: 0,
        }
    }
}

impl TerminalModes {
    /// Returns `true` when any mouse tracking mode (`?1000`, `?1002`, `?1003`) is active.
    #[inline]
    #[must_use]
    pub const fn any_mouse(&self) -> bool {
        self.mouse_click || self.mouse_drag || self.mouse_motion
    }
}
