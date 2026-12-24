use super::*;

impl Default for OverlayCleanupFlags {
    fn default() -> Self {
        Self::new()
    }
}

impl OverlayCleanupFlags {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            disable_mouse_drag: AtomicBool::new(false),
            disable_sgr_mouse: AtomicBool::new(false),
            leave_alt_screen: AtomicBool::new(false),
            show_cursor: AtomicBool::new(false),
            revert_screen_invert: AtomicBool::new(false),
        }
    }

    pub fn update(
        &self,
        disable_mouse_drag: bool,
        disable_sgr_mouse: bool,
        leave_alt_screen: bool,
        show_cursor: bool,
    ) {
        self.disable_mouse_drag
            .store(disable_mouse_drag, Ordering::Release);
        self.disable_sgr_mouse
            .store(disable_sgr_mouse, Ordering::Release);
        self.leave_alt_screen
            .store(leave_alt_screen, Ordering::Release);
        self.show_cursor.store(show_cursor, Ordering::Release);
    }

    pub fn clear(&self) {
        self.update(false, false, false, false);
    }

    /// Toggle whether emergency teardown must emit `\x1b[?1049l` to exit alt-screen.
    pub fn set_leave_alt_screen(&self, active: bool) {
        self.leave_alt_screen.store(active, Ordering::Release);
    }

    /// Record whether whole-screen reverse video (`\x1b[?5h`) is currently active and must be
    /// reverted (`\x1b[?5l`) on timer expiry, suspend, or emergency disconnect.
    pub fn set_screen_invert(&self, active: bool) {
        self.revert_screen_invert.store(active, Ordering::Release);
    }

    /// Atomically clear and return whether whole-screen reverse video (`\x1b[?5l`) needs revert.
    #[must_use]
    pub fn take_screen_invert(&self) -> bool {
        self.revert_screen_invert.swap(false, Ordering::AcqRel)
    }

    /// Consume and format any required terminal teardown escape sequences.
    #[must_use]
    pub fn take_teardown_ansi(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if self.disable_mouse_drag.swap(false, Ordering::AcqRel) {
            out.extend_from_slice(b"\x1b[?1002l");
        }
        if self.disable_sgr_mouse.swap(false, Ordering::AcqRel) {
            out.extend_from_slice(b"\x1b[?1006l");
        }
        if self.leave_alt_screen.swap(false, Ordering::AcqRel) {
            out.extend_from_slice(b"\x1b[?1049l");
        }
        if self.show_cursor.swap(false, Ordering::AcqRel) {
            out.extend_from_slice(b"\x1b[?25h");
        }
        if self.revert_screen_invert.swap(false, Ordering::AcqRel) {
            out.extend_from_slice(b"\x1b[?5l");
        }
        out
    }
}
