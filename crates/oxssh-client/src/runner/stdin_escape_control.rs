use super::*;

impl StdinEscapeControl {
    pub(super) fn new() -> Self {
        Self {
            paused: AtomicBool::new(false),
            reset_line_start: AtomicBool::new(false),
        }
    }
}
