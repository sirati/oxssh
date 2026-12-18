use super::*;

impl EventListener for TitleEventListener {
    fn send_event(&self, event: Event) {
        match event {
            Event::Title(title) => {
                let _ = self.tx.send(Some(title));
            }
            Event::ResetTitle => {
                let _ = self.tx.send(None);
            }
            _ => {}
        }
    }
}

/// Apply the same window bounds to the server mirror and client decoder.
#[inline]
pub(crate) fn clamp_window_size(size: WindowSize) -> (u16, u16) {
    let cols = (size.cols as usize).clamp(MIN_COLUMNS, usize::from(MAX_SCREEN_AXIS));
    let max_rows = (MAX_SCREEN_CELLS / cols).min(usize::from(MAX_SCREEN_AXIS));
    let rows = (size.rows as usize).clamp(MIN_SCREEN_LINES, max_rows);
    (cols as u16, rows as u16)
}

impl PrimaryTracker {
    pub(super) const fn new(rows: usize) -> Self {
        Self {
            scroll_top: 0,
            scroll_bottom: rows,
            primary_scroll_total: 0,
            primary_clear_epoch: 0,
            primary_clear_saved_epoch: 0,
            primary_abs_cup_epoch: 0,
            pending_home_before_clear: false,
            just_cleared_primary: false,
        }
    }

    #[inline]
    pub(super) fn flush_pending_home(&mut self) {
        if self.pending_home_before_clear {
            self.pending_home_before_clear = false;
            self.primary_abs_cup_epoch = self.primary_abs_cup_epoch.wrapping_add(1);
        }
        self.just_cleared_primary = false;
    }

    #[inline]
    pub(super) fn note_abs_cup(&mut self) {
        self.pending_home_before_clear = false;
        self.just_cleared_primary = false;
        self.primary_abs_cup_epoch = self.primary_abs_cup_epoch.wrapping_add(1);
    }
}

/// Pure-Rust Unicode East Asian display width classifier (`0`, `1`, or `2` columns).
#[inline]
pub(crate) fn unicode_char_width(c: char) -> usize {
    let cp = c as u32;
    if cp < 0x20 || (0x7F..0xA0).contains(&cp) {
        return 0;
    }
    if cp < 0x0300 {
        return 1;
    }
    if matches!(
        cp,
        0x0300..=0x036F
            | 0x0483..=0x0489
            | 0x1AB0..=0x1AFF
            | 0x1DC0..=0x1DFF
            | 0x200B..=0x200F
            | 0x20D0..=0x20FF
            | 0xFE00..=0xFE0F
            | 0xFE20..=0xFE2F
    ) {
        return 0;
    }
    if matches!(
        cp,
        0x1100..=0x115F
            | 0x2329..=0x232A
            | 0x2E80..=0x303E
            | 0x3040..=0xA4CF
            | 0xAC00..=0xD7A3
            | 0xF900..=0xFAFF
            | 0xFE10..=0xFE19
            | 0xFE30..=0xFE6F
            | 0xFF00..=0xFF60
            | 0xFFE0..=0xFFE6
            | 0x1F300..=0x1FAFF
            | 0x20000..=0x3FFFD
    ) {
        return 2;
    }
    1
}

impl MirrorObserver<'_> {
    #[inline]
    pub(super) fn is_alt(&self) -> bool {
        self.term.mode().contains(TermMode::ALT_SCREEN)
    }

    #[inline]
    pub(super) fn record_scroll_delta(
        &mut self,
        was_alt: bool,
        before_hist: usize,
        fallback_saturated: usize,
    ) {
        if was_alt || self.is_alt() {
            return;
        }
        let after_hist = self.term.grid().history_size();
        if after_hist > before_hist {
            self.tracker.primary_scroll_total = self
                .tracker
                .primary_scroll_total
                .saturating_add((after_hist - before_hist) as u64);
        } else if before_hist >= DEFAULT_SCROLLBACK_HISTORY
            && after_hist >= DEFAULT_SCROLLBACK_HISTORY
            && fallback_saturated > 0
        {
            self.tracker.primary_scroll_total = self
                .tracker
                .primary_scroll_total
                .saturating_add(fallback_saturated as u64);
        }
    }
}
