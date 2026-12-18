use super::*;

impl Default for SnapshotCell {
    fn default() -> Self {
        Self {
            ch: ' ',
            style: CellStyle::default(),
            wide_spacer: false,
            wide: false,
        }
    }
}

impl SnapshotCell {
    /// Returns `true` if this cell is an unstyled blank space with no wide-char flags.
    #[inline]
    #[must_use]
    pub const fn is_blank_default(&self) -> bool {
        self.ch == ' ' && self.style.is_default() && !self.wide && !self.wide_spacer
    }

    /// Fast deterministic 64-bit splitmix64 cell hash (zero SipHash overhead).
    #[inline]
    #[must_use]
    pub const fn fast_hash(&self) -> u64 {
        let a = (self.ch as u64)
            | ((self.style.pack_flags() as u64) << 24)
            | ((self.wide as u64) << 40)
            | ((self.wide_spacer as u64) << 41);
        let b = (self.style.fg.pack() as u64) | ((self.style.bg.pack() as u64) << 32);
        let mut x = a ^ b.rotate_left(29).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        x ^= x >> 30;
        x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x ^= x >> 27;
        x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^ (x >> 31)
    }

    /// Approximate ANSI wire byte cost to emit a single cell change (excluding cursor motion).
    #[inline]
    #[must_use]
    pub const fn approx_emit_bytes(&self, prev_style_differs: bool) -> i32 {
        let ch_bytes = self.ch.len_utf8() as i32;
        if !prev_style_differs {
            return ch_bytes;
        }
        let fg_bytes = match self.style.fg {
            TermColor::Default | TermColor::Named(_) => 3,
            TermColor::Indexed(_) => 9,
            TermColor::Rgb(_, _, _) => 15,
        };
        let bg_bytes = match self.style.bg {
            TermColor::Default | TermColor::Named(_) => 3,
            TermColor::Indexed(_) => 9,
            TermColor::Rgb(_, _, _) => 15,
        };
        ch_bytes + 4 + (fg_bytes + bg_bytes) / 2
    }

    /// Build a [`SnapshotCell`] from an `alacritty_terminal` cell.
    #[must_use]
    pub fn from_alacritty(cell: &Cell) -> Self {
        let wide = cell.flags.contains(Flags::WIDE_CHAR);
        let wide_spacer = cell.flags.contains(Flags::WIDE_CHAR_SPACER);
        // Normalize tab/null placeholder cells to space so diff output never emits raw C0 controls.
        let ch = if wide_spacer || cell.c == '\t' || cell.c == '\0' {
            ' '
        } else {
            cell.c
        };
        Self {
            ch,
            style: CellStyle::from_alacritty(cell),
            wide_spacer,
            wide,
        }
    }
}
