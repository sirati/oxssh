use super::*;

impl CellStyle {
    /// Pack the 10 boolean SGR attributes into a compact `u16` bitmask.
    #[inline]
    #[must_use]
    pub const fn pack_flags(&self) -> u16 {
        (self.bold as u16)
            | ((self.dim as u16) << 1)
            | ((self.italic as u16) << 2)
            | ((self.underline as u16) << 3)
            | ((self.double_underline as u16) << 4)
            | ((self.curly_underline as u16) << 5)
            | ((self.blink as u16) << 6)
            | ((self.inverse as u16) << 7)
            | ((self.hidden as u16) << 8)
            | ((self.strikeout as u16) << 9)
    }

    /// Returns `true` when all colors and attributes are in their default reset state.
    #[must_use]
    pub const fn is_default(&self) -> bool {
        matches!(self.fg, TermColor::Default)
            && matches!(self.bg, TermColor::Default)
            && !self.bold
            && !self.dim
            && !self.italic
            && !self.underline
            && !self.double_underline
            && !self.curly_underline
            && !self.blink
            && !self.inverse
            && !self.hidden
            && !self.strikeout
    }

    /// Extract style attributes from an `alacritty_terminal` grid cell.
    #[must_use]
    pub fn from_alacritty(cell: &Cell) -> Self {
        let flags = cell.flags;
        Self {
            fg: TermColor::from_alacritty(cell.fg, true),
            bg: TermColor::from_alacritty(cell.bg, false),
            bold: flags.contains(Flags::BOLD),
            dim: flags.contains(Flags::DIM),
            italic: flags.contains(Flags::ITALIC),
            underline: flags.contains(Flags::UNDERLINE),
            double_underline: flags.contains(Flags::DOUBLE_UNDERLINE),
            curly_underline: flags.contains(Flags::UNDERCURL),
            blink: false,
            inverse: flags.contains(Flags::INVERSE),
            hidden: flags.contains(Flags::HIDDEN),
            strikeout: flags.contains(Flags::STRIKEOUT),
        }
    }
}
