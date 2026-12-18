use super::*;

impl TermColor {
    /// Pack this color into a deterministic 32-bit word for fast splitmix64 cell hashing.
    #[inline]
    #[must_use]
    pub const fn pack(self) -> u32 {
        match self {
            Self::Default => 0,
            Self::Named(n) => 1 | ((n as u32) << 2),
            Self::Indexed(n) => 2 | ((n as u32) << 2),
            Self::Rgb(r, g, b) => 3 | ((r as u32) << 8) | ((g as u32) << 16) | ((b as u32) << 24),
        }
    }

    /// Convert an `alacritty_terminal` color into [`TermColor`].
    #[must_use]
    pub fn from_alacritty(color: AnsiColor, is_foreground: bool) -> Self {
        match color {
            AnsiColor::Spec(rgb) => Self::Rgb(rgb.r, rgb.g, rgb.b),
            AnsiColor::Indexed(idx) => Self::Indexed(idx),
            AnsiColor::Named(named) => match named {
                NamedColor::Black | NamedColor::DimBlack => Self::Named(0),
                NamedColor::Red | NamedColor::DimRed => Self::Named(1),
                NamedColor::Green | NamedColor::DimGreen => Self::Named(2),
                NamedColor::Yellow | NamedColor::DimYellow => Self::Named(3),
                NamedColor::Blue | NamedColor::DimBlue => Self::Named(4),
                NamedColor::Magenta | NamedColor::DimMagenta => Self::Named(5),
                NamedColor::Cyan | NamedColor::DimCyan => Self::Named(6),
                NamedColor::White | NamedColor::DimWhite => Self::Named(7),
                NamedColor::BrightBlack => Self::Named(8),
                NamedColor::BrightRed => Self::Named(9),
                NamedColor::BrightGreen => Self::Named(10),
                NamedColor::BrightYellow => Self::Named(11),
                NamedColor::BrightBlue => Self::Named(12),
                NamedColor::BrightMagenta => Self::Named(13),
                NamedColor::BrightCyan => Self::Named(14),
                NamedColor::BrightWhite => Self::Named(15),
                NamedColor::Foreground
                | NamedColor::BrightForeground
                | NamedColor::DimForeground
                    if is_foreground =>
                {
                    Self::Default
                }
                NamedColor::Background if !is_foreground => Self::Default,
                NamedColor::Foreground
                | NamedColor::BrightForeground
                | NamedColor::DimForeground
                | NamedColor::Background
                | NamedColor::Cursor => Self::Default,
            },
        }
    }
}
