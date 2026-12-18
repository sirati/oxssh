use super::*;

impl TerminalMirror {
    /// Extract up to `max_lines` lines of scrollback above the visible viewport
    /// in chronological order (oldest first, newest right above row 0).
    #[must_use]
    pub fn scrollback_lines(&self, max_lines: usize) -> Vec<String> {
        if max_lines == 0 {
            return Vec::new();
        }
        let grid = self.term.grid();
        let history = grid.history_size();
        if history == 0 {
            return Vec::new();
        }
        let count = history.min(max_lines);
        let cols = grid.columns();
        let mut out = Vec::with_capacity(count);
        for line_idx in -(count as i32)..0 {
            let line = Line(line_idx);
            let mut text = String::with_capacity(cols);
            for col in 0..cols {
                let cell = &grid[Point::new(line, Column(col))];
                if cell
                    .flags
                    .intersects(Flags::WIDE_CHAR_SPACER | Flags::LEADING_WIDE_CHAR_SPACER)
                {
                    continue;
                }
                if cell.c == '\t' || cell.c == '\0' {
                    text.push(' ');
                } else {
                    text.push(cell.c);
                }
                if let Some(zw) = cell.zerowidth() {
                    for &c in zw {
                        text.push(c);
                    }
                }
            }
            out.push(text.trim_end().to_owned());
        }
        out
    }
}
