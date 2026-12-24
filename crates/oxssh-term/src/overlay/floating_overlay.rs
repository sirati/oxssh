use super::*;

impl FloatingOverlay {
    /// Desired framed box height (in rows) for this overlay on a `(cols, max_rows)` viewport.
    #[must_use]
    pub fn desired_height(&self, max_rows: u16) -> u16 {
        let raw = 2usize.saturating_add(self.lines.len().max(1));
        raw.min(usize::from(max_rows.max(3))) as u16
    }

    /// Compute the clamped [`OverlayRect`] within `cols` and vertical band `[min_row..max_row_excl)`.
    #[must_use]
    pub fn compute_rect(&self, cols: u16, min_row: u16, max_row_excl: u16) -> Option<OverlayRect> {
        self.compute_rect_with_close(cols, min_row, max_row_excl, self.capture_mouse)
    }

    /// Compute the clamped [`OverlayRect`], reserving `[x]` close-button columns only when `show_close` is `true`.
    #[must_use]
    pub fn compute_rect_with_close(
        &self,
        cols: u16,
        min_row: u16,
        max_row_excl: u16,
        show_close: bool,
    ) -> Option<OverlayRect> {
        let avail_h = max_row_excl.saturating_sub(min_row);
        if cols < MIN_OVERLAY_COLS || avail_h == 0 {
            return None;
        }

        // Compact single-line badge fallback when safe vertical space is < 3 rows.
        if avail_h < 3 {
            let compact = self.compact_line.as_deref().unwrap_or(&self.title);
            let pad = if show_close { 6 } else { 2 }; // " " + text + (" [x] " | " ")
            let desired_w = display_len(compact).saturating_add(pad);
            let width = desired_w.clamp(8, usize::from(cols)) as u16;
            let default_col = match self.kind {
                OverlayKind::HelpModal | OverlayKind::AlertModal => cols.saturating_sub(width) / 2,
                OverlayKind::StatsHud => cols.saturating_sub(width),
            };
            let default_row = min_row;
            let (col, row) = match self.anchor {
                Some((ac, ar)) => (
                    ac.min(cols.saturating_sub(width)),
                    ar.clamp(min_row, max_row_excl.saturating_sub(1)),
                ),
                None => (default_col, default_row),
            };
            let (close_start, close_end) = if show_close {
                let end = col.saturating_add(width).saturating_sub(1);
                (end.saturating_sub(3).max(col), end)
            } else {
                (0, 0)
            };
            return Some(OverlayRect {
                col,
                row,
                width,
                height: 1,
                close_col_start: close_start,
                close_col_end: close_end,
                compact_single_line: true,
            });
        }

        let title_pad = if show_close { 11 } else { 6 }; // "╭─ " + title + ("  [x] ─╮" | " ─╮")
        let title_w = display_len(&self.title).saturating_add(title_pad);
        let body_max_w = self
            .lines
            .iter()
            .map(|l| display_len(l).saturating_add(4))
            .max()
            .unwrap_or(20);
        let footer_w = self
            .footer
            .as_deref()
            .map(|f| display_len(f).saturating_add(6))
            .unwrap_or(0);

        let max_w = if cols >= 20 {
            cols.saturating_sub(2)
        } else {
            cols
        };
        let min_w = 18u16.min(max_w);
        let width = title_w
            .max(body_max_w)
            .max(footer_w)
            .clamp(usize::from(min_w), usize::from(max_w)) as u16;

        let desired_h = if self.kind == OverlayKind::AlertModal {
            let layout = compute_alert_layout(self, width, usize::from(avail_h.saturating_sub(2)));
            2usize
                .saturating_add(layout.body_lines.len())
                .saturating_add(usize::from(layout.show_divider))
                .saturating_add(layout.footer_lines.len())
        } else {
            2usize.saturating_add(self.lines.len().max(1))
        };
        let height = desired_h.clamp(3, usize::from(avail_h)) as u16;

        let (default_col, default_row) = match self.kind {
            OverlayKind::HelpModal | OverlayKind::AlertModal => (
                cols.saturating_sub(width) / 2,
                min_row.saturating_add(avail_h.saturating_sub(height) / 2),
            ),
            OverlayKind::StatsHud => {
                let right_margin = u16::from(cols > width.saturating_add(1));
                let top_margin = u16::from(avail_h > height.saturating_add(1));
                (
                    cols.saturating_sub(width.saturating_add(right_margin)),
                    min_row.saturating_add(top_margin),
                )
            }
        };

        let (col, row) = match self.anchor {
            Some((ac, ar)) => (
                ac.min(cols.saturating_sub(width)),
                ar.clamp(min_row, max_row_excl.saturating_sub(height)),
            ),
            None => (default_col, default_row),
        };

        // Top border places `[x]` right before `─╮` only when `show_close` is enabled.
        let (close_start, close_end) = if show_close {
            let end = col.saturating_add(width).saturating_sub(2);
            (end.saturating_sub(3).max(col.saturating_add(1)), end)
        } else {
            (0, 0)
        };

        Some(OverlayRect {
            col,
            row,
            width,
            height,
            close_col_start: close_start,
            close_col_end: close_end,
            compact_single_line: false,
        })
    }
}

#[inline]
pub(super) fn display_len(s: &str) -> usize {
    s.chars().filter(|c| !c.is_control()).count()
}

pub(super) fn sanitize_overlay_chars(s: &str, max_chars: usize) -> Vec<char> {
    let mut chars: Vec<char> = s
        .chars()
        .map(|c| if c == '\t' { ' ' } else { c })
        .filter(|c| !c.is_control())
        .collect();
    if chars.len() > max_chars {
        if max_chars >= 2 {
            chars.truncate(max_chars - 1);
            chars.push('…');
        } else {
            chars.truncate(max_chars);
        }
    }
    chars
}

pub(super) const fn style_overlay_bg() -> TermColor {
    TermColor::Rgb(22, 27, 36)
}

pub(super) const fn base_style(fg: TermColor, bold: bool) -> CellStyle {
    CellStyle {
        fg,
        bg: style_overlay_bg(),
        bold,
        dim: false,
        italic: false,
        underline: false,
        double_underline: false,
        curly_underline: false,
        blink: false,
        inverse: false,
        hidden: false,
        strikeout: false,
    }
}

pub(super) const fn style_border(kind: OverlayKind) -> CellStyle {
    base_style(
        match kind {
            OverlayKind::HelpModal => TermColor::Rgb(110, 195, 240),
            OverlayKind::StatsHud => TermColor::Rgb(105, 215, 175),
            OverlayKind::AlertModal => TermColor::Rgb(245, 175, 65),
        },
        false,
    )
}

pub(super) const fn style_title(kind: OverlayKind) -> CellStyle {
    base_style(
        match kind {
            OverlayKind::HelpModal => TermColor::Rgb(145, 220, 255),
            OverlayKind::StatsHud => TermColor::Rgb(140, 240, 200),
            OverlayKind::AlertModal => TermColor::Rgb(255, 210, 105),
        },
        true,
    )
}

pub(super) const fn style_close_btn() -> CellStyle {
    base_style(TermColor::Rgb(250, 120, 130), true)
}

pub(super) const fn style_body() -> CellStyle {
    base_style(TermColor::Rgb(232, 238, 246), false)
}

pub(super) const fn style_section_header() -> CellStyle {
    base_style(TermColor::Rgb(250, 215, 130), true)
}

pub(super) const fn style_footer() -> CellStyle {
    base_style(TermColor::Rgb(155, 168, 188), false)
}

pub(super) fn put_cell(snap: &mut ScreenSnapshot, col: u16, row: u16, ch: char, style: CellStyle) {
    if let Some(cell) = snap.cell_mut(col, row) {
        *cell = SnapshotCell {
            ch,
            style,
            wide_spacer: false,
            wide: false,
        };
    }
}

/// Clean any double-width background glyph sliced in half by an overlay's left or right edge
/// so neither a stray leading half nor a dangling trailing spacer corrupts rendering.
pub(super) fn repair_split_wide_edges(snap: &mut ScreenSnapshot, rect: OverlayRect) {
    let right = rect.col.saturating_add(rect.width);
    for r in rect.row..rect.row.saturating_add(rect.height) {
        if rect.col > 0
            && snap.cell(rect.col, r).is_some_and(|c| c.wide_spacer)
            && let Some(left_cell) = snap.cell_mut(rect.col - 1, r)
        {
            left_cell.ch = ' ';
            left_cell.wide = false;
            left_cell.wide_spacer = false;
        }
        if right < snap.cols
            && snap.cell(right, r).is_some_and(|c| c.wide_spacer)
            && let Some(right_cell) = snap.cell_mut(right, r)
        {
            right_cell.ch = ' ';
            right_cell.wide = false;
            right_cell.wide_spacer = false;
        }
    }
}
