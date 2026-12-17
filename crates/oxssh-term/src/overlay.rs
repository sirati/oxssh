//! Pure, zero-lock floating overlay compositor for `oxssh-term`.
//!
//! Renders modal help popups (`~?`) and draggable live connection-statistics HUDs (`~S`)
//! directly onto a [`ScreenSnapshot`] while preserving every background cell outside the
//! overlay rectangle and maintaining split wide-character hygiene along box edges.

use crate::snapshot::{CellStyle, ScreenSnapshot, SnapshotCell, TermColor};

/// Kind of floating client-side overlay composited onto the terminal viewport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverlayKind {
    /// Centered modal help/status popup (`~?`), dismissed on any keystroke or `[x]` click.
    HelpModal,
    /// Persistent draggable live connection statistics HUD (`~S`), dismissed via `[x]` or `~S`.
    StatsHud,
}

/// Concrete 0-based rectangle occupied by an active floating overlay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OverlayRect {
    pub col: u16,
    pub row: u16,
    pub width: u16,
    pub height: u16,
    /// Inclusive start column of the clickable `[x]` close control on `self.row`.
    pub close_col_start: u16,
    /// Exclusive end column of the clickable `[x]` close control on `self.row`.
    pub close_col_end: u16,
    /// `true` when rendered as a compact 1-line badge due to tight vertical space.
    pub compact_single_line: bool,
}

/// Hit-test classification for a 0-based `(col, row)` coordinate against an [`OverlayRect`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverlayHit {
    Outside,
    CloseButton,
    TitleBar,
    Body,
}

impl OverlayRect {
    /// Classify a 0-based `(col, row)` coordinate relative to this overlay rectangle.
    #[must_use]
    pub const fn hit_test(&self, col: u16, row: u16) -> OverlayHit {
        if col < self.col
            || col >= self.col.saturating_add(self.width)
            || row < self.row
            || row >= self.row.saturating_add(self.height)
        {
            return OverlayHit::Outside;
        }
        if row == self.row && col >= self.close_col_start && col < self.close_col_end {
            return OverlayHit::CloseButton;
        }
        if row == self.row {
            return OverlayHit::TitleBar;
        }
        OverlayHit::Body
    }

    /// Shift this rectangle's coordinates into screen space by adding `row_offset`.
    #[must_use]
    pub const fn offset_rows(&self, row_offset: u16) -> Self {
        Self {
            row: self.row.saturating_add(row_offset),
            ..*self
        }
    }
}

/// Declarative content and anchor for a floating client-side terminal overlay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloatingOverlay {
    pub kind: OverlayKind,
    pub title: String,
    pub lines: Vec<String>,
    /// Optional footer hint drawn along the bottom border.
    pub footer: Option<String>,
    /// Compact 1-line summary used when fewer than 3 safe vertical rows are available.
    pub compact_line: Option<String>,
    /// Optional explicit top-left anchor `(col, row)` in 0-based shadow coordinates.
    pub anchor: Option<(u16, u16)>,
}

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
        let avail_h = max_row_excl.saturating_sub(min_row);
        if cols < 12 || avail_h == 0 {
            return None;
        }

        // Compact single-line badge fallback when safe vertical space is < 3 rows.
        if avail_h < 3 {
            let compact = self.compact_line.as_deref().unwrap_or(&self.title);
            let desired_w = display_len(compact).saturating_add(6); // " " + text + " [x] "
            let width = desired_w.clamp(8, usize::from(cols)) as u16;
            let default_col = cols.saturating_sub(width);
            let default_row = min_row;
            let (col, row) = match self.anchor {
                Some((ac, ar)) => (
                    ac.min(cols.saturating_sub(width)),
                    ar.clamp(min_row, max_row_excl.saturating_sub(1)),
                ),
                None => (default_col, default_row),
            };
            let close_end = col.saturating_add(width).saturating_sub(1);
            let close_start = close_end.saturating_sub(3).max(col);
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

        let title_w = display_len(&self.title).saturating_add(11); // "╭─ " + title + "  [x] ─╮"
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

        let desired_h = 2usize.saturating_add(self.lines.len().max(1));
        let height = desired_h.clamp(3, usize::from(avail_h)) as u16;

        let (default_col, default_row) = match self.kind {
            OverlayKind::HelpModal => (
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

        // Top border places `[x]` right before `─╮`: cols `[col + width - 5 .. col + width - 2)`.
        let close_end = col.saturating_add(width).saturating_sub(2);
        let close_start = close_end.saturating_sub(3).max(col.saturating_add(1));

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
fn display_len(s: &str) -> usize {
    s.chars().filter(|c| !c.is_control()).count()
}

fn sanitize_overlay_chars(s: &str, max_chars: usize) -> Vec<char> {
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

const fn style_overlay_bg() -> TermColor {
    TermColor::Rgb(22, 27, 36)
}

const fn style_border(kind: OverlayKind) -> CellStyle {
    CellStyle {
        fg: match kind {
            OverlayKind::HelpModal => TermColor::Rgb(110, 195, 240),
            OverlayKind::StatsHud => TermColor::Rgb(105, 215, 175),
        },
        bg: style_overlay_bg(),
        bold: false,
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

const fn style_title(kind: OverlayKind) -> CellStyle {
    CellStyle {
        fg: match kind {
            OverlayKind::HelpModal => TermColor::Rgb(145, 220, 255),
            OverlayKind::StatsHud => TermColor::Rgb(140, 240, 200),
        },
        bg: style_overlay_bg(),
        bold: true,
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

const fn style_close_btn() -> CellStyle {
    CellStyle {
        fg: TermColor::Rgb(250, 120, 130),
        bg: style_overlay_bg(),
        bold: true,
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

const fn style_body() -> CellStyle {
    CellStyle {
        fg: TermColor::Rgb(232, 238, 246),
        bg: style_overlay_bg(),
        bold: false,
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

const fn style_section_header() -> CellStyle {
    CellStyle {
        fg: TermColor::Rgb(250, 215, 130),
        bg: style_overlay_bg(),
        bold: true,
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

const fn style_footer() -> CellStyle {
    CellStyle {
        fg: TermColor::Rgb(155, 168, 188),
        bg: style_overlay_bg(),
        bold: false,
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

fn put_cell(snap: &mut ScreenSnapshot, col: u16, row: u16, ch: char, style: CellStyle) {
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
fn repair_split_wide_edges(snap: &mut ScreenSnapshot, rect: OverlayRect) {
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

/// Composite `overlay` onto a cloned copy of `base` within vertical band `[min_row..max_row_excl)`,
/// leaving every cell outside the overlay rectangle bit-exact with `base`.
#[must_use]
pub fn compose_snapshot_with_overlay(
    base: &ScreenSnapshot,
    overlay: &FloatingOverlay,
    min_row: u16,
    max_row_excl: u16,
) -> Option<(ScreenSnapshot, OverlayRect)> {
    let rect = overlay.compute_rect(base.cols, min_row, max_row_excl)?;
    let mut out = base.clone();
    repair_split_wide_edges(&mut out, rect);

    let border_st = style_border(overlay.kind);
    let title_st = style_title(overlay.kind);
    let close_st = style_close_btn();
    let body_st = style_body();
    let header_st = style_section_header();
    let footer_st = style_footer();

    if rect.compact_single_line {
        let r = rect.row;
        for c in rect.col..rect.col.saturating_add(rect.width) {
            put_cell(&mut out, c, r, ' ', body_st);
        }
        let max_text = usize::from(rect.width.saturating_sub(6));
        let compact = overlay.compact_line.as_deref().unwrap_or(&overlay.title);
        let chars = sanitize_overlay_chars(compact, max_text);
        for (i, ch) in chars.into_iter().enumerate() {
            put_cell(&mut out, rect.col + 1 + i as u16, r, ch, title_st);
        }
        for (i, ch) in ['[', 'x', ']'].into_iter().enumerate() {
            let c = rect.close_col_start.saturating_add(i as u16);
            if c < rect.col.saturating_add(rect.width) {
                put_cell(&mut out, c, r, ch, close_st);
            }
        }
    } else {
        let left = rect.col;
        let top = rect.row;
        let w = rect.width;
        let h = rect.height;
        let right = left + w - 1;
        let bottom = top + h - 1;

        // Top border: `╭─ Title ──── [x] ─╮`
        put_cell(&mut out, left, top, '╭', border_st);
        for c in (left + 1)..right {
            put_cell(&mut out, c, top, '─', border_st);
        }
        put_cell(&mut out, right, top, '╮', border_st);

        // Close button `[x]` on top border.
        if rect.close_col_end <= right && rect.close_col_start > left {
            if rect.close_col_start > left + 1 {
                put_cell(&mut out, rect.close_col_start - 1, top, ' ', border_st);
            }
            for (i, ch) in ['[', 'x', ']'].into_iter().enumerate() {
                put_cell(&mut out, rect.close_col_start + i as u16, top, ch, close_st);
            }
            if rect.close_col_end < right {
                put_cell(&mut out, rect.close_col_end, top, ' ', border_st);
            }
        }

        // Title starting at `left + 2` up to `close_col_start - 2`.
        let max_title = usize::from(rect.close_col_start.saturating_sub(left.saturating_add(4)));
        if max_title > 0 {
            let title_chars = sanitize_overlay_chars(overlay.title.trim(), max_title);
            if !title_chars.is_empty() {
                put_cell(&mut out, left + 2, top, ' ', title_st);
                for (i, ch) in title_chars.iter().enumerate() {
                    put_cell(&mut out, left + 3 + i as u16, top, *ch, title_st);
                }
                let after = left + 3 + title_chars.len() as u16;
                if after < rect.close_col_start.saturating_sub(1) {
                    put_cell(&mut out, after, top, ' ', title_st);
                }
            }
        }

        // Body rows.
        let inner_rows = usize::from(h.saturating_sub(2));
        let inner_cols = usize::from(w.saturating_sub(4)); // `│ ` + content + ` │`
        let truncated = overlay.lines.len() > inner_rows;

        for row_idx in 0..inner_rows {
            let r = top + 1 + row_idx as u16;
            put_cell(&mut out, left, r, '│', border_st);
            for c in (left + 1)..right {
                put_cell(&mut out, c, r, ' ', body_st);
            }
            put_cell(&mut out, right, r, '│', border_st);

            let (line_text, line_style) = if truncated && row_idx + 1 == inner_rows {
                ("... (enlarge window to show more)", footer_st)
            } else if let Some(line) = overlay.lines.get(row_idx) {
                let is_header = !line.starts_with(' ')
                    && line.ends_with(':')
                    && !line.is_empty();
                (line.as_str(), if is_header { header_st } else { body_st })
            } else {
                ("", body_st)
            };

            let chars = sanitize_overlay_chars(line_text, inner_cols);
            for (i, ch) in chars.into_iter().enumerate() {
                put_cell(&mut out, left + 2 + i as u16, r, ch, line_style);
            }
        }

        // Bottom border: `╰─ footer ─╯`
        put_cell(&mut out, left, bottom, '╰', border_st);
        for c in (left + 1)..right {
            put_cell(&mut out, c, bottom, '─', border_st);
        }
        put_cell(&mut out, right, bottom, '╯', border_st);

        if let Some(ref footer) = overlay.footer {
            let max_footer = usize::from(w.saturating_sub(6));
            if max_footer > 0 {
                let fchars = sanitize_overlay_chars(footer.trim(), max_footer);
                if !fchars.is_empty() {
                    let span = fchars.len() as u16 + 2;
                    let start = left + (w.saturating_sub(span)) / 2;
                    put_cell(&mut out, start, bottom, ' ', footer_st);
                    for (i, ch) in fchars.iter().enumerate() {
                        put_cell(&mut out, start + 1 + i as u16, bottom, *ch, footer_st);
                    }
                    put_cell(&mut out, start + 1 + fchars.len() as u16, bottom, ' ', footer_st);
                }
            }
        }
    }

    // Enable button-event drag mouse tracking so `[x]` clicks and HUD dragging work even on
    // plain shells (`bash`/`zsh`). Preserve legacy non-SGR mouse encoding if the remote app
    // explicitly requested X10 mouse without SGR.
    if !out.modes.mouse_drag && !out.modes.mouse_motion {
        out.modes.mouse_drag = true;
    }
    if !base.modes.any_mouse() {
        out.modes.sgr_mouse = true;
    }

    if overlay.kind == OverlayKind::HelpModal {
        out.cursor.visible = false;
    }

    Some((out, rect))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compose_preserves_background_and_repairs_split_wide_chars() {
        let mut base = ScreenSnapshot::blank(60, 20);
        // Paint recognizable background text everywhere including split wide char on left edge.
        for r in 0..20 {
            for c in 0..60 {
                if let Some(cell) = base.cell_mut(c, r) {
                    cell.ch = 'A';
                }
            }
        }

        let overlay = FloatingOverlay {
            kind: OverlayKind::HelpModal,
            title: "OxSSH Help".into(),
            lines: vec![
                "Connection status:".into(),
                "  Protocol: QuicOxSSH (oxssh/1)".into(),
            ],
            footer: Some("Press any key to close".into()),
            compact_line: None,
            anchor: None,
        };

        // Place a double-width CJK char straddling the left edge of the computed popup rect.
        let rect = overlay.compute_rect(60, 0, 20).expect("rect");
        assert!(rect.col >= 2);
        let split_row = rect.row + 1;
        *base.cell_mut(rect.col - 1, split_row).unwrap() = SnapshotCell {
            ch: '漢',
            style: CellStyle::default(),
            wide: true,
            wide_spacer: false,
        };
        *base.cell_mut(rect.col, split_row).unwrap() = SnapshotCell {
            ch: ' ',
            style: CellStyle::default(),
            wide: false,
            wide_spacer: true,
        };

        let (composed, actual_rect) =
            compose_snapshot_with_overlay(&base, &overlay, 0, 20).expect("compose");
        assert_eq!(actual_rect, rect);

        // Background outside rect (except the sanitized left half of the split wide char) is untouched.
        assert_eq!(composed.cell(0, 0).unwrap().ch, 'A');
        assert_eq!(composed.cell(59, 19).unwrap().ch, 'A');
        // Split wide char leading half was cleanly blanked so it never corrupts the border.
        let cleaned = composed.cell(rect.col - 1, split_row).unwrap();
        assert_eq!(cleaned.ch, ' ');
        assert!(!cleaned.wide);
        // Top-left border & close button rendered cleanly.
        assert_eq!(composed.cell(rect.col, rect.row).unwrap().ch, '╭');
        assert_eq!(composed.cell(rect.close_col_start, rect.row).unwrap().ch, '[');
        assert_eq!(composed.cell(rect.close_col_start + 1, rect.row).unwrap().ch, 'x');
        assert_eq!(composed.cell(rect.close_col_start + 2, rect.row).unwrap().ch, ']');
        assert_eq!(
            rect.hit_test(rect.close_col_start + 1, rect.row),
            OverlayHit::CloseButton
        );
        assert_eq!(rect.hit_test(rect.col, rect.row), OverlayHit::TitleBar);
        assert_eq!(rect.hit_test(rect.col + 1, rect.row + 1), OverlayHit::Body);
        assert_eq!(rect.hit_test(0, 0), OverlayHit::Outside);
        // Mouse mode auto-enabled for overlay interaction; modal hides cursor.
        assert!(composed.modes.mouse_drag);
        assert!(composed.modes.sgr_mouse);
        assert!(!composed.cursor.visible);
    }

    #[test]
    fn compact_single_line_badge_used_when_height_lt_3() {
        let overlay = FloatingOverlay {
            kind: OverlayKind::StatsHud,
            title: "OxSSH Stats".into(),
            lines: vec!["line1".into(), "line2".into()],
            footer: None,
            compact_line: Some("QuicOxSSH UDP 18ms drop:0".into()),
            anchor: None,
        };
        let base = ScreenSnapshot::blank(80, 24);
        let (composed, rect) =
            compose_snapshot_with_overlay(&base, &overlay, 0, 1).expect("compact badge");
        assert!(rect.compact_single_line);
        assert_eq!(rect.height, 1);
        assert_eq!(rect.row, 0);
        assert_eq!(
            rect.hit_test(rect.close_col_start + 1, 0),
            OverlayHit::CloseButton
        );
        assert_eq!(composed.cell(rect.close_col_start + 1, 0).unwrap().ch, 'x');
        // StatsHud preserves cursor visibility so typing continues uninterrupted.
        assert!(composed.cursor.visible);
    }
}
