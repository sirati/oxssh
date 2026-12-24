use super::*;

/// Composite `overlay` onto a cloned copy of `base` within vertical band `[min_row..max_row_excl)`,
/// leaving every cell outside the overlay rectangle bit-exact with `base`.
#[must_use]
pub fn compose_snapshot_with_overlay(
    base: &ScreenSnapshot,
    overlay: &FloatingOverlay,
    min_row: u16,
    max_row_excl: u16,
) -> Option<(ScreenSnapshot, OverlayRect)> {
    let show_close = base.modes.any_mouse() || overlay.capture_mouse;
    let rect = overlay.compute_rect_with_close(base.cols, min_row, max_row_excl, show_close)?;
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
        let max_text = usize::from(rect.width.saturating_sub(if show_close { 6 } else { 2 }));
        let compact = overlay.compact_line.as_deref().unwrap_or(&overlay.title);
        let chars = sanitize_overlay_chars(compact, max_text);
        for (i, ch) in chars.into_iter().enumerate() {
            put_cell(&mut out, rect.col + 1 + i as u16, r, ch, title_st);
        }
        if show_close && rect.close_col_start < rect.close_col_end {
            for (i, ch) in ['[', 'x', ']'].into_iter().enumerate() {
                let c = rect.close_col_start.saturating_add(i as u16);
                if c < rect.col.saturating_add(rect.width) {
                    put_cell(&mut out, c, r, ch, close_st);
                }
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

        // Close button `[x]` on top border when mouse interaction is active.
        if show_close
            && rect.close_col_start < rect.close_col_end
            && rect.close_col_end <= right
            && rect.close_col_start > left
        {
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

        // Title starting at `left + 2` up to `close_col_start - 2` (or `right - 1` when no `[x]`).
        let title_limit = if show_close && rect.close_col_start > left {
            rect.close_col_start.saturating_sub(1)
        } else {
            right
        };
        let max_title = usize::from(title_limit.saturating_sub(left.saturating_add(3)));
        if max_title > 0 {
            let title_chars = sanitize_overlay_chars(overlay.title.trim(), max_title);
            if !title_chars.is_empty() {
                put_cell(&mut out, left + 2, top, ' ', title_st);
                for (i, ch) in title_chars.iter().enumerate() {
                    put_cell(&mut out, left + 3 + i as u16, top, *ch, title_st);
                }
                let after = left + 3 + title_chars.len() as u16;
                if after < title_limit {
                    put_cell(&mut out, after, top, ' ', title_st);
                }
            }
        }

        // Body rows (and wrapped footer rows for `AlertModal` when footer exceeds bottom border).
        let inner_rows = usize::from(h.saturating_sub(2));
        let inner_cols = usize::from(w.saturating_sub(4)); // `│ ` + content + ` │`
        let alert_layout = (overlay.kind == OverlayKind::AlertModal)
            .then(|| compute_alert_layout(overlay, w, inner_rows));

        if let Some(ref layout) = alert_layout {
            let max_footer_rows = layout.footer_lines.len().min(inner_rows.saturating_sub(1));
            let divider_rows = usize::from(
                layout.show_divider && inner_rows >= max_footer_rows.saturating_add(2),
            );
            let body_slots = inner_rows.saturating_sub(max_footer_rows + divider_rows);
            let body_truncated = layout.body_lines.len() > body_slots;

            for row_idx in 0..inner_rows {
                let r = top + 1 + row_idx as u16;
                if divider_rows == 1 && row_idx == body_slots {
                    put_cell(&mut out, left, r, '├', border_st);
                    for c in (left + 1)..right {
                        put_cell(&mut out, c, r, '─', border_st);
                    }
                    put_cell(&mut out, right, r, '┤', border_st);
                    continue;
                }

                put_cell(&mut out, left, r, '│', border_st);
                for c in (left + 1)..right {
                    put_cell(&mut out, c, r, ' ', body_st);
                }
                put_cell(&mut out, right, r, '│', border_st);

                if row_idx < body_slots {
                    let (line_text, line_style) =
                        if body_truncated && row_idx + 1 == body_slots {
                            ("... (enlarge window to show more)", footer_st)
                        } else if let Some(line) = layout.body_lines.get(row_idx) {
                            let is_header =
                                !line.starts_with(' ') && line.ends_with(':') && !line.is_empty();
                            (line.as_str(), if is_header { header_st } else { body_st })
                        } else {
                            ("", body_st)
                        };
                    put_overlay_text(&mut out, left + 2, r, inner_cols, line_text, line_style);
                } else {
                    let f_idx = row_idx.saturating_sub(body_slots + divider_rows);
                    if let Some(fline) = layout.footer_lines.get(f_idx) {
                        put_overlay_text(&mut out, left + 2, r, inner_cols, fline, footer_st);
                    }
                }
            }
        } else {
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
                    let is_header =
                        !line.starts_with(' ') && line.ends_with(':') && !line.is_empty();
                    (line.as_str(), if is_header { header_st } else { body_st })
                } else {
                    ("", body_st)
                };

                let chars = sanitize_overlay_chars(line_text, inner_cols);
                for (i, ch) in chars.into_iter().enumerate() {
                    put_cell(&mut out, left + 2 + i as u16, r, ch, line_style);
                }
            }
        }

        // Bottom border: `╰─ footer ─╯`
        put_cell(&mut out, left, bottom, '╰', border_st);
        for c in (left + 1)..right {
            put_cell(&mut out, c, bottom, '─', border_st);
        }
        put_cell(&mut out, right, bottom, '╯', border_st);

        let border_footer_text: Option<&str> = match alert_layout {
            Some(ref layout) => layout.border_footer.as_deref(),
            None => overlay.footer.as_deref(),
        };
        if let Some(footer) = border_footer_text {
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
                    put_cell(
                        &mut out,
                        start + 1 + fchars.len() as u16,
                        bottom,
                        ' ',
                        footer_st,
                    );
                }
            }
        }
    }

    // Only enable button-event drag / SGR mouse tracking when the overlay explicitly requests
    // temporary mouse capture. Otherwise leave `out.modes` identical to `base.modes` so native
    // terminal scrollback (e.g. macOS Terminal.app) is never locked out on plain shells.
    if overlay.capture_mouse {
        if !out.modes.mouse_drag && !out.modes.mouse_motion {
            out.modes.mouse_drag = true;
        }
        if !base.modes.any_mouse() {
            out.modes.sgr_mouse = true;
        }
    }

    if overlay.kind == OverlayKind::HelpModal {
        out.cursor.visible = false;
    }

    Some((out, rect))
}
