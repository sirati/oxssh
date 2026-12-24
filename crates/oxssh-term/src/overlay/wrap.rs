use super::*;
use crate::snapshot::unicode_char_width;

/// Rendered layout of an `AlertModal` body and optional wrapped footer rows.
pub(super) struct AlertBoxLayout {
    pub(super) body_lines: Vec<String>,
    pub(super) footer_lines: Vec<String>,
    pub(super) show_divider: bool,
    pub(super) border_footer: Option<String>,
}

/// Terminal column display width of `s`, ignoring control / zero-width chars.
#[must_use]
pub(super) fn display_width(s: &str) -> usize {
    s.chars()
        .map(|c| {
            if c == '\t' {
                1
            } else {
                unicode_char_width(c)
            }
        })
        .sum()
}

/// Word-wrap `text` cleanly into lines whose terminal display width never exceeds `max_width`.
///
/// Long single tokens (paths, URLs, fingerprints) are broken at column boundaries so zero
/// characters are lost on narrow (e.g. 80-col) terminals.
#[must_use]
pub(super) fn wrap_overlay_text(text: &str, max_width: usize) -> Vec<String> {
    if max_width == 0 {
        return Vec::new();
    }
    let mut out = Vec::new();
    for raw_para in text.split('\n') {
        let para = raw_para.trim_end_matches('\r');
        let sanitized: String = para
            .chars()
            .map(|c| if c == '\t' { ' ' } else { c })
            .filter(|&c| !c.is_control())
            .collect();
        if sanitized.trim().is_empty() {
            out.push(String::new());
            continue;
        }
        let leading_spaces = sanitized
            .chars()
            .take_while(|&c| c == ' ')
            .count()
            .min(max_width / 2);
        let mut current = " ".repeat(leading_spaces);
        let mut current_w = leading_spaces;
        let mut has_word = false;

        for word in sanitized[leading_spaces..].split_whitespace() {
            let word_w = display_width(word);
            if !has_word {
                if current_w + word_w <= max_width {
                    current.push_str(word);
                    current_w += word_w;
                    has_word = true;
                } else if current_w > 0 && word_w <= max_width {
                    current.clear();
                    current.push_str(word);
                    current_w = word_w;
                    has_word = true;
                } else {
                    push_split_long_word(&mut out, &mut current, &mut current_w, word, max_width);
                    has_word = !current.is_empty();
                }
            } else if current_w + 1 + word_w <= max_width {
                current.push(' ');
                current.push_str(word);
                current_w += 1 + word_w;
            } else {
                out.push(std::mem::take(&mut current));
                current_w = 0;
                if word_w <= max_width {
                    current.push_str(word);
                    current_w = word_w;
                    has_word = true;
                } else {
                    push_split_long_word(&mut out, &mut current, &mut current_w, word, max_width);
                    has_word = !current.is_empty();
                }
            }
        }
        if has_word || !current.is_empty() {
            out.push(current);
        }
    }
    out
}

fn push_split_long_word(
    out: &mut Vec<String>,
    current: &mut String,
    current_w: &mut usize,
    word: &str,
    max_width: usize,
) {
    for ch in word.chars() {
        let w = unicode_char_width(ch);
        if w == 0 {
            continue;
        }
        if *current_w + w > max_width && !current.is_empty() {
            out.push(std::mem::take(current));
            *current_w = 0;
        }
        if w <= max_width {
            current.push(ch);
            *current_w += w;
        }
    }
}

/// Wrap all alert body lines cleanly to `max_width`, guaranteeing at least one line.
#[must_use]
pub(super) fn wrap_alert_lines(lines: &[String], max_width: usize) -> Vec<String> {
    let mut wrapped = Vec::new();
    for line in lines {
        let mut parts = wrap_overlay_text(line, max_width);
        if parts.is_empty() {
            wrapped.push(String::new());
        } else {
            wrapped.append(&mut parts);
        }
    }
    if wrapped.is_empty() {
        wrapped.push(String::new());
    }
    wrapped
}

/// Compute wrapped body and footer layout for an `AlertModal` of total box `width`.
#[must_use]
pub(super) fn compute_alert_layout(
    overlay: &FloatingOverlay,
    width: u16,
    avail_inner_rows: usize,
) -> AlertBoxLayout {
    let inner_cols = usize::from(width.saturating_sub(4));
    let max_border_footer = usize::from(width.saturating_sub(6));
    let body_lines = wrap_alert_lines(&overlay.lines, inner_cols);

    let (footer_lines, border_footer) = match overlay.footer.as_deref().map(str::trim) {
        Some(f) if !f.is_empty() => {
            if display_width(f) <= max_border_footer {
                (Vec::new(), Some(f.to_owned()))
            } else {
                (wrap_overlay_text(f, inner_cols), None)
            }
        }
        _ => (Vec::new(), None),
    };

    let show_divider = !footer_lines.is_empty()
        && body_lines.len() + 1 + footer_lines.len() <= avail_inner_rows;

    AlertBoxLayout {
        body_lines,
        footer_lines,
        show_divider,
        border_footer,
    }
}

/// Write `text` starting at `(start_col, row)` using display-width-aware cells (preserving CJK/wide glyphs).
pub(super) fn put_overlay_text(
    snap: &mut ScreenSnapshot,
    start_col: u16,
    row: u16,
    max_cols: usize,
    text: &str,
    style: CellStyle,
) {
    let mut used = 0usize;
    for ch in text.chars() {
        let ch = if ch == '\t' { ' ' } else { ch };
        let w = unicode_char_width(ch);
        if w == 0 {
            continue;
        }
        if used + w > max_cols {
            break;
        }
        let col = start_col.saturating_add(used as u16);
        if w == 2 {
            if let Some(cell) = snap.cell_mut(col, row) {
                *cell = SnapshotCell {
                    ch,
                    style,
                    wide_spacer: false,
                    wide: true,
                };
            }
            if let Some(spacer) = snap.cell_mut(col.saturating_add(1), row) {
                *spacer = SnapshotCell {
                    ch: ' ',
                    style,
                    wide_spacer: true,
                    wide: false,
                };
            }
        } else {
            put_cell(snap, col, row, ch, style);
        }
        used += w;
    }
}
