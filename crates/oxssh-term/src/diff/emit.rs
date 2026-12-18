use super::*;

/// Emit minimal cell-span updates (plus `\x1b[K` erase-to-EOL and wide-char safety) for a single row.
pub(super) fn emit_single_row_diff(
    out: &mut Vec<u8>,
    row: u16,
    prev_row: &[SnapshotCell],
    curr_row: &[SnapshotCell],
    cur_pos: &mut Option<(u16, u16)>,
    wrap_pending: &mut bool,
    cur_style: &mut Option<CellStyle>,
) {
    let cols = curr_row.len();

    // Find where the trailing span of default-background blank spaces starts in `curr_row`.
    let mut blank_tail_start = cols;
    while blank_tail_start > 0 && curr_row[blank_tail_start - 1].is_blank_default() {
        blank_tail_start -= 1;
    }

    // Check if erasing to EOL (`\x1b[K`) is profitable for dirty cells inside the blank tail.
    let mut el_col: Option<usize> = None;
    if blank_tail_start < cols {
        let mut first_dirty: Option<usize> = None;
        let mut last_dirty: usize = 0;
        for c in blank_tail_start..cols {
            if prev_row[c] != curr_row[c] {
                if first_dirty.is_none() {
                    first_dirty = Some(c);
                }
                last_dirty = c;
            }
        }
        if let Some(first) = first_dirty {
            // `\x1b[K` is 3 bytes; emit it whenever clearing >= 3 columns or tail runs to EOL.
            if last_dirty - first + 1 >= 3 {
                el_col = Some(first);
            }
        }
    }

    let scan_limit = el_col.unwrap_or(cols);
    let mut col: usize = 0;
    let mut force_rewrite = false;

    while col < scan_limit {
        let target = curr_row[col];
        let old = prev_row[col];
        let must_write = force_rewrite;
        force_rewrite = false;

        if target.wide && col + 1 < cols {
            let next_target = curr_row[col + 1];
            let next_old = prev_row[col + 1];
            if next_target.wide_spacer {
                // Normal intact double-width glyph pair (col, col + 1).
                if !must_write && target == old && next_target == next_old {
                    col += 2;
                    continue;
                }
                emit_cursor_move(out, cur_pos, wrap_pending, row, col as u16);
                emit_sgr_diff(out, cur_style, target.style);
                emit_safe_char(out, target.ch);
                if col + 2 < cols {
                    *cur_pos = Some((row, (col + 2) as u16));
                    *wrap_pending = false;
                } else {
                    *cur_pos = Some((row, (cols - 1) as u16));
                    *wrap_pending = true;
                }
                col += 2;
                continue;
            }

            // Half-erased wide glyph (e.g. server ran EL `\x1b[K` or ECH `\x1b[X` on `col + 1`,
            // leaving `WIDE_CHAR` at `col` and a non-spacer cell at `col + 1`).
            let mut client_has_spacer_at_next = next_old.wide_spacer;
            if must_write || target != old {
                emit_cursor_move(out, cur_pos, wrap_pending, row, col as u16);
                emit_sgr_diff(out, cur_style, target.style);
                emit_safe_char(out, target.ch);
                if col + 2 < cols {
                    *cur_pos = Some((row, (col + 2) as u16));
                    *wrap_pending = false;
                } else {
                    *cur_pos = Some((row, (cols - 1) as u16));
                    *wrap_pending = true;
                }
                client_has_spacer_at_next = true;
            }

            if col + 1 < scan_limit && client_has_spacer_at_next {
                // Strip `WIDE_CHAR_SPACER` at `col + 1` via ECH (`\x1b[X`) without clearing `col`.
                emit_cursor_move(out, cur_pos, wrap_pending, row, (col + 1) as u16);
                if cur_style.is_none_or(|s| s.bg != TermColor::Default) {
                    emit_sgr_diff(out, cur_style, CellStyle::default());
                }
                out.extend_from_slice(b"\x1b[X");
                if next_target.is_blank_default() {
                    col += 2;
                    continue;
                }
                force_rewrite = true;
            }
            col += 1;
            continue;
        }

        if target.wide_spacer {
            // Spacer cells are written automatically when their preceding wide glyph is written.
            col += 1;
            continue;
        }

        if !must_write && target == old {
            col += 1;
            continue;
        }

        emit_cursor_move(out, cur_pos, wrap_pending, row, col as u16);
        emit_sgr_diff(out, cur_style, target.style);
        emit_safe_char(out, target.ch);

        if col + 1 < cols {
            *cur_pos = Some((row, (col + 1) as u16));
            *wrap_pending = false;
        } else {
            *cur_pos = Some((row, (cols - 1) as u16));
            *wrap_pending = true;
        }
        col += 1;
    }

    if let Some(clear_from) = el_col {
        emit_cursor_move(out, cur_pos, wrap_pending, row, clear_from as u16);
        // EL (`\x1b[K`) fills with the current background color (BCE); ensure default bg first.
        if cur_style.is_none_or(|s| s.bg != TermColor::Default) {
            emit_sgr_diff(out, cur_style, CellStyle::default());
        }
        out.extend_from_slice(b"\x1b[K");
    }
}

/// Emit a single printable cell character (defensively replacing raw C0/DEL/C1 controls with space).
pub(crate) fn emit_safe_char(out: &mut Vec<u8>, ch: char) {
    let safe = if ch.is_control() { ' ' } else { ch };
    let mut buf = [0u8; 4];
    let encoded = safe.encode_utf8(&mut buf);
    out.extend_from_slice(encoded.as_bytes());
}

/// Emit an OSC 2 window title sequence, stripping any embedded control bytes.
pub(super) fn emit_osc_title(out: &mut Vec<u8>, title: &str) {
    out.extend_from_slice(b"\x1b]2;");
    for ch in title.chars() {
        if !ch.is_control() {
            let mut buf = [0u8; 4];
            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
        }
    }
    out.push(0x07);
}

/// Emit a DECSCUSR cursor shape sequence.
pub(crate) fn emit_cursor_shape(out: &mut Vec<u8>, shape: CursorShape) {
    let seq: &[u8] = match shape {
        CursorShape::Block | CursorShape::HollowBlock | CursorShape::Hidden => b"\x1b[2 q",
        CursorShape::Underline => b"\x1b[4 q",
        CursorShape::Beam => b"\x1b[6 q",
    };
    out.extend_from_slice(seq);
}

pub(super) fn emit_primary_modes(
    body: &mut Vec<u8>,
    prev_meta: &PrimaryMeta,
    curr_meta: &PrimaryMeta,
    all: bool,
) {
    // Emit mode / title / cursor shape updates.
    if all {
        if curr_meta.bracketed_paste {
            body.extend_from_slice(b"\x1b[?2004h");
        } else {
            body.extend_from_slice(b"\x1b[?2004l");
        }
        emit_terminal_modes_full(body, curr_meta.modes);
        if let Some(title) = &curr_meta.title {
            emit_osc_title(body, title);
        }
        emit_cursor_shape(body, curr_meta.cursor_shape);
    } else {
        if prev_meta.bracketed_paste != curr_meta.bracketed_paste {
            if curr_meta.bracketed_paste {
                body.extend_from_slice(b"\x1b[?2004h");
            } else {
                body.extend_from_slice(b"\x1b[?2004l");
            }
        }
        emit_terminal_modes_diff(body, prev_meta.modes, curr_meta.modes);
        if prev_meta.title != curr_meta.title
            && let Some(title) = &curr_meta.title
        {
            emit_osc_title(body, title);
        }
        if prev_meta.cursor_shape != curr_meta.cursor_shape {
            emit_cursor_shape(body, curr_meta.cursor_shape);
        }
    }
}
