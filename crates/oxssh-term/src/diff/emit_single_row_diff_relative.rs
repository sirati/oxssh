use super::*;

/// Emit minimal cell-span updates (plus `\x1b[K` erase-to-EOL and wide-char safety) for a
/// single logical primary-screen line using strictly relative cursor moves (never `CUP`).
#[allow(clippy::too_many_arguments)]
pub(super) fn emit_single_row_diff_relative(
    out: &mut Vec<u8>,
    line: usize,
    prev_row: &[SnapshotCell],
    curr_row: &[SnapshotCell],
    cur_line: &mut usize,
    cur_col: &mut u16,
    max_line: &mut usize,
    wrap_pending: &mut bool,
    force_reanchor_col: &mut bool,
    cur_style: &mut Option<CellStyle>,
) {
    let cols = curr_row.len();

    let mut blank_tail_start = cols;
    while blank_tail_start > 0 && curr_row[blank_tail_start - 1].is_blank_default() {
        blank_tail_start -= 1;
    }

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
        if let Some(first) = first_dirty
            && last_dirty - first + 1 >= 3
        {
            el_col = Some(first);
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
                if !must_write && target == old && next_target == next_old {
                    col += 2;
                    continue;
                }
                emit_relative_cursor_move(
                    out,
                    cur_line,
                    cur_col,
                    max_line,
                    wrap_pending,
                    force_reanchor_col,
                    line,
                    col as u16,
                );
                emit_sgr_diff(out, cur_style, target.style);
                emit_safe_char(out, target.ch);
                if col + 2 < cols {
                    *cur_col = (col + 2) as u16;
                    *wrap_pending = false;
                } else {
                    *cur_col = (cols - 1) as u16;
                    *wrap_pending = true;
                }
                col += 2;
                continue;
            }

            let mut client_has_spacer_at_next = next_old.wide_spacer;
            if must_write || target != old {
                emit_relative_cursor_move(
                    out,
                    cur_line,
                    cur_col,
                    max_line,
                    wrap_pending,
                    force_reanchor_col,
                    line,
                    col as u16,
                );
                emit_sgr_diff(out, cur_style, target.style);
                emit_safe_char(out, target.ch);
                if col + 2 < cols {
                    *cur_col = (col + 2) as u16;
                    *wrap_pending = false;
                } else {
                    *cur_col = (cols - 1) as u16;
                    *wrap_pending = true;
                }
                client_has_spacer_at_next = true;
            }

            if col + 1 < scan_limit && client_has_spacer_at_next {
                emit_relative_cursor_move(
                    out,
                    cur_line,
                    cur_col,
                    max_line,
                    wrap_pending,
                    force_reanchor_col,
                    line,
                    (col + 1) as u16,
                );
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
            col += 1;
            continue;
        }

        if !must_write && target == old {
            col += 1;
            continue;
        }

        emit_relative_cursor_move(
            out,
            cur_line,
            cur_col,
            max_line,
            wrap_pending,
            force_reanchor_col,
            line,
            col as u16,
        );
        emit_sgr_diff(out, cur_style, target.style);
        emit_safe_char(out, target.ch);

        if col + 1 < cols {
            *cur_col = (col + 1) as u16;
            *wrap_pending = false;
        } else {
            *cur_col = (cols - 1) as u16;
            *wrap_pending = true;
        }
        col += 1;
    }

    if let Some(clear_from) = el_col {
        emit_relative_cursor_move(
            out,
            cur_line,
            cur_col,
            max_line,
            wrap_pending,
            force_reanchor_col,
            line,
            clear_from as u16,
        );
        if cur_style.is_none_or(|s| s.bg != TermColor::Default) {
            emit_sgr_diff(out, cur_style, CellStyle::default());
        }
        out.extend_from_slice(b"\x1b[K");
    }
}
