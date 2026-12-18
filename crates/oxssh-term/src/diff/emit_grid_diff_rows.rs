use super::*;

/// Emit minimal row-by-row ANSI deltas transforming `prev` into `curr`.
///
/// When `enable_horizontal_shift` is `true`, each changed single-width row also tests
/// `ICH`/`DCH` and commits it strictly when the emitted bytes for that row are shorter.
pub(super) fn emit_grid_diff_rows(
    out: &mut Vec<u8>,
    prev: &ScreenSnapshot,
    curr: &ScreenSnapshot,
    cur_pos: &mut Option<(u16, u16)>,
    wrap_pending: &mut bool,
    cur_style: &mut Option<CellStyle>,
    enable_horizontal_shift: bool,
) {
    let cols = usize::from(curr.cols);
    let rows = curr.rows;

    for row in 0..rows {
        let Some(prev_row) = prev.row_cells(row) else {
            continue;
        };
        let Some(curr_row) = curr.row_cells(row) else {
            continue;
        };
        if prev_row == curr_row {
            continue;
        }

        if enable_horizontal_shift
            && let Some(shift_op) = detect_row_horizontal_shift(prev_row, curr_row)
        {
            // Compare plain row bytes vs (ICH/DCH + residual) bytes with strict per-row cost guard.
            let mut plain_buf = Vec::with_capacity(cols);
            let mut p_pos = *cur_pos;
            let mut p_wrap = *wrap_pending;
            let mut p_style = *cur_style;
            emit_single_row_diff(
                &mut plain_buf,
                row,
                prev_row,
                curr_row,
                &mut p_pos,
                &mut p_wrap,
                &mut p_style,
            );

            let mut shift_buf = Vec::with_capacity(plain_buf.len());
            let mut s_pos = *cur_pos;
            let mut s_wrap = *wrap_pending;
            let mut s_style = *cur_style;
            let mut shifted_prev = prev_row.to_vec();

            match shift_op {
                HorizontalShift::Insert { col, count } => {
                    emit_cursor_move(&mut shift_buf, &mut s_pos, &mut s_wrap, row, col as u16);
                    if s_style.is_none_or(|s| s.bg != TermColor::Default) {
                        emit_sgr_diff(&mut shift_buf, &mut s_style, CellStyle::default());
                    }
                    if count == 1 {
                        shift_buf.extend_from_slice(b"\x1b[@");
                    } else {
                        let mut seq = String::with_capacity(8);
                        let _ = write!(seq, "\x1b[{count}@");
                        shift_buf.extend_from_slice(seq.as_bytes());
                    }
                    shifted_prev.copy_within(col..(cols - count), col + count);
                    shifted_prev[col..col + count].fill(SnapshotCell::default());
                }
                HorizontalShift::Delete { col, count } => {
                    emit_cursor_move(&mut shift_buf, &mut s_pos, &mut s_wrap, row, col as u16);
                    if s_style.is_none_or(|s| s.bg != TermColor::Default) {
                        emit_sgr_diff(&mut shift_buf, &mut s_style, CellStyle::default());
                    }
                    if count == 1 {
                        shift_buf.extend_from_slice(b"\x1b[P");
                    } else {
                        let mut seq = String::with_capacity(8);
                        let _ = write!(seq, "\x1b[{count}P");
                        shift_buf.extend_from_slice(seq.as_bytes());
                    }
                    shifted_prev.copy_within((col + count)..cols, col);
                    shifted_prev[(cols - count)..cols].fill(SnapshotCell::default());
                }
            }

            emit_single_row_diff(
                &mut shift_buf,
                row,
                &shifted_prev,
                curr_row,
                &mut s_pos,
                &mut s_wrap,
                &mut s_style,
            );

            if shift_buf.len() < plain_buf.len() {
                out.extend_from_slice(&shift_buf);
                *cur_pos = s_pos;
                *wrap_pending = s_wrap;
                *cur_style = s_style;
            } else {
                out.extend_from_slice(&plain_buf);
                *cur_pos = p_pos;
                *wrap_pending = p_wrap;
                *cur_style = p_style;
            }
            continue;
        }

        emit_single_row_diff(
            out,
            row,
            prev_row,
            curr_row,
            cur_pos,
            wrap_pending,
            cur_style,
        );
    }
}
