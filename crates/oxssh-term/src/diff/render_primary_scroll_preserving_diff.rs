use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) fn render_primary_scroll_preserving_diff_with_min_alloc(
    prev_lines: &[&[SnapshotCell]],
    prev_cursor_line: usize,
    prev_cursor_col: u16,
    prev_max_line: usize,
    prev_meta: &PrimaryMeta,
    curr_lines: &[&[SnapshotCell]],
    curr_cursor_line: usize,
    curr_cursor_col: u16,
    curr_meta: &PrimaryMeta,
    min_alloc_line: usize,
    opts: PrimaryDiffOpts<'_>,
) -> (Vec<u8>, usize) {
    let cols = curr_lines
        .first()
        .map(|r| r.len())
        .or_else(|| prev_lines.first().map(|r| r.len()))
        .unwrap_or(0);
    if cols == 0 {
        return (opts.prefix.to_vec(), prev_max_line);
    }

    let blank_row = vec![SnapshotCell::default(); cols];

    let last_nonblank = |lines: &[&[SnapshotCell]]| {
        lines
            .iter()
            .rposition(|row| row.iter().any(|cell| !cell.is_blank_default()))
    };

    let max_idx = curr_lines.len().max(prev_lines.len()).saturating_sub(1);
    let end_line = curr_cursor_line
        .max(last_nonblank(curr_lines).unwrap_or(0))
        .max(last_nonblank(prev_lines).unwrap_or(0))
        .max(prev_max_line)
        .max(min_alloc_line)
        .min(max_idx);

    let mut changed_cells = 0usize;
    for line in 0..=end_line {
        let p = prev_lines.get(line).copied().unwrap_or(&blank_row);
        let c = curr_lines.get(line).copied().unwrap_or(&blank_row);
        if p != c {
            changed_cells += diff_row_cells(p, c);
        }
    }

    let meta_changed = prev_meta != curr_meta || opts.emit_all_modes;
    let cursor_changed = prev_cursor_line != curr_cursor_line
        || prev_cursor_col != curr_cursor_col
        || min_alloc_line > prev_max_line;
    if opts.prefix.is_empty()
        && changed_cells == 0
        && !cursor_changed
        && !meta_changed
        && !opts.force_unknown_style
    {
        return (Vec::new(), prev_max_line);
    }

    let has_prefix = !opts.prefix.is_empty();
    let use_sync = opts.synchronized_output && (changed_cells > 1 || has_prefix);
    let hide_during_paint =
        opts.wrap_cursor_hide && (changed_cells > 1 || has_prefix) && prev_meta.cursor_visible;
    let emitted_cursor_visible = if hide_during_paint {
        false
    } else {
        prev_meta.cursor_visible
    };

    let (mut cur_line, mut cur_col, mut max_line, mut cur_style, mut reanchor_col) =
        if opts.prefix_resets_cursor {
            (0usize, 0u16, 0usize, Some(CellStyle::default()), false)
        } else {
            let style = if opts.force_unknown_style || opts.prefix_invalidates_style {
                None
            } else {
                Some(CellStyle::default())
            };
            (
                prev_cursor_line,
                prev_cursor_col,
                prev_max_line.max(prev_cursor_line),
                style,
                opts.force_reanchor_col,
            )
        };
    let mut wrap_pending = false;

    let mut body = Vec::with_capacity(changed_cells.saturating_mul(2) + 48);
    let viewport_rows = opts.viewport_rows.max(1);

    for line in 0..=end_line {
        let p = prev_lines.get(line).copied().unwrap_or(&blank_row);
        let c = curr_lines.get(line).copied().unwrap_or(&blank_row);
        if p == c {
            continue;
        }
        // Safety guard: never attempt CUU above the local terminal's visible window
        // (e.g. if a line has already scrolled into immutable local scrollback).
        if max_line >= viewport_rows && line <= max_line - viewport_rows {
            continue;
        }

        if opts.enable_horizontal_shift
            && line <= max_line
            && let Some(shift_op) = detect_row_horizontal_shift(p, c)
        {
            let mut plain_buf = Vec::with_capacity(cols);
            let mut p_line = cur_line;
            let mut p_col = cur_col;
            let mut p_max = max_line;
            let mut p_wrap = wrap_pending;
            let mut p_reanchor = reanchor_col;
            let mut p_style = cur_style;
            emit_single_row_diff_relative(
                &mut plain_buf,
                line,
                p,
                c,
                &mut p_line,
                &mut p_col,
                &mut p_max,
                &mut p_wrap,
                &mut p_reanchor,
                &mut p_style,
            );

            let mut shift_buf = Vec::with_capacity(plain_buf.len());
            let mut s_line = cur_line;
            let mut s_col = cur_col;
            let mut s_max = max_line;
            let mut s_wrap = wrap_pending;
            let mut s_reanchor = reanchor_col;
            let mut s_style = cur_style;
            let mut shifted_prev = p.to_vec();

            match shift_op {
                HorizontalShift::Insert { col, count } => {
                    emit_relative_cursor_move(
                        &mut shift_buf,
                        &mut s_line,
                        &mut s_col,
                        &mut s_max,
                        &mut s_wrap,
                        &mut s_reanchor,
                        line,
                        col as u16,
                    );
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
                    emit_relative_cursor_move(
                        &mut shift_buf,
                        &mut s_line,
                        &mut s_col,
                        &mut s_max,
                        &mut s_wrap,
                        &mut s_reanchor,
                        line,
                        col as u16,
                    );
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

            emit_single_row_diff_relative(
                &mut shift_buf,
                line,
                &shifted_prev,
                c,
                &mut s_line,
                &mut s_col,
                &mut s_max,
                &mut s_wrap,
                &mut s_reanchor,
                &mut s_style,
            );

            if shift_buf.len() < plain_buf.len() {
                body.extend_from_slice(&shift_buf);
                cur_line = s_line;
                cur_col = s_col;
                max_line = s_max;
                wrap_pending = s_wrap;
                reanchor_col = s_reanchor;
                cur_style = s_style;
            } else {
                body.extend_from_slice(&plain_buf);
                cur_line = p_line;
                cur_col = p_col;
                max_line = p_max;
                wrap_pending = p_wrap;
                reanchor_col = p_reanchor;
                cur_style = p_style;
            }
            continue;
        }

        emit_single_row_diff_relative(
            &mut body,
            line,
            p,
            c,
            &mut cur_line,
            &mut cur_col,
            &mut max_line,
            &mut wrap_pending,
            &mut reanchor_col,
            &mut cur_style,
        );
    }

    // If caller requires allocating down to `min_alloc_line` (e.g. `render_full_resync`
    // pushing explicit scrollback lines above the visible viewport), allocate first!
    if min_alloc_line > max_line {
        emit_relative_cursor_move(
            &mut body,
            &mut cur_line,
            &mut cur_col,
            &mut max_line,
            &mut wrap_pending,
            &mut reanchor_col,
            min_alloc_line,
            0,
        );
    }

    emit_primary_modes(&mut body, prev_meta, curr_meta, opts.emit_all_modes);

    if cur_style != Some(CellStyle::default()) && (!body.is_empty() || opts.force_unknown_style) {
        body.extend_from_slice(b"\x1b[m");
    }

    emit_relative_cursor_move(
        &mut body,
        &mut cur_line,
        &mut cur_col,
        &mut max_line,
        &mut wrap_pending,
        &mut reanchor_col,
        curr_cursor_line,
        curr_cursor_col,
    );

    if emitted_cursor_visible != curr_meta.cursor_visible {
        if curr_meta.cursor_visible {
            body.extend_from_slice(b"\x1b[?25h");
        } else {
            body.extend_from_slice(b"\x1b[?25l");
        }
    }

    let mut out = Vec::with_capacity(opts.prefix.len() + body.len() + 32);
    if use_sync {
        out.extend_from_slice(SYNC_OUTPUT_BEGIN);
    }
    if hide_during_paint {
        out.extend_from_slice(b"\x1b[?25l");
    }
    out.extend_from_slice(opts.prefix);
    out.extend_from_slice(&body);
    if use_sync {
        out.extend_from_slice(SYNC_OUTPUT_END);
    }
    (out, max_line)
}
