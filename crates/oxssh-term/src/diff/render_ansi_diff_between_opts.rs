use super::*;

/// Core ANSI diff generator transforming same-sized `prev` into `current`.
///
/// When `enable_motion` is `true`, detects fuzzy vertical scroll regions (`DECSTBM`+`DL`/`IL`)
/// and horizontal shifts (`ICH`/`DCH`) and strictly chooses the shorter complete byte stream
/// between motion-compensated and plain cell-by-cell diffing.
pub(crate) fn render_ansi_diff_between(
    prev: &ScreenSnapshot,
    current: &ScreenSnapshot,
    saved_primary: Option<&ScreenSnapshot>,
    synchronized_output: bool,
    enable_motion: bool,
    wrap_cursor_hide: bool,
) -> Vec<u8> {
    render_ansi_diff_between_opts(
        prev,
        current,
        saved_primary,
        synchronized_output,
        enable_motion,
        wrap_cursor_hide,
        false,
    )
}

pub(crate) fn render_ansi_diff_between_opts(
    prev: &ScreenSnapshot,
    current: &ScreenSnapshot,
    saved_primary: Option<&ScreenSnapshot>,
    synchronized_output: bool,
    enable_motion: bool,
    wrap_cursor_hide: bool,
    force_unknown_style: bool,
) -> Vec<u8> {
    if prev == current && !force_unknown_style {
        return Vec::new();
    }
    let cols = current.cols;
    let rows = current.rows;

    let prev_cursor_visible = prev.cursor.visible;
    let prev_cursor_shape = prev.cursor.shape;
    let prev_bracketed_paste = prev.bracketed_paste;
    let prev_modes = prev.modes;
    let prev_title = prev.title.as_deref();

    let mut base_cur_pos: Option<(u16, u16)> = if force_unknown_style {
        None
    } else {
        Some((prev.cursor.row, prev.cursor.col))
    };
    let mut base_cur_style: Option<CellStyle> = if force_unknown_style {
        None
    } else {
        Some(CellStyle::default())
    };
    let mut prefix = Vec::with_capacity(32);
    let mut force_sync = false;

    let owned_effective: Option<ScreenSnapshot>;
    let mut force_repaint_all_rows = false;
    let effective_prev: &ScreenSnapshot = if prev.alt_screen != current.alt_screen {
        force_sync = true;
        base_cur_pos = None;
        base_cur_style = None;
        if current.alt_screen {
            prefix.extend_from_slice(b"\x1b[?1049h");
            let mut blank_alt = ScreenSnapshot::blank(cols, rows);
            blank_alt.alt_screen = true;
            owned_effective = Some(blank_alt);
            owned_effective.as_ref().expect("set above")
        } else {
            prefix.extend_from_slice(b"\x1b[?1049l");
            match saved_primary {
                Some(saved) if saved.cols == cols && saved.rows == rows => saved,
                _ => {
                    // Never emit `\x1b[2J` on the primary screen (destroys scrollback /
                    // injects blank gaps on macOS Terminal.app); repaint every row in place.
                    prefix.extend_from_slice(b"\x1b[m");
                    base_cur_style = Some(CellStyle::default());
                    force_repaint_all_rows = true;
                    owned_effective = Some(ScreenSnapshot::blank(cols, rows));
                    owned_effective.as_ref().expect("set above")
                }
            }
        }
    } else {
        prev
    };

    let changed_cells = count_changed_cells(effective_prev, current);
    let use_sync = synchronized_output && (changed_cells > 1 || force_sync);
    let hide_during_paint =
        wrap_cursor_hide && (changed_cells > 1 || force_sync) && prev_cursor_visible;
    let emitted_cursor_visible = if hide_during_paint {
        false
    } else {
        prev_cursor_visible
    };

    // Helper closure building the body + trailing modes/cursor for either plain or motion path.
    let build_tail = |body: &mut Vec<u8>,
                      cur_pos: &mut Option<(u16, u16)>,
                      wrap_pending: &mut bool,
                      cur_style: &mut Option<CellStyle>| {
        if prev_bracketed_paste != current.bracketed_paste {
            if current.bracketed_paste {
                body.extend_from_slice(b"\x1b[?2004h");
            } else {
                body.extend_from_slice(b"\x1b[?2004l");
            }
        }
        emit_terminal_modes_diff(body, prev_modes, current.modes);
        if prev_title != current.title.as_deref()
            && let Some(title) = &current.title
        {
            emit_osc_title(body, title);
        }
        if prev_cursor_shape != current.cursor.shape {
            emit_cursor_shape(body, current.cursor.shape);
        }
        if *cur_style != Some(CellStyle::default()) {
            body.extend_from_slice(b"\x1b[m");
        }
        emit_cursor_move(
            body,
            cur_pos,
            wrap_pending,
            current.cursor.row,
            current.cursor.col,
        );
        if emitted_cursor_visible != current.cursor.visible {
            if current.cursor.visible {
                body.extend_from_slice(b"\x1b[?25h");
            } else {
                body.extend_from_slice(b"\x1b[?25l");
            }
        }
    };

    // Candidate 1: Plain row-by-row diff (with per-row ICH/DCH cost-guarded if `enable_motion`).
    let mut plain_body = Vec::with_capacity(changed_cells.saturating_mul(2) + 48);
    let mut p_pos = base_cur_pos;
    let mut p_wrap = false;
    let mut p_style = base_cur_style;
    if force_repaint_all_rows {
        emit_primary_viewport_repaint_rows(
            &mut plain_body,
            current,
            &mut p_pos,
            &mut p_wrap,
            &mut p_style,
        );
    } else if changed_cells > 0 {
        emit_grid_diff_rows(
            &mut plain_body,
            effective_prev,
            current,
            &mut p_pos,
            &mut p_wrap,
            &mut p_style,
            enable_motion,
        );
    }
    build_tail(&mut plain_body, &mut p_pos, &mut p_wrap, &mut p_style);

    // Candidate 2: Fuzzy vertical scroll-region (`DECSTBM` + `SU`/`SD`) + residual diff.
    let chosen_body = if enable_motion
        && prev.alt_screen == current.alt_screen
        && changed_cells >= 16
        && rows >= 4
    {
        let bands = detect_vertical_scroll_bands(effective_prev, current);
        if !bands.is_empty() {
            let mut motion_body = Vec::with_capacity(plain_body.len());
            let mut m_pos = base_cur_pos;
            let mut m_wrap = false;
            let mut m_style = base_cur_style;
            let mut shadow = effective_prev.clone();

            emit_vertical_scroll_bands(
                &mut motion_body,
                &mut shadow,
                &bands,
                &mut m_pos,
                &mut m_wrap,
                &mut m_style,
            );
            emit_grid_diff_rows(
                &mut motion_body,
                &shadow,
                current,
                &mut m_pos,
                &mut m_wrap,
                &mut m_style,
                true,
            );
            build_tail(&mut motion_body, &mut m_pos, &mut m_wrap, &mut m_style);

            // Strict cost guard: only emit scroll motion when total bytes are strictly smaller!
            if motion_body.len() < plain_body.len() {
                motion_body
            } else {
                plain_body
            }
        } else {
            plain_body
        }
    } else {
        plain_body
    };

    let mut out = Vec::with_capacity(prefix.len() + chosen_body.len() + 32);
    if use_sync {
        out.extend_from_slice(SYNC_OUTPUT_BEGIN);
    }
    if hide_during_paint {
        out.extend_from_slice(b"\x1b[?25l");
    }
    out.extend_from_slice(&prefix);
    out.extend_from_slice(&chosen_body);
    if use_sync {
        out.extend_from_slice(SYNC_OUTPUT_END);
    }
    out
}

/// Count how many cells differ between two same-sized snapshots.
pub(super) fn count_changed_cells(prev: &ScreenSnapshot, curr: &ScreenSnapshot) -> usize {
    prev.cells
        .iter()
        .zip(curr.cells.iter())
        .filter(|(a, b)| a != b)
        .count()
}

/// Count differing cells between two equal-length rows.
#[inline]
pub(super) fn diff_row_cells(a: &[SnapshotCell], b: &[SnapshotCell]) -> usize {
    a.iter().zip(b.iter()).filter(|(x, y)| x != y).count()
}

/// Count non-default-blank cells in a row.
#[inline]
pub(super) fn count_row_non_blank(row: &[SnapshotCell]) -> usize {
    row.iter().filter(|c| !c.is_blank_default()).count()
}

/// Compute 4-cell non-blank chunk fingerprints for a row using splitmix64 cell hashes.
pub(super) fn compute_row_chunks(row: &[SnapshotCell]) -> Vec<Option<u64>> {
    let chunks = row.len() / ROW_CHUNK_WIDTH;
    let mut out = Vec::with_capacity(chunks);
    for idx in 0..chunks {
        let base = idx * ROW_CHUNK_WIDTH;
        let slice = &row[base..base + ROW_CHUNK_WIDTH];
        if slice.iter().all(SnapshotCell::is_blank_default) {
            out.push(None);
        } else {
            let mut h = slice[0].fast_hash();
            for cell in &slice[1..] {
                h = h.rotate_left(13) ^ cell.fast_hash();
            }
            out.push(Some(h));
        }
    }
    out
}
