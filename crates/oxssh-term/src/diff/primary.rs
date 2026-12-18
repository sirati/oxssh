use super::*;

/// Render a full screen clear + non-blank cell repaint for `current` (used on alt-screen
/// or absolute-mode primary viewport resync).
///
/// On alt-screen, emits `\x1b[?1049h\x1b[2J\x1b[H` + non-blank cells.
/// On primary screen, NEVER emits `\x1b[?1049l` or `\x1b[2J` (which destroys scrollback and
/// injects 30-line blank gaps on macOS Terminal.app); instead repaints rows in place via
/// `CUP(r, 0)` + cells + `\x1b[K`.
pub(crate) fn render_full_clear_and_paint(
    current: &ScreenSnapshot,
    synchronized_output: bool,
) -> Vec<u8> {
    if !current.alt_screen {
        return render_primary_viewport_repaint(current, synchronized_output, false);
    }

    let cols = current.cols;
    let rows = current.rows;
    let mut out = Vec::with_capacity(usize::from(cols) * usize::from(rows) + 128);

    if synchronized_output {
        out.extend_from_slice(SYNC_OUTPUT_BEGIN);
    }
    out.extend_from_slice(b"\x1b[m\x1b[?25l\x1b[?1049h\x1b[2J\x1b[H");

    let mut cur_pos: Option<(u16, u16)> = Some((0, 0));
    let mut wrap_pending = false;
    let mut cur_style: Option<CellStyle> = Some(CellStyle::default());

    let mut blank = ScreenSnapshot::blank(cols, rows);
    blank.alt_screen = true;

    emit_grid_diff_rows(
        &mut out,
        &blank,
        current,
        &mut cur_pos,
        &mut wrap_pending,
        &mut cur_style,
        false,
    );

    if current.bracketed_paste {
        out.extend_from_slice(b"\x1b[?2004h");
    } else {
        out.extend_from_slice(b"\x1b[?2004l");
    }
    emit_terminal_modes_full(&mut out, current.modes);
    if let Some(title) = &current.title {
        emit_osc_title(&mut out, title);
    }
    emit_cursor_shape(&mut out, current.cursor.shape);
    if cur_style != Some(CellStyle::default()) {
        out.extend_from_slice(b"\x1b[m");
    }
    emit_cursor_move(
        &mut out,
        &mut cur_pos,
        &mut wrap_pending,
        current.cursor.row,
        current.cursor.col,
    );
    if current.cursor.visible {
        out.extend_from_slice(b"\x1b[?25h");
    }
    if synchronized_output {
        out.extend_from_slice(SYNC_OUTPUT_END);
    }
    out
}

/// Repaint every row `0..rows` of a primary-screen viewport in place using `CUP(r, 0)` +
/// non-blank cells + `\x1b[K` (never emitting `\x1b[2J`, which pushes blank viewport gaps
/// into scrollback on macOS Terminal.app / iTerm2 / Alacritty / Kitty).
pub(crate) fn render_primary_viewport_repaint(
    current: &ScreenSnapshot,
    synchronized_output: bool,
    exit_alt_screen: bool,
) -> Vec<u8> {
    let cols = usize::from(current.cols);
    let rows = current.rows;
    let mut out = Vec::with_capacity(cols * usize::from(rows) + 128);

    if synchronized_output {
        out.extend_from_slice(SYNC_OUTPUT_BEGIN);
    }
    out.extend_from_slice(b"\x1b[m\x1b[?25l");
    if exit_alt_screen {
        out.extend_from_slice(b"\x1b[?1049l");
    }

    let mut cur_pos: Option<(u16, u16)> = None;
    let mut wrap_pending = false;
    let mut cur_style: Option<CellStyle> = Some(CellStyle::default());

    emit_primary_viewport_repaint_rows(
        &mut out,
        current,
        &mut cur_pos,
        &mut wrap_pending,
        &mut cur_style,
    );

    if current.bracketed_paste {
        out.extend_from_slice(b"\x1b[?2004h");
    } else {
        out.extend_from_slice(b"\x1b[?2004l");
    }
    emit_terminal_modes_full(&mut out, current.modes);
    if let Some(title) = &current.title {
        emit_osc_title(&mut out, title);
    }
    emit_cursor_shape(&mut out, current.cursor.shape);
    if cur_style != Some(CellStyle::default()) {
        out.extend_from_slice(b"\x1b[m");
    }
    emit_cursor_move(
        &mut out,
        &mut cur_pos,
        &mut wrap_pending,
        current.cursor.row,
        current.cursor.col,
    );
    if current.cursor.visible {
        out.extend_from_slice(b"\x1b[?25h");
    }
    if synchronized_output {
        out.extend_from_slice(SYNC_OUTPUT_END);
    }
    out
}

/// Paint every row `0..rows` via explicit `CUP(row, 0)` + non-blank cells + `\x1b[K`
/// (zero `\x1b[2J`).
pub(super) fn emit_primary_viewport_repaint_rows(
    out: &mut Vec<u8>,
    current: &ScreenSnapshot,
    cur_pos: &mut Option<(u16, u16)>,
    wrap_pending: &mut bool,
    cur_style: &mut Option<CellStyle>,
) {
    let cols = usize::from(current.cols);
    let rows = current.rows;

    for row in 0..rows {
        let Some(curr_row) = current.row_cells(row) else {
            continue;
        };
        // Explicit absolute CUP on row 0 (`\x1b[H`) ensures decoders identify viewport mode
        // even when every subsequent row uses compact moves.
        if row == 0 {
            out.extend_from_slice(b"\x1b[H");
            *cur_pos = Some((0, 0));
            *wrap_pending = false;
        } else {
            emit_cursor_move(out, cur_pos, wrap_pending, row, 0);
        }

        let mut blank_tail_start = cols;
        while blank_tail_start > 0 && curr_row[blank_tail_start - 1].is_blank_default() {
            blank_tail_start -= 1;
        }

        let mut col = 0usize;
        while col < blank_tail_start {
            let target = curr_row[col];
            if target.wide && col + 1 < cols && curr_row[col + 1].wide_spacer {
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
            if target.wide_spacer {
                col += 1;
                continue;
            }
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

        if blank_tail_start < cols {
            if cur_style.is_none_or(|s| s.bg != TermColor::Default) {
                emit_sgr_diff(out, cur_style, CellStyle::default());
            }
            out.extend_from_slice(b"\x1b[K");
        }
    }
}

/// Emit non-destructive mode/title/cursor-shape/visibility sync on primary-screen resize
/// (zero `\x1b[2J`, zero `CUP`, zero duplicated lines).
pub(crate) fn render_primary_mode_only_sync(
    prev: &ScreenSnapshot,
    current: &ScreenSnapshot,
) -> Vec<u8> {
    let mut out = Vec::new();
    if prev.bracketed_paste != current.bracketed_paste {
        if current.bracketed_paste {
            out.extend_from_slice(b"\x1b[?2004h");
        } else {
            out.extend_from_slice(b"\x1b[?2004l");
        }
    }
    emit_terminal_modes_diff(&mut out, prev.modes, current.modes);
    if prev.title != current.title
        && let Some(title) = &current.title
    {
        emit_osc_title(&mut out, title);
    }
    if prev.cursor.shape != current.cursor.shape {
        emit_cursor_shape(&mut out, current.cursor.shape);
    }
    if prev.cursor.visible != current.cursor.visible {
        if current.cursor.visible {
            out.extend_from_slice(b"\x1b[?25h");
        } else {
            out.extend_from_slice(b"\x1b[?25l");
        }
    }
    out
}

/// Core scroll-preserving relative primary-screen ANSI diff renderer.
///
/// Transforms `prev_lines` (at logical cursor `(prev_cursor_line, prev_cursor_col)` with
/// `prev_max_line` allocated lines on screen) into `curr_lines` (at logical cursor
/// `(curr_cursor_line, curr_cursor_col)`), emitting **only** relative cursor moves
/// (`\r`, `\r\n`, `\x08`, `CUU`/`CUD`/`CUF`/`CUB`/`CHA`/`CNL`/`CPL`), SGR, `EL`, and
/// optional same-row `ICH`/`DCH` — **never** absolute row `CUP`, `DECSTBM`, `DL`/`IL`,
/// or unrequested `\x1b[2J`!
///
/// Returns `(emitted_ansi, new_max_line)`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn render_primary_scroll_preserving_diff(
    prev_lines: &[&[SnapshotCell]],
    prev_cursor_line: usize,
    prev_cursor_col: u16,
    prev_max_line: usize,
    prev_meta: &PrimaryMeta,
    curr_lines: &[&[SnapshotCell]],
    curr_cursor_line: usize,
    curr_cursor_col: u16,
    curr_meta: &PrimaryMeta,
    opts: PrimaryDiffOpts<'_>,
) -> (Vec<u8>, usize) {
    render_primary_scroll_preserving_diff_with_min_alloc(
        prev_lines,
        prev_cursor_line,
        prev_cursor_col,
        prev_max_line,
        prev_meta,
        curr_lines,
        curr_cursor_line,
        curr_cursor_col,
        curr_meta,
        0,
        opts,
    )
}
