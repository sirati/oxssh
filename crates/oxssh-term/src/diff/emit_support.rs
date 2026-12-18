use super::*;

/// Emit a strictly relative (row-offset + column) cursor move from `(cur_line, cur_col)`
/// to `(target_line, target_col)` without EVER emitting absolute row `CUP` (`\x1b[r;cH`).
///
/// - When `target_line > *max_line`, emits genuine `\r` + `\n` (LF) past `*max_line` so
///   lines advance naturally or scroll into the local terminal's negative scrollback buffer.
/// - When `target_line <= *max_line`, uses `CUD`/`CNL`/`CUU`/`CPL` (zero unwanted scroll).
/// - When `*wrap_pending` is `true`, clears xenl pending-wrap safely via `\r` first.
/// - When `*force_reanchor_col` is `true`, guarantees an explicit column anchor (`\r` or
///   `CHA` `\x1b[{col}G`) on this move even if `target_col == *cur_col`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn emit_relative_cursor_move(
    out: &mut Vec<u8>,
    cur_line: &mut usize,
    cur_col: &mut u16,
    max_line: &mut usize,
    wrap_pending: &mut bool,
    force_reanchor_col: &mut bool,
    target_line: usize,
    target_col: u16,
) {
    if *cur_line == target_line && *cur_col == target_col && !*wrap_pending && !*force_reanchor_col
    {
        return;
    }

    // Safely clear VT100 xenl pending-wrap state via `\r` before any relative movement.
    if *wrap_pending {
        out.push(b'\r');
        *cur_col = 0;
        *wrap_pending = false;
        *force_reanchor_col = false;
        if *cur_line == target_line && target_col == 0 {
            return;
        }
    }

    // Step 1: Vertical movement.
    if target_line > *cur_line {
        if target_line > *max_line {
            let dr_existing = max_line.saturating_sub(*cur_line);
            let dr_new = target_line - *max_line;
            if dr_existing > 4 {
                let mut seq = String::with_capacity(12);
                let _ = write!(seq, "\x1b[{dr_existing}B\r");
                out.extend_from_slice(seq.as_bytes());
                for _ in 0..dr_new {
                    out.push(b'\n');
                }
            } else {
                if *cur_col != 0 || *force_reanchor_col {
                    out.push(b'\r');
                }
                for _ in 0..(dr_existing + dr_new) {
                    out.push(b'\n');
                }
            }
            *cur_line = target_line;
            *cur_col = 0;
            *max_line = target_line;
            *force_reanchor_col = false;
        } else {
            let dr = target_line - *cur_line;
            if target_col == 0 {
                if dr <= 3 {
                    if *cur_col != 0 || *force_reanchor_col {
                        out.push(b'\r');
                    }
                    for _ in 0..dr {
                        out.push(b'\n');
                    }
                } else {
                    let mut seq = String::with_capacity(10);
                    let _ = write!(seq, "\x1b[{dr}E");
                    out.extend_from_slice(seq.as_bytes());
                }
                *cur_line = target_line;
                *cur_col = 0;
                *force_reanchor_col = false;
            } else {
                if dr == 1 {
                    out.extend_from_slice(b"\x1b[B");
                } else {
                    let mut seq = String::with_capacity(10);
                    let _ = write!(seq, "\x1b[{dr}B");
                    out.extend_from_slice(seq.as_bytes());
                }
                *cur_line = target_line;
            }
        }
    } else if target_line < *cur_line {
        let dr = *cur_line - target_line;
        if target_col == 0 {
            if dr == 1 {
                out.extend_from_slice(b"\x1b[F");
            } else {
                let mut seq = String::with_capacity(10);
                let _ = write!(seq, "\x1b[{dr}F");
                out.extend_from_slice(seq.as_bytes());
            }
            *cur_line = target_line;
            *cur_col = 0;
            *force_reanchor_col = false;
        } else {
            if dr == 1 {
                out.extend_from_slice(b"\x1b[A");
            } else {
                let mut seq = String::with_capacity(10);
                let _ = write!(seq, "\x1b[{dr}A");
                out.extend_from_slice(seq.as_bytes());
            }
            *cur_line = target_line;
        }
    }

    // Step 2: Horizontal movement (or explicit column re-anchor on the target row).
    if *force_reanchor_col {
        if target_col == 0 {
            out.push(b'\r');
        } else {
            let mut seq = String::with_capacity(10);
            let _ = write!(seq, "\x1b[{}G", target_col + 1);
            out.extend_from_slice(seq.as_bytes());
        }
        *cur_col = target_col;
        *force_reanchor_col = false;
        return;
    }

    if target_col == *cur_col {
        return;
    }

    if target_col == 0 {
        out.push(b'\r');
        *cur_col = 0;
        return;
    }

    // Candidate 0: CHA (`\x1b[colG`, column-only, never alters row).
    let mut best = String::with_capacity(10);
    let _ = write!(best, "\x1b[{}G", target_col + 1);

    let mut scratch = String::with_capacity(10);
    if target_col < *cur_col {
        let delta = *cur_col - target_col;
        if delta <= 3 {
            for _ in 0..delta {
                scratch.push('\x08');
            }
        } else {
            let _ = write!(scratch, "\x1b[{delta}D");
        }
    } else {
        let delta = target_col - *cur_col;
        if delta == 1 {
            scratch.push_str("\x1b[C");
        } else {
            let _ = write!(scratch, "\x1b[{delta}C");
        }
    }
    if scratch.len() < best.len() {
        best = scratch;
    }

    out.extend_from_slice(best.as_bytes());
    *cur_col = target_col;
}

/// Emit a strictly relative cursor move within existing visible rows (never emits `CUP`
/// `\x1b[r;cH`, safe for [`crate::LocalEchoPredictor`] overlays on terminals with pre-SSH
/// history at arbitrary starting rows).
pub(crate) fn emit_relative_cursor_move_in_viewport(
    out: &mut Vec<u8>,
    cur_pos: &mut Option<(u16, u16)>,
    wrap_pending: &mut bool,
    target_row: u16,
    target_col: u16,
) {
    let (cr, cc) = cur_pos.unwrap_or((target_row, target_col));
    let mut cur_line = usize::from(cr);
    let mut cur_col = cc;
    let mut max_line = usize::MAX;
    let mut reanchor = cur_pos.is_none();
    emit_relative_cursor_move(
        out,
        &mut cur_line,
        &mut cur_col,
        &mut max_line,
        wrap_pending,
        &mut reanchor,
        usize::from(target_row),
        target_col,
    );
    *cur_pos = Some((target_row, target_col));
}

/// Emit explicit full terminal input/mouse/scroll/keyboard mode state for full resyncs.
pub(super) fn emit_terminal_modes_full(out: &mut Vec<u8>, modes: TerminalModes) {
    out.extend_from_slice(if modes.app_cursor {
        b"\x1b[?1h"
    } else {
        b"\x1b[?1l"
    });
    out.extend_from_slice(if modes.app_keypad { b"\x1b=" } else { b"\x1b>" });

    if modes.mouse_motion {
        out.extend_from_slice(b"\x1b[?1003h");
    } else if modes.mouse_drag {
        out.extend_from_slice(b"\x1b[?1002h");
    } else if modes.mouse_click {
        out.extend_from_slice(b"\x1b[?1000h");
    } else {
        out.extend_from_slice(b"\x1b[?1000l\x1b[?1002l\x1b[?1003l");
    }

    if modes.sgr_mouse {
        out.extend_from_slice(b"\x1b[?1006h");
    } else if modes.utf8_mouse {
        out.extend_from_slice(b"\x1b[?1005h");
    } else {
        out.extend_from_slice(b"\x1b[?1006l\x1b[?1005l");
    }

    out.extend_from_slice(if modes.focus_in_out {
        b"\x1b[?1004h"
    } else {
        b"\x1b[?1004l"
    });
    out.extend_from_slice(if modes.alternate_scroll {
        b"\x1b[?1007h"
    } else {
        b"\x1b[?1007l"
    });
    if modes.kitty_keyboard_flags != 0 {
        let mut seq = String::with_capacity(12);
        let _ = write!(seq, "\x1b[={};1u", modes.kitty_keyboard_flags);
        out.extend_from_slice(seq.as_bytes());
    }
}
