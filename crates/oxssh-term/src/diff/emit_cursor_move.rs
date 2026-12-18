use super::*;

/// Emit the shortest safe cursor movement sequence from `cur_pos` to `(target_row, target_col)`.
pub(crate) fn emit_cursor_move(
    out: &mut Vec<u8>,
    cur_pos: &mut Option<(u16, u16)>,
    wrap_pending: &mut bool,
    target_row: u16,
    target_col: u16,
) {
    if *cur_pos == Some((target_row, target_col)) && !*wrap_pending {
        return;
    }

    // Candidate 0: Absolute CUP (`\x1b[row;colH`, with compact VT100 defaults).
    let mut best = String::with_capacity(12);
    match (target_row, target_col) {
        (0, 0) => best.push_str("\x1b[H"),
        (r, 0) => {
            let _ = write!(best, "\x1b[{}H", r + 1);
        }
        (0, c) => {
            let _ = write!(best, "\x1b[1;{}H", c + 1);
        }
        (r, c) => {
            let _ = write!(best, "\x1b[{};{}H", r + 1, c + 1);
        }
    }

    let mut try_candidate = |cand: &str| {
        if cand.len() < best.len() {
            best.clear();
            best.push_str(cand);
        }
    };

    if let Some((cr, cc)) = *cur_pos {
        // `\r` and `\r\n` safely clear xenl pending-wrap on all VT100/ANSI terminals.
        if target_row == cr && target_col == 0 {
            try_candidate("\r");
        } else if target_row == cr.saturating_add(1) && target_col == 0 {
            try_candidate("\r\n");
        }

        if !*wrap_pending {
            let mut scratch = String::with_capacity(12);

            if target_row == cr {
                if target_col < cc {
                    let delta = cc - target_col;
                    if delta <= 3 {
                        scratch.clear();
                        for _ in 0..delta {
                            scratch.push('\x08');
                        }
                        try_candidate(&scratch);
                    } else {
                        scratch.clear();
                        let _ = write!(scratch, "\x1b[{delta}D");
                        try_candidate(&scratch);
                    }
                } else if target_col > cc {
                    let delta = target_col - cc;
                    scratch.clear();
                    if delta == 1 {
                        scratch.push_str("\x1b[C");
                    } else {
                        let _ = write!(scratch, "\x1b[{delta}C");
                    }
                    try_candidate(&scratch);
                }

                // CHA (`\x1b[colG`) can beat CUP on lower rows.
                scratch.clear();
                if target_col == 0 {
                    scratch.push_str("\x1b[G");
                } else {
                    let _ = write!(scratch, "\x1b[{}G", target_col + 1);
                }
                try_candidate(&scratch);
            } else if target_row > cr {
                let dr = target_row - cr;
                if target_col == 0 {
                    if dr <= 3 {
                        scratch.clear();
                        scratch.push('\r');
                        for _ in 0..dr {
                            scratch.push('\n');
                        }
                        try_candidate(&scratch);
                    }
                    scratch.clear();
                    if dr == 1 {
                        scratch.push_str("\x1b[E");
                    } else {
                        let _ = write!(scratch, "\x1b[{dr}E");
                    }
                    try_candidate(&scratch);
                } else if target_col == cc {
                    scratch.clear();
                    if dr == 1 {
                        scratch.push_str("\x1b[B");
                    } else {
                        let _ = write!(scratch, "\x1b[{dr}B");
                    }
                    try_candidate(&scratch);
                }
            } else {
                let dr = cr - target_row;
                if target_col == 0 {
                    scratch.clear();
                    if dr == 1 {
                        scratch.push_str("\x1b[F");
                    } else {
                        let _ = write!(scratch, "\x1b[{dr}F");
                    }
                    try_candidate(&scratch);
                } else if target_col == cc {
                    scratch.clear();
                    if dr == 1 {
                        scratch.push_str("\x1b[A");
                    } else {
                        let _ = write!(scratch, "\x1b[{dr}A");
                    }
                    try_candidate(&scratch);
                }
            }
        }
    }

    out.extend_from_slice(best.as_bytes());
    *cur_pos = Some((target_row, target_col));
    *wrap_pending = false;
}
