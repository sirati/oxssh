use super::*;

pub(super) fn push_history_ring(ring: &mut Vec<String>, entry: &str, max_history: usize) {
    if entry.is_empty() || max_history == 0 {
        return;
    }
    if ring.last().is_some_and(|last| last == entry) {
        return;
    }
    ring.push(entry.to_owned());
    if ring.len() > max_history {
        let excess = ring.len() - max_history;
        ring.drain(0..excess);
    }
}

pub(super) fn same_first_token(a: &str, b: &str) -> bool {
    match (a.split_whitespace().next(), b.split_whitespace().next()) {
        (Some(ta), Some(tb)) => ta == tb,
        _ => false,
    }
}

/// Extract exact cell characters in `[0..end_col)` on `row`.
pub(super) fn row_raw_prefix(snap: &ScreenSnapshot, row: u16, end_col: u16) -> String {
    let Some(cells) = snap.row_cells(row) else {
        return String::new();
    };
    let limit = usize::from(end_col).min(cells.len());
    let mut out = String::with_capacity(limit);
    for cell in &cells[..limit] {
        if !cell.wide_spacer {
            out.push(cell.ch);
        }
    }
    out
}

/// Extract raw text on `row` starting at `start_col`, preserving leading whitespace
/// (so leading-space secret commands stay detectable) and trimming trailing empty cells.
pub(super) fn row_raw_after_col(snap: &ScreenSnapshot, row: u16, start_col: u16) -> String {
    let Some(cells) = snap.row_cells(row) else {
        return String::new();
    };
    let start = usize::from(start_col).min(cells.len());
    let mut out = String::with_capacity(cells.len().saturating_sub(start));
    for cell in &cells[start..] {
        if !cell.wide_spacer {
            out.push(cell.ch);
        }
    }
    out.trim_end().to_owned()
}

/// Extract raw text on `row` starting at `start_col` without trimming trailing spaces
/// (used for non-final wrapped continuation rows).
pub(super) fn row_raw_untrimmed_from(snap: &ScreenSnapshot, row: u16, start_col: u16) -> String {
    let Some(cells) = snap.row_cells(row) else {
        return String::new();
    };
    let start = usize::from(start_col).min(cells.len());
    let mut out = String::with_capacity(cells.len().saturating_sub(start));
    for cell in &cells[start..] {
        if !cell.wide_spacer {
            out.push(cell.ch);
        }
    }
    out
}

pub(super) fn row_appears_wrapped(snap: &ScreenSnapshot, row: u16) -> bool {
    let Some(cells) = snap.row_cells(row) else {
        return false;
    };
    if cells.len() < 2 {
        return false;
    }
    let last = cells[cells.len() - 1];
    let prev = cells[cells.len() - 2];
    (!last.wide_spacer && last.ch != ' ')
        || last.wide_spacer
        || (!prev.wide_spacer && prev.ch != ' ')
}

pub(super) fn is_shell_prompt_marker(ch: char) -> bool {
    matches!(ch, '$' | '#' | '%' | '❯' | '➜' | '>')
}

/// Locate the column immediately after the shell prompt prefix on `row`, if `row` begins
/// with a recognized interactive shell prompt.
pub(super) fn match_prompt_col_on_row(
    snap: &ScreenSnapshot,
    row: u16,
    known_prefix: Option<&str>,
    known_col: Option<u16>,
    allow_generic_fallback: bool,
) -> Option<u16> {
    let cells = snap.row_cells(row)?;
    let row_trimmed = snap.row_text(row);
    if row_trimmed.is_empty()
        || is_password_prompt_text(&row_trimmed)
        || is_non_shell_repl_text(&row_trimmed)
    {
        return None;
    }

    if let (Some(pref), Some(pcol)) = (known_prefix, known_col)
        && !pref.is_empty()
    {
        if row_raw_prefix(snap, row, pcol) == pref {
            return Some(pcol);
        }
        // Handle cwd changes within the same prompt style (e.g. `@host:~$ ` -> `@host:~/dir$ `).
        let pref_trimmed = pref.trim_end();
        let trailing_spaces = pref.len().saturating_sub(pref_trimmed.len());
        if let Some(marker) = pref_trimmed
            .chars()
            .last()
            .filter(|&c| is_shell_prompt_marker(c))
            && let Some(colon_idx) = pref_trimmed.find(':')
        {
            let head = &pref_trimmed[..=colon_idx];
            if row_trimmed.starts_with(head) {
                let mut seen_bytes = 0usize;
                let mut i = 0usize;
                while i < cells.len() {
                    let cell = cells[i];
                    if cell.wide_spacer {
                        i += 1;
                        continue;
                    }
                    let ch = cell.ch;
                    let ch_end_byte = seen_bytes + ch.len_utf8();
                    let next_col =
                        i + 1 + usize::from(i + 1 < cells.len() && cells[i + 1].wide_spacer);
                    if seen_bytes >= head.len() && ch == marker {
                        let prompt_end = if trailing_spaces > 0 {
                            if next_col < cells.len() && cells[next_col].ch == ' ' {
                                next_col + 1
                            } else {
                                i = next_col;
                                seen_bytes = ch_end_byte;
                                continue;
                            }
                        } else {
                            next_col
                        };
                        return u16::try_from(prompt_end).ok();
                    }
                    seen_bytes = ch_end_byte;
                    i = next_col;
                }
            }
        }
    }

    if !allow_generic_fallback {
        return None;
    }

    // Generic unambiguous shell prompt fallback (no whitespace before `$`/`#`/`%`/`❯`/`➜`,
    // OR a `user@host:` / `@host:` prefix before the first whitespace followed by a prompt
    // marker + space; intentionally excludes `>` to avoid shell redirections).
    let mut saw_whitespace = false;
    let mut saw_host_colon = false;
    let mut i = 0usize;
    while i < cells.len() {
        let cell = cells[i];
        if cell.wide_spacer {
            i += 1;
            continue;
        }
        let ch = cell.ch;
        let next_col = i + 1 + usize::from(i + 1 < cells.len() && cells[i + 1].wide_spacer);
        if matches!(ch, '$' | '#' | '%' | '❯' | '➜') && (!saw_whitespace || saw_host_colon) {
            if next_col < cells.len() && cells[next_col].ch == ' ' {
                return u16::try_from(next_col + 1).ok();
            }
            return None;
        }
        if !saw_whitespace && ch == ':' {
            saw_host_colon = true;
        }
        if ch.is_whitespace() {
            saw_whitespace = true;
            if !saw_host_colon {
                break;
            }
        }
        i = next_col;
    }
    None
}

pub(super) fn extract_command_ending_at_row(
    snap: &ScreenSnapshot,
    end_row: u16,
    known_prefix: Option<&str>,
    known_col: Option<u16>,
    allow_generic_fallback: bool,
) -> Option<String> {
    let end_text = snap.row_text(end_row);
    if is_password_prompt_text(&end_text) || is_non_shell_repl_text(&end_text) {
        return None;
    }

    if let Some(pcol) = match_prompt_col_on_row(
        snap,
        end_row,
        known_prefix,
        known_col,
        allow_generic_fallback,
    ) {
        let raw = row_raw_after_col(snap, end_row, pcol);
        return (!raw.is_empty()).then_some(raw);
    }

    // Wrapped multi-line command: walk upward across full-width continuation rows to find
    // the originating prompt row.
    let min_row = end_row.saturating_sub(8);
    for r in (min_row..end_row).rev() {
        if !row_appears_wrapped(snap, r) {
            break;
        }
        if let Some(pcol) =
            match_prompt_col_on_row(snap, r, known_prefix, known_col, allow_generic_fallback)
        {
            let mut combined = row_raw_untrimmed_from(snap, r, pcol);
            for mid in (r + 1)..end_row {
                combined.push_str(&row_raw_untrimmed_from(snap, mid, 0));
            }
            combined.push_str(&row_raw_after_col(snap, end_row, 0));
            return (!combined.is_empty()).then_some(combined);
        }
    }
    None
}

/// Compute terminal display column width of a UTF-8 string.
pub(super) fn str_display_width(s: &str) -> usize {
    s.chars().map(char_display_width).sum()
}

pub(super) fn char_display_width(c: char) -> usize {
    let cp = c as u32;
    if cp < 0x20 || (0x7F..0xA0).contains(&cp) {
        return 0;
    }
    if cp < 0x0300 {
        return 1;
    }
    if matches!(
        cp,
        0x0300..=0x036F
            | 0x0483..=0x0489
            | 0x1AB0..=0x1AFF
            | 0x1DC0..=0x1DFF
            | 0x200B..=0x200F
            | 0x20D0..=0x20FF
            | 0xFE00..=0xFE0F
            | 0xFE20..=0xFE2F
    ) {
        return 0;
    }
    if matches!(
        cp,
        0x1100..=0x115F
            | 0x2329..=0x232A
            | 0x2E80..=0x303E
            | 0x3040..=0xA4CF
            | 0xAC00..=0xD7A3
            | 0xF900..=0xFAFF
            | 0xFE10..=0xFE19
            | 0xFE30..=0xFE6F
            | 0xFF00..=0xFF60
            | 0xFFE0..=0xFFE6
            | 0x1F300..=0x1FAFF
            | 0x20000..=0x3FFFD
    ) {
        return 2;
    }
    1
}

/// Convert a UTF-8 char index (`0..=s.chars().count()`) to a byte offset in `s`.
pub(super) fn char_to_byte_idx(s: &str, char_idx: usize) -> usize {
    if char_idx == 0 {
        return 0;
    }
    s.char_indices()
        .nth(char_idx)
        .map_or(s.len(), |(byte_idx, _)| byte_idx)
}
