use super::*;

/// Detect whether an `ICH` (`\x1b[<n>@`) or `DCH` (`\x1b[<n>P`) at the first differing column
/// substantially reduces the number of changed cells on a single-width row.
pub(super) fn detect_row_horizontal_shift(
    prev_row: &[SnapshotCell],
    curr_row: &[SnapshotCell],
) -> Option<HorizontalShift> {
    let cols = curr_row.len();
    if cols < 8 {
        return None;
    }
    // Safety guard: skip ICH/DCH on rows containing wide glyphs to avoid bisecting double-width cells.
    if prev_row.iter().any(|c| c.wide || c.wide_spacer)
        || curr_row.iter().any(|c| c.wide || c.wide_spacer)
    {
        return None;
    }

    let first_diff = prev_row
        .iter()
        .zip(curr_row.iter())
        .position(|(a, b)| a != b)?;

    let plain_diffs = diff_row_cells(&prev_row[first_diff..], &curr_row[first_diff..]);
    if plain_diffs < 6 {
        return None;
    }

    let max_n = MAX_HORIZ_SHIFT.min(cols.saturating_sub(first_diff + 1));
    if max_n == 0 {
        return None;
    }

    let mut best: Option<(HorizontalShift, usize)> = None;

    for n in 1..=max_n {
        // Test ICH (right shift by `n` at `first_diff`).
        let mut ich_diffs = 0usize;
        for cell in &curr_row[first_diff..first_diff + n] {
            if !cell.is_blank_default() {
                ich_diffs += 1;
            }
        }
        for c in (first_diff + n)..cols {
            if prev_row[c - n] != curr_row[c] {
                ich_diffs += 1;
            }
        }
        if ich_diffs + 5 <= plain_diffs && best.is_none_or(|(_, d)| ich_diffs < d) {
            best = Some((
                HorizontalShift::Insert {
                    col: first_diff,
                    count: n,
                },
                ich_diffs,
            ));
        }

        // Test DCH (left shift by `n` at `first_diff`, strictly requiring `first_diff + n < cols`).
        let mut dch_diffs = 0usize;
        for c in first_diff..(cols - n) {
            if prev_row[c + n] != curr_row[c] {
                dch_diffs += 1;
            }
        }
        for cell in &curr_row[(cols - n)..cols] {
            if !cell.is_blank_default() {
                dch_diffs += 1;
            }
        }
        if dch_diffs + 5 <= plain_diffs && best.is_none_or(|(_, d)| dch_diffs < d) {
            best = Some((
                HorizontalShift::Delete {
                    col: first_diff,
                    count: n,
                },
                dch_diffs,
            ));
        }
    }

    best.map(|(op, _)| op)
}
