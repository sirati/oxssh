use super::*;

pub(super) fn find_best_scroll_down_band(
    prev_rows: &[&[SnapshotCell]],
    curr_rows: &[&[SnapshotCell]],
    raw_row_diffs: &[usize],
    prev_non_blank: &[usize],
    curr_non_blank: &[usize],
    used: &[bool],
    k: usize,
) -> Option<(VerticalScrollBand, i32)> {
    let rows = curr_rows.len();
    if k >= rows {
        return None;
    }

    // Kadane's algorithm over `dst_r in k..rows` for `prev[dst_r - k]` -> `curr[dst_r]`.
    let mut cur_start = k;
    let mut cur_sum = 0i32;
    let mut best_sum = 0i32;
    let mut best_range: Option<(usize, usize)> = None;

    for dst_r in k..rows {
        let src_r = dst_r - k;
        let gain = if used[dst_r] || used[src_r] {
            -100_000
        } else {
            let shifted_diff = diff_row_cells(prev_rows[src_r], curr_rows[dst_r]);
            raw_row_diffs[dst_r] as i32 - shifted_diff as i32
        };

        if cur_sum + gain <= 0 {
            cur_sum = 0;
            cur_start = dst_r + 1;
        } else {
            cur_sum += gain;
            if cur_sum > best_sum {
                best_sum = cur_sum;
                best_range = Some((cur_start, dst_r));
            }
        }
    }

    let (d_start, d_end) = best_range?;
    let top = d_start - k;
    let bottom = d_end;
    let height = bottom - top + 1;
    if k > height / 2 {
        return None;
    }
    if used[top..=bottom].iter().any(|&u| u) {
        return None;
    }

    let mut matched_non_blank = 0usize;
    let mut total_non_blank = 0usize;
    let mut total_savings = 0i32;

    for dst_r in (top + k)..=bottom {
        let src_r = dst_r - k;
        let mut shifted_diff = 0usize;
        for (a, b) in prev_rows[src_r].iter().zip(curr_rows[dst_r].iter()) {
            if a == b {
                if !b.is_blank_default() {
                    matched_non_blank += 1;
                }
            } else {
                shifted_diff += 1;
            }
        }
        total_non_blank += prev_non_blank[src_r].max(curr_non_blank[dst_r]);
        total_savings += raw_row_diffs[dst_r] as i32 - shifted_diff as i32;
    }

    // Account for the `k` newly blanked rows at the top of the scroll region.
    for r in top..(top + k) {
        total_savings += raw_row_diffs[r] as i32 - curr_non_blank[r] as i32;
    }

    if total_non_blank == 0
        || matched_non_blank < 8
        || matched_non_blank * 2 < total_non_blank
        || total_savings <= 12
    {
        return None;
    }

    Some((
        VerticalScrollBand {
            top: top as u16,
            bottom: bottom as u16,
            delta: k as i32,
        },
        total_savings,
    ))
}

/// Emit universal VT102 `DECSTBM` + `CUP(top, 0)` + `DL`/`IL` (`\x1b[{k}M`/`\x1b[{k}L`)
/// (+ explicit 1-based `\x1b[1;{rows}r` reset) for `bands` and apply the exact matching
/// scroll transform to `shadow`.
///
/// Uses `DL`/`IL` instead of `CSI Ps S`/`CSI Ps T` (`SU`/`SD`) because macOS `Apple_Terminal`
/// (`nsterm`) has well-known quirks with `SU`/`SD` inside `DECSTBM` scrolling regions, whereas
/// `DECSTBM` + `DL`/`IL` is universally supported by VT102, xterm, `Apple_Terminal`, Ghostty,
/// iTerm2, Alacritty, Kitty, WezTerm, Windows Terminal, tmux, and screen.
pub(super) fn emit_vertical_scroll_bands(
    out: &mut Vec<u8>,
    shadow: &mut ScreenSnapshot,
    bands: &[VerticalScrollBand],
    cur_pos: &mut Option<(u16, u16)>,
    wrap_pending: &mut bool,
    cur_style: &mut Option<CellStyle>,
) {
    if bands.is_empty() {
        return;
    }

    // Ensure default background color (BCE) so newly revealed rows are blank default spaces.
    if cur_style.is_none_or(|s| s.bg != TermColor::Default) {
        emit_sgr_diff(out, cur_style, CellStyle::default());
    }

    let cols = usize::from(shadow.cols);
    let rows = shadow.rows;
    let mut changed_margins = false;

    for &band in bands {
        let full_screen = band.top == 0 && band.bottom + 1 == rows;
        if !full_screen {
            let mut seq = String::with_capacity(12);
            let _ = write!(seq, "\x1b[{};{}r", band.top + 1, band.bottom + 1);
            out.extend_from_slice(seq.as_bytes());
            *cur_pos = Some((0, 0));
            *wrap_pending = false;
            changed_margins = true;
        } else if changed_margins {
            let mut reset = String::with_capacity(12);
            let _ = write!(reset, "\x1b[1;{rows}r");
            out.extend_from_slice(reset.as_bytes());
            *cur_pos = Some((0, 0));
            *wrap_pending = false;
            changed_margins = false;
        }

        // Position cursor at `(band.top, 0)` so `DL`/`IL` operates strictly inside `[top..=bottom]`.
        emit_cursor_move(out, cur_pos, wrap_pending, band.top, 0);

        let k = band.delta.unsigned_abs() as usize;
        if band.delta < 0 {
            if k == 1 {
                out.extend_from_slice(b"\x1b[M");
            } else {
                let mut seq = String::with_capacity(8);
                let _ = write!(seq, "\x1b[{k}M");
                out.extend_from_slice(seq.as_bytes());
            }
            apply_scroll_up_shadow(
                shadow,
                cols,
                usize::from(band.top),
                usize::from(band.bottom),
                k,
            );
        } else {
            if k == 1 {
                out.extend_from_slice(b"\x1b[L");
            } else {
                let mut seq = String::with_capacity(8);
                let _ = write!(seq, "\x1b[{k}L");
                out.extend_from_slice(seq.as_bytes());
            }
            apply_scroll_down_shadow(
                shadow,
                cols,
                usize::from(band.top),
                usize::from(band.bottom),
                k,
            );
        }
    }

    if changed_margins {
        // Explicit 1-based reset (`\x1b[1;{rows}r`) avoids WezTerm #8300/#8353 omitted-param quirks.
        let mut reset = String::with_capacity(12);
        let _ = write!(reset, "\x1b[1;{rows}r");
        out.extend_from_slice(reset.as_bytes());
        *cur_pos = Some((0, 0));
        *wrap_pending = false;
    }
}

pub(super) fn apply_scroll_up_shadow(
    shadow: &mut ScreenSnapshot,
    cols: usize,
    top: usize,
    bottom: usize,
    k: usize,
) {
    let height = bottom - top + 1;
    let shift = k.min(height);
    for r in top..=(bottom - shift) {
        let src_start = (r + shift) * cols;
        let dst_start = r * cols;
        shadow
            .cells
            .copy_within(src_start..src_start + cols, dst_start);
    }
    for r in (bottom - shift + 1)..=bottom {
        let start = r * cols;
        shadow.cells[start..start + cols].fill(SnapshotCell::default());
    }
}

pub(super) fn apply_scroll_down_shadow(
    shadow: &mut ScreenSnapshot,
    cols: usize,
    top: usize,
    bottom: usize,
    k: usize,
) {
    let height = bottom - top + 1;
    let shift = k.min(height);
    for r in ((top + shift)..=bottom).rev() {
        let src_start = (r - shift) * cols;
        let dst_start = r * cols;
        shadow
            .cells
            .copy_within(src_start..src_start + cols, dst_start);
    }
    for r in top..(top + shift) {
        let start = r * cols;
        shadow.cells[start..start + cols].fill(SnapshotCell::default());
    }
}
