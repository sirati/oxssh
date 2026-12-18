use super::*;

/// Detect non-overlapping contiguous vertical scroll bands `[top..=bottom]` with shift `delta`
/// (`1 <= |delta| <= height / 2`), running Tier 1 whole-row Heckel fast path (< 20 us) first
/// before falling back to fuzzy chunked Kadane (`>= 50%` non-blank matching cells).
pub(super) fn detect_vertical_scroll_bands(
    prev: &ScreenSnapshot,
    curr: &ScreenSnapshot,
) -> Vec<VerticalScrollBand> {
    let cols = usize::from(curr.cols);
    let rows = usize::from(curr.rows);
    if cols < 4 || rows < 4 {
        return Vec::new();
    }

    // Tier 1 (< 20 us): Whole-row Heckel/Histogram scroll fast path using splitmix64 row hashes.
    let prev_row_hashes = prev.compute_row_hashes();
    let curr_row_hashes = curr.compute_row_hashes();
    let heckel_bands =
        tier1_heckel_vertical_scroll_bands(prev, curr, &prev_row_hashes, &curr_row_hashes);
    if !heckel_bands.is_empty() {
        return heckel_bands
            .into_iter()
            .map(|(top, bottom, delta)| VerticalScrollBand { top, bottom, delta })
            .collect();
    }

    let prev_rows: Vec<&[SnapshotCell]> = (0..rows)
        .map(|r| &prev.cells[r * cols..(r + 1) * cols])
        .collect();
    let curr_rows: Vec<&[SnapshotCell]> = (0..rows)
        .map(|r| &curr.cells[r * cols..(r + 1) * cols])
        .collect();

    // O(1) unchanged-row skip via precomputed row hashes.
    let raw_row_diffs: Vec<usize> = (0..rows)
        .map(|r| {
            if prev_row_hashes[r] == curr_row_hashes[r] && prev_rows[r] == curr_rows[r] {
                0
            } else {
                diff_row_cells(prev_rows[r], curr_rows[r])
            }
        })
        .collect();
    let prev_non_blank: Vec<usize> = (0..rows)
        .map(|r| count_row_non_blank(prev_rows[r]))
        .collect();
    let curr_non_blank: Vec<usize> = (0..rows)
        .map(|r| count_row_non_blank(curr_rows[r]))
        .collect();

    let prev_chunks: Vec<Vec<Option<u64>>> =
        prev_rows.iter().map(|r| compute_row_chunks(r)).collect();
    let curr_chunks: Vec<Vec<Option<u64>>> =
        curr_rows.iter().map(|r| compute_row_chunks(r)).collect();

    let max_shift = (rows / 2).max(1);

    // Step 1: Fast chunk-fingerprint ranking of candidate vertical shifts `delta`.
    let mut shift_scores: Vec<(i32, u32)> = Vec::with_capacity(max_shift * 2);
    for k in 1..=max_shift {
        // Scroll UP (`delta = -(k as i32)`): `prev[r + k]` -> `curr[r]`.
        let mut up_hits = 0u32;
        for dst_r in 0..(rows - k) {
            if raw_row_diffs[dst_r] == 0 {
                continue;
            }
            let src_c = &prev_chunks[dst_r + k];
            let dst_c = &curr_chunks[dst_r];
            for (a, b) in src_c.iter().zip(dst_c.iter()) {
                if a.is_some() && a == b {
                    up_hits += 1;
                }
            }
        }
        if up_hits > 0 || k <= 6 {
            shift_scores.push((-(k as i32), up_hits));
        }

        // Scroll DOWN (`delta = k as i32`): `prev[r - k]` -> `curr[r]`.
        let mut down_hits = 0u32;
        for dst_r in k..rows {
            if raw_row_diffs[dst_r] == 0 {
                continue;
            }
            let src_c = &prev_chunks[dst_r - k];
            let dst_c = &curr_chunks[dst_r];
            for (a, b) in src_c.iter().zip(dst_c.iter()) {
                if a.is_some() && a == b {
                    down_hits += 1;
                }
            }
        }
        if down_hits > 0 || k <= 6 {
            shift_scores.push((k as i32, down_hits));
        }
    }

    shift_scores.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.abs().cmp(&b.0.abs())));
    shift_scores.truncate(12);

    // Step 2: Greedily select highest-saving non-overlapping bands using Kadane's algorithm.
    let mut used = vec![false; rows];
    let mut bands: Vec<VerticalScrollBand> = Vec::new();

    for _ in 0..MAX_VERTICAL_SCROLL_BANDS {
        let mut best_band: Option<(VerticalScrollBand, i32)> = None;

        for &(delta, _) in &shift_scores {
            let k = delta.unsigned_abs() as usize;
            if k == 0 || k * 2 > rows {
                continue;
            }

            let candidate = if delta < 0 {
                find_best_scroll_up_band(
                    &prev_rows,
                    &curr_rows,
                    &raw_row_diffs,
                    &prev_non_blank,
                    &curr_non_blank,
                    &used,
                    k,
                )
            } else {
                find_best_scroll_down_band(
                    &prev_rows,
                    &curr_rows,
                    &raw_row_diffs,
                    &prev_non_blank,
                    &curr_non_blank,
                    &used,
                    k,
                )
            };

            if let Some((band, savings)) = candidate
                && best_band.is_none_or(|(_, best_s)| savings > best_s)
            {
                best_band = Some((band, savings));
            }
        }

        let Some((band, _)) = best_band else {
            break;
        };
        for slot in &mut used[usize::from(band.top)..=usize::from(band.bottom)] {
            *slot = true;
        }
        bands.push(band);
    }

    bands.sort_by_key(|b| b.top);
    bands
}

pub(super) fn find_best_scroll_up_band(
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

    // Kadane's algorithm over `dst_r in 0..(rows - k)` for `prev[dst_r + k]` -> `curr[dst_r]`.
    let mut cur_start = 0usize;
    let mut cur_sum = 0i32;
    let mut best_sum = 0i32;
    let mut best_range: Option<(usize, usize)> = None;

    for dst_r in 0..(rows - k) {
        let src_r = dst_r + k;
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
    let top = d_start;
    let bottom = d_end + k;
    let height = bottom - top + 1;
    if bottom >= rows || k > height / 2 {
        return None;
    }
    if used[top..=bottom].iter().any(|&u| u) {
        return None;
    }

    // Verify >= 50% non-blank cell similarity across shifted rows and total band savings.
    let mut matched_non_blank = 0usize;
    let mut total_non_blank = 0usize;
    let mut total_savings = 0i32;

    for dst_r in top..=(bottom - k) {
        let src_r = dst_r + k;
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

    // Account for the `k` newly blanked rows at the bottom of the scroll region.
    for r in (bottom - k + 1)..=bottom {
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
            delta: -(k as i32),
        },
        total_savings,
    ))
}
