use super::*;

/// Detect exact full-width vertical scroll bands `(top, bottom, delta)` using Tier 1 Heckel
/// row-hash matching (used by pure-ANSI `ScreenDiffEngine::render_diff` fast path!).
pub(crate) fn tier1_heckel_vertical_scroll_bands(
    prev: &ScreenSnapshot,
    curr: &ScreenSnapshot,
    prev_row_hashes: &[u64],
    curr_row_hashes: &[u64],
) -> Vec<(u16, u16, i32)> {
    let cols = usize::from(curr.cols);
    let rows = usize::from(curr.rows);
    if rows < 3 || cols == 0 || prev_row_hashes.len() != rows || curr_row_hashes.len() != rows {
        return Vec::new();
    }

    let mut prev_blank = vec![false; rows];
    let mut curr_blank = vec![false; rows];
    let mut row_dirty = vec![false; rows];
    let mut dirty_rows = 0usize;

    for r in 0..rows {
        let pr = &prev.cells[r * cols..(r + 1) * cols];
        let cr = &curr.cells[r * cols..(r + 1) * cols];
        prev_blank[r] = pr.iter().all(SnapshotCell::is_blank_default);
        curr_blank[r] = cr.iter().all(SnapshotCell::is_blank_default);
        let dirty = prev_row_hashes[r] != curr_row_hashes[r] || pr != cr;
        row_dirty[r] = dirty;
        if dirty {
            dirty_rows += 1;
        }
    }
    if dirty_rows < 2 {
        return Vec::new();
    }

    let mut old_map = vec![-1i32; rows];
    for dr in 0..rows {
        if curr_blank[dr] || !row_dirty[dr] {
            continue;
        }
        let target_h = curr_row_hashes[dr];
        let mut prev_match = -1i32;
        let mut prev_cnt = 0u32;
        for sr in 0..rows {
            if !prev_blank[sr] && prev_row_hashes[sr] == target_h {
                prev_cnt += 1;
                prev_match = sr as i32;
                if prev_cnt > 1 {
                    break;
                }
            }
        }
        if prev_cnt == 1 && prev_match as usize != dr {
            let mut curr_cnt = 0u32;
            for cr in 0..rows {
                if !curr_blank[cr] && curr_row_hashes[cr] == target_h {
                    curr_cnt += 1;
                    if curr_cnt > 1 {
                        break;
                    }
                }
            }
            if curr_cnt == 1 && prev.row_cells(prev_match as u16) == curr.row_cells(dr as u16) {
                old_map[dr] = prev_match;
            }
        }
    }

    for dr in 1..rows {
        if old_map[dr] < 0 && old_map[dr - 1] >= 0 {
            let cand_sr = old_map[dr - 1] as usize + 1;
            if cand_sr < rows
                && prev_row_hashes[cand_sr] == curr_row_hashes[dr]
                && prev.row_cells(cand_sr as u16) == curr.row_cells(dr as u16)
            {
                old_map[dr] = cand_sr as i32;
            }
        }
    }
    for dr in (0..rows.saturating_sub(1)).rev() {
        if old_map[dr] < 0 && old_map[dr + 1] > 0 {
            let cand_sr = old_map[dr + 1] as usize - 1;
            if prev_row_hashes[cand_sr] == curr_row_hashes[dr]
                && prev.row_cells(cand_sr as u16) == curr.row_cells(dr as u16)
            {
                old_map[dr] = cand_sr as i32;
            }
        }
    }

    // Convert maximal shifted runs into non-overlapping `DECSTBM` scroll regions `(top, bottom, delta)`.
    let mut used = vec![false; rows];
    let mut bands = Vec::new();
    let mut dr = 0usize;
    while dr < rows {
        if old_map[dr] < 0 || old_map[dr] as usize == dr {
            dr += 1;
            continue;
        }
        let delta = dr as i32 - old_map[dr];
        let start_dr = dr;
        while dr + 1 < rows && old_map[dr + 1] >= 0 && (dr + 1) as i32 - old_map[dr + 1] == delta {
            dr += 1;
        }
        let k = delta.unsigned_abs() as usize;
        let (top, bottom) = if delta < 0 {
            (start_dr, dr + k)
        } else {
            (start_dr.saturating_sub(k), dr)
        };
        if bottom < rows
            && top < bottom
            && k <= (bottom - top).div_ceil(2)
            && !used[top..=bottom].iter().any(|&u| u)
        {
            for slot in &mut used[top..=bottom] {
                *slot = true;
            }
            bands.push((top as u16, bottom as u16, delta));
        }
        dr += 1;
    }

    bands.sort_by_key(|b| b.0);
    bands
}
