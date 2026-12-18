use super::*;

impl Default for MotionWorkspace {
    fn default() -> Self {
        Self::new()
    }
}

impl MotionWorkspace {
    /// Allocate a fresh L2-resident workspace.
    #[must_use]
    pub fn new() -> Self {
        Self {
            index: FlatHashIndex::new(),
            vote_table: VoteTable::new(),
            prev_hashes: Vec::new(),
            curr_hashes: Vec::new(),
            prev_blank: Vec::new(),
            curr_blank: Vec::new(),
            prev_row_hashes: Vec::new(),
            curr_row_hashes: Vec::new(),
            prev_row_blank: Vec::new(),
            curr_row_blank: Vec::new(),
            row_dirty: Vec::new(),
            old_map: Vec::new(),
            claimed: Vec::new(),
            gain_grid: Vec::new(),
        }
    }
}

#[inline]
pub(super) const fn is_low_entropy_repeat_char(ch: char) -> bool {
    matches!(ch, ' ' | '─' | '│' | '═' | '║' | '-' | '=' | '_' | '.')
}

/// 4-cell smart-filtered shingle hash: prunes all-blank shingles and uniform low-entropy
/// chrome runs (whitespace, box borders, dashed rules) while preserving data & Braille runs.
#[inline]
pub(super) fn shingle4_smart(
    cells: &[SnapshotCell],
    hashes: &[u64],
    blanks: &[bool],
    base: usize,
) -> Option<u64> {
    if blanks[base] && blanks[base + 1] && blanks[base + 2] && blanks[base + 3] {
        return None;
    }
    let h0 = hashes[base];
    let h1 = hashes[base + 1];
    let h2 = hashes[base + 2];
    let h3 = hashes[base + 3];
    if h0 == h1 && h1 == h2 && h2 == h3 && is_low_entropy_repeat_char(cells[base].ch) {
        return None;
    }
    let x = h0 ^ h1.rotate_left(13) ^ h2.rotate_left(29) ^ h3.rotate_left(47);
    Some(x.wrapping_mul(0x9e37_79b9_7f4a_7c15))
}

/// Tier 1 (< 20 us): Whole-row Heckel / Histogram exact vertical scroll detector.
///
/// Computes per-row hashes from precomputed cell hashes, pairs unique non-blank row
/// anchors, grows contiguous hunks forward & backward across repeated/blank rows, and
/// returns full-width [`BlockCopyOp`]s whenever `resolved_dirty >= 45%` of `dirty_total`.
pub(super) fn tier1_heckel_row_fast_path(
    ws: &mut MotionWorkspace,
    prev: &ScreenSnapshot,
    curr: &ScreenSnapshot,
    dirty_total: usize,
) -> Option<(Vec<BlockCopyOp>, i32)> {
    let cols = usize::from(curr.cols);
    let rows = usize::from(curr.rows);
    if rows < 3 || cols == 0 {
        return None;
    }

    ws.prev_row_hashes.resize(rows, 0);
    ws.curr_row_hashes.resize(rows, 0);
    ws.prev_row_blank.resize(rows, false);
    ws.curr_row_blank.resize(rows, false);

    let mut dirty_rows = 0usize;
    for r in 0..rows {
        let base = r * cols;
        let mut ph = 0xcbf2_9ce4_8422_2325u64;
        let mut ch = 0xcbf2_9ce4_8422_2325u64;
        let mut pb = true;
        let mut cb = true;
        for c in 0..cols {
            let i = base + c;
            if !ws.prev_blank[i] {
                pb = false;
                ph ^= ws.prev_hashes[i];
                ph = ph.rotate_left(13).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            }
            if !ws.curr_blank[i] {
                cb = false;
                ch ^= ws.curr_hashes[i];
                ch = ch.rotate_left(13).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            }
        }
        ws.prev_row_hashes[r] = ph;
        ws.curr_row_hashes[r] = ch;
        ws.prev_row_blank[r] = pb;
        ws.curr_row_blank[r] = cb;
        if ws.row_dirty[r] > 0 {
            dirty_rows += 1;
        }
    }

    if dirty_rows < 2 {
        return None;
    }

    ws.old_map.clear();
    ws.old_map.resize(rows, -1);

    // Heckel Pass 1: unique non-blank row anchors.
    for dr in 0..rows {
        if ws.curr_row_blank[dr] || ws.row_dirty[dr] == 0 {
            continue;
        }
        let target_h = ws.curr_row_hashes[dr];
        let mut prev_match: i32 = -1;
        let mut prev_cnt = 0u32;
        for sr in 0..rows {
            if !ws.prev_row_blank[sr] && ws.prev_row_hashes[sr] == target_h {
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
                if !ws.curr_row_blank[cr] && ws.curr_row_hashes[cr] == target_h {
                    curr_cnt += 1;
                    if curr_cnt > 1 {
                        break;
                    }
                }
            }
            if curr_cnt == 1 && prev.row_cells(prev_match as u16) == curr.row_cells(dr as u16) {
                ws.old_map[dr] = prev_match;
            }
        }
    }

    // Heckel Pass 2: grow contiguous hunks forward & backward across repeated/blank rows.
    for dr in 1..rows {
        if ws.old_map[dr] < 0 && ws.old_map[dr - 1] >= 0 {
            let cand_sr = ws.old_map[dr - 1] as usize + 1;
            if cand_sr < rows
                && ws.prev_row_hashes[cand_sr] == ws.curr_row_hashes[dr]
                && prev.row_cells(cand_sr as u16) == curr.row_cells(dr as u16)
            {
                ws.old_map[dr] = cand_sr as i32;
            }
        }
    }
    for dr in (0..rows.saturating_sub(1)).rev() {
        if ws.old_map[dr] < 0 && ws.old_map[dr + 1] > 0 {
            let cand_sr = ws.old_map[dr + 1] as usize - 1;
            if ws.prev_row_hashes[cand_sr] == ws.curr_row_hashes[dr]
                && prev.row_cells(cand_sr as u16) == curr.row_cells(dr as u16)
            {
                ws.old_map[dr] = cand_sr as i32;
            }
        }
    }

    // Extract maximal contiguous shifted bands.
    let mut ops = Vec::new();
    let mut resolved_dirty = 0usize;
    let mut est_savings = 0i32;
    let mut dr = 0usize;
    while dr < rows {
        if ws.old_map[dr] < 0 || ws.old_map[dr] as usize == dr {
            dr += 1;
            continue;
        }
        let delta = dr as i32 - ws.old_map[dr];
        let start_dr = dr;
        let start_sr = ws.old_map[dr] as usize;
        while dr + 1 < rows
            && ws.old_map[dr + 1] >= 0
            && (dr + 1) as i32 - ws.old_map[dr + 1] == delta
        {
            dr += 1;
        }
        let height = dr - start_dr + 1;
        let mut band_dirty = 0usize;
        for rr in start_dr..=dr {
            band_dirty += ws.row_dirty[rr];
        }
        if band_dirty >= 16 {
            ops.push(BlockCopyOp {
                src_col: 0,
                src_row: start_sr as u16,
                dst_col: 0,
                dst_row: start_dr as u16,
                width: cols as u16,
                height: height as u16,
            });
            resolved_dirty += band_dirty;
            est_savings += (band_dirty as i32) * 2 - 12;
        }
        dr += 1;
    }

    if !ops.is_empty() && resolved_dirty * 100 >= dirty_total * 45 {
        Some((ops, est_savings))
    } else {
        None
    }
}
