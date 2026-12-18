use super::*;

/// Detect displaced 2D rectangular blocks between `prev` and `next` using `D4_unified_sota`
/// with a caller-owned reusable [`MotionWorkspace`] (zero per-frame hash-table allocations).
///
/// Returns `(ops, total_estimated_byte_savings)`.
pub fn detect_block_copies_with_workspace(
    ws: &mut MotionWorkspace,
    prev: &ScreenSnapshot,
    next: &ScreenSnapshot,
) -> (Vec<BlockCopyOp>, i32) {
    if prev.cols != next.cols || prev.rows != next.rows || prev.alt_screen != next.alt_screen {
        return (Vec::new(), 0);
    }
    let cols = usize::from(next.cols);
    let rows = usize::from(next.rows);
    let n = cols * rows;
    if cols < 4 || rows == 0 {
        return (Vec::new(), 0);
    }

    // Single linear dirty scan.
    ws.row_dirty.clear();
    ws.row_dirty.resize(rows, 0);
    let mut dirty_total = 0usize;
    for r in 0..rows {
        let base = r * cols;
        let mut rd = 0usize;
        for c in 0..cols {
            if prev.cells[base + c] != next.cells[base + c] {
                rd += 1;
            }
        }
        ws.row_dirty[r] = rd;
        dirty_total += rd;
    }
    if dirty_total < 16 {
        return (Vec::new(), 0);
    }

    // Single linear pass: precompute splitmix64 cell hashes + blank flags ONCE (shared by Tier 1 & Tier 2).
    ws.prev_hashes.resize(n, 0);
    ws.curr_hashes.resize(n, 0);
    ws.prev_blank.resize(n, false);
    ws.curr_blank.resize(n, false);
    for i in 0..n {
        let p = &prev.cells[i];
        let c = &next.cells[i];
        let pb = p.is_blank_default();
        let cb = c.is_blank_default();
        ws.prev_blank[i] = pb;
        ws.curr_blank[i] = cb;
        ws.prev_hashes[i] = if pb { 0 } else { p.fast_hash() };
        ws.curr_hashes[i] = if cb { 0 } else { c.fast_hash() };
    }

    // Tier 1 (< 20 us): 1D whole-row Heckel / Histogram exact vertical scroll fast path.
    if let Some((ops, est_sav)) = tier1_heckel_row_fast_path(ws, prev, next, dirty_total) {
        return (ops, est_sav);
    }

    // Guard linear `u16` coordinate packing for ultra-rare giant screens (> 65,535 cells).
    if n > usize::from(u16::MAX) {
        return (Vec::new(), 0);
    }

    // Tier 2: Stride-2 smart-filtered 4-cell shingle indexing into 384 KiB L2-resident FlatHashIndex.
    ws.index.clear();
    for r in 0..rows {
        let base = r * cols;
        let mut c = 0usize;
        while c + 4 <= cols {
            if let Some(h) = shingle4_smart(&prev.cells, &ws.prev_hashes, &ws.prev_blank, base + c)
            {
                ws.index.insert_idx(h, (base + c) as u16);
            }
            c += 2;
        }
    }

    // Inverse-frequency-weighted Generalized Hough `(dx, dy)` voting on dirty 4-cell shingles in `next`.
    ws.vote_table.clear();
    for r in 0..rows {
        if ws.row_dirty[r] == 0 {
            continue;
        }
        let base = r * cols;
        let mut c = 0usize;
        while c + 4 <= cols {
            let idx = base + c;
            if ws.prev_hashes[idx] == ws.curr_hashes[idx]
                && ws.prev_hashes[idx + 1] == ws.curr_hashes[idx + 1]
                && ws.prev_hashes[idx + 2] == ws.curr_hashes[idx + 2]
                && ws.prev_hashes[idx + 3] == ws.curr_hashes[idx + 3]
            {
                c += 1;
                continue;
            }
            if let Some(h) = shingle4_smart(&next.cells, &ws.curr_hashes, &ws.curr_blank, idx)
                && let Some(coords) = ws.index.get(h)
            {
                let weight = (16 / coords.len() as u32).max(1);
                for &lin in coords {
                    let sc = (usize::from(lin) % cols) as i16;
                    let sr = (usize::from(lin) / cols) as i16;
                    let dx = c as i16 - sc;
                    let dy = r as i16 - sr;
                    if dx != 0 || dy != 0 {
                        ws.vote_table.add_weighted(dx, dy, weight);
                    }
                }
            }
            c += 1;
        }
    }

    if ws.vote_table.vote_keys.is_empty() {
        return (Vec::new(), 0);
    }

    let mut top_vecs: Vec<((i32, i32), u32)> = ws
        .vote_table
        .vote_keys
        .iter()
        .map(|&k| {
            let s = ws.vote_table.votes[k];
            ((i32::from(s.dx), i32::from(s.dy)), s.count)
        })
        .filter(|&(_, cnt)| cnt >= 12)
        .collect();
    top_vecs.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    top_vecs.truncate(MAX_CANDIDATE_VECTORS);

    ws.claimed.clear();
    ws.claimed.resize(n, false);
    ws.gain_grid.resize(n, 0);

    let mut ops = Vec::new();
    let mut total_est_savings = 0i32;

    for ((dx, dy), _) in top_vecs {
        if ops.len() >= MAX_EMITTED_BLOCKS {
            break;
        }
        let rects = extract_rects_unified(prev, next, dx, dy, &ws.claimed, &mut ws.gain_grid);
        for (op, est_sav) in rects {
            if ops.len() >= MAX_EMITTED_BLOCKS {
                break;
            }
            if mark_rect_if_unclaimed(&mut ws.claimed, cols, op) {
                total_est_savings += est_sav;
                ops.push(op);
            }
        }
    }

    (ops, total_est_savings)
}

/// Detect displaced 2D rectangular blocks between `prev` and `next` using `D4_unified_sota`.
///
/// For hot loops, prefer holding a [`MotionWorkspace`] and calling
/// [`detect_block_copies_with_workspace`] (or [`crate::diff::ScreenDiffEngine::render_motion_frame`]).
#[must_use]
pub fn detect_block_copies(prev: &ScreenSnapshot, next: &ScreenSnapshot) -> Vec<BlockCopyOp> {
    let mut ws = MotionWorkspace::new();
    detect_block_copies_with_workspace(&mut ws, prev, next).0
}
