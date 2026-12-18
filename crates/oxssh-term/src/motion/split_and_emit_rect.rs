use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) fn split_and_emit_rect(
    prev: &ScreenSnapshot,
    curr: &ScreenSnapshot,
    dx: i32,
    dy: i32,
    claimed: &[bool],
    gain_grid: &[i16],
    mut min_c: usize,
    mut max_c: usize,
    mut min_r: usize,
    mut max_r: usize,
    depth: u8,
    out: &mut Vec<(BlockCopyOp, i32)>,
) {
    let cols = usize::from(curr.cols);

    let row_sum = |r: usize, c0: usize, c1: usize| -> i32 {
        let base = r * cols;
        let mut s = 0i32;
        for c in c0..=c1 {
            s += i32::from(gain_grid[base + c]);
        }
        s
    };
    let col_sum = |c: usize, r0: usize, r1: usize| -> i32 {
        let mut s = 0i32;
        for r in r0..=r1 {
            s += i32::from(gain_grid[r * cols + c]);
        }
        s
    };

    // Trim non-positive outer rows and columns tightly.
    loop {
        let mut trimmed = false;
        while min_r < max_r && row_sum(min_r, min_c, max_c) <= 0 {
            min_r += 1;
            trimmed = true;
        }
        while max_r > min_r && row_sum(max_r, min_c, max_c) <= 0 {
            max_r -= 1;
            trimmed = true;
        }
        while min_c < max_c && col_sum(min_c, min_r, max_r) <= 0 {
            min_c += 1;
            trimmed = true;
        }
        while max_c > min_c && col_sum(max_c, min_r, max_r) <= 0 {
            max_c -= 1;
            trimmed = true;
        }
        if !trimmed {
            break;
        }
    }

    let width = max_c - min_c + 1;
    let height = max_r - min_r + 1;
    if width < 3 || height == 0 {
        return;
    }

    // Recursively split along interior negative column or row valleys (loss > 24 B)
    // to carve out noisy `htop` middle columns and static pane dividers.
    if depth > 0 {
        let mut best_c_valley: Option<(usize, usize, i32)> = None;
        if width >= 10 {
            let mut run_s = min_c + 3;
            let mut run_neg = 0i32;
            let mut best_neg = 0i32;
            let mut best_span: Option<(usize, usize)> = None;
            for c in (min_c + 3)..=(max_c - 3) {
                let neg = -col_sum(c, min_r, max_r);
                if run_neg + neg <= 0 {
                    run_neg = 0;
                    run_s = c + 1;
                } else {
                    run_neg += neg;
                    if run_neg > best_neg {
                        best_neg = run_neg;
                        best_span = Some((run_s, c));
                    }
                }
            }
            if best_neg > 24
                && let Some((v0, v1)) = best_span
            {
                best_c_valley = Some((v0, v1, best_neg));
            }
        }

        let mut best_r_valley: Option<(usize, usize, i32)> = None;
        if height >= 6 {
            let mut run_s = min_r + 1;
            let mut run_neg = 0i32;
            let mut best_neg = 0i32;
            let mut best_span: Option<(usize, usize)> = None;
            for r in (min_r + 1)..=(max_r - 1) {
                let neg = -row_sum(r, min_c, max_c);
                if run_neg + neg <= 0 {
                    run_neg = 0;
                    run_s = r + 1;
                } else {
                    run_neg += neg;
                    if run_neg > best_neg {
                        best_neg = run_neg;
                        best_span = Some((run_s, r));
                    }
                }
            }
            if best_neg > 24
                && let Some((v0, v1)) = best_span
            {
                best_r_valley = Some((v0, v1, best_neg));
            }
        }

        match (best_c_valley, best_r_valley) {
            (Some((v0, v1, cn)), Some((_, _, rn))) if cn >= rn => {
                split_and_emit_rect(
                    prev,
                    curr,
                    dx,
                    dy,
                    claimed,
                    gain_grid,
                    min_c,
                    v0 - 1,
                    min_r,
                    max_r,
                    depth - 1,
                    out,
                );
                split_and_emit_rect(
                    prev,
                    curr,
                    dx,
                    dy,
                    claimed,
                    gain_grid,
                    v1 + 1,
                    max_c,
                    min_r,
                    max_r,
                    depth - 1,
                    out,
                );
                return;
            }
            (Some((v0, v1, _)), None) => {
                split_and_emit_rect(
                    prev,
                    curr,
                    dx,
                    dy,
                    claimed,
                    gain_grid,
                    min_c,
                    v0 - 1,
                    min_r,
                    max_r,
                    depth - 1,
                    out,
                );
                split_and_emit_rect(
                    prev,
                    curr,
                    dx,
                    dy,
                    claimed,
                    gain_grid,
                    v1 + 1,
                    max_c,
                    min_r,
                    max_r,
                    depth - 1,
                    out,
                );
                return;
            }
            (_, Some((v0, v1, _))) => {
                split_and_emit_rect(
                    prev,
                    curr,
                    dx,
                    dy,
                    claimed,
                    gain_grid,
                    min_c,
                    max_c,
                    min_r,
                    v0 - 1,
                    depth - 1,
                    out,
                );
                split_and_emit_rect(
                    prev,
                    curr,
                    dx,
                    dy,
                    claimed,
                    gain_grid,
                    min_c,
                    max_c,
                    v1 + 1,
                    max_r,
                    depth - 1,
                    out,
                );
                return;
            }
            (None, None) => {}
        }
    }

    // Validate exact byte savings & non-blank match ratio on final tightened rectangle.
    let mut est_byte_savings = 0i32;
    let mut matched_nb = 0usize;
    let mut total_nb = 0usize;
    let mut before_dirty = 0i32;
    let mut after_dirty = 0i32;

    for dr in min_r..=max_r {
        let sr = (dr as i32 - dy) as usize;
        let base = dr * cols;
        for dc in min_c..=max_c {
            if claimed[base + dc] {
                return;
            }
            est_byte_savings += i32::from(gain_grid[base + dc]);
            let sc = (dc as i32 - dx) as usize;
            let p_dst = &prev.cells[base + dc];
            let p_src = &prev.cells[sr * cols + sc];
            let n_dst = &curr.cells[base + dc];
            let src_nb = !p_src.is_blank_default();
            let dst_nb = !n_dst.is_blank_default();
            if src_nb || dst_nb {
                total_nb += 1;
                if p_src == n_dst {
                    matched_nb += 1;
                }
            }
            if p_dst != n_dst {
                before_dirty += 1;
            }
            if p_src != n_dst {
                after_dirty += 1;
            }
        }
    }

    if total_nb == 0
        || (before_dirty - after_dirty) < 12
        || est_byte_savings < 24
        || (matched_nb as f64 / total_nb as f64) < 0.45
    {
        return;
    }

    let op = BlockCopyOp {
        src_col: (min_c as i32 - dx) as u16,
        src_row: (min_r as i32 - dy) as u16,
        dst_col: min_c as u16,
        dst_row: min_r as u16,
        width: width as u16,
        height: height as u16,
    };
    if op.in_bounds(prev.cols, prev.rows) {
        out.push((op, est_byte_savings - 12));
    }
}
