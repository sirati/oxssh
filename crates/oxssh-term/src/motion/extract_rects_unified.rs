use super::*;

/// Linear `O(W*H)` byte-cost-weighted extractor: 1D Kadane spans, path-compressed Union-Find,
/// outer trimming, and recursive negative-valley splitting (carves out noisy `htop` middle
/// columns and static split dividers cleanly).
pub(super) fn extract_rects_unified(
    prev: &ScreenSnapshot,
    curr: &ScreenSnapshot,
    dx: i32,
    dy: i32,
    claimed: &[bool],
    gain_grid: &mut [i16],
) -> Vec<(BlockCopyOp, i32)> {
    let cols = usize::from(curr.cols);
    let rows = usize::from(curr.rows);
    let r_start = dy.max(0) as usize;
    let r_end = (rows as i32 + dy.min(0)).max(0) as usize;
    let c_start = dx.max(0) as usize;
    let c_end = (cols as i32 + dx.min(0)).max(0) as usize;
    if r_start >= r_end || c_start >= c_end {
        return Vec::new();
    }

    let n_rows = r_end - r_start;
    let mut spans: Vec<(usize, usize, usize)> = Vec::with_capacity(n_rows * 2);
    let mut row_span_range: Vec<(usize, usize)> = vec![(0, 0); n_rows];

    for dr in r_start..r_end {
        let sr = (dr as i32 - dy) as usize;
        let base = dr * cols;
        let pd = &prev.cells[base..base + cols];
        let nd = &curr.cells[base..base + cols];
        let ps = &prev.cells[sr * cols..(sr + 1) * cols];
        let cl = &claimed[base..base + cols];
        let grow = &mut gain_grid[base..base + cols];

        let span_begin = spans.len();
        let mut run_start = c_start;
        let mut run_score = 0i32;
        let mut best_score = 0i32;
        let mut best_span: Option<(usize, usize)> = None;
        let mut prev_style = None;

        for dc in c_start..c_end {
            let sc = (dc as i32 - dx) as usize;
            let g: i16 = if cl[dc] {
                -4000
            } else {
                let is_dirty = pd[dc] != nd[dc];
                let is_match = ps[sc] == nd[dc];
                let style_diff = prev_style != Some(nd[dc].style);
                match (is_dirty, is_match) {
                    (true, true) => {
                        if nd[dc].is_blank_default() {
                            1
                        } else {
                            nd[dc].approx_emit_bytes(style_diff).max(2) as i16
                        }
                    }
                    (false, true) => 0,
                    // Small tie-break penalty prevents cross-pane bleeding across 1-cell dividers.
                    (true, false) => -1,
                    // Clobbering an already-clean cell forces a residual repaint + CUP jump.
                    (false, false) => -(nd[dc].approx_emit_bytes(style_diff).max(3) + 4) as i16,
                }
            };
            grow[dc] = g;
            prev_style = Some(nd[dc].style);

            let gi = i32::from(g);
            if run_score + gi <= 0 {
                if best_score >= 8
                    && let Some((a, b)) = best_span
                    && b - a + 1 >= 3
                {
                    spans.push((dr, a, b));
                }
                run_score = 0;
                best_score = 0;
                best_span = None;
                run_start = dc + 1;
            } else {
                run_score += gi;
                if run_score > best_score {
                    best_score = run_score;
                    best_span = Some((run_start, dc));
                }
            }
        }
        if best_score >= 8
            && let Some((a, b)) = best_span
            && b - a + 1 >= 3
        {
            spans.push((dr, a, b));
        }
        row_span_range[dr - r_start] = (span_begin, spans.len());
    }

    if spans.is_empty() {
        return Vec::new();
    }

    // O(N) adjacent-row connected components via path-compressed Union-Find.
    let m = spans.len();
    let mut parent: Vec<usize> = (0..m).collect();
    fn find(p: &mut [usize], mut x: usize) -> usize {
        while p[x] != x {
            p[x] = p[p[x]];
            x = p[x];
        }
        x
    }
    fn union(p: &mut [usize], a: usize, b: usize) {
        let ra = find(p, a);
        let rb = find(p, b);
        if ra != rb {
            p[rb] = ra;
        }
    }

    for ri in 1..n_rows {
        let (a0, a1) = row_span_range[ri - 1];
        let (b0, b1) = row_span_range[ri];
        for (i, &(_, ac0, ac1)) in spans.iter().enumerate().take(a1).skip(a0) {
            for (j, &(_, bc0, bc1)) in spans.iter().enumerate().take(b1).skip(b0) {
                if bc0 <= ac1 + 1 && ac0 <= bc1 + 1 {
                    union(&mut parent, i, j);
                }
            }
        }
    }

    let mut bboxes: Vec<(usize, usize, usize, usize, bool)> =
        vec![(usize::MAX, 0, usize::MAX, 0, false); m];
    for (i, &(r, c0, c1)) in spans.iter().enumerate().take(m) {
        let root = find(&mut parent, i);
        let b = &mut bboxes[root];
        b.0 = b.0.min(r);
        b.1 = b.1.max(r);
        b.2 = b.2.min(c0);
        b.3 = b.3.max(c1);
        b.4 = true;
    }

    let mut results = Vec::new();
    for (min_r, max_r, min_c, max_c, active) in bboxes {
        if !active {
            continue;
        }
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
            max_r,
            3,
            &mut results,
        );
    }
    results
}
