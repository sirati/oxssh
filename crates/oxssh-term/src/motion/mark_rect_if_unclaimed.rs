use super::*;

pub(super) fn mark_rect_if_unclaimed(claimed: &mut [bool], cols: usize, op: BlockCopyOp) -> bool {
    let dc = usize::from(op.dst_col);
    let dr = usize::from(op.dst_row);
    let w = usize::from(op.width);
    let h = usize::from(op.height);

    for r in dr..dr + h {
        for c in dc..dc + w {
            if claimed[r * cols + c] {
                return false;
            }
        }
    }
    for r in dr..dr + h {
        for c in dc..dc + w {
            claimed[r * cols + c] = true;
        }
    }
    true
}
