use super::*;

/// Result of matching a prefix of predicted operations against a confirmed snapshot transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct PrefixMatch {
    pub(super) count: usize,
    /// `true` if at least one `InsertChar` in the matched prefix belongs to `current_epoch`,
    /// is non-blank, and differs from the pre-existing cell character (`CorrectNoCredit` guard).
    pub(super) has_credit: bool,
}

/// Find the longest non-empty prefix `1..=queue.len()` whose simulated state on `pre`
/// matches `post`.
pub(super) fn find_longest_matching_prefix(
    queue: &VecDeque<PredictedOp>,
    pre: &ScreenSnapshot,
    post: &ScreenSnapshot,
    current_epoch: u64,
) -> Option<PrefixMatch> {
    let mut sim = SimState::from_snapshot(pre);
    let mut longest_match: Option<PrefixMatch> = None;
    let mut saw_credit = false;

    for (idx, &op) in queue.iter().enumerate() {
        let op_gives_credit = match op {
            PredictedOp::InsertChar { epoch, ch, .. }
                if epoch == current_epoch && !matches!(ch, ' ' | '*' | '•' | '●') =>
            {
                let orig_ch = pre
                    .cell(sim.cursor_col, sim.cursor_row)
                    .map_or(' ', |c| c.ch);
                ch != orig_ch
            }
            _ => false,
        };
        if !sim.apply(pre, op) {
            break;
        }
        if op_gives_credit {
            saw_credit = true;
        }
        if sim.matches_snapshot(pre, post) {
            longest_match = Some(PrefixMatch {
                count: idx + 1,
                has_credit: saw_credit,
            });
        }
    }

    longest_match
}

/// Returns `true` for printable width-1 and width-2 CJK characters that can be predicted
/// without grapheme-cluster ambiguity (width-0 combining marks, ZWJ, and emoji are excluded).
pub(super) fn is_predictable_char(ch: char) -> bool {
    if ch.is_control() {
        return false;
    }
    if matches!(ch as u32, 0x1F300..=0x1FAFF) {
        return false;
    }
    matches!(unicode_char_width(ch), 1 | 2)
}
