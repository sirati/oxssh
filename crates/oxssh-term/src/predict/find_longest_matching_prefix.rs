use super::*;

/// Find the longest non-empty prefix `1..=queue.len()` whose simulated state on `pre`
/// matches `post`.
pub(super) fn find_longest_matching_prefix(
    queue: &VecDeque<PredictedOp>,
    pre: &ScreenSnapshot,
    post: &ScreenSnapshot,
) -> Option<usize> {
    let mut sim = SimState::from_snapshot(pre);
    let mut longest_match: Option<usize> = None;

    for (idx, &op) in queue.iter().enumerate() {
        if !sim.apply(pre, op) {
            break;
        }
        if sim.matches_snapshot(pre, post) {
            longest_match = Some(idx + 1);
        }
    }

    longest_match
}

/// Decode the first valid UTF-8 scalar value at the start of `bytes`.
pub(super) fn decode_next_utf8(bytes: &[u8]) -> Option<(char, usize)> {
    let max_len = bytes.len().min(4);
    for len in 1..=max_len {
        if let Ok(s) = std::str::from_utf8(&bytes[..len]) {
            let ch = s.chars().next()?;
            return Some((ch, ch.len_utf8()));
        }
    }
    None
}

/// Returns `true` for printable single-width ASCII, Latin, Greek, and Cyrillic characters
/// that can be predicted without ambiguity about glyph display width.
pub(super) fn is_predictable_char(ch: char) -> bool {
    if ch.is_control() {
        return false;
    }
    matches!(
        ch,
        '\u{0020}'..='\u{007E}'
            | '\u{00A0}'..='\u{00AC}'
            | '\u{00AE}'..='\u{02AF}'
            | '\u{0370}'..='\u{03FF}'
            | '\u{0400}'..='\u{0482}'
            | '\u{048A}'..='\u{052F}'
            | '\u{1E00}'..='\u{1EFF}'
            | '\u{1F00}'..='\u{1FFF}'
    )
}
