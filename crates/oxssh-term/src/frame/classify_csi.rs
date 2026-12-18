use super::*;

#[inline]
pub(super) fn classify_csi(
    params: &[u8],
    fin: u8,
    sync_mode_2026: &mut bool,
    sig: &mut ChunkSignals,
) {
    if params == b"?2026" {
        if fin == b'h' {
            sig.has_sync_begin = true;
            *sync_mode_2026 = true;
        } else if fin == b'l' {
            sig.has_sync_end = true;
            *sync_mode_2026 = false;
        }
    } else if params == b"?2026$" && fin == b'p' {
        sig.has_decrqm_2026 = true;
        sig.decrqm_2026_was_active = *sync_mode_2026;
    } else if params == b"?25" {
        if fin == b'l' {
            sig.has_cursor_hide = true;
        } else if fin == b'h' {
            sig.has_cursor_show = true;
        }
    } else if params == b"?1049" && (fin == b'h' || fin == b'l') {
        sig.has_alt_toggle = true;
    } else if fin == b'H' || fin == b'f' {
        if params.is_empty()
            || params == b"1;1"
            || params == b"1;"
            || params == b";1"
            || params == b"1"
        {
            sig.has_home_or_clear = true;
            sig.min_cup_row = sig.min_cup_row.min(1);
            sig.max_cup_row = sig.max_cup_row.max(1);
        } else {
            let mut row = 0u16;
            let mut k = 0usize;
            while k < params.len() && params[k].is_ascii_digit() {
                row = row
                    .saturating_mul(10)
                    .saturating_add(u16::from(params[k] - b'0'));
                k += 1;
            }
            if row > 0 {
                if row == 1 {
                    sig.has_home_or_clear = true;
                }
                sig.min_cup_row = sig.min_cup_row.min(row);
                sig.max_cup_row = sig.max_cup_row.max(row);
            }
        }
    } else if fin == b'J' && params == b"2" {
        sig.has_home_or_clear = true;
    }
}

/// Returns `true` if `bytes` ends inside a truncated multi-byte UTF-8 sequence.
#[inline]
pub(super) fn ends_with_incomplete_utf8(bytes: &[u8]) -> bool {
    let n = bytes.len();
    if n == 0 || bytes[n - 1] < 0x80 {
        return false;
    }
    let check = n.min(4);
    for back in 1..=check {
        let b = bytes[n - back];
        if (b & 0xC0) != 0x80 {
            let expected = if b >= 0xF0 {
                4
            } else if b >= 0xE0 {
                3
            } else if b >= 0xC0 {
                2
            } else {
                1
            };
            return back < expected;
        }
    }
    false
}
