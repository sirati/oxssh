const BULK_PASTE_THRESHOLD: usize = 100;
const MAX_ESC_BUF: usize = 16;
const PASTE_START: &[u8] = b"\x1b[200~";
const PASTE_END: &[u8] = b"\x1b[201~";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DecodedInput {
    InsertChar(char),
    Backspace,
    DeleteChar,
    MoveLeft,
    MoveRight,
    EpochBarrier,
    PasteSuppress,
}

/// Stateful incremental decoder for UTF-8, CSI/SS3 navigation keys, and paste suppression.
#[derive(Debug, Clone, Default)]
pub(super) struct InputDecoder {
    utf8_buf: [u8; 4],
    utf8_len: usize,
    esc_buf: [u8; MAX_ESC_BUF],
    esc_len: usize,
    in_bracketed_paste: bool,
    paste_end_buf: [u8; 6],
    paste_end_len: usize,
}

impl InputDecoder {
    pub(super) const fn new() -> Self {
        Self {
            utf8_buf: [0; 4],
            utf8_len: 0,
            esc_buf: [0; MAX_ESC_BUF],
            esc_len: 0,
            in_bracketed_paste: false,
            paste_end_buf: [0; 6],
            paste_end_len: 0,
        }
    }

    pub(super) fn reset(&mut self) {
        self.utf8_len = 0;
        self.esc_len = 0;
        self.in_bracketed_paste = false;
        self.paste_end_len = 0;
    }

    pub(super) fn decode(&mut self, bytes: &[u8]) -> Vec<DecodedInput> {
        if bytes.is_empty() {
            return Vec::new();
        }
        if bytes.len() > BULK_PASTE_THRESHOLD {
            self.utf8_len = 0;
            self.esc_len = 0;
            let last_start = rfind_subslice(bytes, PASTE_START);
            let last_end = rfind_subslice(bytes, PASTE_END);
            let tail = match (last_start, last_end) {
                (Some(s), Some(e)) if s > e => {
                    self.in_bracketed_paste = true;
                    &bytes[s + PASTE_START.len()..]
                }
                (Some(_), Some(_)) => {
                    self.in_bracketed_paste = false;
                    &[][..]
                }
                (Some(s), None) => {
                    self.in_bracketed_paste = true;
                    &bytes[s + PASTE_START.len()..]
                }
                (None, Some(_)) => {
                    self.in_bracketed_paste = false;
                    &[][..]
                }
                (None, None) => bytes,
            };
            self.paste_end_len = 0;
            if self.in_bracketed_paste {
                let keep = tail.len().min(PASTE_END.len() - 1);
                let start = tail.len() - keep;
                self.paste_end_buf[..keep].copy_from_slice(&tail[start..]);
                self.paste_end_len = keep;
            }
            return vec![DecodedInput::PasteSuppress];
        }

        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            let b = bytes[i];
            i += 1;
            if self.in_bracketed_paste {
                if self.push_paste_end_byte(b) {
                    self.in_bracketed_paste = false;
                    self.paste_end_len = 0;
                }
                if !matches!(out.last(), Some(DecodedInput::PasteSuppress)) {
                    out.push(DecodedInput::PasteSuppress);
                }
            } else if self.esc_len > 0 {
                if self.feed_esc_byte(b, &mut out) {
                    i -= 1;
                }
            } else if self.utf8_len > 0 {
                if self.feed_utf8_byte(b, &mut out) {
                    i -= 1;
                }
            } else {
                match b {
                    0x1b => {
                        self.esc_buf[0] = b;
                        self.esc_len = 1;
                    }
                    0x7f | 0x08 => out.push(DecodedInput::Backspace),
                    0x00..=0x1f => out.push(DecodedInput::EpochBarrier),
                    0x20..=0x7e => out.push(DecodedInput::InsertChar(b as char)),
                    _ if utf8_expected_len(b).is_some() => {
                        self.utf8_buf[0] = b;
                        self.utf8_len = 1;
                    }
                    _ => out.push(DecodedInput::EpochBarrier),
                }
            }
        }
        out
    }

    fn feed_esc_byte(&mut self, b: u8, out: &mut Vec<DecodedInput>) -> bool {
        if self.esc_len == 1 {
            if b == b'[' || b == b'O' {
                self.esc_buf[1] = b;
                self.esc_len = 2;
                return false;
            }
            self.esc_len = 0;
            out.push(DecodedInput::EpochBarrier);
            return b == 0x1b;
        }
        if self.esc_buf[1] == b'O' {
            self.esc_len = 0;
            out.push(match b {
                b'D' => DecodedInput::MoveLeft,
                b'C' => DecodedInput::MoveRight,
                _ => DecodedInput::EpochBarrier,
            });
            return false;
        }
        if (0x20..=0x3F).contains(&b) && self.esc_len < MAX_ESC_BUF {
            self.esc_buf[self.esc_len] = b;
            self.esc_len += 1;
            return false;
        }
        if (0x40..=0x7E).contains(&b) && self.esc_len < MAX_ESC_BUF {
            self.esc_buf[self.esc_len] = b;
            let len = self.esc_len + 1;
            self.esc_len = 0;
            let ev = match &self.esc_buf[..len] {
                b"\x1b[D" => DecodedInput::MoveLeft,
                b"\x1b[C" => DecodedInput::MoveRight,
                b"\x1b[3~" => DecodedInput::DeleteChar,
                PASTE_START => {
                    self.in_bracketed_paste = true;
                    self.paste_end_len = 0;
                    DecodedInput::PasteSuppress
                }
                PASTE_END => {
                    self.in_bracketed_paste = false;
                    self.paste_end_len = 0;
                    DecodedInput::PasteSuppress
                }
                _ => DecodedInput::EpochBarrier,
            };
            out.push(ev);
            return false;
        }
        self.esc_len = 0;
        out.push(DecodedInput::EpochBarrier);
        b == 0x1b
    }

    fn feed_utf8_byte(&mut self, b: u8, out: &mut Vec<DecodedInput>) -> bool {
        let expected = utf8_expected_len(self.utf8_buf[0]).unwrap_or(0);
        if (b & 0xC0) != 0x80 || self.utf8_len >= 4 || expected == 0 {
            self.utf8_len = 0;
            out.push(DecodedInput::EpochBarrier);
            return true;
        }
        self.utf8_buf[self.utf8_len] = b;
        self.utf8_len += 1;
        if self.utf8_len == expected {
            let len = self.utf8_len;
            self.utf8_len = 0;
            let ev = std::str::from_utf8(&self.utf8_buf[..len])
                .ok()
                .and_then(|s| s.chars().next())
                .map_or(DecodedInput::EpochBarrier, DecodedInput::InsertChar);
            out.push(ev);
        }
        false
    }

    fn push_paste_end_byte(&mut self, b: u8) -> bool {
        if self.paste_end_len < 6 {
            self.paste_end_buf[self.paste_end_len] = b;
            self.paste_end_len += 1;
        } else {
            self.paste_end_buf.copy_within(1..6, 0);
            self.paste_end_buf[5] = b;
        }
        self.paste_end_len == 6 && self.paste_end_buf == PASTE_END
    }
}

const fn utf8_expected_len(lead: u8) -> Option<usize> {
    match lead {
        0xC2..=0xDF => Some(2),
        0xE0..=0xEF => Some(3),
        0xF0..=0xF4 => Some(4),
        _ => None,
    }
}

fn rfind_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).rposition(|w| w == needle)
}
