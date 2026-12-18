use super::*;

impl OverlayInputSplitter {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            pending: Vec::new(),
        }
    }

    pub fn clear(&mut self) {
        self.pending.clear();
    }

    /// Feed a raw stdin chunk and emit parsed [`InputToken`]s in arrival order.
    pub fn feed(&mut self, chunk: &[u8], expect_cpr: bool) -> Vec<InputToken> {
        let mut buf = Vec::with_capacity(self.pending.len() + chunk.len());
        buf.extend_from_slice(&self.pending);
        buf.extend_from_slice(chunk);
        self.pending.clear();

        let mut tokens = Vec::new();
        let mut key_acc = Vec::new();
        let mut i = 0usize;

        let flush_keys = |key_acc: &mut Vec<u8>, tokens: &mut Vec<InputToken>| {
            if !key_acc.is_empty() {
                tokens.push(InputToken::Keys(std::mem::take(key_acc)));
            }
        };

        while i < buf.len() {
            if buf[i] != 0x1b {
                key_acc.push(buf[i]);
                i += 1;
                continue;
            }

            // Lone ESC at end of chunk: emit immediately so pressing Esc has 0 ms latency!
            if i + 1 >= buf.len() {
                key_acc.push(0x1b);
                i += 1;
                continue;
            }

            if buf[i + 1] != b'[' {
                key_acc.push(0x1b);
                i += 1;
                continue;
            }

            // CSI `\x1b[` starts at `i`.
            if i + 2 >= buf.len() {
                // Only buffer incomplete `\x1b[` if it could be a split mouse/CPR prefix;
                // flush immediately if already large.
                self.pending.extend_from_slice(&buf[i..]);
                break;
            }

            match buf[i + 2] {
                // Focus in/out (`\x1b[I` / `\x1b[O`).
                b'I' | b'O' => {
                    flush_keys(&mut key_acc, &mut tokens);
                    tokens.push(InputToken::FocusEvent(buf[i..i + 3].to_vec()));
                    i += 3;
                }
                // SGR extended mouse (`\x1b[<btn;col;rowM` or `m`).
                b'<' => match parse_sgr_mouse(&buf[i..]) {
                    SeqParse::Complete(ev, len) => {
                        flush_keys(&mut key_acc, &mut tokens);
                        tokens.push(InputToken::Mouse(ev));
                        i += len;
                    }
                    SeqParse::Incomplete => {
                        self.pending.extend_from_slice(&buf[i..]);
                        break;
                    }
                    SeqParse::Invalid => {
                        key_acc.push(buf[i]);
                        i += 1;
                    }
                },
                // Legacy X10 mouse (`\x1b[M<cb><cx><cy>`).
                b'M' => {
                    if i + 6 > buf.len() {
                        self.pending.extend_from_slice(&buf[i..]);
                        break;
                    }
                    let cb = buf[i + 3];
                    let cx = buf[i + 4];
                    let cy = buf[i + 5];
                    if cb >= 32 && cx >= 32 && cy >= 32 {
                        let btn = u16::from(cb - 32);
                        let col = u16::from(cx.saturating_sub(33));
                        let row = u16::from(cy.saturating_sub(33));
                        let is_release = (btn & 32) == 0 && (btn & 64) == 0 && (btn & 0b11) == 3;
                        flush_keys(&mut key_acc, &mut tokens);
                        tokens.push(InputToken::Mouse(ParsedMouseEvent {
                            btn,
                            col,
                            row,
                            is_release,
                            raw: buf[i..i + 6].to_vec(),
                        }));
                        i += 6;
                    } else {
                        key_acc.push(buf[i]);
                        i += 1;
                    }
                }
                // Possible Cursor Position Report (`\x1b[{row};{col}R`) when awaited.
                b'0'..=b'9' if expect_cpr => match parse_cpr_reply(&buf[i..]) {
                    SeqParse::Complete((row, col), len) => {
                        flush_keys(&mut key_acc, &mut tokens);
                        tokens.push(InputToken::CprReply {
                            row,
                            col,
                            raw: buf[i..i + len].to_vec(),
                        });
                        i += len;
                    }
                    SeqParse::Incomplete => {
                        self.pending.extend_from_slice(&buf[i..]);
                        break;
                    }
                    SeqParse::Invalid => {
                        key_acc.push(buf[i]);
                        i += 1;
                    }
                },
                _ => {
                    key_acc.push(buf[i]);
                    i += 1;
                }
            }
        }

        flush_keys(&mut key_acc, &mut tokens);
        tokens
    }
}

pub(super) fn parse_sgr_mouse(slice: &[u8]) -> SeqParse<ParsedMouseEvent> {
    // Starts with `\x1b[<`
    let max_len = slice.len().min(32);
    let mut end_idx = None;
    for (idx, &b) in slice.iter().enumerate().take(max_len).skip(3) {
        if b == b'M' || b == b'm' {
            end_idx = Some(idx);
            break;
        }
        if !(b.is_ascii_digit() || b == b';') {
            return SeqParse::Invalid;
        }
    }
    let Some(end) = end_idx else {
        return if slice.len() >= 32 {
            SeqParse::Invalid
        } else {
            SeqParse::Incomplete
        };
    };
    let is_release = slice[end] == b'm';
    let body = match std::str::from_utf8(&slice[3..end]) {
        Ok(s) => s,
        Err(_) => return SeqParse::Invalid,
    };
    let mut parts = body.split(';');
    let (Some(b_s), Some(x_s), Some(y_s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return SeqParse::Invalid;
    };
    let (Ok(btn), Ok(x1), Ok(y1)) = (b_s.parse::<u16>(), x_s.parse::<u16>(), y_s.parse::<u16>())
    else {
        return SeqParse::Invalid;
    };
    SeqParse::Complete(
        ParsedMouseEvent {
            btn,
            col: x1.saturating_sub(1),
            row: y1.saturating_sub(1),
            is_release,
            raw: slice[..=end].to_vec(),
        },
        end + 1,
    )
}

pub(super) fn parse_cpr_reply(slice: &[u8]) -> SeqParse<(u16, u16)> {
    // Starts with `\x1b[` followed by digits `;` digits `R`
    let max_len = slice.len().min(20);
    let mut end_idx = None;
    for (idx, &b) in slice.iter().enumerate().take(max_len).skip(2) {
        if b == b'R' {
            end_idx = Some(idx);
            break;
        }
        if !(b.is_ascii_digit() || b == b';') {
            return SeqParse::Invalid;
        }
    }
    let Some(end) = end_idx else {
        return if slice.len() >= 20 {
            SeqParse::Invalid
        } else {
            SeqParse::Incomplete
        };
    };
    let body = match std::str::from_utf8(&slice[2..end]) {
        Ok(s) => s,
        Err(_) => return SeqParse::Invalid,
    };
    let mut parts = body.split(';');
    let (Some(r_s), Some(c_s), None) = (parts.next(), parts.next(), parts.next()) else {
        return SeqParse::Invalid;
    };
    let (Ok(r1), Ok(c1)) = (r_s.parse::<u16>(), c_s.parse::<u16>()) else {
        return SeqParse::Invalid;
    };
    SeqParse::Complete((r1.saturating_sub(1), c1.saturating_sub(1)), end + 1)
}
