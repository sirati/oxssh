use super::*;

/// Extract the trailing non-whitespace token ending at the end of `s`.
pub(super) fn current_token(s: &str) -> &str {
    match s.rfind(char::is_whitespace) {
        Some(pos) => &s[pos + s[pos..].chars().next().map_or(1, char::len_utf8)..],
        None => s,
    }
}

/// Compute char index after moving backward one alphanumeric word (`Alt-B` / `Ctrl-Left`).
pub(super) fn backward_word_pos(s: &str, cursor: usize) -> usize {
    let chars: Vec<char> = s.chars().collect();
    let mut pos = cursor.min(chars.len());
    while pos > 0 && !chars[pos - 1].is_alphanumeric() {
        pos -= 1;
    }
    while pos > 0 && chars[pos - 1].is_alphanumeric() {
        pos -= 1;
    }
    pos
}

/// Compute char index after moving forward one alphanumeric word (`Alt-F` / `Ctrl-Right`).
pub(super) fn forward_word_pos(s: &str, cursor: usize) -> usize {
    let chars: Vec<char> = s.chars().collect();
    let len = chars.len();
    let mut pos = cursor.min(len);
    while pos < len && !chars[pos].is_alphanumeric() {
        pos += 1;
    }
    while pos < len && chars[pos].is_alphanumeric() {
        pos += 1;
    }
    pos
}

/// Return `(start_char, end_char)` spans of all alphanumeric words in `s`.
pub(super) fn word_spans(s: &str) -> Vec<(usize, usize)> {
    let chars: Vec<char> = s.chars().collect();
    let mut spans = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        while i < chars.len() && !chars[i].is_alphanumeric() {
            i += 1;
        }
        let start = i;
        while i < chars.len() && chars[i].is_alphanumeric() {
            i += 1;
        }
        if start < i {
            spans.push((start, i));
        }
    }
    spans
}

/// Decode raw terminal input bytes into logical [`DecodedKey`] events.
pub(super) fn decode_keys(bytes: &[u8]) -> Vec<DecodedKey> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        match b {
            0x1b => {
                if i + 1 >= bytes.len() {
                    out.push(DecodedKey::Escape);
                    i += 1;
                } else if bytes[i + 1] == b'[' {
                    // X10/normal mouse event (`ESC [ M <cb> <cx> <cy>`, 6 raw bytes).
                    if bytes[i..].starts_with(b"\x1b[M") && i + 6 <= bytes.len() {
                        out.push(DecodedKey::Unknown(bytes[i..i + 6].to_vec()));
                        i += 6;
                        continue;
                    }
                    // CSI sequence.
                    let start = i;
                    i += 2;
                    while i < bytes.len() && !(0x40..=0x7E).contains(&bytes[i]) {
                        i += 1;
                    }
                    if i < bytes.len() {
                        i += 1;
                    }
                    let seq = &bytes[start..i];
                    let key = match seq {
                        b"\x1b[A" => DecodedKey::Up,
                        b"\x1b[B" => DecodedKey::Down,
                        b"\x1b[C" => DecodedKey::Right,
                        b"\x1b[D" => DecodedKey::Left,
                        b"\x1b[H" | b"\x1b[1~" | b"\x1b[7~" => DecodedKey::Home,
                        b"\x1b[F" | b"\x1b[4~" | b"\x1b[8~" => DecodedKey::End,
                        b"\x1b[3~" => DecodedKey::Delete,
                        b"\x1b[1;5D" | b"\x1b[5D" => DecodedKey::CtrlLeft,
                        b"\x1b[1;5C" | b"\x1b[5C" => DecodedKey::CtrlRight,
                        other => DecodedKey::Unknown(other.to_vec()),
                    };
                    out.push(key);
                } else if bytes[i + 1] == b'O' && i + 2 < bytes.len() {
                    // SS3 application cursor sequences.
                    let key = match bytes[i + 2] {
                        b'A' => DecodedKey::Up,
                        b'B' => DecodedKey::Down,
                        b'C' => DecodedKey::Right,
                        b'D' => DecodedKey::Left,
                        b'H' => DecodedKey::Home,
                        b'F' => DecodedKey::End,
                        _ => DecodedKey::Unknown(bytes[i..i + 3].to_vec()),
                    };
                    out.push(key);
                    i += 3;
                } else {
                    // Alt + character (`ESC <char>`).
                    if let Ok(rest) = std::str::from_utf8(&bytes[i + 1..])
                        && let Some(ch) = rest.chars().next()
                    {
                        out.push(DecodedKey::Alt(ch));
                        i += 1 + ch.len_utf8();
                    } else {
                        out.push(DecodedKey::Unknown(bytes[i..i + 2].to_vec()));
                        i += 2;
                    }
                }
            }
            b'\r' | b'\n' => {
                out.push(DecodedKey::Enter);
                i += 1;
            }
            b'\t' => {
                out.push(DecodedKey::Tab);
                i += 1;
            }
            0x7F => {
                out.push(DecodedKey::Backspace);
                i += 1;
            }
            0x00..=0x1F => {
                out.push(DecodedKey::Ctrl(b));
                i += 1;
            }
            _ => {
                // Decode one UTF-8 scalar value cleanly.
                let slice = &bytes[i..];
                match std::str::from_utf8(slice) {
                    Ok(valid) => {
                        if let Some(ch) = valid.chars().next() {
                            out.push(DecodedKey::Char(ch));
                            i += ch.len_utf8();
                        } else {
                            i += 1;
                        }
                    }
                    Err(err) => {
                        let valid_len = err.valid_up_to();
                        if valid_len > 0
                            && let Ok(valid) = std::str::from_utf8(&slice[..valid_len])
                            && let Some(ch) = valid.chars().next()
                        {
                            out.push(DecodedKey::Char(ch));
                            i += ch.len_utf8();
                        } else {
                            out.push(DecodedKey::Unknown(vec![b]));
                            i += 1;
                        }
                    }
                }
            }
        }
    }
    out
}

pub(super) fn encode_decoded_key(key: &DecodedKey, out: &mut Vec<u8>) {
    match key {
        DecodedKey::Char(ch) => {
            let mut buf = [0u8; 4];
            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
        }
        DecodedKey::Ctrl(b) => out.push(*b),
        DecodedKey::Alt(ch) => {
            out.push(0x1b);
            let mut buf = [0u8; 4];
            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
        }
        DecodedKey::Enter => out.push(b'\r'),
        DecodedKey::Tab => out.push(b'\t'),
        DecodedKey::Backspace => out.push(0x7f),
        DecodedKey::Delete => out.extend_from_slice(b"\x1b[3~"),
        DecodedKey::Escape => out.push(0x1b),
        DecodedKey::Up => out.extend_from_slice(b"\x1b[A"),
        DecodedKey::Down => out.extend_from_slice(b"\x1b[B"),
        DecodedKey::Right => out.extend_from_slice(b"\x1b[C"),
        DecodedKey::Left => out.extend_from_slice(b"\x1b[D"),
        DecodedKey::Home => out.extend_from_slice(b"\x1b[H"),
        DecodedKey::End => out.extend_from_slice(b"\x1b[F"),
        DecodedKey::CtrlLeft => out.extend_from_slice(b"\x1b[1;5D"),
        DecodedKey::CtrlRight => out.extend_from_slice(b"\x1b[1;5C"),
        DecodedKey::Unknown(raw) => out.extend_from_slice(raw),
    }
}
