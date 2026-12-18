use super::*;

/// Pure-Rust IEEE 802.3 CRC-32 (`0xEDB88320` reflected polynomial).
#[must_use]
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Encode an [`AnsiExtMessage`] into a raw ECMA-48 APC frame:
/// `\x1b_OXSSH1;<base64url-no-pad>;<crc32-hex>\x1b\\`.
pub fn encode_apc_frame(msg: &AnsiExtMessage) -> Result<Vec<u8>> {
    let json = serde_json::to_vec(msg)
        .map_err(|e| OxError::Protocol(format!("failed to serialize ANSI ext message: {e}")))?;
    let b64 = URL_SAFE_NO_PAD.encode(&json);
    let crc = crc32_ieee(b64.as_bytes());
    let total_len = APC_PREFIX.len() + b64.len() + 1 + 8 + APC_ST.len();
    if total_len > MAX_ANSI_FRAME_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: total_len,
            max: MAX_ANSI_FRAME_BYTES,
        });
    }
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(APC_PREFIX);
    out.extend_from_slice(b64.as_bytes());
    out.push(b';');
    out.extend_from_slice(format!("{crc:08x}").as_bytes());
    out.extend_from_slice(APC_ST);
    Ok(out)
}

/// Wrap any escape sequence inside a tmux DCS passthrough envelope
/// (`\x1bPtmux;` + doubled ESC bytes + `\x1b\\`).
#[must_use]
pub fn wrap_tmux_passthrough(inner: &[u8]) -> Vec<u8> {
    let esc_count = inner.iter().filter(|&&b| b == 0x1b).count();
    let mut out =
        Vec::with_capacity(TMUX_DCS_PREFIX.len() + inner.len() + esc_count + APC_ST.len());
    out.extend_from_slice(TMUX_DCS_PREFIX);
    for &b in inner {
        if b == 0x1b {
            out.push(0x1b);
            out.push(0x1b);
        } else {
            out.push(b);
        }
    }
    out.extend_from_slice(APC_ST);
    out
}

/// Unwrap one layer of tmux DCS passthrough (`\x1bPtmux;...\x1b\\`), undoubling
/// escaped ESC (`\x1b\x1b`) bytes back to single ESC (`\x1b`).
///
/// Returns `None` if the frame is not a valid tmux DCS passthrough envelope or
/// contains an unescaped ESC byte inside the body.
#[must_use]
pub fn unwrap_tmux_passthrough(frame: &[u8]) -> Option<Vec<u8>> {
    let body = frame.strip_prefix(TMUX_DCS_PREFIX)?.strip_suffix(APC_ST)?;
    let mut out = Vec::with_capacity(body.len());
    let mut i = 0;
    while i < body.len() {
        if body[i] == 0x1b {
            if i + 1 < body.len() && body[i + 1] == 0x1b {
                out.push(0x1b);
                i += 2;
            } else {
                return None;
            }
        } else {
            out.push(body[i]);
            i += 1;
        }
    }
    Some(out)
}

/// Encode an [`AnsiExtMessage`] wrapped in tmux DCS passthrough:
/// `\x1bPtmux;\x1b\x1b_OXSSH1;<base64url-no-pad>;<crc32-hex>\x1b\x1b\\\x1b\\`.
pub fn encode_tmux_passthrough_frame(msg: &AnsiExtMessage) -> Result<Vec<u8>> {
    let inner = encode_apc_frame(msg)?;
    let wrapped = wrap_tmux_passthrough(&inner);
    if wrapped.len() > MAX_ANSI_FRAME_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: wrapped.len(),
            max: MAX_ANSI_FRAME_BYTES,
        });
    }
    Ok(wrapped)
}

/// Decode a complete raw APC frame or tmux DCS passthrough-wrapped APC frame.
pub fn decode_apc_frame(frame: &[u8]) -> Result<AnsiExtMessage> {
    if frame.len() > MAX_ANSI_FRAME_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: frame.len(),
            max: MAX_ANSI_FRAME_BYTES,
        });
    }

    let mut current: std::borrow::Cow<'_, [u8]> = std::borrow::Cow::Borrowed(frame);
    let mut depth = 0usize;
    while current.starts_with(TMUX_DCS_PREFIX) {
        if depth >= MAX_TMUX_WRAP_DEPTH {
            return Err(OxError::Protocol(
                "tmux DCS passthrough nesting exceeds limit".into(),
            ));
        }
        let unwrapped = unwrap_tmux_passthrough(&current)
            .ok_or_else(|| OxError::Protocol("malformed tmux DCS passthrough envelope".into()))?;
        current = std::borrow::Cow::Owned(unwrapped);
        depth += 1;
    }

    let body = current
        .strip_prefix(APC_PREFIX)
        .and_then(|s| s.strip_suffix(APC_ST))
        .ok_or_else(|| OxError::Protocol("missing OXSSH1 APC prefix or ST terminator".into()))?;

    decode_apc_body(body)
}

/// Decode `<base64url-no-pad>;<crc32-hex>` after prefix and ST have been stripped.
pub(super) fn decode_apc_body(body: &[u8]) -> Result<AnsiExtMessage> {
    let sep = body
        .iter()
        .position(|&b| b == b';')
        .ok_or_else(|| OxError::Protocol("missing CRC separator in APC frame".into()))?;
    let b64_bytes = &body[..sep];
    let crc_bytes = &body[sep + 1..];

    if crc_bytes.len() != 8 {
        return Err(OxError::Protocol(format!(
            "invalid CRC32 hex length: expected 8, got {}",
            crc_bytes.len()
        )));
    }
    let crc_str = std::str::from_utf8(crc_bytes)
        .map_err(|_| OxError::Protocol("non-UTF8 CRC32 hex in APC frame".into()))?;
    let expected_crc = u32::from_str_radix(crc_str, 16)
        .map_err(|_| OxError::Protocol("invalid CRC32 hex digits in APC frame".into()))?;

    let actual_crc = crc32_ieee(b64_bytes);
    if actual_crc != expected_crc {
        return Err(OxError::Protocol(format!(
            "APC CRC32 mismatch: expected {expected_crc:08x}, computed {actual_crc:08x}"
        )));
    }

    let json = URL_SAFE_NO_PAD
        .decode(b64_bytes)
        .map_err(|e| OxError::Protocol(format!("invalid base64url payload in APC frame: {e}")))?;

    serde_json::from_slice(&json)
        .map_err(|e| OxError::Protocol(format!("invalid JSON payload in APC frame: {e}")))
}

#[inline]
pub(super) const fn is_apc_payload_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b';'
}

pub(super) fn classify_oxssh_tmux_inner(inner: &[u8], depth: usize) -> TmuxInnerMatch {
    if inner.is_empty() {
        return TmuxInnerMatch::Partial;
    }
    if inner.starts_with(APC_PREFIX) {
        return TmuxInnerMatch::Confirmed;
    }
    if inner.len() < APC_PREFIX.len() && APC_PREFIX.starts_with(inner) {
        return TmuxInnerMatch::Partial;
    }
    if depth >= MAX_TMUX_WRAP_DEPTH {
        return TmuxInnerMatch::Mismatch;
    }
    if inner.len() < TMUX_DCS_PREFIX.len() && TMUX_DCS_PREFIX.starts_with(inner) {
        return TmuxInnerMatch::Partial;
    }
    if let Some(rest) = inner.strip_prefix(TMUX_DCS_PREFIX) {
        let mut nested = Vec::with_capacity(rest.len());
        let mut i = 0;
        while i < rest.len() {
            if rest[i] == 0x1b {
                if i + 1 < rest.len() {
                    if rest[i + 1] == 0x1b {
                        nested.push(0x1b);
                        i += 2;
                    } else if rest[i + 1] == b'\\' {
                        // Valid inner tmux DCS terminator; stop unwrapping this layer.
                        break;
                    } else {
                        return TmuxInnerMatch::Mismatch;
                    }
                } else {
                    // Trailing single ESC may be completed by the next byte.
                    nested.push(0x1b);
                    break;
                }
            } else {
                nested.push(rest[i]);
                i += 1;
            }
        }
        return classify_oxssh_tmux_inner(&nested, depth + 1);
    }
    TmuxInnerMatch::Mismatch
}
