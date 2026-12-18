use super::*;

pub(super) fn encode_prefix_int(value: u64, prefix_bits: u8, upper_flags: u8, dst: &mut BytesMut) {
    let max_prefix = (1u64 << prefix_bits) - 1;
    if value < max_prefix {
        dst.put_u8(upper_flags | (value as u8));
    } else {
        dst.put_u8(upper_flags | (max_prefix as u8));
        let mut rem = value - max_prefix;
        while rem >= 128 {
            dst.put_u8(((rem & 0x7f) as u8) | 0x80);
            rem >>= 7;
        }
        dst.put_u8(rem as u8);
    }
}

pub(super) fn decode_prefix_int(src: &mut &[u8], prefix_bits: u8) -> Result<u64> {
    if src.is_empty() {
        return Err(OxError::Protocol("truncated QPACK prefix integer".into()));
    }
    let mask = ((1u16 << prefix_bits) - 1) as u8;
    let mut val = u64::from(src[0] & mask);
    *src = &src[1..];
    if val < u64::from(mask) {
        return Ok(val);
    }

    let mut shift = 0u32;
    loop {
        if src.is_empty() {
            return Err(OxError::Protocol(
                "truncated QPACK prefix integer continuation".into(),
            ));
        }
        let b = src[0];
        *src = &src[1..];
        if shift >= 63 {
            return Err(OxError::Protocol("QPACK prefix integer overflow".into()));
        }
        let add = u64::from(b & 0x7f)
            .checked_shl(shift)
            .ok_or_else(|| OxError::Protocol("QPACK prefix integer shift overflow".into()))?;
        val = val
            .checked_add(add)
            .ok_or_else(|| OxError::Protocol("QPACK prefix integer add overflow".into()))?;
        if (b & 0x80) == 0 {
            return Ok(val);
        }
        shift += 7;
    }
}

pub(super) fn decode_qpack_string(
    src: &mut &[u8],
    len_prefix_bits: u8,
    max_decoded_bytes: usize,
) -> Result<Vec<u8>> {
    if src.is_empty() {
        return Err(OxError::Protocol("truncated QPACK string".into()));
    }
    let huffman_bit = 1u8 << len_prefix_bits;
    let is_huffman = (src[0] & huffman_bit) != 0;
    let raw_len = decode_prefix_int(src, len_prefix_bits)?;
    let len = check_wire_len(raw_len, max_decoded_bytes)?;
    if src.len() < len {
        return Err(OxError::Protocol(format!(
            "truncated QPACK string bytes: need {len}, got {}",
            src.len()
        )));
    }
    let raw = &src[..len];
    *src = &src[len..];

    if is_huffman {
        huffman_decode(raw, max_decoded_bytes)
    } else {
        Ok(raw.to_vec())
    }
}

pub(super) fn qpack_static_find_exact(name: &[u8], value: &[u8]) -> Option<usize> {
    QPACK_STATIC_TABLE
        .iter()
        .position(|(n, v)| n.as_bytes() == name && v.as_bytes() == value)
}

pub(super) fn qpack_static_find_name(name: &[u8]) -> Option<usize> {
    QPACK_STATIC_TABLE
        .iter()
        .position(|(n, _)| n.as_bytes() == name)
}

pub(super) const fn build_rfc7541_huffman_table() -> CanonicalHuffmanTable {
    let mut counts = [0u16; 31];
    let mut i = 0usize;
    while i < 256 {
        counts[RFC7541_HUFFMAN_BIT_LENS[i] as usize] += 1;
        i += 1;
    }

    let mut first_code = [0u32; 31];
    let mut first_sym_idx = [0u16; 31];
    let mut code = 0u32;
    let mut sym_idx = 0u16;
    let mut len = 1usize;
    while len <= 30 {
        code <<= 1;
        first_code[len] = code;
        first_sym_idx[len] = sym_idx;
        code += counts[len] as u32;
        sym_idx += counts[len];
        len += 1;
    }

    let mut symbols = [0u8; 256];
    let mut codes = [0u32; 256];
    let mut next_offset = first_sym_idx;
    let mut next_code = first_code;
    let mut sym = 0usize;
    while sym < 256 {
        let bit_len = RFC7541_HUFFMAN_BIT_LENS[sym] as usize;
        let idx = next_offset[bit_len] as usize;
        symbols[idx] = sym as u8;
        codes[sym] = next_code[bit_len];
        next_offset[bit_len] += 1;
        next_code[bit_len] += 1;
        sym += 1;
    }

    CanonicalHuffmanTable {
        counts,
        first_code,
        first_sym_idx,
        symbols,
        codes,
    }
}

/// Decode an RFC 7541 Appendix B Huffman-encoded byte slice with strict padding/EOS checks
/// and a hard `max_decoded_bytes` cap to prevent expansion DoS.
pub fn huffman_decode(encoded: &[u8], max_decoded_bytes: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(encoded.len().min(max_decoded_bytes));
    let mut code: u32 = 0;
    let mut bits: usize = 0;

    for &byte in encoded {
        for shift in (0..8).rev() {
            let bit = u32::from((byte >> shift) & 1);
            code = (code << 1) | bit;
            bits += 1;
            if bits > 30 {
                return Err(OxError::Protocol(
                    "invalid RFC 7541 Huffman code (exceeded 30 bits or encountered EOS)".into(),
                ));
            }
            let count = HUFFMAN_TABLE.counts[bits];
            if count > 0 {
                let start = HUFFMAN_TABLE.first_code[bits];
                if code >= start && (code - start) < u32::from(count) {
                    if out.len() >= max_decoded_bytes {
                        return Err(OxError::FrameTooLarge {
                            actual: out.len() + 1,
                            max: max_decoded_bytes,
                        });
                    }
                    let offset = (code - start) as usize;
                    let sym =
                        HUFFMAN_TABLE.symbols[HUFFMAN_TABLE.first_sym_idx[bits] as usize + offset];
                    out.push(sym);
                    code = 0;
                    bits = 0;
                }
            }
        }
    }

    if bits > 7 {
        return Err(OxError::Protocol(
            "invalid RFC 7541 Huffman trailing padding (>7 bits)".into(),
        ));
    }
    if bits > 0 {
        let expected_padding = (1u32 << bits) - 1;
        if code != expected_padding {
            return Err(OxError::Protocol(
                "invalid RFC 7541 Huffman trailing padding (non-1 bits)".into(),
            ));
        }
    }

    Ok(out)
}

/// Encode bytes using RFC 7541 Appendix B Huffman coding (used in tests and interop checks).
pub fn huffman_encode(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut acc: u64 = 0;
    let mut bits: u32 = 0;

    for &b in input {
        let code = u64::from(HUFFMAN_TABLE.codes[b as usize]);
        let len = u32::from(RFC7541_HUFFMAN_BIT_LENS[b as usize]);
        acc = (acc << len) | code;
        bits += len;
        while bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    if bits > 0 {
        let pad = 8 - bits;
        let last = ((acc << pad) | ((1u64 << pad) - 1)) & 0xff;
        out.push(last as u8);
    }
    out
}
