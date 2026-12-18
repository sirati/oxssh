use super::*;

// ============================================================================
// QUIC Variable-Length Integer Codec (RFC 9000 Section 16)
// ============================================================================

/// Returns the encoded byte length (1, 2, 4, or 8) of a QUIC varint.
pub fn varint_len(value: u64) -> Result<usize> {
    if value < (1 << 6) {
        Ok(1)
    } else if value < (1 << 14) {
        Ok(2)
    } else if value < (1 << 30) {
        Ok(4)
    } else if value <= MAX_QUIC_VARINT {
        Ok(8)
    } else {
        Err(OxError::Protocol(format!(
            "QUIC varint value {value} exceeds maximum {MAX_QUIC_VARINT}"
        )))
    }
}

/// Encode `value` as an RFC 9000 QUIC variable-length integer into `dst`.
pub fn encode_varint(value: u64, dst: &mut BytesMut) -> Result<()> {
    if value < (1 << 6) {
        dst.put_u8(value as u8);
    } else if value < (1 << 14) {
        dst.put_u16((value as u16) | 0x4000);
    } else if value < (1 << 30) {
        dst.put_u32((value as u32) | 0x8000_0000);
    } else if value <= MAX_QUIC_VARINT {
        dst.put_u64(value | 0xc000_0000_0000_0000);
    } else {
        return Err(OxError::Protocol(format!(
            "QUIC varint value {value} exceeds maximum {MAX_QUIC_VARINT}"
        )));
    }
    Ok(())
}

/// Decode an RFC 9000 QUIC variable-length integer from `src`, advancing the slice.
pub fn decode_varint(src: &mut &[u8]) -> Result<u64> {
    if src.is_empty() {
        return Err(OxError::Protocol(
            "unexpected EOF reading QUIC varint".into(),
        ));
    }
    let first = src[0];
    let len = 1usize << (first >> 6);
    if src.len() < len {
        return Err(OxError::Protocol(format!(
            "truncated QUIC varint: need {len} bytes, got {}",
            src.len()
        )));
    }
    let mut val = u64::from(first & 0x3f);
    for &b in &src[1..len] {
        val = (val << 8) | u64::from(b);
    }
    *src = &src[len..];
    Ok(val)
}

/// Asynchronously read an RFC 9000 QUIC variable-length integer.
///
/// Returns `Ok(None)` on clean EOF at the first byte, or `Err` on a truncated varint.
pub async fn read_varint_async<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<u64>> {
    let mut first = [0u8; 1];
    match reader.read(&mut first).await? {
        0 => return Ok(None),
        1 => {}
        _ => unreachable!(),
    }
    let len = 1usize << (first[0] >> 6);
    let mut val = u64::from(first[0] & 0x3f);
    if len > 1 {
        let mut rest = [0u8; 7];
        reader
            .read_exact(&mut rest[..len - 1])
            .await
            .map_err(|e| OxError::Protocol(format!("truncated QUIC varint on stream: {e}")))?;
        for &b in &rest[..len - 1] {
            val = (val << 8) | u64::from(b);
        }
    }
    Ok(Some(val))
}

/// Asynchronously read a required QUIC varint, returning a protocol error on EOF.
pub async fn read_varint_required<R: AsyncRead + Unpin>(reader: &mut R) -> Result<u64> {
    read_varint_async(reader)
        .await?
        .ok_or_else(|| OxError::Protocol("unexpected EOF reading QUIC varint".into()))
}

// ============================================================================
// Bounded Wire String / Byte Slice Helpers (DoS / OOM Protection)
// ============================================================================

/// Validate that a peer-supplied wire length fits in `usize` and does not exceed `max_len`.
///
/// MUST be called before allocating any buffer of size `raw_len`.
pub fn check_wire_len(raw_len: u64, max_len: usize) -> Result<usize> {
    let max_u64 = u64::try_from(max_len).unwrap_or(u64::MAX);
    if raw_len > max_u64 {
        let actual = usize::try_from(raw_len).unwrap_or(usize::MAX);
        return Err(OxError::FrameTooLarge {
            actual,
            max: max_len,
        });
    }
    usize::try_from(raw_len).map_err(|_| OxError::FrameTooLarge {
        actual: usize::MAX,
        max: max_len,
    })
}

/// Encode a varint-length-prefixed byte slice capped at `max_len`.
pub fn encode_bytes(data: &[u8], max_len: usize, dst: &mut BytesMut) -> Result<()> {
    if data.len() > max_len {
        return Err(OxError::FrameTooLarge {
            actual: data.len(),
            max: max_len,
        });
    }
    encode_varint(data.len() as u64, dst)?;
    dst.extend_from_slice(data);
    Ok(())
}

/// Decode a varint-length-prefixed byte slice capped at `max_len`.
pub fn decode_bytes(src: &mut &[u8], max_len: usize) -> Result<Bytes> {
    let raw_len = decode_varint(src)?;
    let len = check_wire_len(raw_len, max_len)?;
    if src.len() < len {
        return Err(OxError::Protocol(format!(
            "truncated wire bytes: need {len}, got {}",
            src.len()
        )));
    }
    let out = Bytes::copy_from_slice(&src[..len]);
    *src = &src[len..];
    Ok(out)
}

/// Asynchronously read a varint-length-prefixed byte slice capped at `max_len`.
pub async fn read_bytes_async<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_len: usize,
) -> Result<Bytes> {
    let raw_len = read_varint_required(reader).await?;
    let len = check_wire_len(raw_len, max_len)?;
    if len == 0 {
        return Ok(Bytes::new());
    }
    let mut buf = vec![0u8; len];
    reader
        .read_exact(&mut buf)
        .await
        .map_err(|e| OxError::Protocol(format!("truncated SSH3 wire payload: {e}")))?;
    Ok(Bytes::from(buf))
}

/// Encode a varint-length-prefixed UTF-8 string capped at [`MAX_WIRE_STRING_BYTES`].
pub fn encode_string(s: &str, dst: &mut BytesMut) -> Result<()> {
    encode_bytes(s.as_bytes(), MAX_WIRE_STRING_BYTES, dst)
}

/// Decode a varint-length-prefixed UTF-8 string capped at [`MAX_WIRE_STRING_BYTES`].
pub fn decode_string(src: &mut &[u8]) -> Result<String> {
    let bytes = decode_bytes(src, MAX_WIRE_STRING_BYTES)?;
    String::from_utf8(bytes.to_vec())
        .map_err(|_| OxError::Protocol("invalid UTF-8 in SSH3 wire string".into()))
}

/// Asynchronously read a varint-length-prefixed UTF-8 string capped at [`MAX_WIRE_STRING_BYTES`].
pub async fn read_string_async<R: AsyncRead + Unpin>(reader: &mut R) -> Result<String> {
    let bytes = read_bytes_async(reader, MAX_WIRE_STRING_BYTES).await?;
    String::from_utf8(bytes.to_vec())
        .map_err(|_| OxError::Protocol("invalid UTF-8 in SSH3 wire string".into()))
}

/// Encode a standard SSH RFC 4251 uint32-length-prefixed byte string (bounded).
pub fn encode_ssh_u32_bytes(data: &[u8], max_len: usize, dst: &mut BytesMut) -> Result<()> {
    if data.len() > max_len {
        return Err(OxError::FrameTooLarge {
            actual: data.len(),
            max: max_len,
        });
    }
    let len = u32::try_from(data.len()).map_err(|_| OxError::FrameTooLarge {
        actual: data.len(),
        max: max_len,
    })?;
    dst.put_u32(len);
    dst.extend_from_slice(data);
    Ok(())
}

/// Decode a standard SSH RFC 4251 uint32-length-prefixed byte string (bounded).
pub fn decode_ssh_u32_bytes(src: &mut &[u8], max_len: usize) -> Result<Bytes> {
    if src.len() < 4 {
        return Err(OxError::Protocol("truncated SSH u32 string length".into()));
    }
    let raw_len = u32::from_be_bytes([src[0], src[1], src[2], src[3]]);
    let len = check_wire_len(u64::from(raw_len), max_len)?;
    *src = &src[4..];
    if src.len() < len {
        return Err(OxError::Protocol(format!(
            "truncated SSH u32 string payload: need {len}, got {}",
            src.len()
        )));
    }
    let out = Bytes::copy_from_slice(&src[..len]);
    *src = &src[len..];
    Ok(out)
}

pub(super) fn decode_u32_varint(src: &mut &[u8], field: &str) -> Result<u32> {
    let v = decode_varint(src)?;
    u32::try_from(v).map_err(|_| OxError::Protocol(format!("SSH3 {field} exceeds u32::MAX: {v}")))
}

pub(super) async fn read_u32_varint_async<R: AsyncRead + Unpin>(
    reader: &mut R,
    field: &str,
) -> Result<u32> {
    let v = read_varint_required(reader).await?;
    u32::try_from(v).map_err(|_| OxError::Protocol(format!("SSH3 {field} exceeds u32::MAX: {v}")))
}

pub(super) fn decode_u16_varint(src: &mut &[u8], field: &str) -> Result<u16> {
    let v = decode_varint(src)?;
    u16::try_from(v).map_err(|_| OxError::Protocol(format!("SSH3 {field} exceeds u16::MAX: {v}")))
}

pub(super) async fn read_u16_varint_async<R: AsyncRead + Unpin>(
    reader: &mut R,
    field: &str,
) -> Result<u16> {
    let v = read_varint_required(reader).await?;
    u16::try_from(v).map_err(|_| OxError::Protocol(format!("SSH3 {field} exceeds u16::MAX: {v}")))
}

pub(super) fn decode_bool(src: &mut &[u8], field: &str) -> Result<bool> {
    if src.is_empty() {
        return Err(OxError::Protocol(format!("truncated SSH3 bool ({field})")));
    }
    let b = src[0];
    *src = &src[1..];
    match b {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(OxError::Protocol(format!(
            "invalid SSH3 bool byte {b} for {field}"
        ))),
    }
}

pub(super) async fn read_bool_async<R: AsyncRead + Unpin>(
    reader: &mut R,
    field: &str,
) -> Result<bool> {
    let mut b = [0u8; 1];
    reader
        .read_exact(&mut b)
        .await
        .map_err(|e| OxError::Protocol(format!("truncated SSH3 bool ({field}): {e}")))?;
    match b[0] {
        0 => Ok(false),
        1 => Ok(true),
        other => Err(OxError::Protocol(format!(
            "invalid SSH3 bool byte {other} for {field}"
        ))),
    }
}
