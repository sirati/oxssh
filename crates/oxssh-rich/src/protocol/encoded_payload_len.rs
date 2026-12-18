use super::*;

/// Decode a frame body (the bytes immediately following the 4-byte length prefix).
pub fn decode_rich_frame(body: &[u8]) -> Result<RichFrame> {
    if body.len() > MAX_RICH_RECORD_BYTES {
        return Err(RichError::RecordTooLarge {
            len: body.len(),
            max: MAX_RICH_RECORD_BYTES,
        });
    }
    if body.len() < RICH_FRAME_HEADER_BYTES {
        return Err(RichError::TruncatedFrame {
            expected: RICH_FRAME_HEADER_BYTES,
            actual: body.len(),
        });
    }

    let mut cur = body;
    let version = read_u8(&mut cur)?;
    if version != APP_TRANSPORT_VERSION {
        return Err(RichError::UnsupportedVersion {
            got: version,
            expected: APP_TRANSPORT_VERSION,
        });
    }
    let record_type = read_u8(&mut cur)?;
    let flags = read_u16(&mut cur)?;
    let seq = read_u64(&mut cur)?;

    let record = decode_payload(record_type, &mut cur)?;
    if !cur.is_empty() {
        return Err(RichError::TrailingBytes { count: cur.len() });
    }
    record.validate()?;

    Ok(RichFrame {
        version,
        flags,
        seq,
        record,
    })
}

/// Write a single `RichFrame` asynchronously to any `AsyncWrite + Unpin` transport.
pub async fn write_rich_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &RichFrame,
) -> Result<()> {
    let encoded = encode_rich_frame(frame)?;
    writer.write_all(&encoded).await?;
    Ok(())
}

/// Write a `RichRecord` asynchronously with explicit `seq` and `flags`.
pub async fn write_rich_record<W: AsyncWrite + Unpin>(
    writer: &mut W,
    seq: u64,
    flags: u16,
    record: &RichRecord,
) -> Result<()> {
    let frame = RichFrame {
        version: APP_TRANSPORT_VERSION,
        flags,
        seq,
        record: record.clone(),
    };
    write_rich_frame(writer, &frame).await
}

/// Read the next `RichFrame` asynchronously from any `AsyncRead + Unpin` transport.
///
/// Returns `Ok(None)` on clean EOF at a frame boundary, and `Err(RichError::UnexpectedEof)`
/// on mid-frame truncation. Oversized frames are rejected immediately after reading the
/// 4-byte length prefix without allocating a buffer.
pub async fn read_rich_record<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<RichFrame>> {
    let mut len_buf = [0u8; RICH_FRAME_PREFIX_BYTES];
    let mut read_so_far = 0usize;
    while read_so_far < RICH_FRAME_PREFIX_BYTES {
        let n = reader.read(&mut len_buf[read_so_far..]).await?;
        if n == 0 {
            if read_so_far == 0 {
                return Ok(None);
            }
            return Err(RichError::UnexpectedEof);
        }
        read_so_far += n;
    }

    let body_len = u32::from_be_bytes(len_buf) as usize;
    if body_len > MAX_RICH_RECORD_BYTES {
        return Err(RichError::RecordTooLarge {
            len: body_len,
            max: MAX_RICH_RECORD_BYTES,
        });
    }
    if body_len < RICH_FRAME_HEADER_BYTES {
        return Err(RichError::TruncatedFrame {
            expected: RICH_FRAME_HEADER_BYTES,
            actual: body_len,
        });
    }

    let mut body = vec![0u8; body_len];
    match reader.read_exact(&mut body).await {
        Ok(_) => decode_rich_frame(&body).map(Some),
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => {
            Err(RichError::UnexpectedEof)
        }
        Err(err) => Err(RichError::Io(err)),
    }
}

pub(super) fn validate_zstd_frame_size(frame_size: u32) -> Result<()> {
    if frame_size == 0 || frame_size > MAX_ZSTD_FRAME_SIZE {
        return Err(RichError::InvalidField(format!(
            "ZstdFrames frame_size {frame_size} must be in 1..={MAX_ZSTD_FRAME_SIZE}"
        )));
    }
    Ok(())
}

pub(super) fn validate_string_len(s: &str, name: &'static str) -> Result<()> {
    if s.len() > MAX_STRING_BYTES {
        return Err(RichError::InvalidField(format!(
            "{name} length {} exceeds maximum {MAX_STRING_BYTES}",
            s.len()
        )));
    }
    Ok(())
}

pub(super) fn encoded_payload_len(record: &RichRecord) -> Result<usize> {
    let len = match record {
        RichRecord::StreamData { bytes } => 4usize.checked_add(bytes.len()),
        RichRecord::ObjOpen {
            total_len,
            codec,
            deps,
            ..
        } => {
            let opt_len = if total_len.is_some() { 9 } else { 1 };
            let codec_len = match codec {
                ObjectCodec::Raw | ObjectCodec::Precompressed => 1,
                ObjectCodec::ZstdFrames { .. } => 5,
            };
            // obj_id(8) + opt_len + mode(1) + codec_len + prio(4) + deps_cnt(4) + deps + regen(1)
            deps.len()
                .checked_mul(8)
                .and_then(|d| d.checked_add(8 + opt_len + 1 + codec_len + 4 + 4 + 1))
        }
        RichRecord::ObjData { bytes, .. } => 20usize.checked_add(bytes.len()),
        RichRecord::Splice { .. } | RichRecord::Refill { .. } => Some(24),
        RichRecord::BatchHint { .. } => Some(16),
        RichRecord::ObjEnd { blake3, .. } => Some(8 + if blake3.is_some() { 33 } else { 1 }),
        RichRecord::ObjAbort { reason, .. } => 12usize.checked_add(reason.len()),
        RichRecord::Accept { features, .. } => {
            let mut acc = 1usize + 4 + 8 + 8 + 2;
            for f in features {
                acc = acc
                    .checked_add(4)
                    .and_then(|n| n.checked_add(f.len()))
                    .ok_or(RichError::RecordTooLarge {
                        len: usize::MAX,
                        max: MAX_RICH_RECORD_BYTES,
                    })?;
            }
            Some(acc)
        }
        RichRecord::Decline { reason } => 4usize.checked_add(reason.len()),
        RichRecord::Credit { .. } => Some(8),
        RichRecord::ObjCommitted { message, .. } | RichRecord::Commit { message, .. } => {
            13usize.checked_add(message.len())
        }
        RichRecord::Stats { .. } => Some(32),
        RichRecord::ObjIncoming {
            total_len, deps, ..
        } => {
            let opt_len = if total_len.is_some() { 9 } else { 1 };
            // obj_id(8) + opt_len + mode(1) + prio(4) + deps_cnt(4) + deps
            deps.len()
                .checked_mul(8)
                .and_then(|d| d.checked_add(8 + opt_len + 1 + 4 + 4))
        }
        RichRecord::ObjComplete { .. } => Some(8 + 32 + 8),
    };

    len.ok_or(RichError::RecordTooLarge {
        len: usize::MAX,
        max: MAX_RICH_RECORD_BYTES,
    })
}
