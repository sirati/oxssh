use super::*;

impl ExtendedConnectResponse {
    pub fn new(status: StatusCode) -> Self {
        Self {
            status,
            headers: HeaderMap::new(),
        }
    }

    pub fn to_header_fields(&self) -> Vec<(String, String)> {
        let mut fields = Vec::with_capacity(1 + self.headers.len());
        fields.push((":status".to_owned(), self.status.as_u16().to_string()));
        for (name, val) in &self.headers {
            if let Ok(s) = val.to_str() {
                fields.push((name.as_str().to_owned(), s.to_owned()));
            }
        }
        fields
    }

    pub fn from_header_fields(fields: Vec<(String, String)>) -> Result<Self> {
        let mut status: Option<StatusCode> = None;
        let mut headers = HeaderMap::new();
        let mut saw_regular = false;

        for (name, value) in fields {
            if name.starts_with(':') {
                if saw_regular {
                    return Err(OxError::Protocol(
                        "HTTP/3 response pseudo-header after regular header".into(),
                    ));
                }
                if name == ":status" {
                    let code: u16 = value.parse().map_err(|_| {
                        OxError::Protocol(format!("invalid :status pseudo-header: {value:?}"))
                    })?;
                    let sc = StatusCode::from_u16(code).map_err(|_| {
                        OxError::Protocol(format!("invalid HTTP status code: {code}"))
                    })?;
                    if status.replace(sc).is_some() {
                        return Err(OxError::Protocol("duplicate :status pseudo-header".into()));
                    }
                } else {
                    return Err(OxError::Protocol(format!(
                        "unexpected HTTP/3 response pseudo-header: {name:?}"
                    )));
                }
            } else {
                saw_regular = true;
                let hdr_name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
                    OxError::Protocol(format!("invalid HTTP/3 header name: {name:?}"))
                })?;
                let hdr_val = HeaderValue::from_str(&value).map_err(|_| {
                    OxError::Protocol(format!("invalid HTTP/3 header value for {name:?}"))
                })?;
                headers.append(hdr_name, hdr_val);
            }
        }

        let status = status
            .ok_or_else(|| OxError::Protocol("missing :status pseudo-header in response".into()))?;
        Ok(Self { status, headers })
    }
}

/// Write an HTTP/3 `HEADERS` frame (`0x01`) encoded with static/literal QPACK to `send`.
pub async fn write_h3_headers_frame(
    send: &mut quinn::SendStream,
    fields: &[(String, String)],
) -> Result<()> {
    let encoded_block = qpack_encode_headers(fields)?;
    let mut frame = BytesMut::with_capacity(encoded_block.len() + 10);
    encode_varint(H3_FRAME_HEADERS, &mut frame)?;
    encode_varint(encoded_block.len() as u64, &mut frame)?;
    frame.extend_from_slice(&encoded_block);

    send.write_all(&frame)
        .await
        .map_err(|e| OxError::Transport(format!("failed to write HTTP/3 HEADERS frame: {e}")))?;
    Ok(())
}

/// Write an HTTP/3 `DATA` frame (`0x00`) to `send`.
pub async fn write_h3_data_frame(send: &mut quinn::SendStream, payload: &[u8]) -> Result<()> {
    let mut frame = BytesMut::with_capacity(payload.len() + 10);
    encode_varint(H3_FRAME_DATA, &mut frame)?;
    encode_varint(payload.len() as u64, &mut frame)?;
    frame.extend_from_slice(payload);
    send.write_all(&frame)
        .await
        .map_err(|e| OxError::Transport(format!("failed to write HTTP/3 DATA frame: {e}")))?;
    Ok(())
}

/// Read an HTTP/3 `HEADERS` frame from `recv`, skipping any preceding GREASE/unknown frames.
pub async fn read_h3_headers_frame<R: AsyncRead + Unpin>(
    recv: &mut R,
    max_header_bytes: usize,
) -> Result<Vec<(String, String)>> {
    loop {
        let frame_type = read_varint_required(recv).await?;
        if frame_type == H3_FRAME_HEADERS {
            return read_h3_headers_frame_after_type(recv, max_header_bytes).await;
        }
        if is_grease_id(frame_type) {
            skip_h3_frame_payload(recv, MAX_SKIP_FRAME_BYTES).await?;
            continue;
        }
        return Err(OxError::Protocol(format!(
            "expected HTTP/3 HEADERS frame (0x01), got frame type 0x{frame_type:x}"
        )));
    }
}

/// Read an HTTP/3 `HEADERS` frame body after the leading `0x01` frame type varint was consumed.
pub async fn read_h3_headers_frame_after_type<R: AsyncRead + Unpin>(
    recv: &mut R,
    max_header_bytes: usize,
) -> Result<Vec<(String, String)>> {
    let cap = max_header_bytes.min(MAX_WIRE_STRING_BYTES);
    let raw_len = read_varint_required(recv).await?;
    let len = check_wire_len(raw_len, cap)?;
    let mut block = vec![0u8; len];
    recv.read_exact(&mut block)
        .await
        .map_err(|e| OxError::Protocol(format!("truncated HTTP/3 HEADERS frame: {e}")))?;
    qpack_decode_headers(&block, cap)
}

/// Skip the length-prefixed payload of an unknown/GREASE HTTP/3 frame (bounded).
pub async fn skip_h3_frame_payload<R: AsyncRead + Unpin>(
    recv: &mut R,
    max_skip_bytes: usize,
) -> Result<()> {
    let raw_len = read_varint_required(recv).await?;
    let len = check_wire_len(raw_len, max_skip_bytes)?;
    let mut remaining = len;
    let mut scratch = [0u8; 1024];
    while remaining > 0 {
        let chunk = remaining.min(scratch.len());
        recv.read_exact(&mut scratch[..chunk])
            .await
            .map_err(|e| OxError::Protocol(format!("truncated HTTP/3 skipped frame: {e}")))?;
        remaining -= chunk;
    }
    Ok(())
}

// ============================================================================
// RFC 9204 QPACK Static + Literal Encoder & Decoder
// ============================================================================

/// Encode HTTP/3 headers using RFC 9204 static-only QPACK (`RIC = 0, Delta Base = 0`).
pub fn qpack_encode_headers(fields: &[(String, String)]) -> Result<Bytes> {
    let mut out = BytesMut::with_capacity(256);
    // Encoded Field Section Prefix: Required Insert Count = 0, S = 0, Delta Base = 0.
    out.put_u8(0x00);
    out.put_u8(0x00);

    for (name, value) in fields {
        let lower_name = name.to_ascii_lowercase();
        let name_bytes = lower_name.as_bytes();
        let val_bytes = value.as_bytes();
        let sensitive = matches!(lower_name.as_str(), "authorization" | "cookie" | ":path");

        if !sensitive && let Some(exact_idx) = qpack_static_find_exact(name_bytes, val_bytes) {
            // Indexed Field Line (static): 1 1 <6-bit index>
            encode_prefix_int(exact_idx as u64, 6, 0b1100_0000, &mut out);
        } else if let Some(name_idx) = qpack_static_find_name(name_bytes) {
            // Literal Field Line With Name Reference (static): 0 1 N 1 <4-bit index>
            let flags = if sensitive { 0b0111_0000 } else { 0b0101_0000 };
            encode_prefix_int(name_idx as u64, 4, flags, &mut out);
            // Value string: H = 0, 7-bit length prefix.
            encode_prefix_int(val_bytes.len() as u64, 7, 0x00, &mut out);
            out.extend_from_slice(val_bytes);
        } else {
            // Literal Field Line With Literal Name: 0 0 1 N H <3-bit name length>
            let flags = if sensitive { 0b0011_0000 } else { 0b0010_0000 };
            encode_prefix_int(name_bytes.len() as u64, 3, flags, &mut out);
            out.extend_from_slice(name_bytes);
            encode_prefix_int(val_bytes.len() as u64, 7, 0x00, &mut out);
            out.extend_from_slice(val_bytes);
        }
    }

    Ok(out.freeze())
}

/// Decode an RFC 9204 QPACK header block (static table + literal + RFC 7541 Huffman).
pub fn qpack_decode_headers(
    mut block: &[u8],
    max_decoded_bytes: usize,
) -> Result<Vec<(String, String)>> {
    if block.len() < 2 {
        return Err(OxError::Protocol(
            "truncated QPACK field section prefix".into(),
        ));
    }

    let req_insert_count = decode_prefix_int(&mut block, 8)?;
    if req_insert_count != 0 {
        return Err(OxError::Protocol(format!(
            "QPACK dynamic table references not supported (required_insert_count={req_insert_count})"
        )));
    }
    if block.is_empty() {
        return Err(OxError::Protocol("truncated QPACK delta base".into()));
    }
    let _delta_base = decode_prefix_int(&mut block, 7)?;

    let mut fields = Vec::new();
    let mut total_decoded = 0usize;

    while !block.is_empty() {
        let first = block[0];
        let (name, value) = if (first & 0x80) != 0 {
            // 1 T <6-bit index> — Indexed Field Line
            let is_static = (first & 0x40) != 0;
            if !is_static {
                return Err(OxError::Protocol(
                    "QPACK dynamic indexed field line rejected (max_table_capacity=0)".into(),
                ));
            }
            let idx = decode_prefix_int(&mut block, 6)? as usize;
            let (n, v) = QPACK_STATIC_TABLE.get(idx).ok_or_else(|| {
                OxError::Protocol(format!("QPACK static table index out of bounds: {idx}"))
            })?;
            ((*n).to_owned(), (*v).to_owned())
        } else if (first & 0xc0) == 0x40 {
            // 0 1 N T <4-bit index> — Literal Field Line With Name Reference
            let is_static = (first & 0x10) != 0;
            if !is_static {
                return Err(OxError::Protocol(
                    "QPACK dynamic name reference rejected (max_table_capacity=0)".into(),
                ));
            }
            let idx = decode_prefix_int(&mut block, 4)? as usize;
            let (n, _) = QPACK_STATIC_TABLE.get(idx).ok_or_else(|| {
                OxError::Protocol(format!("QPACK static name index out of bounds: {idx}"))
            })?;
            let val_bytes = decode_qpack_string(&mut block, 7, max_decoded_bytes)?;
            let val = String::from_utf8(val_bytes)
                .map_err(|_| OxError::Protocol("non-UTF8 QPACK header value".into()))?;
            ((*n).to_owned(), val)
        } else if (first & 0xe0) == 0x20 {
            // 0 0 1 N H <3-bit name len> — Literal Field Line With Literal Name
            let name_bytes = decode_qpack_string(&mut block, 3, max_decoded_bytes)?;
            let val_bytes = decode_qpack_string(&mut block, 7, max_decoded_bytes)?;
            let name = String::from_utf8(name_bytes)
                .map_err(|_| OxError::Protocol("non-UTF8 QPACK header name".into()))?;
            let val = String::from_utf8(val_bytes)
                .map_err(|_| OxError::Protocol("non-UTF8 QPACK header value".into()))?;
            (name, val)
        } else {
            return Err(OxError::Protocol(format!(
                "unsupported QPACK dynamic/post-base field line opcode: 0x{first:02x}"
            )));
        };

        total_decoded = total_decoded
            .saturating_add(name.len())
            .saturating_add(value.len())
            .saturating_add(32);
        if total_decoded > max_decoded_bytes {
            return Err(OxError::FrameTooLarge {
                actual: total_decoded,
                max: max_decoded_bytes,
            });
        }
        fields.push((name, value));
    }

    Ok(fields)
}
