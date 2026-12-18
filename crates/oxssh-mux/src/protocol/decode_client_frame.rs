use super::*;

impl PtySpec {
    pub fn new(term: impl Into<String>, size: WindowSize) -> Self {
        Self {
            term: term.into(),
            size,
            modes: Vec::new(),
        }
    }
}

impl Default for PtySpec {
    fn default() -> Self {
        Self {
            term: "xterm-256color".into(),
            size: WindowSize::default(),
            modes: Vec::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// Bounded raw framing helpers
// ---------------------------------------------------------------------------

pub(super) fn wrap_length_prefixed(payload: &[u8]) -> Result<Vec<u8>> {
    if payload.is_empty() || payload.len() > MAX_FRAME_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: payload.len(),
            max: MAX_FRAME_BYTES,
        });
    }
    let mut out = BytesMut::with_capacity(FRAME_HEADER_LEN + payload.len());
    out.put_u32(payload.len() as u32);
    out.put_slice(payload);
    Ok(out.to_vec())
}

pub(super) async fn write_raw_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
) -> Result<()> {
    if payload.is_empty() || payload.len() > MAX_FRAME_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: payload.len(),
            max: MAX_FRAME_BYTES,
        });
    }
    let hdr = (payload.len() as u32).to_be_bytes();
    writer.write_all(&hdr).await?;
    writer.write_all(payload).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads a single length-prefixed payload bounded strictly to `MAX_FRAME_BYTES`.
/// Returns `Ok(None)` on clean EOF at a frame boundary (0 bytes read).
pub(super) async fn read_raw_frame_opt<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<Vec<u8>>> {
    let mut hdr = [0u8; FRAME_HEADER_LEN];
    let mut filled = 0usize;
    while filled < FRAME_HEADER_LEN {
        let n = reader.read(&mut hdr[filled..]).await?;
        if n == 0 {
            if filled == 0 {
                return Ok(None);
            }
            return Err(OxError::Protocol(
                "unexpected EOF while reading mux frame header".into(),
            ));
        }
        filled += n;
    }

    let len = u32::from_be_bytes(hdr) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: len,
            max: MAX_FRAME_BYTES,
        });
    }

    let mut payload = vec![0u8; len];
    reader.read_exact(&mut payload).await?;
    Ok(Some(payload))
}

// ---------------------------------------------------------------------------
// JSON control message framing
// ---------------------------------------------------------------------------

/// Encode a JSON control message into a length-prefixed frame bounded to `MAX_FRAME_BYTES`.
pub fn encode_json_frame<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let payload = serde_json::to_vec(value)
        .map_err(|e| OxError::Protocol(format!("mux JSON encode failed: {e}")))?;
    wrap_length_prefixed(&payload)
}

/// Decode a JSON control message payload (without the 4-byte length prefix).
pub fn decode_json_frame<T: DeserializeOwned>(payload: &[u8]) -> Result<T> {
    if payload.is_empty() || payload.len() > MAX_FRAME_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: payload.len(),
            max: MAX_FRAME_BYTES,
        });
    }
    serde_json::from_slice(payload)
        .map_err(|e| OxError::Protocol(format!("mux JSON decode failed: {e}")))
}

/// Write a length-prefixed JSON control message and flush.
pub async fn write_json_frame<W: AsyncWrite + Unpin, T: Serialize>(
    writer: &mut W,
    value: &T,
) -> Result<()> {
    let payload = serde_json::to_vec(value)
        .map_err(|e| OxError::Protocol(format!("mux JSON encode failed: {e}")))?;
    write_raw_frame(writer, &payload).await
}

/// Read a length-prefixed JSON control message, returning `Ok(None)` on clean EOF.
pub async fn read_json_frame_opt<R: AsyncRead + Unpin, T: DeserializeOwned>(
    reader: &mut R,
) -> Result<Option<T>> {
    let Some(payload) = read_raw_frame_opt(reader).await? else {
        return Ok(None);
    };
    decode_json_frame(&payload).map(Some)
}

/// Read a required length-prefixed JSON control message, returning a protocol error on EOF.
pub async fn read_json_frame<R: AsyncRead + Unpin, T: DeserializeOwned>(
    reader: &mut R,
) -> Result<T> {
    read_json_frame_opt(reader)
        .await?
        .ok_or_else(|| OxError::Protocol("unexpected EOF waiting for mux control message".into()))
}

pub async fn write_request<W: AsyncWrite + Unpin>(writer: &mut W, req: &MuxRequest) -> Result<()> {
    write_json_frame(writer, req).await
}

pub async fn read_request<R: AsyncRead + Unpin>(reader: &mut R) -> Result<MuxRequest> {
    read_json_frame(reader).await
}

pub async fn read_request_opt<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<MuxRequest>> {
    read_json_frame_opt(reader).await
}

pub async fn write_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    resp: &MuxResponse,
) -> Result<()> {
    write_json_frame(writer, resp).await
}

pub async fn read_response<R: AsyncRead + Unpin>(reader: &mut R) -> Result<MuxResponse> {
    read_json_frame(reader).await
}

// ---------------------------------------------------------------------------
// Compact binary session stream framing
// ---------------------------------------------------------------------------

/// Encode a `MuxClientFrame` payload (excluding the 4-byte frame length header).
pub fn encode_client_frame(frame: &MuxClientFrame) -> Result<Vec<u8>> {
    let payload = match frame {
        MuxClientFrame::Stdin(data) => {
            let total = 1usize.saturating_add(data.len());
            if total > MAX_FRAME_BYTES {
                return Err(OxError::FrameTooLarge {
                    actual: total,
                    max: MAX_FRAME_BYTES,
                });
            }
            let mut out = Vec::with_capacity(total);
            out.push(TAG_CLIENT_STDIN);
            out.extend_from_slice(data);
            out
        }
        MuxClientFrame::StdinEof => vec![TAG_CLIENT_STDIN_EOF],
        MuxClientFrame::Resize(size) => {
            let mut out = BytesMut::with_capacity(1 + 16);
            out.put_u8(TAG_CLIENT_RESIZE);
            out.put_u32(size.cols);
            out.put_u32(size.rows);
            out.put_u32(size.pixel_width);
            out.put_u32(size.pixel_height);
            out.to_vec()
        }
        MuxClientFrame::Signal(sig) => {
            let total = 1usize.saturating_add(sig.len());
            if total > MAX_FRAME_BYTES {
                return Err(OxError::FrameTooLarge {
                    actual: total,
                    max: MAX_FRAME_BYTES,
                });
            }
            let mut out = Vec::with_capacity(total);
            out.push(TAG_CLIENT_SIGNAL);
            out.extend_from_slice(sig.as_bytes());
            out
        }
        MuxClientFrame::Close => vec![TAG_CLIENT_CLOSE],
    };
    Ok(payload)
}

/// Decode a `MuxClientFrame` from its tagged binary payload.
pub fn decode_client_frame(payload: &[u8]) -> Result<MuxClientFrame> {
    if payload.is_empty() || payload.len() > MAX_FRAME_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: payload.len(),
            max: MAX_FRAME_BYTES,
        });
    }
    let tag = payload[0];
    let body = &payload[1..];
    match tag {
        TAG_CLIENT_STDIN => Ok(MuxClientFrame::Stdin(body.to_vec())),
        TAG_CLIENT_STDIN_EOF => {
            if !body.is_empty() {
                return Err(OxError::Protocol(
                    "unexpected trailing bytes in StdinEof frame".into(),
                ));
            }
            Ok(MuxClientFrame::StdinEof)
        }
        TAG_CLIENT_RESIZE => {
            if body.len() != 16 {
                return Err(OxError::Protocol(format!(
                    "invalid Resize frame length: {} (expected 16)",
                    body.len()
                )));
            }
            let cols = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
            let rows = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);
            let pixel_width = u32::from_be_bytes([body[8], body[9], body[10], body[11]]);
            let pixel_height = u32::from_be_bytes([body[12], body[13], body[14], body[15]]);
            Ok(MuxClientFrame::Resize(WindowSize {
                cols,
                rows,
                pixel_width,
                pixel_height,
            }))
        }
        TAG_CLIENT_SIGNAL => {
            let sig = std::str::from_utf8(body)
                .map_err(|e| OxError::Protocol(format!("invalid UTF-8 signal name: {e}")))?;
            Ok(MuxClientFrame::Signal(sig.to_owned()))
        }
        TAG_CLIENT_CLOSE => {
            if !body.is_empty() {
                return Err(OxError::Protocol(
                    "unexpected trailing bytes in Close frame".into(),
                ));
            }
            Ok(MuxClientFrame::Close)
        }
        other => Err(OxError::Protocol(format!(
            "unknown mux client frame tag: 0x{other:02x}"
        ))),
    }
}

pub async fn write_client_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &MuxClientFrame,
) -> Result<()> {
    let payload = encode_client_frame(frame)?;
    write_raw_frame(writer, &payload).await
}

pub async fn read_client_frame_opt<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<MuxClientFrame>> {
    let Some(payload) = read_raw_frame_opt(reader).await? else {
        return Ok(None);
    };
    decode_client_frame(&payload).map(Some)
}
