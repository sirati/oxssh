use super::*;

/// Encode a `MuxServerFrame` payload (excluding the 4-byte frame length header).
pub fn encode_server_frame(frame: &MuxServerFrame) -> Result<Vec<u8>> {
    let payload = match frame {
        MuxServerFrame::Stdout(data) => {
            let total = 1usize.saturating_add(data.len());
            if total > MAX_FRAME_BYTES {
                return Err(OxError::FrameTooLarge {
                    actual: total,
                    max: MAX_FRAME_BYTES,
                });
            }
            let mut out = Vec::with_capacity(total);
            out.push(TAG_SERVER_STDOUT);
            out.extend_from_slice(data);
            out
        }
        MuxServerFrame::Stderr(data) => {
            let total = 1usize.saturating_add(data.len());
            if total > MAX_FRAME_BYTES {
                return Err(OxError::FrameTooLarge {
                    actual: total,
                    max: MAX_FRAME_BYTES,
                });
            }
            let mut out = Vec::with_capacity(total);
            out.push(TAG_SERVER_STDERR);
            out.extend_from_slice(data);
            out
        }
        MuxServerFrame::ExitStatus { code } => {
            let mut out = Vec::with_capacity(5);
            out.push(TAG_SERVER_EXIT_STATUS);
            out.extend_from_slice(&code.to_be_bytes());
            out
        }
        MuxServerFrame::ExitSignal {
            signal,
            core_dumped,
            message,
        } => {
            let body = serde_json::to_vec(&ExitSignalPayload {
                signal: signal.clone(),
                core_dumped: *core_dumped,
                message: message.clone(),
            })
            .map_err(|e| OxError::Protocol(format!("exit signal encode failed: {e}")))?;
            let total = 1usize.saturating_add(body.len());
            if total > MAX_FRAME_BYTES {
                return Err(OxError::FrameTooLarge {
                    actual: total,
                    max: MAX_FRAME_BYTES,
                });
            }
            let mut out = Vec::with_capacity(total);
            out.push(TAG_SERVER_EXIT_SIGNAL);
            out.extend_from_slice(&body);
            out
        }
        MuxServerFrame::Eof => vec![TAG_SERVER_EOF],
        MuxServerFrame::Error { message } => {
            let total = 1usize.saturating_add(message.len());
            if total > MAX_FRAME_BYTES {
                return Err(OxError::FrameTooLarge {
                    actual: total,
                    max: MAX_FRAME_BYTES,
                });
            }
            let mut out = Vec::with_capacity(total);
            out.push(TAG_SERVER_ERROR);
            out.extend_from_slice(message.as_bytes());
            out
        }
    };
    Ok(payload)
}

/// Decode a `MuxServerFrame` from its tagged binary payload.
pub fn decode_server_frame(payload: &[u8]) -> Result<MuxServerFrame> {
    if payload.is_empty() || payload.len() > MAX_FRAME_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: payload.len(),
            max: MAX_FRAME_BYTES,
        });
    }
    let tag = payload[0];
    let body = &payload[1..];
    match tag {
        TAG_SERVER_STDOUT => Ok(MuxServerFrame::Stdout(body.to_vec())),
        TAG_SERVER_STDERR => Ok(MuxServerFrame::Stderr(body.to_vec())),
        TAG_SERVER_EXIT_STATUS => {
            if body.len() != 4 {
                return Err(OxError::Protocol(format!(
                    "invalid ExitStatus frame length: {} (expected 4)",
                    body.len()
                )));
            }
            let code = i32::from_be_bytes([body[0], body[1], body[2], body[3]]);
            Ok(MuxServerFrame::ExitStatus { code })
        }
        TAG_SERVER_EXIT_SIGNAL => {
            let parsed: ExitSignalPayload = serde_json::from_slice(body)
                .map_err(|e| OxError::Protocol(format!("invalid ExitSignal payload: {e}")))?;
            Ok(MuxServerFrame::ExitSignal {
                signal: parsed.signal,
                core_dumped: parsed.core_dumped,
                message: parsed.message,
            })
        }
        TAG_SERVER_EOF => {
            if !body.is_empty() {
                return Err(OxError::Protocol(
                    "unexpected trailing bytes in Eof frame".into(),
                ));
            }
            Ok(MuxServerFrame::Eof)
        }
        TAG_SERVER_ERROR => {
            let message = std::str::from_utf8(body)
                .map_err(|e| OxError::Protocol(format!("invalid UTF-8 error message: {e}")))?;
            Ok(MuxServerFrame::Error {
                message: message.to_owned(),
            })
        }
        other => Err(OxError::Protocol(format!(
            "unknown mux server frame tag: 0x{other:02x}"
        ))),
    }
}

pub async fn write_server_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &MuxServerFrame,
) -> Result<()> {
    let payload = encode_server_frame(frame)?;
    write_raw_frame(writer, &payload).await
}

pub async fn read_server_frame_opt<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Option<MuxServerFrame>> {
    let Some(payload) = read_raw_frame_opt(reader).await? else {
        return Ok(None);
    };
    decode_server_frame(&payload).map(Some)
}
