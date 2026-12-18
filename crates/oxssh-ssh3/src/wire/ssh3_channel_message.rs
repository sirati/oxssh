use super::*;

/// Wire message exchanged on an established SSH3 channel stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ssh3ChannelMessage {
    /// `SSH3_CHANNEL_DATA = 0`: channel payload (stdout / stdin / forwarded TCP data).
    Data(Bytes),
    /// `SSH3_CHANNEL_REQUEST = 1`: typed SSH3 channel control request.
    Request {
        want_reply: bool,
        request: Ssh3ChannelRequest,
    },
    /// `SSH3_CHANNEL_EXTENDED_DATA = 3`: extended data (e.g., `data_type = 1` for stderr).
    ExtendedData { data_type: u64, data: Bytes },
}

impl Ssh3ChannelMessage {
    /// Encode this SSH3 channel message into `dst`.
    pub fn encode(&self, dst: &mut BytesMut) -> Result<()> {
        match self {
            Self::Data(data) => {
                encode_varint(SSH3_CHANNEL_DATA, dst)?;
                encode_bytes(data, MAX_FRAME_BYTES, dst)?;
            }
            Self::Request {
                want_reply,
                request,
            } => {
                encode_varint(SSH3_CHANNEL_REQUEST, dst)?;
                encode_string(request.request_type(), dst)?;
                dst.put_u8(u8::from(*want_reply));
                request.encode_payload(dst)?;
            }
            Self::ExtendedData { data_type, data } => {
                encode_varint(SSH3_CHANNEL_EXTENDED_DATA, dst)?;
                encode_varint(*data_type, dst)?;
                encode_bytes(data, MAX_FRAME_BYTES, dst)?;
            }
        }
        Ok(())
    }

    /// Encode this SSH3 channel message into an owned [`Bytes`] buffer.
    pub fn encode_to_bytes(&self) -> Result<Bytes> {
        let cap = match self {
            Self::Data(d) | Self::ExtendedData { data: d, .. } => d.len().saturating_add(16),
            Self::Request { .. } => 64,
        };
        let mut buf = BytesMut::with_capacity(cap.min(MAX_FRAME_BYTES + 16));
        self.encode(&mut buf)?;
        Ok(buf.freeze())
    }

    /// Decode a single SSH3 channel message from `src`, advancing the slice.
    pub fn decode(src: &mut &[u8]) -> Result<Self> {
        let msg_type = decode_varint(src)?;
        match msg_type {
            SSH3_CHANNEL_DATA => {
                let data = decode_bytes(src, MAX_FRAME_BYTES)?;
                Ok(Self::Data(data))
            }
            SSH3_CHANNEL_REQUEST => {
                let req_type = decode_string(src)?;
                let want_reply = decode_bool(src, "channel-request want_reply")?;
                let request = Ssh3ChannelRequest::decode_payload(&req_type, src)?;
                Ok(Self::Request {
                    want_reply,
                    request,
                })
            }
            SSH3_CHANNEL_EXTENDED_DATA => {
                let data_type = decode_varint(src)?;
                let data = decode_bytes(src, MAX_FRAME_BYTES)?;
                Ok(Self::ExtendedData { data_type, data })
            }
            other => Err(OxError::Protocol(format!(
                "unknown SSH3 channel message type: {other}"
            ))),
        }
    }

    /// Asynchronously read the next SSH3 channel message from a QUIC receive stream.
    ///
    /// Returns `Ok(None)` on clean EOF at a message boundary.
    pub async fn read_async<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Option<Self>> {
        let Some(msg_type) = read_varint_async(reader).await? else {
            return Ok(None);
        };
        let msg = match msg_type {
            SSH3_CHANNEL_DATA => {
                let data = read_bytes_async(reader, MAX_FRAME_BYTES).await?;
                Self::Data(data)
            }
            SSH3_CHANNEL_REQUEST => {
                let req_type = read_string_async(reader).await?;
                let want_reply = read_bool_async(reader, "channel-request want_reply").await?;
                let request = Ssh3ChannelRequest::read_payload_async(&req_type, reader).await?;
                Self::Request {
                    want_reply,
                    request,
                }
            }
            SSH3_CHANNEL_EXTENDED_DATA => {
                let data_type = read_varint_required(reader).await?;
                let data = read_bytes_async(reader, MAX_FRAME_BYTES).await?;
                Self::ExtendedData { data_type, data }
            }
            other => {
                return Err(OxError::Protocol(format!(
                    "unknown SSH3 channel message type: {other}"
                )));
            }
        };
        Ok(Some(msg))
    }
}

// ============================================================================
// HTTP/3 + SSH3 QUIC Datagram Framing (RFC 9297 + SSH3 channel_id tag)
// ============================================================================

/// Encode an inner SSH3 UDP datagram payload tagged with `channel_id` varint.
pub fn encode_ssh3_udp_datagram(channel_id: u64, payload: &[u8]) -> Result<Bytes> {
    if payload.len() > MAX_UDP_DATAGRAM_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: payload.len(),
            max: MAX_UDP_DATAGRAM_BYTES,
        });
    }
    let mut buf = BytesMut::with_capacity(varint_len(channel_id)? + payload.len());
    encode_varint(channel_id, &mut buf)?;
    buf.extend_from_slice(payload);
    Ok(buf.freeze())
}

/// Decode an inner SSH3 UDP datagram payload into `(channel_id, payload)`.
pub fn decode_ssh3_udp_datagram(mut data: &[u8]) -> Result<(u64, Bytes)> {
    let channel_id = decode_varint(&mut data)?;
    if data.len() > MAX_UDP_DATAGRAM_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: data.len(),
            max: MAX_UDP_DATAGRAM_BYTES,
        });
    }
    Ok((channel_id, Bytes::copy_from_slice(data)))
}

/// Encode a full RFC 9297 HTTP/3 QUIC datagram carrying an SSH3 UDP channel payload:
/// `[quarter_stream_id: varint][channel_id: varint][payload...]`.
pub fn encode_h3_ssh3_datagram(
    quarter_stream_id: u64,
    channel_id: u64,
    payload: &[u8],
) -> Result<Bytes> {
    if payload.len() > MAX_UDP_DATAGRAM_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: payload.len(),
            max: MAX_UDP_DATAGRAM_BYTES,
        });
    }
    let cap = varint_len(quarter_stream_id)? + varint_len(channel_id)? + payload.len();
    let mut buf = BytesMut::with_capacity(cap);
    encode_varint(quarter_stream_id, &mut buf)?;
    encode_varint(channel_id, &mut buf)?;
    buf.extend_from_slice(payload);
    Ok(buf.freeze())
}

/// Decode an RFC 9297 HTTP/3 QUIC datagram carrying an SSH3 UDP channel payload into
/// `(quarter_stream_id, channel_id, payload)`.
pub fn decode_h3_ssh3_datagram(mut datagram: &[u8]) -> Result<(u64, u64, Bytes)> {
    let quarter_stream_id = decode_varint(&mut datagram)?;
    let channel_id = decode_varint(&mut datagram)?;
    if datagram.len() > MAX_UDP_DATAGRAM_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: datagram.len(),
            max: MAX_UDP_DATAGRAM_BYTES,
        });
    }
    Ok((
        quarter_stream_id,
        channel_id,
        Bytes::copy_from_slice(datagram),
    ))
}

// ============================================================================
// TLS 1.3 Exporter Conversation ID & SSH3 HTTP Authentication
// ============================================================================

/// Export the 32-byte SSH3 conversation ID from a QUIC connection's TLS 1.3 session
/// using label `"EXPORTER-SSH3"` and empty context (RFC 8446 Section 7.5).
pub fn export_ssh3_conversation_id(
    conn: &quinn::Connection,
) -> Result<[u8; SSH3_CONVERSATION_ID_LEN]> {
    let mut conversation_id = [0u8; SSH3_CONVERSATION_ID_LEN];
    conn.export_keying_material(&mut conversation_id, SSH3_EXPORTER_LABEL, &[])
        .map_err(|_| {
            OxError::Crypto("failed to export EXPORTER-SSH3 TLS 1.3 keying material".into())
        })?;
    Ok(conversation_id)
}
