use super::*;

/// Encode any serializable protocol message into a bounded length-prefixed buffer.
/// Uses compact length-prefixed JSON/bincode-free canonical serialization or custom binary.
pub fn encode_message(msg: &OxMessage) -> Result<Vec<u8>> {
    let payload = Zeroizing::new(encode_payload(msg)?);
    if payload.len() > MAX_FRAME_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: payload.len(),
            max: MAX_FRAME_BYTES,
        });
    }
    let mut out = Vec::with_capacity(FRAME_HEADER_LEN + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

/// Decode a single `OxMessage` from an async reader with strict length cap.
pub async fn read_message<R: AsyncRead + Unpin>(reader: &mut R) -> Result<OxMessage> {
    decode_payload(&read_frame_bytes(reader).await?)
}

pub(super) async fn read_frame_bytes<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut hdr = [0u8; FRAME_HEADER_LEN];
    reader.read_exact(&mut hdr).await?;
    let len = u32::from_be_bytes(hdr) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: len,
            max: MAX_FRAME_BYTES,
        });
    }
    let mut buf = Zeroizing::new(vec![0u8; len]);
    reader.read_exact(&mut buf).await?;
    Ok(buf)
}

// Wire tag 76 follows RichTransportAck. It is reserved for stream opens only.
// Keep extension dispatch separate from the exhaustive public OxMessage enum.
const LEASE_TAG: u8 = 76;

#[derive(Debug)]
#[non_exhaustive]
pub enum StreamHeader {
    Message(OxMessage),
    Lease(crate::ForwardLease),
    ForwardGrantCtrl(crate::ForwardGrantCtrl),
    ForwardGrantBind(crate::ForwardGrantBind),
}

pub async fn read_stream_header<R: AsyncRead + Unpin>(reader: &mut R) -> Result<StreamHeader> {
    let frame = read_frame_bytes(reader).await?;
    match frame[0] {
        LEASE_TAG => decode_payload(&frame[1..]).map(StreamHeader::Lease),
        FORWARD_GRANT_CTRL_TAG => decode_payload(&frame[1..]).map(StreamHeader::ForwardGrantCtrl),
        FORWARD_GRANT_BIND_TAG => decode_payload(&frame[1..]).map(StreamHeader::ForwardGrantBind),
        _ => decode_payload(&frame).map(StreamHeader::Message),
    }
}

/// Write a negotiated forwarding stream header using the same frame limit as control messages.
pub async fn write_forward_lease<W: AsyncWrite + Unpin>(
    writer: &mut W,
    request: &crate::ForwardLease,
) -> Result<()> {
    let bytes = Zeroizing::new(encode_payload(request)?);
    let len = bytes.len() + 1;
    if len > MAX_FRAME_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: len,
            max: MAX_FRAME_BYTES,
        });
    }
    writer.write_u32(len as u32).await?;
    writer.write_u8(LEASE_TAG).await?;
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

/// Write a single `OxMessage` to an async writer and flush.
pub async fn write_message<W: AsyncWrite + Unpin>(writer: &mut W, msg: &OxMessage) -> Result<()> {
    let frame = Zeroizing::new(encode_message(msg)?);
    writer.write_all(&frame).await?;
    writer.flush().await?;
    Ok(())
}

/// Bounded binary serialization helper using serde_json? No — `oxssh-proto` uses a fast
/// self-contained tagged binary encoder (no reflection bloat, zero external schema drift).
pub fn encode_payload<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(128);
    let mut ser = BinarySerializer { out: &mut out };
    value
        .serialize(&mut ser)
        .map_err(|e| OxError::Protocol(format!("encode failed: {e}")))?;
    Ok(out)
}

pub fn decode_payload<T: DeserializeOwned>(input: &[u8]) -> Result<T> {
    if input.len() > MAX_FRAME_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: input.len(),
            max: MAX_FRAME_BYTES,
        });
    }
    let mut de = BinaryDeserializer { input, pos: 0 };
    let val = T::deserialize(&mut de)
        .map_err(|e| OxError::Protocol(format!("decode failed at byte {}: {e}", de.pos)))?;
    if de.pos != input.len() {
        return Err(OxError::Protocol(format!(
            "trailing bytes after frame decode: {} remaining",
            input.len() - de.pos
        )));
    }
    Ok(val)
}

impl fmt::Display for CodecErr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl ser::Error for CodecErr {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self(msg.to_string())
    }
}

impl de::Error for CodecErr {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self(msg.to_string())
    }
}
