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
    decode_payload(&buf)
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
