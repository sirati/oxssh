use super::*;

impl MuxTelemetry {
    /// Encode into its compact 14-byte big-endian wire representation.
    pub fn encode(&self) -> [u8; TELEMETRY_PAYLOAD_LEN] {
        let mut buf = [0u8; TELEMETRY_PAYLOAD_LEN];
        buf[0..8].copy_from_slice(&self.dropped_full.to_be_bytes());
        buf[8..10].copy_from_slice(&self.stalled_slots.to_be_bytes());
        buf[10..12].copy_from_slice(&self.max_queue_depth.to_be_bytes());
        buf[12..14].copy_from_slice(&self.active_links.to_be_bytes());
        buf
    }

    /// Decode from a 14-byte big-endian wire payload.
    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() != TELEMETRY_PAYLOAD_LEN {
            return Err(OxError::Protocol(format!(
                "invalid MuxTelemetry payload length: {} (expected {TELEMETRY_PAYLOAD_LEN})",
                buf.len()
            )));
        }
        Ok(Self {
            dropped_full: u64::from_be_bytes([
                buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
            ]),
            stalled_slots: u16::from_be_bytes([buf[8], buf[9]]),
            max_queue_depth: u16::from_be_bytes([buf[10], buf[11]]),
            active_links: u16::from_be_bytes([buf[12], buf[13]]),
        })
    }

    /// Wrap this telemetry snapshot into a `KIND_TELEMETRY` [`Frame`].
    pub fn to_frame(&self) -> Frame {
        Frame::telemetry(Bytes::copy_from_slice(&self.encode()))
    }
}

/// Write a validated 24-byte `Hello` handshake and flush the stream.
pub async fn write_hello<W: AsyncWrite + Unpin>(w: &mut W, hello: &Hello) -> Result<()> {
    let encoded = hello.encode()?;
    w.write_all(&encoded).await?;
    w.flush().await?;
    Ok(())
}

/// Read and validate a full 24-byte `Hello` handshake (starting with `b"QMUX"`).
pub async fn read_hello<R: AsyncRead + Unpin>(r: &mut R) -> Result<Hello> {
    let mut buf = [0u8; HELLO_LEN];
    r.read_exact(&mut buf).await?;
    Hello::decode(&buf)
}

/// Read and validate the remaining 20 bytes of a `Hello` handshake after `b"QMUX"`
/// has already been consumed by a TCP protocol demultiplexer.
pub async fn read_hello_after_magic<R: AsyncRead + Unpin>(r: &mut R) -> Result<Hello> {
    let mut buf = [0u8; HELLO_BODY_LEN];
    r.read_exact(&mut buf).await?;
    Hello::decode_after_magic(&buf)
}

/// Encode and write a single `Frame` to `w`, then flush.
pub async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, frame: &Frame) -> Result<()> {
    let encoded = frame.encode()?;
    w.write_all(&encoded).await?;
    w.flush().await?;
    Ok(())
}

/// Read a single `Frame` bounded to `MAX_PAYLOAD` (65,507 bytes).
pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> Result<Frame> {
    read_frame_bounded(r, MAX_PAYLOAD).await
}

/// Read a single `Frame` with an explicit payload ceiling (`<= MAX_PAYLOAD`).
///
/// Validates frame kind and payload length bounds *before* allocating the payload
/// buffer to guarantee bounded memory use against hostile peers.
pub async fn read_frame_bounded<R: AsyncRead + Unpin>(
    r: &mut R,
    max_payload: usize,
) -> Result<Frame> {
    let mut hdr = [0u8; HEADER_LEN];
    r.read_exact(&mut hdr).await?;
    let len = u16::from_be_bytes([hdr[0], hdr[1]]) as usize;
    let port_idx = hdr[2];
    let kind = hdr[3];

    let effective_max = max_payload.min(MAX_PAYLOAD);
    match kind_of(kind) {
        KIND_SEQUENCED => {
            if !(9..=effective_max.min(crate::reorder::MAX_BODY + 8)).contains(&len) {
                return Err(OxError::Protocol(
                    "invalid sequenced QMUX payload size".into(),
                ));
            }
        }
        KIND_DATA => {
            if len > effective_max {
                return Err(OxError::FrameTooLarge {
                    actual: len,
                    max: effective_max,
                });
            }
        }
        KIND_KEEPALIVE | KIND_SHUTDOWN => {
            if len != 0 {
                return Err(OxError::Protocol(format!(
                    "control frame kind {} must have 0-byte payload, got {len}",
                    kind_of(kind)
                )));
            }
        }
        KIND_TELEMETRY => {
            let max_tel = effective_max.min(MAX_TELEMETRY_PAYLOAD);
            if len > max_tel {
                return Err(OxError::FrameTooLarge {
                    actual: len,
                    max: max_tel,
                });
            }
        }
        other => {
            return Err(OxError::Protocol(format!(
                "unknown QMUX frame kind {other}"
            )));
        }
    }

    if len == 0 {
        return Ok(Frame {
            port_idx,
            kind,
            payload: Bytes::new(),
        });
    }

    let mut payload = BytesMut::zeroed(len);
    r.read_exact(&mut payload).await?;
    Ok(Frame {
        port_idx,
        kind,
        payload: payload.freeze(),
    })
}
