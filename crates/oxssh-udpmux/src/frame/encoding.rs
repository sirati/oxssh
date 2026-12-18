use super::*;

impl Frame {
    /// Create a data frame carrying a UDP/QUIC datagram.
    pub fn data(port_idx: u8, payload: impl Into<Bytes>, from_v6: bool) -> Self {
        Self {
            port_idx,
            kind: KIND_DATA | if from_v6 { FLAG_SRC_V6 } else { 0 },
            payload: payload.into(),
        }
    }

    /// Create a zero-payload per-link keepalive frame.
    pub fn keepalive() -> Self {
        Self {
            port_idx: 0,
            kind: KIND_KEEPALIVE,
            payload: Bytes::new(),
        }
    }

    /// Create a zero-payload deliberate shutdown frame.
    pub fn shutdown() -> Self {
        Self {
            port_idx: 0,
            kind: KIND_SHUTDOWN,
            payload: Bytes::new(),
        }
    }

    /// Create a telemetry frame.
    pub fn telemetry(payload: impl Into<Bytes>) -> Self {
        Self {
            port_idx: 0,
            kind: KIND_TELEMETRY,
            payload: payload.into(),
        }
    }

    /// Return the base frame kind (`KIND_*`) without the `FLAG_SRC_V6` bit.
    #[inline]
    pub const fn kind_base(&self) -> u8 {
        kind_of(self.kind)
    }

    /// Return true if this frame originated from an IPv6 peer.
    #[inline]
    pub const fn is_v6(&self) -> bool {
        is_v6(self.kind)
    }

    /// Return the total encoded wire length in bytes (`HEADER_LEN + payload.len()`).
    #[inline]
    pub fn encoded_len(&self) -> usize {
        HEADER_LEN + self.payload.len()
    }

    /// Encode this frame into a contiguous wire buffer.
    pub fn encode(&self) -> Result<Bytes> {
        let len = self.payload.len();
        if len > MAX_PAYLOAD {
            return Err(OxError::FrameTooLarge {
                actual: len,
                max: MAX_PAYLOAD,
            });
        }
        let mut buf = BytesMut::with_capacity(HEADER_LEN + len);
        buf.put_u16(len as u16);
        buf.put_u8(self.port_idx);
        buf.put_u8(self.kind);
        buf.put_slice(&self.payload);
        Ok(buf.freeze())
    }
}
