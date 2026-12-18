use super::*;

/// Compact zero-copy multipath stripe frame carried over any physical transport path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StripeFrame {
    pub stripe_seq: u64,
    pub stream_id: u32,
    pub flags: u8,
    pub payload: Bytes,
}

impl StripeFrame {
    pub(super) fn valid_flags(flags: u8) -> bool {
        matches!(flags, STRIPE_FLAG_ACK | STRIPE_FLAG_NACK)
            || flags & !(STRIPE_FLAG_REDUNDANT | STRIPE_FLAG_RETRANSMIT | STRIPE_FLAG_FIN) == 0
    }

    pub fn data(stripe_seq: u64, stream_id: u32, payload: Bytes) -> Self {
        Self {
            stripe_seq,
            stream_id,
            flags: STRIPE_FLAG_DATA,
            payload,
        }
    }

    pub const fn is_ack(&self) -> bool {
        (self.flags & STRIPE_FLAG_ACK) != 0
    }

    pub const fn is_nack(&self) -> bool {
        (self.flags & STRIPE_FLAG_NACK) != 0
    }

    pub const fn is_control(&self) -> bool {
        self.is_ack() || self.is_nack()
    }

    /// Encode into a compact binary frame (`17 + payload.len()` bytes).
    pub fn encode(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(STRIPE_HEADER_LEN + self.payload.len());
        buf.put_u64(self.stripe_seq);
        buf.put_u32(self.stream_id);
        buf.put_u8(self.flags);
        buf.put_u32(self.payload.len() as u32);
        buf.extend_from_slice(&self.payload);
        buf.freeze()
    }

    /// Decode a [`StripeFrame`] from `Bytes` without copying the payload.
    pub fn decode(buf: Bytes) -> Result<Self> {
        if buf.len() < STRIPE_HEADER_LEN {
            return Err(OxError::Protocol(format!(
                "truncated StripeFrame header: got {} bytes, need at least {STRIPE_HEADER_LEN}",
                buf.len()
            )));
        }
        let stripe_seq = u64::from_be_bytes([
            buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
        ]);
        let stream_id = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
        let flags = buf[12];
        if !Self::valid_flags(flags) {
            return Err(OxError::Protocol("invalid multipath stripe flags".into()));
        }
        let payload_len = u32::from_be_bytes([buf[13], buf[14], buf[15], buf[16]]) as usize;

        if payload_len > MAX_FRAME_BYTES {
            return Err(OxError::FrameTooLarge {
                actual: payload_len,
                max: MAX_FRAME_BYTES,
            });
        }
        let expected_total = STRIPE_HEADER_LEN.saturating_add(payload_len);
        if buf.len() != expected_total {
            return Err(OxError::Protocol(format!(
                "StripeFrame length mismatch: header declares {payload_len} payload bytes ({expected_total} total), got {}",
                buf.len()
            )));
        }

        let payload = buf.slice(STRIPE_HEADER_LEN..expected_total);
        Ok(Self {
            stripe_seq,
            stream_id,
            flags,
            payload,
        })
    }

    /// Convenience decoder from a borrowed slice.
    pub fn decode_slice(buf: &[u8]) -> Result<Self> {
        Self::decode(Bytes::copy_from_slice(buf))
    }
}
