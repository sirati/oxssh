use super::*;

impl StripeAck {
    pub fn encode(&self) -> Bytes {
        let count = self.selective_seqs.len().min(u16::MAX as usize);
        let mut buf = BytesMut::with_capacity(8 + 1 + 8 + 2 + count * 8);
        buf.put_u64(self.cumulative_seq);
        match self.echoed_seq {
            Some(seq) => {
                buf.put_u8(1);
                buf.put_u64(seq);
            }
            None => {
                buf.put_u8(0);
                buf.put_u64(0);
            }
        }
        buf.put_u16(count as u16);
        for &seq in &self.selective_seqs[..count] {
            buf.put_u64(seq);
        }
        buf.freeze()
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < 19 {
            return Err(OxError::Protocol("truncated StripeAck".into()));
        }
        let cumulative_seq = u64::from_be_bytes([
            buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
        ]);
        let has_echoed = match buf[8] {
            0 => false,
            1 => true,
            _ => return Err(OxError::Protocol("invalid StripeAck echo flag".into())),
        };
        let echoed_raw = u64::from_be_bytes([
            buf[9], buf[10], buf[11], buf[12], buf[13], buf[14], buf[15], buf[16],
        ]);
        let count = u16::from_be_bytes([buf[17], buf[18]]) as usize;
        if count > MAX_SACK_SEQS_PER_ACK * 4 || buf.len() != 19 + count * 8 {
            return Err(OxError::Protocol(format!(
                "invalid StripeAck count={count}, len={}",
                buf.len()
            )));
        }
        let mut selective_seqs = Vec::with_capacity(count);
        for i in 0..count {
            let off = 19 + i * 8;
            selective_seqs.push(u64::from_be_bytes([
                buf[off],
                buf[off + 1],
                buf[off + 2],
                buf[off + 3],
                buf[off + 4],
                buf[off + 5],
                buf[off + 6],
                buf[off + 7],
            ]));
        }
        Ok(Self {
            cumulative_seq,
            echoed_seq: if has_echoed { Some(echoed_raw) } else { None },
            selective_seqs,
        })
    }

    pub fn into_control_frame(&self) -> StripeFrame {
        StripeFrame {
            stripe_seq: self.cumulative_seq,
            stream_id: 0,
            flags: STRIPE_FLAG_ACK,
            payload: self.encode(),
        }
    }
}

/// Outcome of inserting a frame into [`MultipathReorderBuffer`].
#[derive(Debug, PartialEq, Eq)]
pub enum ReorderOutcome {
    /// One or more frames are now ready in strictly monotonic `stripe_seq` order.
    Delivered(Vec<StripeFrame>),
    /// Frame arrived ahead of `next_expected_seq` and is buffered waiting for earlier gap(s).
    Buffered {
        gap_start: u64,
        buffered_frames: usize,
    },
    /// Duplicate sequence (already delivered or already buffered) — silently dropped.
    Duplicate,
    /// Rejected because out-of-order buffer exceeded its frame or byte cap.
    BufferFull,
}

impl Default for MultipathReorderBuffer {
    fn default() -> Self {
        Self::with_defaults()
    }
}
