use super::*;

impl MissingSeqRequest {
    pub fn encode(&self) -> Bytes {
        let count = self.missing_seqs.len().min(u16::MAX as usize);
        let mut buf = BytesMut::with_capacity(8 + 2 + count * 8);
        buf.put_u64(self.cumulative_ack);
        buf.put_u16(count as u16);
        for &seq in &self.missing_seqs[..count] {
            buf.put_u64(seq);
        }
        buf.freeze()
    }

    pub fn decode(stream_id: u32, buf: &[u8]) -> Result<Self> {
        if buf.len() < 10 {
            return Err(OxError::Protocol("truncated MissingSeqRequest".into()));
        }
        let cumulative_ack = u64::from_be_bytes([
            buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
        ]);
        let count = u16::from_be_bytes([buf[8], buf[9]]) as usize;
        if count > MAX_NACK_SEQS_PER_REQUEST * 4 || buf.len() != 10 + count * 8 {
            return Err(OxError::Protocol(format!(
                "invalid MissingSeqRequest count={count}, len={}",
                buf.len()
            )));
        }
        let mut missing_seqs = Vec::with_capacity(count);
        for i in 0..count {
            let off = 10 + i * 8;
            missing_seqs.push(u64::from_be_bytes([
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
            stream_id,
            cumulative_ack,
            missing_seqs,
        })
    }

    pub fn into_control_frame(&self) -> StripeFrame {
        StripeFrame {
            stripe_seq: self.cumulative_ack,
            stream_id: self.stream_id,
            flags: STRIPE_FLAG_NACK,
            payload: self.encode(),
        }
    }
}

/// Cumulative + selective acknowledgement emitted by the receiver bond.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StripeAck {
    /// All sequence numbers `< cumulative_seq` have been delivered in order.
    pub cumulative_seq: u64,
    /// Most recently observed data sequence number (for sender RTT sampling).
    pub echoed_seq: Option<u64>,
    /// Out-of-order sequences already buffered above `cumulative_seq`.
    pub selective_seqs: Vec<u64>,
}
