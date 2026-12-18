use super::*;

impl Default for ReconnectableStreamBuffer {
    fn default() -> Self {
        Self::new(StreamBufferConfig::default())
    }
}

impl ReconnectableStreamBuffer {
    /// Create a new stream buffer with the given capacity and idle timeout.
    pub fn new(config: StreamBufferConfig) -> Self {
        Self::new_at(config, Instant::now())
    }

    /// Deterministic constructor taking an explicit clock instant (useful in tests).
    pub fn new_at(config: StreamBufferConfig, now: Instant) -> Self {
        Self {
            config,
            outbound_queue: VecDeque::new(),
            outbound_buffered_bytes: 0,
            outbound_next_seq: 1,
            outbound_acked_offset: 0,
            outbound_next_offset: 0,
            outbound_eof: false,
            outbound_eof_acked: false,
            inbound_next_offset: 0,
            last_inbound_seq: None,
            inbound_eof: false,
            disconnected_since: None,
            last_activity: now,
        }
    }

    /// Configuration of this buffer.
    pub fn config(&self) -> StreamBufferConfig {
        self.config
    }

    /// Current unacknowledged outbound byte count.
    pub fn buffered_bytes(&self) -> usize {
        self.outbound_buffered_bytes
    }

    /// Maximum allowed unacknowledged outbound bytes.
    pub fn max_buffer_bytes(&self) -> usize {
        self.config.max_buffer_bytes
    }

    /// Remaining outbound capacity before backpressure must pause local reads.
    pub fn remaining_capacity(&self) -> usize {
        self.config
            .max_buffer_bytes
            .saturating_sub(self.outbound_buffered_bytes)
    }

    /// Whether `len` additional outbound bytes fit within `max_buffer_bytes`.
    pub fn can_enqueue(&self, len: usize) -> bool {
        self.outbound_buffered_bytes
            .checked_add(len)
            .is_some_and(|total| total <= self.config.max_buffer_bytes)
    }

    /// Highest outbound byte offset acknowledged by the remote peer.
    pub fn outbound_acked_offset(&self) -> u64 {
        self.outbound_acked_offset
    }

    /// Next byte offset to be assigned to new outbound data.
    pub fn outbound_next_offset(&self) -> u64 {
        self.outbound_next_offset
    }

    /// Next expected contiguous inbound byte offset from the remote peer.
    pub fn inbound_next_offset(&self) -> u64 {
        self.inbound_next_offset
    }

    /// Highest inbound sequence number accepted so far.
    pub fn last_inbound_seq(&self) -> Option<u64> {
        self.last_inbound_seq
    }

    /// Whether local outbound EOF has been queued.
    pub fn outbound_eof(&self) -> bool {
        self.outbound_eof
    }

    /// Whether remote inbound EOF has been observed.
    pub fn inbound_eof(&self) -> bool {
        self.inbound_eof
    }

    /// Snapshot of our state to advertise to the peer upon reconnect.
    pub fn resume_state(&self) -> StreamResumeState {
        StreamResumeState {
            received_offset: self.inbound_next_offset,
            last_inbound_seq: self.last_inbound_seq,
            inbound_eof: self.inbound_eof,
            outbound_eof: self.outbound_eof,
        }
    }

    /// Record that the underlying transport disconnected at `now`.
    pub fn mark_disconnected(&mut self, now: Instant) {
        if self.disconnected_since.is_none() {
            self.disconnected_since = Some(now);
        }
    }

    /// Record that the underlying transport reconnected at `now`.
    pub fn mark_connected(&mut self, now: Instant) {
        self.disconnected_since = None;
        self.last_activity = now;
    }

    /// Returns `true` if currently marked disconnected.
    pub fn is_disconnected(&self) -> bool {
        self.disconnected_since.is_some()
    }

    /// Returns `true` if the stream has been disconnected for at least `idle_timeout`.
    /// `Duration::ZERO` disables disconnected idle expiry.
    pub fn is_expired(&self, now: Instant) -> bool {
        if self.config.idle_timeout.is_zero() {
            return false;
        }
        self.disconnected_since
            .is_some_and(|since| now.saturating_duration_since(since) >= self.config.idle_timeout)
    }

    /// Remaining duration before disconnected idle expiry, or `None` if connected or infinite.
    pub fn time_until_expiry(&self, now: Instant) -> Option<Duration> {
        if self.config.idle_timeout.is_zero() {
            return None;
        }
        self.disconnected_since.map(|since| {
            let elapsed = now.saturating_duration_since(since);
            self.config.idle_timeout.saturating_sub(elapsed)
        })
    }

    /// Timestamp of the last outbound/inbound/connect activity.
    pub fn last_activity(&self) -> Instant {
        self.last_activity
    }

    /// Enqueue outbound stream bytes for transmission and retransmission retention.
    ///
    /// Fails with [`OxError::FrameTooLarge`] if adding `data` would exceed
    /// `max_buffer_bytes` (callers should backpressure reads from the local socket).
    pub fn enqueue_outbound(&mut self, data: &[u8]) -> Result<StreamChunk> {
        self.enqueue_outbound_at(data, Instant::now())
    }

    /// Like [`ReconnectableStreamBuffer::enqueue_outbound`] with an explicit clock instant.
    pub fn enqueue_outbound_at(&mut self, data: &[u8], now: Instant) -> Result<StreamChunk> {
        if self.outbound_eof {
            return Err(OxError::Protocol(
                "cannot enqueue outbound data after stream EOF".to_owned(),
            ));
        }
        let new_buffered = self.outbound_buffered_bytes.saturating_add(data.len());
        if new_buffered > self.config.max_buffer_bytes {
            return Err(OxError::FrameTooLarge {
                actual: new_buffered,
                max: self.config.max_buffer_bytes,
            });
        }

        let seq = self.outbound_next_seq;
        self.outbound_next_seq = self.outbound_next_seq.saturating_add(1);
        let offset = self.outbound_next_offset;
        self.outbound_next_offset = self
            .outbound_next_offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| OxError::Protocol("outbound stream offset overflow".to_owned()))?;

        let chunk = StreamChunk {
            seq,
            offset,
            payload: data.to_vec(),
            eof: false,
        };

        if !data.is_empty() {
            self.outbound_buffered_bytes = new_buffered;
            self.outbound_queue.push_back(chunk.clone());
        }
        self.last_activity = now;
        Ok(chunk)
    }

    /// Mark outbound half-close (EOF) and queue an EOF sentinel chunk so the
    /// peer still receives EOF if the link disconnects before delivery.
    pub fn enqueue_outbound_eof(&mut self) -> StreamChunk {
        self.enqueue_outbound_eof_at(Instant::now())
    }

    /// Like [`ReconnectableStreamBuffer::enqueue_outbound_eof`] with an explicit instant.
    pub fn enqueue_outbound_eof_at(&mut self, now: Instant) -> StreamChunk {
        if self.outbound_eof {
            return StreamChunk {
                seq: self.outbound_next_seq.saturating_sub(1),
                offset: self.outbound_next_offset,
                payload: Vec::new(),
                eof: true,
            };
        }
        self.outbound_eof = true;
        let seq = self.outbound_next_seq;
        self.outbound_next_seq = self.outbound_next_seq.saturating_add(1);
        let chunk = StreamChunk {
            seq,
            offset: self.outbound_next_offset,
            payload: Vec::new(),
            eof: true,
        };
        self.outbound_queue.push_back(chunk.clone());
        self.last_activity = now;
        chunk
    }

    /// Acknowledge all outbound bytes strictly before `acked_offset`, freeing
    /// retained buffer memory. Returns the number of bytes freed.
    ///
    /// Out-of-order or regressive acknowledgements are safely ignored.
    pub fn ack_outbound(&mut self, acked_offset: u64) -> usize {
        self.ack_outbound_with_eof(acked_offset, false)
    }
}
