use super::*;

impl MultipathReorderBuffer {
    pub fn new(max_buffered_frames: usize, max_buffered_bytes: usize) -> Self {
        Self {
            next_expected_seq: 0,
            highest_seen_seq: None,
            max_buffered_frames: max_buffered_frames.max(16),
            max_buffered_bytes: max_buffered_bytes.max(4096),
            buffered_bytes: 0,
            buffered: BTreeMap::new(),
            gap_first_seen_ms: BTreeMap::new(),
            last_nack_sent_ms: BTreeMap::new(),
            duplicates_dropped: 0,
            overflow_drops: 0,
            delivered_frames: 0,
        }
    }

    pub fn with_defaults() -> Self {
        Self::new(DEFAULT_MAX_REORDER_FRAMES, DEFAULT_MAX_REORDER_BYTES)
    }

    /// Insert an inbound [`StripeFrame`] arriving at monotonic timestamp `now_ms`.
    pub fn insert(&mut self, frame: StripeFrame, now_ms: u64) -> ReorderOutcome {
        let seq = frame.stripe_seq;

        if seq < self.next_expected_seq {
            self.duplicates_dropped += 1;
            return ReorderOutcome::Duplicate;
        }

        if seq == self.next_expected_seq {
            self.gap_first_seen_ms.remove(&seq);
            self.last_nack_sent_ms.remove(&seq);

            let mut ready = Vec::with_capacity(1);
            ready.push(frame);
            self.next_expected_seq += 1;
            self.delivered_frames += 1;

            while let Some(next_frame) = self.buffered.remove(&self.next_expected_seq) {
                self.buffered_bytes = self.buffered_bytes.saturating_sub(next_frame.payload.len());
                self.gap_first_seen_ms.remove(&self.next_expected_seq);
                self.last_nack_sent_ms.remove(&self.next_expected_seq);
                self.next_expected_seq += 1;
                self.delivered_frames += 1;
                ready.push(next_frame);
            }

            let last_delivered = self.next_expected_seq - 1;
            self.highest_seen_seq = Some(
                self.highest_seen_seq
                    .map_or(last_delivered, |h| h.max(last_delivered)),
            );

            return ReorderOutcome::Delivered(ready);
        }

        // Out-of-order frame (`seq > next_expected_seq`).
        if self.buffered.contains_key(&seq) {
            self.duplicates_dropped += 1;
            return ReorderOutcome::Duplicate;
        }

        let ahead = seq - self.next_expected_seq;
        if ahead >= self.max_buffered_frames as u64
            || self.buffered.len() >= self.max_buffered_frames
            || self.buffered_bytes.saturating_add(frame.payload.len()) > self.max_buffered_bytes
        {
            self.overflow_drops += 1;
            return ReorderOutcome::BufferFull;
        }

        // Record gap-start timestamps amortized O(1) for newly revealed missing sequences.
        let scan_start = match self.highest_seen_seq {
            Some(prev_high) if prev_high >= self.next_expected_seq => prev_high.saturating_add(1),
            _ => self.next_expected_seq,
        };
        for missing in scan_start..seq {
            if !self.buffered.contains_key(&missing) {
                self.gap_first_seen_ms.entry(missing).or_insert(now_ms);
            }
        }
        // Always ensure head-of-line missing sequence is tracked.
        if !self.buffered.contains_key(&self.next_expected_seq) {
            self.gap_first_seen_ms
                .entry(self.next_expected_seq)
                .or_insert(now_ms);
        }

        self.highest_seen_seq = Some(self.highest_seen_seq.map_or(seq, |h| h.max(seq)));
        self.gap_first_seen_ms.remove(&seq);
        self.last_nack_sent_ms.remove(&seq);
        self.buffered_bytes += frame.payload.len();
        self.buffered.insert(seq, frame);

        ReorderOutcome::Buffered {
            gap_start: self.next_expected_seq,
            buffered_frames: self.buffered.len(),
        }
    }

    /// Check whether any missing sequence has waited longer than `2 * max_active_rtt_us`
    /// and emit a [`MissingSeqRequest`] for fast sibling retransmission.
    pub fn poll_missing_requests(
        &mut self,
        stream_id: u32,
        now_ms: u64,
        max_active_rtt_us: u64,
    ) -> Option<MissingSeqRequest> {
        if self.gap_first_seen_ms.is_empty() {
            return None;
        }

        let gap_timeout_ms = (max_active_rtt_us.saturating_mul(2) / 1000).max(5);
        let mut missing = Vec::new();

        for (&seq, &first_seen) in &self.gap_first_seen_ms {
            if seq < self.next_expected_seq || self.buffered.contains_key(&seq) {
                continue;
            }
            if now_ms.saturating_sub(first_seen) < gap_timeout_ms {
                continue;
            }
            let nack_ready = self
                .last_nack_sent_ms
                .get(&seq)
                .is_none_or(|&last| now_ms.saturating_sub(last) >= gap_timeout_ms);
            if nack_ready {
                missing.push(seq);
                if missing.len() >= MAX_NACK_SEQS_PER_REQUEST {
                    break;
                }
            }
        }

        if missing.is_empty() {
            return None;
        }

        for &seq in &missing {
            self.last_nack_sent_ms.insert(seq, now_ms);
        }

        Some(MissingSeqRequest {
            stream_id,
            cumulative_ack: self.next_expected_seq,
            missing_seqs: missing,
        })
    }

    /// Return up to `max_count` buffered out-of-order sequence numbers for selective ACKs.
    pub fn selective_acks(&self, max_count: usize) -> Vec<u64> {
        self.buffered.keys().copied().take(max_count).collect()
    }

    pub const fn next_expected_seq(&self) -> u64 {
        self.next_expected_seq
    }

    pub fn buffered_frames(&self) -> usize {
        self.buffered.len()
    }

    pub const fn buffered_bytes(&self) -> usize {
        self.buffered_bytes
    }

    pub const fn duplicates_dropped(&self) -> u64 {
        self.duplicates_dropped
    }

    pub const fn overflow_drops(&self) -> u64 {
        self.overflow_drops
    }

    pub const fn delivered_frames(&self) -> u64 {
        self.delivered_frames
    }
}
