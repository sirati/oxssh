use super::*;

impl ReconnectableStreamBuffer {
    /// Acknowledge outbound bytes up to `acked_offset` and optionally acknowledge
    /// delivery of the outbound EOF marker. Returns the number of bytes freed.
    pub fn ack_outbound_with_eof(&mut self, acked_offset: u64, eof_acked: bool) -> usize {
        let clamped = acked_offset.min(self.outbound_next_offset);
        let mut freed = 0usize;

        if clamped > self.outbound_acked_offset {
            self.outbound_acked_offset = clamped;
            self.last_activity = Instant::now();

            while let Some(front) = self.outbound_queue.front_mut() {
                if front.payload.is_empty() && front.eof {
                    // Retain zero-byte EOF chunk until peer explicitly acks EOF.
                    break;
                }
                let end = front.offset.saturating_add(front.payload.len() as u64);
                if end <= clamped {
                    let removed = self.outbound_queue.pop_front().expect("front exists");
                    freed = freed.saturating_add(removed.payload.len());
                    self.outbound_buffered_bytes = self
                        .outbound_buffered_bytes
                        .saturating_sub(removed.payload.len());
                    if removed.eof && !eof_acked {
                        // Preserve unacknowledged EOF marker at `end`.
                        self.outbound_queue.push_front(StreamChunk {
                            seq: removed.seq,
                            offset: end,
                            payload: Vec::new(),
                            eof: true,
                        });
                        break;
                    }
                } else if front.offset < clamped {
                    // Partial acknowledgement within the front chunk: trim prefix.
                    let trim = (clamped - front.offset) as usize;
                    front.payload.drain(..trim);
                    front.offset = clamped;
                    freed = freed.saturating_add(trim);
                    self.outbound_buffered_bytes =
                        self.outbound_buffered_bytes.saturating_sub(trim);
                    break;
                } else {
                    break;
                }
            }
        }

        if eof_acked && self.outbound_eof {
            self.outbound_eof_acked = true;
            while let Some(front) = self.outbound_queue.front() {
                if front.payload.is_empty() && front.eof {
                    self.outbound_queue.pop_front();
                } else {
                    break;
                }
            }
        }

        freed
    }

    /// Inspect all unacknowledged outbound chunks starting from `peer_received_offset`
    /// without mutating acknowledgement state.
    pub fn pending_outbound_from(&self, peer_received_offset: u64) -> Result<Vec<StreamChunk>> {
        if peer_received_offset < self.outbound_acked_offset {
            return Err(OxError::Protocol(format!(
                "peer resume offset {peer_received_offset} regressed behind acked offset {}",
                self.outbound_acked_offset
            )));
        }
        if peer_received_offset > self.outbound_next_offset {
            return Err(OxError::Protocol(format!(
                "peer resume offset {peer_received_offset} exceeds sent offset {}",
                self.outbound_next_offset
            )));
        }

        let mut replay = Vec::new();
        for chunk in &self.outbound_queue {
            if chunk.payload.is_empty() && chunk.eof {
                if !self.outbound_eof_acked && chunk.offset >= peer_received_offset {
                    replay.push(chunk.clone());
                }
                continue;
            }
            let end = chunk.offset.saturating_add(chunk.payload.len() as u64);
            if end <= peer_received_offset {
                continue;
            }
            if chunk.offset < peer_received_offset {
                let skip = (peer_received_offset - chunk.offset) as usize;
                replay.push(StreamChunk {
                    seq: chunk.seq,
                    offset: peer_received_offset,
                    payload: chunk.payload[skip..].to_vec(),
                    eof: chunk.eof,
                });
            } else {
                replay.push(chunk.clone());
            }
        }

        Ok(replay)
    }

    /// Reconcile with the peer's advertised `peer_received_offset` upon reconnect:
    /// frees acknowledged prefix bytes and returns the exact chunks that must be
    /// retransmitted so zero bytes are lost or repeated.
    pub fn resume_outbound(&mut self, peer_received_offset: u64) -> Result<Vec<StreamChunk>> {
        self.resume_outbound_from_state(StreamResumeState {
            received_offset: peer_received_offset,
            last_inbound_seq: None,
            inbound_eof: false,
            outbound_eof: false,
        })
    }

    /// Reconcile using the peer's full [`StreamResumeState`] upon reconnect.
    pub fn resume_outbound_from_state(
        &mut self,
        peer_state: StreamResumeState,
    ) -> Result<Vec<StreamChunk>> {
        if peer_state.received_offset < self.outbound_acked_offset {
            return Err(OxError::Protocol(format!(
                "peer resume offset {} regressed behind acked offset {}",
                peer_state.received_offset, self.outbound_acked_offset
            )));
        }
        if peer_state.received_offset > self.outbound_next_offset {
            return Err(OxError::Protocol(format!(
                "peer resume offset {} exceeds sent offset {}",
                peer_state.received_offset, self.outbound_next_offset
            )));
        }

        self.ack_outbound_with_eof(peer_state.received_offset, peer_state.inbound_eof);
        self.mark_connected(Instant::now());
        self.pending_outbound_from(peer_state.received_offset)
    }

    /// Process an inbound [`StreamChunk`] from the peer, deduplicating already-seen
    /// byte ranges (including partial overlaps) and rejecting gaps.
    pub fn accept_inbound(&mut self, chunk: StreamChunk) -> Result<InboundDelivery> {
        let chunk_end = chunk
            .end_offset()
            .ok_or_else(|| OxError::Protocol("inbound stream chunk offset overflow".to_owned()))?;
        let expected = self.inbound_next_offset;

        if chunk.offset > expected {
            return Err(OxError::Protocol(format!(
                "inbound stream gap: expected offset {expected}, received {}",
                chunk.offset
            )));
        }

        self.last_activity = Instant::now();

        if chunk.payload.is_empty() {
            if chunk.eof && chunk.offset == expected && !self.inbound_eof {
                self.inbound_eof = true;
                self.last_inbound_seq = Some(
                    self.last_inbound_seq
                        .map_or(chunk.seq, |prev| prev.max(chunk.seq)),
                );
                return Ok(InboundDelivery {
                    data: None,
                    eof: true,
                    duplicate: false,
                });
            }
            return Ok(InboundDelivery {
                data: None,
                eof: false,
                duplicate: true,
            });
        }

        if chunk_end <= expected {
            let newly_eof = chunk.eof && chunk_end == expected && !self.inbound_eof;
            if newly_eof {
                self.inbound_eof = true;
                return Ok(InboundDelivery {
                    data: None,
                    eof: true,
                    duplicate: false,
                });
            }
            return Ok(InboundDelivery {
                data: None,
                eof: false,
                duplicate: true,
            });
        }

        let fresh = if chunk.offset < expected {
            let skip = (expected - chunk.offset) as usize;
            chunk.payload[skip..].to_vec()
        } else {
            chunk.payload
        };

        self.inbound_next_offset = chunk_end;
        self.last_inbound_seq = Some(
            self.last_inbound_seq
                .map_or(chunk.seq, |prev| prev.max(chunk.seq)),
        );
        let newly_eof = chunk.eof && !self.inbound_eof;
        if newly_eof {
            self.inbound_eof = true;
        }

        Ok(InboundDelivery {
            data: Some(fresh),
            eof: newly_eof,
            duplicate: false,
        })
    }
}
