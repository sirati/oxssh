use super::*;

impl SessionHolder {
    /// Non-blocking per-client event delivery so a stalled/blackholed client can NEVER
    /// deadlock the PTY actor or disturb any other healthy attached client.
    pub(super) fn push_event_matching<F>(&mut self, event: SessionEvent, mut pred: F) -> Vec<u64>
    where
        F: FnMut(&AttachedClient) -> bool,
    {
        let targets: Vec<u64> = self
            .attached
            .values()
            .filter(|c| pred(c))
            .map(|c| c.client_id)
            .collect();
        if targets.is_empty() {
            return Vec::new();
        }

        let mut delivered = Vec::with_capacity(targets.len());
        let mut drop_ids: Vec<(u64, bool)> = Vec::new();
        let last_idx = targets.len() - 1;
        let mut event_opt = Some(event);

        for (idx, cid) in targets.into_iter().enumerate() {
            let ev = if idx == last_idx {
                event_opt.take().expect("event present for final target")
            } else {
                event_opt.as_ref().expect("event present").clone()
            };
            if let Some(client) = self.attached.get(&cid) {
                match client.events_tx.try_send(ev) {
                    Ok(()) => delivered.push(cid),
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        drop_ids.push((cid, false));
                    }
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        drop_ids.push((cid, true));
                    }
                }
            }
        }

        for (cid, backpressured) in drop_ids {
            if backpressured {
                tracing::warn!(
                    session_id = %self.config.session_id,
                    client_id = cid,
                    "detaching backpressured client; output retained in ring buffer"
                );
            }
            self.attached.remove(&cid);
        }

        if self.attached.is_empty() {
            self.pending_frame_deadline = None;
            if self.detached_since.is_none() {
                self.detached_since = Some(Instant::now());
            }
        } else if !self.has_screen_diff_client() {
            self.pending_frame_deadline = None;
        }

        delivered
    }

    pub(super) fn build_replay_chunks(
        &self,
        from_offset: u64,
    ) -> (u64, bool, Vec<SessionDataChunk>) {
        let (replay_start, truncated, raw) = self.ring.slice_from(from_offset);
        if raw.is_empty() {
            return (replay_start, truncated, Vec::new());
        }

        let mut chunks = Vec::new();
        if self.stderr_spans.is_empty() {
            let mut rel = 0usize;
            while rel < raw.len() {
                let end = (rel + MAX_SESSION_DATA_CHUNK).min(raw.len());
                chunks.push(SessionDataChunk {
                    offset: replay_start + rel as u64,
                    is_stderr: false,
                    payload: raw[rel..end].to_vec(),
                });
                rel = end;
            }
            return (replay_start, truncated, chunks);
        }

        let replay_end = replay_start + raw.len() as u64;
        let mut cursor = replay_start;
        let mut span_idx = 0usize;

        while cursor < replay_end {
            while span_idx < self.stderr_spans.len() && self.stderr_spans[span_idx].1 <= cursor {
                span_idx += 1;
            }
            let (seg_end, is_stderr) = if span_idx < self.stderr_spans.len() {
                let (s_start, s_end) = self.stderr_spans[span_idx];
                if cursor < s_start {
                    (s_start.min(replay_end), false)
                } else {
                    (s_end.min(replay_end), true)
                }
            } else {
                (replay_end, false)
            };

            let mut seg_cur = cursor;
            while seg_cur < seg_end {
                let step = ((seg_end - seg_cur) as usize).min(MAX_SESSION_DATA_CHUNK);
                let rel_start = (seg_cur - replay_start) as usize;
                chunks.push(SessionDataChunk {
                    offset: seg_cur,
                    is_stderr,
                    payload: raw[rel_start..rel_start + step].to_vec(),
                });
                seg_cur += step as u64;
            }
            cursor = seg_end;
        }

        (replay_start, truncated, chunks)
    }
}
