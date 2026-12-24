use super::*;

impl MultipathBond {
    /// Transmit a frame onto `path_id` without blocking the actor loop.
    /// If the path's channel has closed, triggers immediate 0-RTT live failover!
    pub(super) fn send_on_path(
        &mut self,
        path_id: PathId,
        frame: StripeFrame,
        is_retransmit: bool,
        now_ms: u64,
    ) {
        let mut path_closed = false;

        if let Some(path) = self.paths.get_mut(&path_id) {
            if let Some(tx) = &path.tx {
                if path.outbound_queue.is_empty() {
                    let payload_len = frame.payload.len() as u64;
                    let is_control = frame.is_control();
                    match tx.try_send(frame) {
                        Ok(()) => {
                            if !is_control {
                                path.bytes_sent += payload_len;
                                path.frames_sent += 1;
                                self.total_bytes_sent += payload_len;
                                self.total_frames_sent += 1;
                                if is_retransmit {
                                    path.retransmits_sent += 1;
                                    self.retransmits_sent += 1;
                                }
                                if let Some(m) = self.scheduler.get_metrics_mut(path_id) {
                                    m.inflight_bytes = m.inflight_bytes.saturating_add(payload_len);
                                }
                            }
                        }
                        Err(TrySendError::Full(unsent)) => {
                            path.outbound_queue.push_back(unsent);
                        }
                        Err(TrySendError::Closed(_)) => {
                            path_closed = true;
                        }
                    }
                } else {
                    path.outbound_queue.push_back(frame);
                    path_closed = self.flush_path_queue_inner(path_id);
                }
            } else {
                path_closed = true;
            }
        } else {
            path_closed = true;
        }

        if path_closed {
            self.handle_path_failure(path_id, now_ms);
        }
    }

    /// Attempt to drain queued frames for `path_id`; returns `true` if channel closed.
    pub(super) fn flush_path_queue_inner(&mut self, path_id: PathId) -> bool {
        let Some(path) = self.paths.get_mut(&path_id) else {
            return false;
        };
        let Some(tx) = &path.tx else {
            return !path.outbound_queue.is_empty();
        };

        while let Some(front) = path.outbound_queue.pop_front() {
            let payload_len = front.payload.len() as u64;
            let is_control = front.is_control();
            let is_retransmit = (front.flags & STRIPE_FLAG_RETRANSMIT) != 0;
            match tx.try_send(front) {
                Ok(()) => {
                    if !is_control {
                        path.bytes_sent += payload_len;
                        path.frames_sent += 1;
                        self.total_bytes_sent += payload_len;
                        self.total_frames_sent += 1;
                        if is_retransmit {
                            path.retransmits_sent += 1;
                            self.retransmits_sent += 1;
                        }
                        if let Some(m) = self.scheduler.get_metrics_mut(path_id) {
                            m.inflight_bytes = m.inflight_bytes.saturating_add(payload_len);
                        }
                    }
                }
                Err(TrySendError::Full(unsent)) => {
                    path.outbound_queue.push_front(unsent);
                    return false;
                }
                Err(TrySendError::Closed(_)) => {
                    return true;
                }
            }
        }
        false
    }

    /// Mark `dead_pid` dead and IMMEDIATELY retransmit every unacknowledged in-flight frame
    /// that has no live surviving transmission path onto a healthy sibling path!
    pub(super) fn handle_path_failure(&mut self, dead_pid: PathId, now_ms: u64) {
        let newly_dead = if let Some(path) = self.paths.get_mut(&dead_pid) {
            if path.state == PathState::Dead && path.tx.is_none() {
                false
            } else {
                path.state = PathState::Dead;
                path.tx = None;
                path.outbound_queue.clear();
                true
            }
        } else {
            false
        };

        self.scheduler.mark_path_dead(dead_pid);
        if self.auto_standby_on_inbound && self.scheduler.healthy_paths().is_empty() {
            self.apply_non_standby_stalled(false, now_ms);
        }
        self.publish_standby_active();

        if newly_dead {
            self.failover_count += 1;
            if !self.inflight.is_empty() {
                warn!(
                    path = %dead_pid,
                    failover_count = self.failover_count,
                    inflight_frames = self.inflight.len(),
                    "multipath route failed; triggering instant 0-RTT sibling failover"
                );
            } else {
                debug!(
                    path = %dead_pid,
                    failover_count = self.failover_count,
                    "idle multipath route detached"
                );
            }
        }

        self.retransmit_orphaned_inflight(now_ms);
    }

    pub(super) fn retransmit_orphaned_inflight(&mut self, now_ms: u64) {
        let healthy = self.scheduler.healthy_paths();
        if healthy.is_empty() {
            return;
        }

        let orphaned_seqs: Vec<u64> = self
            .inflight
            .iter()
            .filter(|(_, entry)| !entry.sent_paths.iter().any(|p| healthy.contains(p)))
            .map(|(&seq, _)| seq)
            .collect();

        for seq in orphaned_seqs {
            let Some(entry) = self.inflight.get_mut(&seq) else {
                continue;
            };
            let payload_len = entry.frame.payload.len();
            let target = match self.scheduler.select(entry.class, payload_len) {
                Some(ScheduleDecision::Primary(p)) => p,
                Some(ScheduleDecision::Redundant(ps)) => ps[0],
                None => break,
            };

            let mut retransmit_frame = entry.frame.clone();
            retransmit_frame.flags |= STRIPE_FLAG_RETRANSMIT;
            entry.sent_paths.push(target);
            entry.last_sent_ms = now_ms;
            entry.retries = entry.retries.saturating_add(1);

            self.send_on_path(target, retransmit_frame, true, now_ms);
        }
    }

    pub(super) fn handle_inbound(&mut self, path_id: PathId, frame: StripeFrame) {
        if !StripeFrame::valid_flags(frame.flags) || frame.payload.len() > MAX_FRAME_BYTES {
            return;
        }
        // External receive-only bonds rely on the caller to validate path membership.
        if self.require_attached_path
            && self
                .paths
                .get(&path_id)
                .is_none_or(|path| path.tx.is_none())
        {
            return;
        }
        let now_us = self.now_us();
        let now_ms = now_us / 1000;

        if let Some(path) = self.paths.get_mut(&path_id)
            && !frame.is_control()
        {
            let len = frame.payload.len() as u64;
            path.bytes_received += len;
            path.frames_received += 1;
            self.total_bytes_received += len;
            self.total_frames_received += 1;
        }
        if let Some(m) = self.scheduler.get_metrics_mut(path_id) {
            m.last_seen_ms = now_ms;
        }
        if self.auto_standby_on_inbound {
            if self.scheduler.is_path_standby(path_id) {
                if !self.scheduler.is_standby_failover_active() {
                    self.apply_non_standby_stalled(true, now_ms);
                }
            } else if self
                .paths
                .get(&path_id)
                .is_some_and(|path| path.state == PathState::Degraded)
            {
                let _ = self.apply_path_stalled(path_id, false, now_ms);
            }
        }

        if frame.is_ack() {
            self.handle_ack(frame.payload.as_ref(), now_us, now_ms);
            return;
        }

        if frame.is_nack() {
            self.handle_nack(frame.stream_id, frame.payload.as_ref(), now_ms);
            return;
        }

        // Data frame!
        let seq = frame.stripe_seq;
        let stream_id = frame.stream_id;
        let urgent_ack =
            (frame.flags & (STRIPE_FLAG_FIN | STRIPE_FLAG_REDUNDANT | STRIPE_FLAG_RETRANSMIT)) != 0;
        self.last_rx_data_seq = Some(seq);
        self.last_rx_stream_id = stream_id;

        match self.reorder.insert(frame, now_ms) {
            ReorderOutcome::Delivered(ready) => {
                let recovered_gap = ready.len() > 1;
                let delivered_count = ready.len() as u32;
                for f in ready {
                    self.upstream_bytes += f.payload.len();
                    self.upstream_queue.push_back(DeliveredFrame {
                        stripe_seq: f.stripe_seq,
                        stream_id: f.stream_id,
                        flags: f.flags,
                        payload: f.payload,
                    });
                }
                self.frames_since_ack = self.frames_since_ack.saturating_add(delivered_count);
                if self.frames_since_ack >= self.cfg.ack_every_n_frames
                    || recovered_gap
                    || urgent_ack
                {
                    self.emit_ack(now_ms);
                }
            }
            ReorderOutcome::Buffered { .. } => {
                self.frames_since_ack = self.frames_since_ack.saturating_add(1);
                if self.frames_since_ack >= self.cfg.ack_every_n_frames {
                    self.emit_ack(now_ms);
                }
            }
            ReorderOutcome::Duplicate => {
                trace!(seq, path = %path_id, "dropped duplicate multipath stripe frame");
            }
            ReorderOutcome::BufferFull => {
                warn!(
                    seq,
                    next_expected = self.reorder.next_expected_seq(),
                    "multipath reorder buffer full; emitting immediate NACK for head-of-line"
                );
                let nack = MissingSeqRequest {
                    stream_id,
                    cumulative_ack: self.reorder.next_expected_seq(),
                    missing_seqs: vec![self.reorder.next_expected_seq()],
                };
                self.emit_control_frame(nack.into_control_frame(), now_ms);
            }
        }
    }
}
