use super::*;

impl MultipathBond {
    pub(super) fn handle_ack(&mut self, payload: &[u8], now_us: u64, now_ms: u64) {
        let Ok(ack) = StripeAck::decode(payload) else {
            warn!("ignoring malformed StripeAck payload");
            return;
        };

        if ack.cumulative_seq > self.next_send_seq
            || ack
                .selective_seqs
                .iter()
                .any(|&seq| seq >= self.next_send_seq)
        {
            return;
        }

        // Sample RTT using Karn's algorithm on clean single-path non-retransmitted frames.
        if let Some(echo_seq) = ack.echoed_seq
            && let Some(entry) = self.inflight.get(&echo_seq)
            && entry.retries == 0
            && entry.sent_paths.len() == 1
        {
            let pid = entry.sent_paths[0];
            let sample_us = now_us.saturating_sub(entry.first_sent_us);
            if sample_us > 0
                && let Some(m) = self.scheduler.get_metrics_mut(pid)
            {
                m.record_rtt_sample(sample_us, now_ms);
            }
        }

        // Collect all cumulatively and selectively acknowledged sequence numbers.
        let mut acked_seqs: Vec<u64> = self
            .inflight
            .range(..ack.cumulative_seq)
            .map(|(&s, _)| s)
            .collect();
        for s in ack.selective_seqs {
            if self.inflight.contains_key(&s) {
                acked_seqs.push(s);
            }
        }

        for seq in acked_seqs {
            if let Some(entry) = self.inflight.remove(&seq) {
                let len = entry.frame.payload.len();
                self.inflight_bytes = self.inflight_bytes.saturating_sub(len);
                let single_clean = entry.retries == 0 && entry.sent_paths.len() == 1;
                for pid in entry.sent_paths {
                    if let Some(m) = self.scheduler.get_metrics_mut(pid) {
                        m.inflight_bytes = m.inflight_bytes.saturating_sub(len as u64);
                        if single_clean {
                            m.record_loss_event(false);
                        }
                    }
                }
            }
        }
    }

    pub(super) fn handle_nack(&mut self, stream_id: u32, payload: &[u8], now_ms: u64) {
        let Ok(req) = MissingSeqRequest::decode(stream_id, payload) else {
            warn!("ignoring malformed MissingSeqRequest payload");
            return;
        };

        if req.cumulative_ack > self.next_send_seq {
            return;
        }

        // First clear anything already below cumulative_ack.
        let cum_acked: Vec<u64> = self
            .inflight
            .range(..req.cumulative_ack)
            .map(|(&s, _)| s)
            .collect();
        for seq in cum_acked {
            if let Some(entry) = self.inflight.remove(&seq) {
                let len = entry.frame.payload.len();
                self.inflight_bytes = self.inflight_bytes.saturating_sub(len);
                for pid in entry.sent_paths {
                    if let Some(m) = self.scheduler.get_metrics_mut(pid) {
                        m.inflight_bytes = m.inflight_bytes.saturating_sub(len as u64);
                    }
                }
            }
        }

        // Fast-retransmit each requested missing sequence onto a healthy sibling path!
        for missing_seq in req.missing_seqs {
            let Some(entry) = self.inflight.get_mut(&missing_seq) else {
                continue;
            };

            // Record loss on path(s) where this frame failed to arrive.
            for &prev_pid in &entry.sent_paths {
                if let Some(m) = self.scheduler.get_metrics_mut(prev_pid) {
                    m.record_loss_event(true);
                }
            }

            let Some(target) = self.scheduler.select_sibling_path(&entry.sent_paths) else {
                break;
            };

            let mut frame = entry.frame.clone();
            frame.flags |= STRIPE_FLAG_RETRANSMIT;
            if !entry.sent_paths.contains(&target) {
                entry.sent_paths.push(target);
            }
            entry.last_sent_ms = now_ms;
            entry.retries = entry.retries.saturating_add(1);

            debug!(seq = missing_seq, target = %target, "fast-retransmitting NACKed stripe frame on sibling path");
            self.send_on_path(target, frame, true, now_ms);
        }
    }

    pub(super) fn emit_ack(&mut self, now_ms: u64) {
        if self.scheduler.healthy_paths().is_empty() {
            return;
        }
        let ack = StripeAck {
            cumulative_seq: self.reorder.next_expected_seq(),
            echoed_seq: self.last_rx_data_seq,
            selective_seqs: self.reorder.selective_acks(MAX_SACK_SEQS_PER_ACK),
        };
        self.frames_since_ack = 0;
        self.emit_control_frame(ack.into_control_frame(), now_ms);
    }

    pub(super) fn emit_control_frame(&mut self, frame: StripeFrame, now_ms: u64) {
        match self
            .scheduler
            .select(TrafficClass::Control, frame.payload.len())
        {
            Some(ScheduleDecision::Primary(pid)) => {
                self.send_on_path(pid, frame, false, now_ms);
            }
            Some(ScheduleDecision::Redundant(pids)) => {
                for pid in pids {
                    self.send_on_path(pid, frame.clone(), false, now_ms);
                }
            }
            None => {}
        }
    }

    pub(super) fn on_tick(&mut self) {
        let now_ms = self.now_ms();

        // 1) Proactively detect closed path channels and drain queued outbound frames.
        let path_ids: Vec<PathId> = self.paths.keys().copied().collect();
        let mut newly_closed = Vec::new();
        for pid in path_ids {
            let closed = if let Some(path) = self.paths.get(&pid) {
                path.state != PathState::Dead
                    && path.tx.as_ref().is_some_and(mpsc::Sender::is_closed)
            } else {
                false
            };
            if closed || self.flush_path_queue_inner(pid) {
                newly_closed.push(pid);
            }
        }
        for pid in newly_closed {
            self.handle_path_failure(pid, now_ms);
        }

        // 2) Flush delayed ACK if frames were received since last ACK.
        if self.frames_since_ack > 0 {
            self.emit_ack(now_ms);
        }

        // 3) Receiver reorder gap timeout -> emit MissingSeqRequest NACK over healthy path.
        let max_rtt_us = self.scheduler.max_active_rtt_us();
        if let Some(nack) =
            self.reorder
                .poll_missing_requests(self.last_rx_stream_id, now_ms, max_rtt_us)
        {
            self.emit_control_frame(nack.into_control_frame(), now_ms);
        }

        // 4) Sender-side RTO scan for unacked frames when ACK retransmit is enabled.
        if self.cfg.enable_ack_retransmit && !self.inflight.is_empty() {
            let base_rto_ms = ((max_rtt_us.saturating_mul(2) / 1000).saturating_add(20))
                .clamp(self.cfg.min_rto_ms, self.cfg.max_rto_ms);

            let timed_out: Vec<u64> = self
                .inflight
                .iter()
                .filter(|(_, entry)| {
                    let shift = entry.retries.min(4) as u32;
                    let rto = base_rto_ms
                        .saturating_mul(1u64 << shift)
                        .min(self.cfg.max_rto_ms);
                    now_ms.saturating_sub(entry.last_sent_ms) >= rto
                })
                .map(|(&seq, _)| seq)
                .take(64)
                .collect();

            for seq in timed_out {
                let Some(entry) = self.inflight.get_mut(&seq) else {
                    continue;
                };
                for &prev_pid in &entry.sent_paths {
                    if let Some(m) = self.scheduler.get_metrics_mut(prev_pid) {
                        m.record_loss_event(true);
                    }
                }
                let Some(target) = self.scheduler.select_sibling_path(&entry.sent_paths) else {
                    break;
                };
                let mut retransmit = entry.frame.clone();
                retransmit.flags |= STRIPE_FLAG_RETRANSMIT;
                if !entry.sent_paths.contains(&target) {
                    entry.sent_paths.push(target);
                }
                entry.last_sent_ms = now_ms;
                entry.retries = entry.retries.saturating_add(1);
                self.send_on_path(target, retransmit, true, now_ms);
            }
        }

        self.drain_deferred_sends();
    }

    pub(super) fn build_snapshot(&self) -> MultipathBondSnapshot {
        let weights: HashMap<PathId, f64> = self.scheduler.compute_weights().into_iter().collect();
        let active_paths = self.scheduler.healthy_paths();

        let mut paths: Vec<PathTelemetry> = self
            .paths
            .iter()
            .map(|(&pid, p)| PathTelemetry {
                path_id: pid,
                state: p.state,
                weight: weights.get(&pid).copied().unwrap_or(0.0),
                metrics: self.scheduler.get_metrics(pid).copied().unwrap_or_default(),
                bytes_sent: p.bytes_sent,
                frames_sent: p.frames_sent,
                bytes_received: p.bytes_received,
                frames_received: p.frames_received,
                retransmits_sent: p.retransmits_sent,
            })
            .collect();
        paths.sort_by_key(|p| p.path_id);

        MultipathBondSnapshot {
            active_paths,
            paths,
            total_bytes_sent: self.total_bytes_sent,
            total_bytes_received: self.total_bytes_received,
            total_frames_sent: self.total_frames_sent,
            total_frames_received: self.total_frames_received,
            redundant_copies_sent: self.redundant_copies_sent,
            duplicates_dropped_rx: self.reorder.duplicates_dropped(),
            retransmits_sent: self.retransmits_sent,
            failover_count: self.failover_count,
            inflight_frames: self.inflight.len(),
            buffered_reorder_frames: self.reorder.buffered_frames(),
            next_send_seq: self.next_send_seq,
            next_expected_recv_seq: self.reorder.next_expected_seq(),
        }
    }
}
