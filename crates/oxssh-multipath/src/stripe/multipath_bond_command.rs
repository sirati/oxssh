use super::*;

impl MultipathBond {
    /// Returns `true` if the actor should shut down.
    pub(super) fn handle_command(&mut self, cmd: BondCmd) -> bool {
        match cmd {
            BondCmd::AddPath {
                path_id,
                metrics,
                standby,
                tx,
                reply,
            } => {
                let had_healthy = !self.scheduler.healthy_paths().is_empty();
                let state = if !metrics.healthy || standby {
                    PathState::Standby
                } else {
                    PathState::Active
                };
                self.scheduler.set_path_standby(path_id, standby);
                self.scheduler.update_metrics(path_id, metrics);
                self.paths.insert(
                    path_id,
                    AttachedPath {
                        tx: Some(tx),
                        outbound_queue: VecDeque::new(),
                        state,
                        bytes_sent: 0,
                        frames_sent: 0,
                        bytes_received: 0,
                        frames_received: 0,
                        retransmits_sent: 0,
                    },
                );
                // If we were in total blackout and a healthy path just arrived, kick inflight frames!
                self.publish_standby_active();
                if !had_healthy && metrics.healthy {
                    let now_ms = self.now_ms();
                    self.retransmit_orphaned_inflight(now_ms);
                    self.drain_deferred_sends();
                }
                let _ = reply.send(Ok(()));
                false
            }
            BondCmd::SetPathStandby {
                path_id,
                standby,
                reply,
            } => {
                let res = if let Some(path) = self.paths.get_mut(&path_id) {
                    self.scheduler.set_path_standby(path_id, standby);
                    if path.state != PathState::Dead && path.state != PathState::Degraded {
                        path.state = if standby {
                            PathState::Standby
                        } else {
                            PathState::Active
                        };
                    }
                    self.publish_standby_active();
                    Ok(())
                } else {
                    Err(OxError::Transport(format!("unknown path {path_id}")))
                };
                let _ = reply.send(res);
                false
            }
            BondCmd::SetPathStalled { path_id, stalled, reply } => {
                let now_ms = self.now_ms();
                let _ = reply.send(self.apply_path_stalled(path_id, stalled, now_ms));
                false
            }
            BondCmd::SetAutoStandbyOnInbound { enabled, reply } => {
                self.auto_standby_on_inbound = enabled;
                let _ = reply.send(());
                false
            }
            BondCmd::SetNonStandbyStalled { stalled, reply } => {
                let now_ms = self.now_ms();
                self.apply_non_standby_stalled(stalled, now_ms);
                let _ = reply.send(());
                false
            }
            BondCmd::EmitAck { reply } => {
                let now_ms = self.now_ms();
                self.emit_ack(now_ms);
                let _ = reply.send(());
                false
            }
            BondCmd::RemovePath { path_id, reply } => {
                let now_ms = self.now_ms();
                self.handle_path_failure(path_id, now_ms);
                self.paths.remove(&path_id);
                self.scheduler.remove_path(path_id);
                if self.auto_standby_on_inbound && self.scheduler.healthy_paths().is_empty() {
                    self.apply_non_standby_stalled(false, now_ms);
                }
                self.publish_standby_active();
                let _ = reply.send(Ok(()));
                false
            }
            BondCmd::MarkPathDead { path_id, reply } => {
                let now_ms = self.now_ms();
                self.handle_path_failure(path_id, now_ms);
                let _ = reply.send(Ok(()));
                false
            }
            BondCmd::UpdateMetrics {
                path_id,
                mut metrics,
                reply,
            } => {
                let res = if let Some(path) = self.paths.get_mut(&path_id) {
                    if path.tx.is_none() {
                        Ok(())
                    } else if path.state == PathState::Degraded {
                        metrics.healthy = false;
                        self.scheduler.update_metrics(path_id, metrics);
                        Ok(())
                    } else if !metrics.healthy {
                        let now_ms = self.now_ms();
                        self.handle_path_failure(path_id, now_ms);
                        Ok(())
                    } else {
                        let had_healthy = !self.scheduler.healthy_paths().is_empty();
                        path.state = if self.scheduler.is_path_standby(path_id) {
                            PathState::Standby
                        } else {
                            PathState::Active
                        };
                        // Count each outstanding stripe once per path, including
                        // retransmits. A QUIC sample cannot see this actor's ACKs.
                        metrics.inflight_bytes = self
                            .inflight
                            .values()
                            .filter(|entry| entry.sent_paths.contains(&path_id))
                            .map(|entry| entry.frame.payload.len() as u64)
                            .sum();
                        self.scheduler.update_metrics(path_id, metrics);
                        self.publish_standby_active();
                        if !had_healthy {
                            let now_ms = self.now_ms();
                            self.retransmit_orphaned_inflight(now_ms);
                            self.drain_deferred_sends();
                        }
                        Ok(())
                    }
                } else {
                    Err(OxError::Transport(format!("unknown path {path_id}")))
                };
                let _ = reply.send(res);
                false
            }
            BondCmd::SetPolicy { policy, reply } => {
                self.scheduler.set_policy(policy);
                let _ = reply.send(());
                false
            }
            BondCmd::Send(pending) => {
                let len = pending.payload.len();
                let limit = if self.cfg.enable_ack_retransmit {
                    MAX_FRAME_BYTES.min(self.cfg.max_inflight_bytes)
                } else {
                    MAX_FRAME_BYTES
                };
                if len > limit {
                    let _ = pending.reply.send(Err(OxError::FrameTooLarge {
                        actual: len,
                        max: limit,
                    }));
                } else if self.can_accept_inflight(len) {
                    let res = self.execute_send(
                        pending.stream_id,
                        pending.class,
                        pending.payload,
                        pending.flags,
                    );
                    let _ = pending.reply.send(res);
                } else if self.deferred_sends.len() >= self.cfg.max_inflight_frames
                    || self.deferred_bytes.saturating_add(len) > self.cfg.max_inflight_bytes
                {
                    let _ = pending.reply.send(Err(OxError::RateLimited(
                        "multipath send backlog full".into(),
                    )));
                } else {
                    self.deferred_bytes += len;
                    self.deferred_sends.push_back(pending);
                }
                false
            }
            BondCmd::Snapshot { reply } => {
                let _ = reply.send(self.build_snapshot());
                false
            }
            BondCmd::Shutdown { reply } => {
                let _ = reply.send(());
                true
            }
        }
    }

    pub(super) fn can_accept_inflight(&self, payload_len: usize) -> bool {
        if !self.cfg.enable_ack_retransmit {
            return true;
        }
        self.inflight.len() < self.cfg.max_inflight_frames
            && self.inflight_bytes.saturating_add(payload_len) <= self.cfg.max_inflight_bytes
    }

    pub(super) fn drain_deferred_sends(&mut self) {
        while let Some(front) = self.deferred_sends.front() {
            if !self.can_accept_inflight(front.payload.len()) {
                break;
            }
            if let Some(pending) = self.deferred_sends.pop_front() {
                self.deferred_bytes -= pending.payload.len();
                let res = self.execute_send(
                    pending.stream_id,
                    pending.class,
                    pending.payload,
                    pending.flags,
                );
                let _ = pending.reply.send(res);
            }
        }
    }

    pub(super) fn execute_send(
        &mut self,
        stream_id: u32,
        class: TrafficClass,
        payload: Bytes,
        extra_flags: u8,
    ) -> Result<u64> {
        let Some(decision) = self.scheduler.select(class, payload.len()) else {
            return Err(OxError::Transport(
                "no healthy multipath routes available".into(),
            ));
        };

        let seq = self.next_send_seq;
        self.next_send_seq += 1;

        let now_us = self.now_us();
        let now_ms = now_us / 1000;

        let (flags, target_paths) = match decision {
            ScheduleDecision::Primary(pid) => (extra_flags, vec![pid]),
            ScheduleDecision::Redundant(pids) => {
                if pids.len() > 1 {
                    self.redundant_copies_sent += (pids.len() - 1) as u64;
                }
                (extra_flags | STRIPE_FLAG_REDUNDANT, pids)
            }
        };

        let frame = StripeFrame {
            stripe_seq: seq,
            stream_id,
            flags,
            payload,
        };

        // Keep inflight bounded even in unidirectional mode (`enable_ack_retransmit == false`).
        if !self.cfg.enable_ack_retransmit {
            while self.inflight.len() >= self.cfg.max_inflight_frames
                || self.inflight_bytes.saturating_add(frame.payload.len())
                    > self.cfg.max_inflight_bytes
            {
                if let Some((&oldest_seq, _)) = self.inflight.first_key_value() {
                    if let Some(removed) = self.inflight.remove(&oldest_seq) {
                        self.inflight_bytes = self
                            .inflight_bytes
                            .saturating_sub(removed.frame.payload.len());
                    }
                } else {
                    break;
                }
            }
        }

        self.inflight_bytes += frame.payload.len();
        self.inflight.insert(
            seq,
            InflightEntry {
                frame: frame.clone(),
                class,
                sent_paths: target_paths.clone(),
                first_sent_us: now_us,
                last_sent_ms: now_ms,
                retries: 0,
            },
        );

        for pid in target_paths {
            self.send_on_path(pid, frame.clone(), false, now_ms);
        }

        Ok(seq)
    }
}
