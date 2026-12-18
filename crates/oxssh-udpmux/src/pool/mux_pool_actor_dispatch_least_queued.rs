use super::*;

impl MuxPoolActor {
    pub(super) fn dispatch_least_queued(&mut self, frame: Frame) {
        let Ok(encoded) = frame.encode() else {
            self.oversize += 1;
            self.dropped_full += 1;
            self.maybe_emit_telemetry(true);
            return;
        };

        self.peak_frame = self.peak_frame.max(encoded.len() as u64);

        if encoded.len() > self.max_frame {
            self.oversize += 1;
            if self.oversize % 256 == 1 {
                warn!(
                    size = encoded.len(),
                    max = self.max_frame,
                    count = self.oversize,
                    drop = self.drop_oversize,
                    "mux datagram exceeds single-segment frame budget"
                );
            }
            if self.drop_oversize {
                self.dropped_full += 1;
                self.maybe_emit_telemetry(true);
                return;
            }
        }

        let len = self.slots.len();
        let is_prio = frame.port_idx == 0
            || !matches!(
                kind_of(frame.kind),
                KIND_DATA | crate::frame::KIND_SEQUENCED
            );
        let mut excluded = [false; MAX_SLOTS as usize];

        while let Some(idx) = self.select_least_queued_slot(is_prio, &excluded) {
            excluded[idx] = true;
            let try_res = {
                let tx = if is_prio {
                    self.slots[idx].prio_tx.as_ref()
                } else {
                    self.slots[idx].bulk_tx.as_ref()
                };
                match tx {
                    Some(tx) => tx.try_send(encoded.clone()),
                    None => continue,
                }
            };
            match try_res {
                Ok(()) => {
                    self.next_slot = (idx + 1) % len;
                    let slot = &mut self.slots[idx];
                    slot.queued.fetch_add(1, Ordering::Relaxed);
                    if matches!(
                        kind_of(frame.kind),
                        KIND_DATA | crate::frame::KIND_SEQUENCED
                    ) {
                        slot.sent += 1;
                        self.sent += 1;
                        self.sent_bytes += frame.payload.len() as u64;
                    } else {
                        self.ctrl_sent += 1;
                    }
                    return;
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    continue;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    self.mark_slot_down(idx);
                    self.maybe_emit_telemetry(true);
                    continue;
                }
            }
        }

        self.dropped_full += 1;
        self.maybe_emit_telemetry(true);
        if self.dropped_full % 4096 == 1 {
            if self.shared.up_count.load(Ordering::Relaxed) == 0 {
                debug!(
                    dropped = self.dropped_full,
                    "all mux links down; dropping datagram"
                );
            } else {
                warn!(
                    dropped = self.dropped_full,
                    "all mux links saturated; dropping datagram"
                );
            }
        }
    }

    pub(super) fn send_on_slot(&mut self, idx: usize, frame: &Frame) -> bool {
        let Some(slot) = self.slots.get(idx) else {
            return false;
        };
        if !slot.up {
            return false;
        }
        let Ok(encoded) = frame.encode() else {
            return false;
        };
        let is_prio = frame.port_idx == 0
            || !matches!(
                kind_of(frame.kind),
                KIND_DATA | crate::frame::KIND_SEQUENCED
            );
        let try_res = match if is_prio {
            slot.prio_tx.as_ref()
        } else {
            slot.bulk_tx.as_ref()
        } {
            Some(tx) => tx.try_send(encoded),
            None => return false,
        };
        match try_res {
            Ok(()) => {
                self.slots[idx].queued.fetch_add(1, Ordering::Relaxed);
                if matches!(
                    kind_of(frame.kind),
                    KIND_DATA | crate::frame::KIND_SEQUENCED
                ) {
                    self.slots[idx].sent += 1;
                    self.sent += 1;
                    self.sent_bytes += frame.payload.len() as u64;
                } else {
                    self.ctrl_sent += 1;
                }
                true
            }
            Err(mpsc::error::TrySendError::Full(_)) => false,
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.mark_slot_down(idx);
                false
            }
        }
    }

    pub(super) fn compute_local_telemetry(&self) -> MuxTelemetry {
        let stall_threshold = (self.link_queue_depth / 2).max(1);
        let mut active_links = 0usize;
        let mut stalled_slots = 0usize;
        let mut max_queue_depth = 0usize;

        for slot in &self.slots {
            if !slot.up {
                continue;
            }
            active_links += 1;
            let q = slot.queued.load(Ordering::Relaxed);
            max_queue_depth = max_queue_depth.max(q);
            let prio_full = slot.prio_tx.as_ref().is_some_and(|tx| tx.capacity() == 0);
            let bulk_full = slot.bulk_tx.as_ref().is_some_and(|tx| tx.capacity() == 0);
            if q >= stall_threshold || prio_full || bulk_full {
                stalled_slots += 1;
            }
        }

        MuxTelemetry {
            dropped_full: self
                .dropped_full
                .saturating_add(self.shared.dropped_ingress_full.load(Ordering::Relaxed)),
            stalled_slots: stalled_slots.min(u16::MAX as usize) as u16,
            max_queue_depth: max_queue_depth.min(u16::MAX as usize) as u16,
            active_links: active_links.min(u16::MAX as usize) as u16,
        }
    }

    pub(super) fn emit_telemetry_now(&mut self) -> bool {
        let tel = self.compute_local_telemetry();
        self.local_telemetry_tx.send_replace(tel);
        if tel.active_links == 0 {
            return false;
        }
        let frame = tel.to_frame();
        let excluded = [false; MAX_SLOTS as usize];
        let Some(idx) = self.select_least_queued_slot(true, &excluded) else {
            return false;
        };
        if self.send_on_slot(idx, &frame) {
            self.last_sent_telemetry = tel;
            self.last_telemetry_sent_at = Some(Instant::now());
            true
        } else {
            false
        }
    }

    pub(super) fn maybe_emit_telemetry(&mut self, threshold_event: bool) {
        let tel = self.compute_local_telemetry();
        self.local_telemetry_tx.send_replace(tel);
        if tel.active_links == 0 {
            return;
        }
        if threshold_event {
            let significant = tel.dropped_full > self.last_sent_telemetry.dropped_full
                || tel.stalled_slots > self.last_sent_telemetry.stalled_slots
                || tel.active_links < self.last_sent_telemetry.active_links;
            if !significant {
                return;
            }
            if self
                .last_telemetry_sent_at
                .is_some_and(|t| t.elapsed() < TELEMETRY_THRESHOLD_COOLDOWN)
            {
                return;
            }
        }
        let frame = tel.to_frame();
        let excluded = [false; MAX_SLOTS as usize];
        if let Some(idx) = self.select_least_queued_slot(true, &excluded)
            && self.send_on_slot(idx, &frame)
        {
            self.last_sent_telemetry = tel;
            self.last_telemetry_sent_at = Some(Instant::now());
        }
    }

    pub(super) fn tick_keepalive(&mut self) {
        if self.slots.is_empty() {
            return;
        }
        let idx = self.keepalive_cursor;
        self.keepalive_cursor = (self.keepalive_cursor + 1) % self.slots.len();

        let slot = &mut self.slots[idx];
        if !slot.up {
            return;
        }
        if slot.sent != slot.last_keepalive_sent {
            // Link carried real data since its previous beat: skip keepalive.
            slot.last_keepalive_sent = slot.sent;
            return;
        }

        let _ = self.send_on_slot(idx, &Frame::keepalive());
    }
}

impl MuxPoolActor {
    pub(super) fn snapshot_stats(&self) -> MuxStats {
        let mut up_count = 0usize;
        let mut total_queued = 0usize;
        for slot in &self.slots {
            if slot.up {
                up_count += 1;
                total_queued += slot.queued.load(Ordering::Relaxed);
            }
        }
        let mean_queue = if up_count == 0 {
            0.0
        } else {
            total_queued as f64 / up_count as f64
        };
        MuxStats {
            total_slots: self.slots.len(),
            up_count,
            sent: self.sent,
            sent_bytes: self.sent_bytes,
            recv: self.shared.recv.load(Ordering::Relaxed),
            recv_bytes: self.shared.recv_bytes.load(Ordering::Relaxed),
            rx_any: self.shared.rx_any.load(Ordering::Relaxed),
            ctrl_sent: self.ctrl_sent,
            ctrl_recv: self.shared.ctrl_recv.load(Ordering::Relaxed),
            dropped_full: self.dropped_full,
            oversize: self.oversize,
            mean_queue,
            peak_frame: self.peak_frame,
            peak_frame_in: self.shared.peak_frame_in.load(Ordering::Relaxed),
        }
    }

    pub(super) fn publish_stats(&self) {
        self.stats_tx.send_replace(self.snapshot_stats());
        self.local_telemetry_tx
            .send_replace(self.compute_local_telemetry());
    }
}
