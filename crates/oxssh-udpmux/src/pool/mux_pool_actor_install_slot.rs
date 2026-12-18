use super::*;

impl MuxPoolActor {
    pub(super) fn install_slot(
        &mut self,
        idx: usize,
        mut reader: BoxRead,
        mut writer: BoxWrite,
    ) -> Result<oneshot::Receiver<()>> {
        if idx >= self.slots.len() {
            return Err(OxError::Protocol(format!(
                "slot index {idx} out of bounds for pool size {}",
                self.slots.len()
            )));
        }

        // Cancel and cleanly close any previous link occupying this slot.
        if self.slots[idx].up || self.slots[idx].cancel_tx.is_some() {
            self.mark_slot_down(idx);
        }

        let (down_tx, down_rx) = oneshot::channel();
        let (cancel_tx, cancel_rx_writer) = watch::channel(false);
        let cancel_rx_reader = cancel_tx.subscribe();
        let (prio_tx, mut prio_rx) = mpsc::channel::<Bytes>(self.link_queue_depth);
        let (bulk_tx, mut bulk_rx) = mpsc::channel::<Bytes>(self.link_queue_depth);
        let queued = Arc::new(AtomicUsize::new(0));

        let slot = &mut self.slots[idx];
        slot.gen_id = slot.gen_id.wrapping_add(1);
        let gen_id = slot.gen_id;
        slot.prio_tx = Some(prio_tx);
        slot.bulk_tx = Some(bulk_tx);
        slot.up = true;
        slot.queued = queued.clone();
        slot.last_keepalive_sent = slot.sent;
        slot.down_tx = Some(down_tx);
        slot.cancel_tx = Some(cancel_tx);
        self.recount_up();

        // Spawn link writer task (strict priority: `prio_rx` always drains ahead of `bulk_rx`).
        let w_event_tx = self.event_tx.clone();
        let w_queued = queued;
        let mut w_cancel = cancel_rx_writer;
        tokio::spawn(async move {
            loop {
                let next_buf = tokio::select! {
                    biased;
                    res = w_cancel.changed() => {
                        if res.is_err() || *w_cancel.borrow() {
                            break;
                        }
                        continue;
                    }
                    maybe = prio_rx.recv() => maybe,
                    maybe = bulk_rx.recv() => maybe,
                };
                let Some(buf) = next_buf else {
                    break;
                };
                let write_res = tokio::select! {
                    biased;
                    res = w_cancel.changed() => {
                        if res.is_err() || *w_cancel.borrow() {
                            break;
                        }
                        continue;
                    }
                    res = writer.write_all(&buf) => res,
                };
                w_queued.fetch_sub(1, Ordering::Relaxed);
                if let Err(e) = write_res {
                    debug!(link = idx, gen_id, error = %e, "mux link write failed");
                    break;
                }
                if prio_rx.is_empty() && bulk_rx.is_empty() {
                    let flush_res = tokio::select! {
                        biased;
                        res = w_cancel.changed() => {
                            if res.is_err() || *w_cancel.borrow() {
                                break;
                            }
                            continue;
                        }
                        res = writer.flush() => res,
                    };
                    if let Err(e) = flush_res {
                        debug!(link = idx, gen_id, error = %e, "mux link flush failed");
                        break;
                    }
                }
            }
            let _ = w_event_tx.send(LinkEvent::Down { idx, gen_id });
        });

        // Spawn link reader task.
        let r_event_tx = self.event_tx.clone();
        let r_inbound = self.inbound_tx.clone();
        let r_telemetry = self.telemetry_tx.clone();
        let r_shared = self.shared.clone();
        let max_inbound_payload = self.max_inbound_payload;
        let mut r_cancel = cancel_rx_reader;
        tokio::spawn(async move {
            loop {
                let read_res = tokio::select! {
                    biased;
                    res = r_cancel.changed() => {
                        if res.is_err() || *r_cancel.borrow() {
                            break;
                        }
                        continue;
                    }
                    res = read_frame_bounded(&mut reader, max_inbound_payload) => res,
                };
                match read_res {
                    Ok(frame) => {
                        r_shared.record_rx(&frame);
                        if kind_of(frame.kind) == KIND_TELEMETRY {
                            if let Ok(tel) = MuxTelemetry::decode(&frame.payload) {
                                r_telemetry.send_replace(tel);
                            } else {
                                debug!(
                                    link = idx,
                                    len = frame.payload.len(),
                                    "ignoring non-standard KIND_TELEMETRY payload"
                                );
                            }
                            continue;
                        }
                        let delivered = tokio::select! {
                            biased;
                            res = r_cancel.changed() => {
                                if res.is_err() || *r_cancel.borrow() {
                                    break;
                                }
                                continue;
                            }
                            res = r_inbound.send(frame) => res,
                        };
                        if delivered.is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        debug!(link = idx, gen_id, error = %e, "mux link read ended");
                        break;
                    }
                }
            }
            let _ = r_event_tx.send(LinkEvent::Down { idx, gen_id });
        });

        Ok(down_rx)
    }

    pub(super) fn mark_slot_down(&mut self, idx: usize) {
        let slot = &mut self.slots[idx];
        slot.up = false;
        slot.prio_tx = None;
        slot.bulk_tx = None;
        if let Some(cancel) = slot.cancel_tx.take() {
            let _ = cancel.send(true);
        }
        if let Some(down_tx) = slot.down_tx.take() {
            let _ = down_tx.send(());
        }
        self.recount_up();
    }

    pub(super) fn teardown_all_slots(&mut self) {
        for idx in 0..self.slots.len() {
            self.mark_slot_down(idx);
        }
    }

    pub(super) fn recount_up(&self) {
        let up = self.slots.iter().filter(|s| s.up).count();
        self.shared.up_count.store(up, Ordering::Relaxed);
    }

    /// Select the least-queued up link slot (preferring lowest active queue depth and
    /// highest channel `tx.capacity()`, breaking ties round-robin starting at `self.next_slot`)
    /// so stalled or congested TCP links are skipped immediately.
    pub(super) fn select_least_queued_slot(
        &self,
        is_prio: bool,
        excluded: &[bool; MAX_SLOTS as usize],
    ) -> Option<usize> {
        let len = self.slots.len();
        if len == 0 {
            return None;
        }
        let start = self.next_slot % len;
        let mut best: Option<(usize, usize, usize)> = None; // (idx, load, capacity)

        for probe in 0..len {
            let idx = (start + probe) % len;
            if excluded[idx] || !self.slots[idx].up {
                continue;
            }
            let tx = if is_prio {
                self.slots[idx].prio_tx.as_ref()
            } else {
                self.slots[idx].bulk_tx.as_ref()
            };
            let Some(tx) = tx else {
                continue;
            };
            let cap = tx.capacity();
            if cap == 0 {
                continue;
            }
            let load = self.slots[idx].queued.load(Ordering::Relaxed);
            let better = match best {
                None => true,
                Some((_, best_load, best_cap)) => {
                    load < best_load || (load == best_load && cap > best_cap)
                }
            };
            if better {
                best = Some((idx, load, cap));
                // Fast-path exit: an idle link with full capacity is optimal!
                if load == 0 && cap >= self.link_queue_depth {
                    break;
                }
            }
        }

        best.map(|(idx, _, _)| idx)
    }
}
