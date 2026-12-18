use super::*;

impl MuxPoolActor {
    pub(super) async fn run(
        mut self,
        mut priority_rx: mpsc::Receiver<OutboundFrame>,
        mut bulk_rx: mpsc::Receiver<OutboundFrame>,
        mut ctrl_rx: mpsc::Receiver<PoolCmd>,
        mut event_rx: mpsc::UnboundedReceiver<LinkEvent>,
    ) {
        let mut keepalive_timer = if self.enable_keepalives && !self.keepalive_interval.is_zero() {
            let step = (self.keepalive_interval / (self.slots.len() as u32).max(1))
                .max(Duration::from_millis(5));
            let mut iv = tokio::time::interval_at(Instant::now() + step, step);
            iv.set_missed_tick_behavior(MissedTickBehavior::Skip);
            Some(iv)
        } else {
            None
        };

        let mut telemetry_timer = if !self.telemetry_interval.is_zero() {
            let step = self.telemetry_interval.max(Duration::from_millis(10));
            let mut iv = tokio::time::interval_at(Instant::now() + step, step);
            iv.set_missed_tick_behavior(MissedTickBehavior::Skip);
            Some(iv)
        } else {
            None
        };

        let mut stats_timer = tokio::time::interval_at(
            Instant::now() + Duration::from_millis(50),
            Duration::from_millis(50),
        );
        stats_timer.set_missed_tick_behavior(MissedTickBehavior::Skip);

        let mut ctrl_closed = false;
        let mut prio_closed = false;
        let mut bulk_closed = false;

        loop {
            if ctrl_closed && prio_closed && bulk_closed {
                break;
            }

            tokio::select! {
                biased;

                maybe_cmd = ctrl_rx.recv(), if !ctrl_closed => {
                    match maybe_cmd {
                        Some(PoolCmd::Shutdown) => {
                            self.teardown_all_slots();
                            self.publish_stats();
                            break;
                        }
                        Some(PoolCmd::FlushStats(reply)) => {
                            while let Ok(frame) = priority_rx.try_recv() {
                                self.dispatch_least_queued(frame);
                            }
                            while let Ok(frame) = bulk_rx.try_recv() {
                                while let Ok(prio) = priority_rx.try_recv() {
                                    self.dispatch_least_queued(prio);
                                }
                                self.dispatch_least_queued(frame);
                            }
                            let snap = self.snapshot_stats();
                            self.stats_tx.send_replace(snap);
                            let _ = reply.send(snap);
                        }
                        Some(cmd) => self.handle_cmd(cmd),
                        None => {
                            ctrl_closed = true;
                        }
                    }
                }

                Some(ev) = event_rx.recv() => {
                    self.handle_event(ev);
                }

                // Strict interactive priority: always drain port_idx == 0 ahead of port_idx != 0.
                maybe_frame = priority_rx.recv(), if !prio_closed => {
                    match maybe_frame {
                        Some(frame) => {
                            self.dispatch_least_queued(frame);
                            for _ in 1..DISPATCH_BURST_LIMIT {
                                match priority_rx.try_recv() {
                                    Ok(next) => self.dispatch_least_queued(next),
                                    Err(mpsc::error::TryRecvError::Empty) => break,
                                    Err(mpsc::error::TryRecvError::Disconnected) => {
                                        prio_closed = true;
                                        break;
                                    }
                                }
                            }
                        }
                        None => {
                            prio_closed = true;
                        }
                    }
                }

                maybe_bulk = bulk_rx.recv(), if !bulk_closed => {
                    match maybe_bulk {
                        Some(frame) => {
                            self.dispatch_least_queued(frame);
                            for _ in 1..DISPATCH_BURST_LIMIT {
                                // Preempt bulk burst immediately if interactive traffic arrives.
                                if !prio_closed {
                                    while let Ok(prio) = priority_rx.try_recv() {
                                        self.dispatch_least_queued(prio);
                                    }
                                }
                                match bulk_rx.try_recv() {
                                    Ok(next) => self.dispatch_least_queued(next),
                                    Err(mpsc::error::TryRecvError::Empty) => break,
                                    Err(mpsc::error::TryRecvError::Disconnected) => {
                                        bulk_closed = true;
                                        break;
                                    }
                                }
                            }
                        }
                        None => {
                            bulk_closed = true;
                        }
                    }
                }

                _ = async {
                    match keepalive_timer.as_mut() {
                        Some(iv) => { iv.tick().await; }
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    self.tick_keepalive();
                }

                _ = async {
                    match telemetry_timer.as_mut() {
                        Some(iv) => { iv.tick().await; }
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    self.maybe_emit_telemetry(false);
                }

                _ = stats_timer.tick() => {
                    self.publish_stats();
                }
            }
        }

        self.teardown_all_slots();
        self.publish_stats();
    }

    pub(super) fn handle_cmd(&mut self, cmd: PoolCmd) {
        match cmd {
            PoolCmd::InstallLink {
                idx,
                reader,
                writer,
                down_reply,
            } => {
                let res = self.install_slot(idx, reader, writer);
                let _ = down_reply.send(res);
                self.publish_stats();
            }
            PoolCmd::SendOn { idx, frame, reply } => {
                let ok = self.send_on_slot(idx, &frame);
                let _ = reply.send(ok);
                self.publish_stats();
            }
            PoolCmd::Broadcast { frame, reply } => {
                let mut delivered = 0usize;
                for idx in 0..self.slots.len() {
                    if self.send_on_slot(idx, &frame) {
                        delivered += 1;
                    }
                }
                let _ = reply.send(delivered);
                self.publish_stats();
            }
            PoolCmd::SetMaxFrame(n) => {
                self.max_frame = n.max(HEADER_LEN);
            }
            PoolCmd::FlushStats(reply) => {
                let snap = self.snapshot_stats();
                self.stats_tx.send_replace(snap);
                let _ = reply.send(snap);
            }
            PoolCmd::EmitTelemetry(reply) => {
                let sent = self.emit_telemetry_now();
                let _ = reply.send(sent);
            }
            PoolCmd::Shutdown => {
                self.teardown_all_slots();
                self.publish_stats();
            }
        }
    }

    pub(super) fn handle_event(&mut self, ev: LinkEvent) {
        match ev {
            LinkEvent::Down { idx, gen_id } => {
                if let Some(slot) = self.slots.get_mut(idx)
                    && slot.gen_id == gen_id
                {
                    self.mark_slot_down(idx);
                    self.publish_stats();
                    self.maybe_emit_telemetry(true);
                }
            }
        }
    }
}
