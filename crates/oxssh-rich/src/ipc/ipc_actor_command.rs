use super::*;

impl<S: AsyncRead + AsyncWrite + Unpin> IpcActor<S> {
    pub(super) fn handle_command(&mut self, cmd: ActorCmd) {
        match cmd {
            ActorCmd::Send { flags, record, ack } => {
                if self.write_eof_requested || self.write_shutdown_done {
                    let _ = ack.send(Err(RichError::ChannelClosed));
                    return;
                }

                // Pre-check frame size and invariants without allocating before queuing.
                if let Err(err) = validate_record_wire_size(&record) {
                    let _ = ack.send(Err(err));
                    return;
                }

                if self.enforce_tx_credit {
                    match &record {
                        RichRecord::ObjData { obj_id, bytes, .. } => {
                            let cost = bytes.len() as u64;
                            let obj_id = *obj_id;
                            if self.pending_bulk.is_empty() && self.credit_gate.can_consume(cost) {
                                let _ = self.credit_gate.try_consume(cost);
                                let _ = self.credit_tx.send(self.credit_gate.snapshot());
                                self.enqueue_encoded_frame(flags, record, ack);
                            } else if self.read_eof {
                                let _ = ack.send(Err(RichError::ChannelClosed));
                            } else {
                                *self.pending_bulk_counts.entry(obj_id).or_insert(0) += 1;
                                self.pending_bulk.push_back(PendingBulkTx {
                                    flags,
                                    record,
                                    cost,
                                    obj_id,
                                    is_data: true,
                                    ack,
                                });
                            }
                            return;
                        }
                        RichRecord::ObjEnd { obj_id, .. }
                            if self.pending_bulk_counts.get(obj_id).copied().unwrap_or(0) > 0 =>
                        {
                            let obj_id = *obj_id;
                            if self.read_eof {
                                let _ = ack.send(Err(RichError::ChannelClosed));
                            } else {
                                self.pending_bulk.push_back(PendingBulkTx {
                                    flags,
                                    record,
                                    cost: 0,
                                    obj_id,
                                    is_data: false,
                                    ack,
                                });
                            }
                            return;
                        }
                        _ => {}
                    }
                }

                self.enqueue_encoded_frame(flags, record, ack);
            }
            ActorCmd::WaitCommit { obj_id, reply } => {
                if let Some(commit) = self.completed_commits.get(&obj_id).cloned() {
                    let _ = reply.send(Ok(commit));
                } else if self.read_eof {
                    let _ = reply.send(Err(RichError::ChannelClosed));
                } else {
                    self.commit_waiters.entry(obj_id).or_default().push(reply);
                }
            }
            ActorCmd::Shutdown { ack } => {
                self.write_eof_requested = true;
                self.fail_pending_bulk();
                if self.write_shutdown_done {
                    let _ = ack.send(Ok(()));
                } else {
                    self.shutdown_acks.push(ack);
                }
            }
        }
    }

    pub(super) fn drain_pending_bulk(&mut self) {
        while let Some(front) = self.pending_bulk.front() {
            if front.cost > 0 && !self.credit_gate.can_consume(front.cost) {
                break;
            }
            let item = self.pending_bulk.pop_front().expect("front exists");
            if item.cost > 0 {
                let _ = self.credit_gate.try_consume(item.cost);
            }
            if item.is_data
                && let Some(cnt) = self.pending_bulk_counts.get_mut(&item.obj_id)
            {
                *cnt = cnt.saturating_sub(1);
                if *cnt == 0 {
                    self.pending_bulk_counts.remove(&item.obj_id);
                }
            }
            self.enqueue_encoded_frame(item.flags, item.record, item.ack);
        }
    }

    pub(super) fn enqueue_encoded_frame(
        &mut self,
        flags: u16,
        record: RichRecord,
        ack: oneshot::Sender<Result<()>>,
    ) {
        let seq = self.next_seq;
        let frame = RichFrame::with_flags(seq, flags, record);
        match encode_rich_frame_into(&frame, &mut self.write_buf) {
            Ok(()) => {
                self.next_seq = self.next_seq.wrapping_add(1);
                let _ = ack.send(Ok(()));
            }
            Err(err) => {
                let _ = ack.send(Err(err));
            }
        }
    }

    pub(super) fn fail_pending_bulk(&mut self) {
        while let Some(item) = self.pending_bulk.pop_front() {
            let _ = item.ack.send(Err(RichError::ChannelClosed));
        }
        self.pending_bulk_counts.clear();
    }

    pub(super) fn fail_pending_bulk_and_commits(&mut self) {
        self.fail_pending_bulk();
        for (_, waiters) in self.commit_waiters.drain() {
            for tx in waiters {
                let _ = tx.send(Err(RichError::ChannelClosed));
            }
        }
    }

    pub(super) fn fail_all_with_error(&mut self, err: RichError) {
        self.fail_pending_bulk_and_commits();
        for ack in self.shutdown_acks.drain(..) {
            let _ = ack.send(Err(RichError::ChannelClosed));
        }
        if let Some(tx) = self.inbound_tx.take() {
            let _ = tx.try_send(Err(err));
        }
        self.inbound_closed = true;
    }
}

pub(super) fn try_extract_frame(
    buf: &mut BytesMut,
    expected_len: &mut Option<usize>,
) -> Option<Result<RichFrame>> {
    if expected_len.is_none() {
        if buf.len() < RICH_FRAME_PREFIX_BYTES {
            return None;
        }
        let body_len = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        if body_len > MAX_RICH_RECORD_BYTES {
            return Some(Err(RichError::RecordTooLarge {
                len: body_len,
                max: MAX_RICH_RECORD_BYTES,
            }));
        }
        if body_len < RICH_FRAME_HEADER_BYTES {
            return Some(Err(RichError::TruncatedFrame {
                expected: RICH_FRAME_HEADER_BYTES,
                actual: body_len,
            }));
        }
        *expected_len = Some(body_len);
    }

    let body_len = (*expected_len)?;
    let total = RICH_FRAME_PREFIX_BYTES + body_len;
    if buf.len() < total {
        return None;
    }

    *expected_len = None;
    let raw = buf.split_to(total);
    Some(decode_rich_frame(&raw[RICH_FRAME_PREFIX_BYTES..]))
}
