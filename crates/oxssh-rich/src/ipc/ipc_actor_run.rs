use super::*;

impl<S: AsyncRead + AsyncWrite + Unpin> IpcActor<S> {
    pub(super) async fn run(mut self) {
        loop {
            if self.inbound_tx.as_ref().is_none_or(|tx| tx.is_closed()) {
                self.inbound_closed = true;
                self.inbound_tx = None;
            }
            if self.cmd_closed && self.write_shutdown_done && (self.read_eof || self.inbound_closed)
            {
                break;
            }

            let event = if self.stashed_inbound.is_some() {
                if let Some(inbound_tx) = self.inbound_tx.clone() {
                    // Pause socket reads until the bounded inbound channel accepts the stashed frame,
                    // while continuing to flush outbound writes and accept outbound commands.
                    tokio::select! {
                        biased;
                        permit = inbound_tx.reserve() => {
                            match permit {
                                Ok(permit) => {
                                    if let Some(frame) = self.stashed_inbound.take() {
                                        permit.send(Ok(frame));
                                    }
                                }
                                Err(_) => {
                                    self.inbound_closed = true;
                                    self.inbound_tx = None;
                                    self.stashed_inbound = None;
                                }
                            }
                            continue;
                        }
                        ev = self.poll_reactor_step(false) => ev,
                    }
                } else {
                    self.inbound_closed = true;
                    self.stashed_inbound = None;
                    continue;
                }
            } else {
                self.poll_reactor_step(true).await
            };

            match event {
                ReactorEvent::InboundFrame(frame) => {
                    self.handle_inbound_frame(frame);
                }
                ReactorEvent::InboundEof => {
                    self.read_eof = true;
                    // Close the inbound receiver channel immediately so `recv()` observes clean EOF
                    // even while the local write half remains open.
                    self.inbound_tx = None;
                    self.inbound_closed = true;
                    // No further Credit or ObjCommitted can arrive once the peer closes.
                    self.fail_pending_bulk_and_commits();
                    if self.cmd_closed && self.write_shutdown_done {
                        break;
                    }
                }
                ReactorEvent::Command(Some(cmd)) => {
                    self.handle_command(cmd);
                }
                ReactorEvent::Command(None) => {
                    self.cmd_closed = true;
                    self.write_eof_requested = true;
                    self.fail_pending_bulk();
                }
                ReactorEvent::WriteShutdownDone => {
                    self.write_shutdown_done = true;
                    for ack in self.shutdown_acks.drain(..) {
                        let _ = ack.send(Ok(()));
                    }
                    if self.cmd_closed && (self.read_eof || self.inbound_closed) {
                        break;
                    }
                }
                ReactorEvent::IoError(err) => {
                    tracing::debug!(error = %err, "rich IPC stream I/O error");
                    self.fail_all_with_error(RichError::Io(err));
                    break;
                }
                ReactorEvent::ProtocolError(err) => {
                    tracing::warn!(error = %err, "rich IPC protocol error");
                    self.fail_all_with_error(err);
                    break;
                }
            }
        }
    }

    pub(super) async fn poll_reactor_step(&mut self, allow_read: bool) -> ReactorEvent {
        poll_fn(|cx| {
            // 1. Drain outbound `write_buf` and flush/shutdown if requested.
            while !self.write_buf.is_empty() {
                match Pin::new(&mut self.stream).poll_write(cx, &self.write_buf) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(ReactorEvent::IoError(std::io::Error::new(
                            std::io::ErrorKind::WriteZero,
                            "write returned 0 bytes on rich IPC stream",
                        )));
                    }
                    Poll::Ready(Ok(n)) => {
                        self.write_buf.advance(n);
                        self.needs_flush = true;
                    }
                    Poll::Ready(Err(err)) => return Poll::Ready(ReactorEvent::IoError(err)),
                    Poll::Pending => break,
                }
            }

            if self.write_buf.is_empty() && self.needs_flush {
                match Pin::new(&mut self.stream).poll_flush(cx) {
                    Poll::Ready(Ok(())) => {
                        self.needs_flush = false;
                    }
                    Poll::Ready(Err(err)) => return Poll::Ready(ReactorEvent::IoError(err)),
                    Poll::Pending => {}
                }
            }

            if self.write_buf.is_empty()
                && !self.needs_flush
                && self.write_eof_requested
                && !self.write_shutdown_done
            {
                match Pin::new(&mut self.stream).poll_shutdown(cx) {
                    Poll::Ready(Ok(())) => return Poll::Ready(ReactorEvent::WriteShutdownDone),
                    Poll::Ready(Err(err))
                        if matches!(
                            err.kind(),
                            std::io::ErrorKind::NotConnected | std::io::ErrorKind::BrokenPipe
                        ) =>
                    {
                        return Poll::Ready(ReactorEvent::WriteShutdownDone);
                    }
                    Poll::Ready(Err(err)) => return Poll::Ready(ReactorEvent::IoError(err)),
                    Poll::Pending => {}
                }
            }

            // 2. Check buffered inbound bytes before issuing a new syscall.
            if allow_read && !self.read_eof {
                if let Some(res) =
                    try_extract_frame(&mut self.read_buf, &mut self.expected_frame_len)
                {
                    return match res {
                        Ok(frame) => Poll::Ready(ReactorEvent::InboundFrame(frame)),
                        Err(err) => Poll::Ready(ReactorEvent::ProtocolError(err)),
                    };
                }

                // Loop poll_read until we assemble a frame, hit EOF/error, or register waker via Pending.
                let mut tmp = [0u8; READ_SCRATCH_BYTES];
                loop {
                    let mut rbuf = ReadBuf::new(&mut tmp);
                    match Pin::new(&mut self.stream).poll_read(cx, &mut rbuf) {
                        Poll::Ready(Ok(())) => {
                            let n = rbuf.filled().len();
                            if n == 0 {
                                if self.read_buf.is_empty() {
                                    return Poll::Ready(ReactorEvent::InboundEof);
                                }
                                return Poll::Ready(ReactorEvent::ProtocolError(
                                    RichError::UnexpectedEof,
                                ));
                            }
                            self.read_buf.extend_from_slice(rbuf.filled());
                            if let Some(res) =
                                try_extract_frame(&mut self.read_buf, &mut self.expected_frame_len)
                            {
                                return match res {
                                    Ok(frame) => Poll::Ready(ReactorEvent::InboundFrame(frame)),
                                    Err(err) => Poll::Ready(ReactorEvent::ProtocolError(err)),
                                };
                            }
                        }
                        Poll::Ready(Err(err)) => return Poll::Ready(ReactorEvent::IoError(err)),
                        Poll::Pending => break,
                    }
                }
            }

            // 3. Poll outbound commands when `write_buf` has headroom.
            if !self.cmd_closed && self.write_buf.len() < MAX_WRITE_BUF_BYTES {
                match self.cmd_rx.poll_recv(cx) {
                    Poll::Ready(cmd) => return Poll::Ready(ReactorEvent::Command(cmd)),
                    Poll::Pending => {}
                }
            }

            Poll::Pending
        })
        .await
    }

    pub(super) fn handle_inbound_frame(&mut self, frame: RichFrame) {
        match &frame.record {
            RichRecord::Credit { add_bytes } => {
                self.credit_gate.add_credit(*add_bytes);
                self.drain_pending_bulk();
                let _ = self.credit_tx.send(self.credit_gate.snapshot());
                return;
            }
            RichRecord::Stats {
                tx_bytes,
                rx_bytes,
                srtt_ms,
                loss_ppm,
                inflight_bytes,
            } => {
                let _ = self.stats_tx.send(Some(SessionStats {
                    tx_bytes: *tx_bytes,
                    rx_bytes: *rx_bytes,
                    srtt_ms: *srtt_ms,
                    loss_ppm: *loss_ppm,
                    inflight_bytes: *inflight_bytes,
                }));
            }
            RichRecord::ObjCommitted {
                obj_id,
                ok,
                message,
            } => {
                let commit = ObjectCommit {
                    obj_id: *obj_id,
                    ok: *ok,
                    message: message.clone(),
                };
                self.completed_commits.insert(*obj_id, commit.clone());
                if let Some(waiters) = self.commit_waiters.remove(obj_id) {
                    for tx in waiters {
                        let _ = tx.send(Ok(commit.clone()));
                    }
                }
                // Best-effort forward to `recv()` without stalling `Credit` / `wait_obj_committed`.
                if let Some(tx) = &self.inbound_tx {
                    match tx.try_send(Ok(frame)) {
                        Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => {}
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            self.inbound_closed = true;
                            self.inbound_tx = None;
                        }
                    }
                }
                return;
            }
            _ => {}
        }

        let Some(tx) = &self.inbound_tx else {
            return;
        };
        match tx.try_send(Ok(frame)) {
            Ok(()) => {}
            Err(mpsc::error::TrySendError::Full(Ok(frame))) => {
                self.stashed_inbound = Some(frame);
            }
            Err(mpsc::error::TrySendError::Full(Err(_))) => {}
            Err(mpsc::error::TrySendError::Closed(_)) => {
                self.inbound_closed = true;
                self.inbound_tx = None;
            }
        }
    }
}
