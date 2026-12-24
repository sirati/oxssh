use std::sync::atomic::AtomicBool;

use super::*;

fn notify_writer_stopped_by_peer(
    stopped_flag: &AtomicBool,
    event_tx: &mpsc::Sender<OxSessionEvent>,
    code: quinn::VarInt,
) {
    diag_debug1!(
        "OxQuic session send stream stopped by peer (error {code}); continuing read half."
    );
    debug!(
        error_code = code.into_inner(),
        "OxQuic session send stream stopped by peer"
    );
    stopped_flag.store(true, Ordering::Release);
    if let Err(mpsc::error::TrySendError::Full(ev)) =
        event_tx.try_send(OxSessionEvent::WriterStoppedByPeer)
    {
        let tx = event_tx.clone();
        tokio::spawn(async move {
            let _ = tx.send(ev).await;
        });
    }
}

enum StreamWriteOutcome {
    Done(Result<()>),
    EventChannelClosed,
}

async fn run_stream_write(
    fut: impl std::future::Future<Output = Result<()>>,
    conn: &quinn::Connection,
    event_tx: &mpsc::Sender<OxSessionEvent>,
) -> StreamWriteOutcome {
    tokio::select! {
        res = fut => StreamWriteOutcome::Done(res),
        reason = conn.closed() => StreamWriteOutcome::Done(Err(OxError::Io(io::Error::from(
            quinn::WriteError::ConnectionLost(reason),
        )))),
        _ = event_tx.closed() => StreamWriteOutcome::EventChannelClosed,
    }
}

pub(super) fn spawn_session_writer(
    writer: OxSessionWriter,
    conn: quinn::Connection,
    event_tx: mpsc::Sender<OxSessionEvent>,
    _write_timeout: Duration,
) -> (mpsc::Sender<SessionWriteCmd>, Arc<AtomicBool>) {
    let (write_tx, mut write_rx) = mpsc::channel::<SessionWriteCmd>(256);
    let writer_stopped = Arc::new(AtomicBool::new(false));
    let stopped_flag = Arc::clone(&writer_stopped);
    tokio::spawn(async move {
        let mut writer = Some(writer);
        let mut finished = false;
        loop {
            let cmd = tokio::select! {
                biased;
                maybe_cmd = write_rx.recv() => {
                    let Some(cmd) = maybe_cmd else { break; };
                    cmd
                }
                stopped_res = async {
                    match writer.as_ref() {
                        Some(w) => w.stopped().await,
                        None => std::future::pending().await,
                    }
                }, if !finished && writer.is_some() => {
                    match stopped_res {
                        Ok(Some(code))
                            if code.into_inner() == 0 && conn.close_reason().is_none() =>
                        {
                            notify_writer_stopped_by_peer(&stopped_flag, &event_tx, code);
                            finished = true;
                            writer = None;
                        }
                        Ok(Some(code)) => {
                            let err = OxError::Io(io::Error::from(
                                quinn::WriteError::Stopped(code),
                            ));
                            let _ = event_tx.send(OxSessionEvent::WriteFailed(err)).await;
                            break;
                        }
                        Ok(None) => {
                            finished = true;
                            writer = None;
                        }
                        Err(err) => {
                            let _ = event_tx
                                .send(OxSessionEvent::WriteFailed(OxError::Io(io::Error::from(
                                    err,
                                ))))
                                .await;
                            break;
                        }
                    }
                    continue;
                }
            };
            if finished {
                // Once local stdin EOF finished the QUIC send stream or the peer stopped
                // only the send half (`STOP_SENDING(0)`), ignore trailing frames instead of
                // triggering a bogus disconnect on a healthy half-closed session.
                continue;
            }
            let Some(ref mut w) = writer else {
                finished = true;
                continue;
            };
            let outcome = match cmd {
                SessionWriteCmd::Input { seq, payload } => {
                    run_stream_write(w.send_input(seq, payload), &conn, &event_tx).await
                }
                SessionWriteCmd::Ack(offset) => {
                    run_stream_write(w.send_ack(offset), &conn, &event_tx).await
                }
                SessionWriteCmd::WindowChange(size) => {
                    run_stream_write(w.window_change(size), &conn, &event_tx).await
                }
                SessionWriteCmd::ScreenDiffControl {
                    enabled,
                    request_full_resync,
                } => {
                    run_stream_write(
                        w.send_screen_diff_control(enabled, request_full_resync),
                        &conn,
                        &event_tx,
                    )
                    .await
                }
                SessionWriteCmd::ShellAssistConfig {
                    enabled,
                    nested_passthrough,
                    max_history,
                } => {
                    run_stream_write(
                        w.send_shell_assist_config(enabled, nested_passthrough, max_history),
                        &conn,
                        &event_tx,
                    )
                    .await
                }
                SessionWriteCmd::ShellAssistPrefetch {
                    prefix,
                    is_filepath,
                    max_candidates,
                    max_depth,
                } => {
                    run_stream_write(
                        w.send_shell_assist_prefetch(
                            prefix,
                            is_filepath,
                            max_candidates,
                            max_depth,
                        ),
                        &conn,
                        &event_tx,
                    )
                    .await
                }
                SessionWriteCmd::ShellAssistPayload {
                    compressed_zstd,
                    payload,
                } => {
                    run_stream_write(
                        w.send_shell_assist_payload(compressed_zstd, payload),
                        &conn,
                        &event_tx,
                    )
                    .await
                }
                SessionWriteCmd::Finish => {
                    finished = true;
                    let _ = w.finish();
                    StreamWriteOutcome::Done(Ok(()))
                }
            };
            let res = match outcome {
                StreamWriteOutcome::Done(res) => res,
                StreamWriteOutcome::EventChannelClosed => break,
            };
            if let Err(err) = res {
                if let Some(code) = OxSessionWriter::stopped_by_peer_code(&err)
                    && code.into_inner() == 0
                    && conn.close_reason().is_none()
                {
                    notify_writer_stopped_by_peer(&stopped_flag, &event_tx, code);
                    finished = true;
                    writer = None;
                    continue;
                }
                let _ = event_tx.send(OxSessionEvent::WriteFailed(err)).await;
                break;
            }
        }
    });
    (write_tx, writer_stopped)
}

impl RecentInputBuffer {
    pub(super) fn push(&mut self, seq: u64, payload: Vec<u8>) {
        self.total_bytes = self.total_bytes.saturating_add(payload.len());
        self.entries.push_back((seq, payload));
        while self.entries.len() > MAX_RECENT_INPUT_ENTRIES
            || self.total_bytes > MAX_RECENT_INPUT_BYTES
        {
            if let Some((_, old)) = self.entries.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(old.len());
            } else {
                break;
            }
        }
    }

    pub(super) fn prune_up_to(&mut self, acked_seq: u64) {
        while let Some((seq, _)) = self.entries.front() {
            if *seq <= acked_seq {
                if let Some((_, old)) = self.entries.pop_front() {
                    self.total_bytes = self.total_bytes.saturating_sub(old.len());
                }
            } else {
                break;
            }
        }
    }

    pub(super) fn unacked_after(&self, last_input_seq: u64) -> Vec<(u64, Vec<u8>)> {
        self.entries
            .iter()
            .filter(|(seq, _)| *seq > last_input_seq)
            .cloned()
            .collect()
    }

    pub(super) fn earliest_seq(&self) -> Option<u64> {
        self.entries.front().map(|(seq, _)| *seq)
    }

    pub(super) fn has_gap_after(&self, last_input_seq: u64) -> bool {
        self.entries
            .front()
            .is_some_and(|(first_seq, _)| *first_seq > last_input_seq.saturating_add(1))
    }
}
