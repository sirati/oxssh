use super::*;

pub(super) fn spawn_session_writer(
    mut writer: OxSessionWriter,
    event_tx: mpsc::Sender<OxSessionEvent>,
    write_timeout: Duration,
) -> mpsc::Sender<SessionWriteCmd> {
    let (write_tx, mut write_rx) = mpsc::channel::<SessionWriteCmd>(256);
    tokio::spawn(async move {
        let mut finished = false;
        while let Some(cmd) = write_rx.recv().await {
            if finished {
                // Once local stdin EOF finished the QUIC send stream, ignore trailing
                // periodic `SessionAck` / control frames instead of triggering a bogus
                // `ClosedStream` reconnect on a healthy half-closed session!
                continue;
            }
            let res: Result<()> = match cmd {
                SessionWriteCmd::Input { seq, payload } => {
                    match tokio::time::timeout(write_timeout, writer.send_input(seq, payload)).await
                    {
                        Ok(r) => r,
                        Err(_) => Err(OxError::Timeout(
                            "timed out writing session input to QUIC stream".into(),
                        )),
                    }
                }
                SessionWriteCmd::Ack(offset) => {
                    match tokio::time::timeout(write_timeout, writer.send_ack(offset)).await {
                        Ok(r) => r,
                        Err(_) => Err(OxError::Timeout(
                            "timed out writing session ack to QUIC stream".into(),
                        )),
                    }
                }
                SessionWriteCmd::WindowChange(size) => {
                    match tokio::time::timeout(write_timeout, writer.window_change(size)).await {
                        Ok(r) => r,
                        Err(_) => Err(OxError::Timeout(
                            "timed out writing window resize to QUIC stream".into(),
                        )),
                    }
                }
                SessionWriteCmd::ScreenDiffControl {
                    enabled,
                    request_full_resync,
                } => {
                    match tokio::time::timeout(
                        write_timeout,
                        writer.send_screen_diff_control(enabled, request_full_resync),
                    )
                    .await
                    {
                        Ok(r) => r,
                        Err(_) => Err(OxError::Timeout(
                            "timed out writing screen-diff control to QUIC stream".into(),
                        )),
                    }
                }
                SessionWriteCmd::ShellAssistConfig {
                    enabled,
                    nested_passthrough,
                    max_history,
                } => {
                    match tokio::time::timeout(
                        write_timeout,
                        writer.send_shell_assist_config(enabled, nested_passthrough, max_history),
                    )
                    .await
                    {
                        Ok(r) => r,
                        Err(_) => Err(OxError::Timeout(
                            "timed out writing shell-assist config to QUIC stream".into(),
                        )),
                    }
                }
                SessionWriteCmd::ShellAssistPrefetch {
                    prefix,
                    is_filepath,
                    max_candidates,
                    max_depth,
                } => {
                    match tokio::time::timeout(
                        write_timeout,
                        writer.send_shell_assist_prefetch(
                            prefix,
                            is_filepath,
                            max_candidates,
                            max_depth,
                        ),
                    )
                    .await
                    {
                        Ok(r) => r,
                        Err(_) => Err(OxError::Timeout(
                            "timed out writing shell-assist prefetch to QUIC stream".into(),
                        )),
                    }
                }
                SessionWriteCmd::ShellAssistPayload {
                    compressed_zstd,
                    payload,
                } => {
                    match tokio::time::timeout(
                        write_timeout,
                        writer.send_shell_assist_payload(compressed_zstd, payload),
                    )
                    .await
                    {
                        Ok(r) => r,
                        Err(_) => Err(OxError::Timeout(
                            "timed out writing shell-assist payload to QUIC stream".into(),
                        )),
                    }
                }
                SessionWriteCmd::Finish => {
                    finished = true;
                    let _ = writer.finish();
                    Ok(())
                }
            };
            if let Err(err) = res {
                let _ = event_tx.send(OxSessionEvent::WriteFailed(err)).await;
                break;
            }
        }
    });
    write_tx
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
