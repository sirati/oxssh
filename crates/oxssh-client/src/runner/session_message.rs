use super::*;

pub(super) fn handle_session_message(
    state: &mut LiveSessionIo<'_>,
    msg: Result<Option<OxMessage>>,
) -> Result<Option<OxIoOutcome>> {
    match msg {
        Ok(Some(OxMessage::SystemNotice {
            kind: SystemNoticeKind::General,
            message,
            ..
        })) if state.opts.allocate_pty
            && state.opts.command.is_none()
            && !state.opts.is_subsystem =>
        {
            state
                .enhance
                .write_system_notice_stderr(&format_login_notice(&message))?;
        }
        Ok(Some(OxMessage::SessionData {
            offset,
            is_stderr,
            compressed_zstd,
            payload,
        })) => {
            let raw = if compressed_zstd {
                decompress_output(&payload, MAX_FRAME_BYTES)?
            } else {
                payload
            };
            let end = offset.saturating_add(raw.len() as u64);
            if end > *state.last_acked_offset {
                let skip = state.last_acked_offset.saturating_sub(offset) as usize;
                let slice = &raw[skip.min(raw.len())..];
                if !slice.is_empty() {
                    *state.bytes_received = state.bytes_received.saturating_add(slice.len() as u64);
                    if is_stderr {
                        write_local_stderr(slice)?;
                    } else {
                        state.enhance.on_remote_stdout(slice)?;
                    }
                }
                *state.last_acked_offset = end;
                if !*state.stdin_eof_sent
                    && state.last_acked_offset.saturating_sub(state.last_sent_ack) >= 4096
                    && state
                        .writer_tx
                        .try_send(SessionWriteCmd::Ack(*state.last_acked_offset))
                        .is_ok()
                {
                    state.last_sent_ack = *state.last_acked_offset;
                }
            }
        }
        Ok(Some(OxMessage::ScreenDiffFrame {
            offset,
            compressed_zstd,
            ansi_diff,
            ..
        })) => {
            let raw = if compressed_zstd {
                decompress_output(&ansi_diff, MAX_FRAME_BYTES)?
            } else {
                ansi_diff
            };
            if !state.enhance.on_screen_diff_bytes(&raw)?
                && state.enhance.screen_diff_active
                && !*state.stdin_eof_sent
            {
                let _ = state
                    .writer_tx
                    .try_send(SessionWriteCmd::ScreenDiffControl {
                        enabled: true,
                        request_full_resync: true,
                    });
            }
            if offset > *state.last_acked_offset {
                *state.last_acked_offset = offset;
                if !*state.stdin_eof_sent
                    && state.last_acked_offset.saturating_sub(state.last_sent_ack) >= 4096
                    && state
                        .writer_tx
                        .try_send(SessionWriteCmd::Ack(*state.last_acked_offset))
                        .is_ok()
                {
                    state.last_sent_ack = *state.last_acked_offset;
                }
            }
        }
        Ok(Some(OxMessage::ShellAssistPayload {
            compressed_zstd,
            payload,
        })) => {
            if state.enhance.shell_assist_enabled {
                let raw = if compressed_zstd {
                    decompress_output(&payload, MAX_FRAME_BYTES)?
                } else {
                    payload
                };
                if let Some(ext_msg) = decode_shell_assist_payload(&raw) {
                    let fallback_wire = state.enhance.on_shell_assist_message(&ext_msg)?;
                    if !state.enhance.has_pending_tab() {
                        state.pending_tab_gen = state.pending_tab_gen.saturating_add(1);
                    }
                    if !fallback_wire.is_empty() {
                        let seq = *state.next_input_seq;
                        *state.next_input_seq = state.next_input_seq.saturating_add(1);
                        state.recent_inputs.push(seq, fallback_wire.clone());
                        if let Err(err) = enqueue_write(
                            state.writer_tx,
                            &mut state.pending_writes,
                            SessionWriteCmd::Input {
                                seq,
                                payload: fallback_wire,
                            },
                        ) {
                            return Ok(Some(OxIoOutcome::ReconnectNeeded {
                                retry_after: None,
                                reason: describe_disconnect(state.client, Some(&err)),
                                prefer_tcp_qmux: false,
                            }));
                        }
                    }
                }
            }
        }
        Ok(Some(OxMessage::ExitStatus { code })) => {
            if *state.last_acked_offset > state.last_sent_ack {
                let _ = state
                    .writer_tx
                    .try_send(SessionWriteCmd::Ack(*state.last_acked_offset));
            }
            return Ok(Some(OxIoOutcome::Exited(code)));
        }
        Ok(Some(OxMessage::ExitSignal { signal, .. })) => {
            return Ok(Some(OxIoOutcome::Exited(signal_exit_code(&signal))));
        }
        Ok(Some(OxMessage::ErrorNotice { code, message })) => {
            return Err(OxError::Protocol(format!(
                "server error ({code}): {message}"
            )));
        }
        Ok(Some(_)) => {}
        Ok(None) => {
            if state.client.connection().close_reason().is_some() && state.opts.persist_session {
                return Ok(Some(OxIoOutcome::ReconnectNeeded {
                    retry_after: None,
                    reason: describe_disconnect(state.client, None),
                    prefer_tcp_qmux: false,
                }));
            }
            return Ok(Some(OxIoOutcome::Exited(0)));
        }
        Err(e) => {
            debug!(error = %e, close_reason = ?state.client.connection().close_reason(), "OxQuic session stream error");
            if state.opts.persist_session {
                return Ok(Some(OxIoOutcome::ReconnectNeeded {
                    retry_after: None,
                    reason: describe_disconnect(state.client, Some(&e)),
                    prefer_tcp_qmux: false,
                }));
            }
            return Err(e);
        }
    }
    Ok(None)
}

pub(super) fn spawn_session_timers(
    opts: &PrimarySessionOptions,
    event_tx: &mpsc::Sender<OxSessionEvent>,
    session_stop_rx: &watch::Receiver<bool>,
) -> Option<mpsc::Sender<Vec<u8>>> {
    // 9. Optional KeystrokeChaffScheduler forwarder.
    let chaff_tx = if opts.allocate_pty
        && let Some(cfg) = build_chaff_config(opts.obscure_keystroke_timing)
    {
        let (tx, mut rx) = KeystrokeChaffScheduler::spawn(cfg, 128);
        let ev_tx = event_tx.clone();
        let mut stop = session_stop_rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    res = stop.changed() => {
                        if res.is_err() || *stop.borrow() {
                            break;
                        }
                    }
                    maybe_frame = rx.recv() => {
                        let Some(frame) = maybe_frame else { break; };
                        if ev_tx.send(OxSessionEvent::ChaffFrame(frame)).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
        Some(tx)
    } else {
        None
    };

    // 10. Periodic 200 ms SessionAck tick (non-blocking try_send).
    {
        let tx = event_tx.clone();
        let mut stop = session_stop_rx.clone();
        tokio::spawn(async move {
            let mut ack_interval = tokio::time::interval(Duration::from_millis(200));
            ack_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    biased;
                    res = stop.changed() => {
                        if res.is_err() || *stop.borrow() {
                            break;
                        }
                    }
                    _ = ack_interval.tick() => {
                        if tx.is_closed() {
                            break;
                        }
                        let _ = tx.try_send(OxSessionEvent::AckTick);
                    }
                }
            }
        });
    }

    chaff_tx
}
