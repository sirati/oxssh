use super::*;

pub(super) enum RemoteMessageStep {
    Continue,
    Outcome(Box<OxIoOutcome>),
    QueueKeyboard(Vec<u8>),
}

pub(super) fn apply_remote_message(
    state: &mut LiveSessionIo<'_>,
    msg: OxMessage,
) -> Result<RemoteMessageStep> {
    match msg {
        OxMessage::SystemNotice {
            kind: SystemNoticeKind::General,
            message,
            ..
        } if state.opts.allocate_pty
            && state.opts.command.is_none()
            && !state.opts.is_subsystem =>
        {
            state
                .enhance
                .write_system_notice_stderr(&format_login_notice(&message))?;
        }
        OxMessage::SessionData {
            offset,
            is_stderr,
            compressed_zstd,
            payload,
        } => {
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
                        state.enhance.on_remote_stderr(slice)?;
                    } else {
                        state.enhance.on_remote_stdout(slice)?;
                    }
                }
                *state.last_acked_offset = end;
                if state.opts.persist_session
                    && !*state.stdin_eof_sent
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
        OxMessage::ScreenDiffFrame {
            offset,
            compressed_zstd,
            ansi_diff,
            ..
        } => {
            let raw = if compressed_zstd {
                decompress_output(&ansi_diff, MAX_FRAME_BYTES)?
            } else {
                ansi_diff
            };
            if !state.enhance.on_screen_diff_bytes(&raw)?
                && state.enhance.screen_diff_active
                && !*state.stdin_eof_sent
            {
                let _ = state.writer_tx.try_send(SessionWriteCmd::ScreenDiffControl {
                    enabled: true,
                    request_full_resync: true,
                });
            }
            if offset > *state.last_acked_offset {
                *state.last_acked_offset = offset;
                if state.opts.persist_session
                    && !*state.stdin_eof_sent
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
        OxMessage::ShellAssistPayload {
            compressed_zstd,
            payload,
        } => {
            if state.enhance.accepts_shell_assist_payload() {
                let raw = if compressed_zstd {
                    decompress_output(&payload, MAX_FRAME_BYTES)?
                } else {
                    payload
                };
                if let Some(ext_msg) = decode_shell_assist_payload(&raw) {
                    let m = *state.flaky_rx.borrow();
                    let fallback_wire = state.enhance.on_shell_assist_message_with_metrics(
                        &ext_msg,
                        m.srtt_ms,
                        m.raw_loss_rate,
                    )?;
                    let pending_alerts =
                        std::mem::take(&mut state.enhance.nested_downstream.pending_alerts);
                    for (title, body) in pending_alerts {
                        display_client_alert(state, title, body);
                    }
                    if !state.enhance.has_pending_tab() {
                        state.pending_tab_gen = state.pending_tab_gen.saturating_add(1);
                    }
                    if state.watch_auto_screen_diff
                        && !state.enhance.nested_client.is_hosted()
                        && state.enhance.screen_diff_mode == ScreenDiffMode::Auto
                        && !state.enhance.screen_diff_active
                        && !*state.stdin_eof_sent
                    {
                        let (eff_srtt, eff_loss) = state
                            .enhance
                            .effective_predict_metrics(m.srtt_ms, m.raw_loss_rate);
                        if eff_srtt >= SCREEN_DIFF_AUTO_RTT_MS
                            || eff_loss >= SCREEN_DIFF_AUTO_LOSS_RATE
                        {
                            if state.enhance.screen_decoder.is_none() {
                                state.enhance.screen_decoder = Some(ClientScreenDecoder::new(
                                    local_window_size().unwrap_or_default(),
                                ));
                            }
                            if state
                                .writer_tx
                                .try_send(SessionWriteCmd::ScreenDiffControl {
                                    enabled: true,
                                    request_full_resync: true,
                                })
                                .is_ok()
                            {
                                state.enhance.screen_diff_active = true;
                                if let Some(ref mut rl) = state.enhance.local_readline {
                                    rl.set_screen_diff_active(true);
                                }
                            }
                        }
                    }
                    if !fallback_wire.is_empty() {
                        return Ok(RemoteMessageStep::QueueKeyboard(fallback_wire));
                    }
                }
            }
        }
        OxMessage::ExitStatus { code } => {
            if state.opts.persist_session
                && !*state.stdin_eof_sent
                && *state.last_acked_offset > state.last_sent_ack
            {
                let _ = state.writer_tx.try_send(SessionWriteCmd::Ack(*state.last_acked_offset));
            }
            return Ok(RemoteMessageStep::Outcome(Box::new(OxIoOutcome::Exited(code))));
        }
        OxMessage::ExitSignal { signal, .. } => {
            return Ok(RemoteMessageStep::Outcome(Box::new(OxIoOutcome::Exited(
                signal_exit_code(&signal),
            ))));
        }
        OxMessage::ErrorNotice { code, message } => {
            return Err(OxError::Protocol(format!("server error ({code}): {message}")));
        }
        _ => {}
    }
    Ok(RemoteMessageStep::Continue)
}

pub(super) fn handle_session_message(
    state: &mut LiveSessionIo<'_>,
    event_rx: &mut mpsc::Receiver<OxSessionEvent>,
    msg: Result<Option<OxMessage>>,
) -> Result<Option<OxIoOutcome>> {
    state.sync_writer_stopped();
    match msg {
        Ok(Some(m)) => match apply_remote_message(state, m)? {
            RemoteMessageStep::Continue => Ok(None),
            RemoteMessageStep::Outcome(outcome) => Ok(Some(*outcome)),
            RemoteMessageStep::QueueKeyboard(bytes) => queue_keyboard(state, event_rx, bytes),
        },
        Ok(None) => {
            if let Some(reason) = state.client.connection().close_reason() {
                diag_debug1!("OxQuic session stream ended (QUIC close_reason={reason}).");
                if state.opts.persist_session {
                    return Ok(Some(OxIoOutcome::ReconnectNeeded {
                        retry_after: None,
                        reason: describe_disconnect(state.client, None),
                        prefer_tcp_qmux: false,
                    }));
                }
                return Err(OxError::Transport(format!("QUIC connection closed: {reason}")));
            }
            if state.opts.persist_session {
                return Ok(Some(OxIoOutcome::ReconnectNeeded {
                    retry_after: None,
                    reason: Some("session stream closed without exit status".into()),
                    prefer_tcp_qmux: false,
                }));
            }
            Ok(Some(OxIoOutcome::Exited(0)))
        }
        Err(e) => {
            let close_reason = state.client.connection().close_reason();
            if let Some(ref reason) = close_reason {
                diag_debug1!("OxQuic session stream error (QUIC close_reason={reason}): {e}");
            } else {
                diag_debug1!("OxQuic session stream error: {e}");
            }
            debug!(error = %e, ?close_reason, "OxQuic session stream error");
            if state.opts.persist_session {
                return Ok(Some(OxIoOutcome::ReconnectNeeded {
                    retry_after: None,
                    reason: describe_disconnect(state.client, Some(&e)),
                    prefer_tcp_qmux: false,
                }));
            }
            Err(disconnect_error(state.client, e))
        }
    }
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
