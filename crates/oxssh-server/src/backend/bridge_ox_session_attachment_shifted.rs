use super::*;

pub(crate) async fn bridge_ox_session_attachment_shifted(
    mut att: SessionAttachment,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    enable_zstd: bool,
    persist: bool,
    offset_shift: u64,
    mut assist: ShellAssistController,
) -> bool {
    let (in_tx, mut in_rx) = mpsc::channel::<OxMessage>(128);
    let reader_task = tokio::spawn(async move {
        while let Ok(msg) = read_message(&mut recv).await {
            if in_tx.send(msg).await.is_err() {
                break;
            }
        }
    });

    let mut settle_armed = false;
    let settle_sleep = tokio::time::sleep(Duration::from_secs(3600));
    tokio::pin!(settle_sleep);

    let mut fg_check_armed = false;
    let fg_check_sleep = tokio::time::sleep(Duration::from_secs(3600));
    tokio::pin!(fg_check_sleep);

    let mut idle_probe_armed = assist.should_schedule_idle_probe();
    let idle_probe_sleep = tokio::time::sleep(if idle_probe_armed {
        DEFAULT_IDLE_PROBE_DELAY
    } else {
        Duration::from_secs(3600)
    });
    tokio::pin!(idle_probe_sleep);

    // A single set of pinned timers is shared by every shell-assist event.
    let mut timers = AssistTimers {
        settle_armed: &mut settle_armed,
        settle_sleep: settle_sleep.as_mut(),
        fg_check_armed: &mut fg_check_armed,
        fg_check_sleep: fg_check_sleep.as_mut(),
    };

    let mut client_eof = false;
    let mut session_ended = false;
    loop {
        tokio::select! {
            biased;
            ev = att.next_event() => {
                match ev {
                    Some(SessionEvent::Data(mut chunk)) => {
                        if !chunk.is_stderr && assist.is_active() {
                            let mut out = assist.handle_pty_output(&chunk.payload, &att).await;
                            let clean = std::mem::take(&mut out.clean_pty_bytes);
                            if !dispatch_shell_assist_outputs(out, &att, &mut send, enable_zstd, &mut timers).await {
                                break;
                            }
                            let fg_out = assist.sync_foreground_shell_status(&att, false).await;
                            if !dispatch_shell_assist_outputs(fg_out, &att, &mut send, enable_zstd, &mut timers).await {
                                break;
                            }
                            if !clean.is_empty() {
                                chunk.offset = chunk.offset.saturating_add(offset_shift);
                                chunk.payload = clean;
                                let msg = chunk.to_ox_message(enable_zstd, ZSTD_MIN_COMPRESS_BYTES);
                                if write_message(&mut send, &msg).await.is_err() {
                                    break;
                                }
                            }
                            if assist.should_schedule_idle_probe() {
                                idle_probe_armed = true;
                                idle_probe_sleep
                                    .as_mut()
                                    .reset(tokio::time::Instant::now() + DEFAULT_IDLE_PROBE_DELAY);
                            }
                        } else {
                            // Dormant default fast path: 100% raw byte-exact passthrough!
                            chunk.offset = chunk.offset.saturating_add(offset_shift);
                            let msg = chunk.to_ox_message(enable_zstd, ZSTD_MIN_COMPRESS_BYTES);
                            if write_message(&mut send, &msg).await.is_err() {
                                break;
                            }
                        }
                    }
                    Some(SessionEvent::ScreenDiff(mut chunk)) => {
                        if assist.is_shell_assist_enabled() {
                            let fg_out = assist.sync_foreground_shell_status(&att, false).await;
                            if !dispatch_shell_assist_outputs(fg_out, &att, &mut send, enable_zstd, &mut timers).await {
                                break;
                            }
                        }
                        chunk.offset = chunk.offset.saturating_add(offset_shift);
                        let msg = chunk.to_ox_message(enable_zstd, ZSTD_MIN_COMPRESS_BYTES);
                        if write_message(&mut send, &msg).await.is_err() {
                            break;
                        }
                        if assist.should_schedule_idle_probe() && !idle_probe_armed {
                            idle_probe_armed = true;
                            idle_probe_sleep
                                .as_mut()
                                .reset(tokio::time::Instant::now() + DEFAULT_IDLE_PROBE_DELAY);
                        }
                    }
                    Some(SessionEvent::ProbePtyBytes(raw)) => {
                        if assist.is_shell_assist_enabled() {
                            let out = assist.handle_probe_pty_bytes(&raw);
                            if !dispatch_shell_assist_outputs(out, &att, &mut send, enable_zstd, &mut timers).await {
                                break;
                            }
                        }
                    }
                    Some(SessionEvent::ExitStatus(code)) => {
                        if write_message(&mut send, &OxMessage::ExitStatus { code })
                            .await
                            .is_ok()
                        {
                            session_ended = true;
                        }
                        let _ = send.finish();
                        break;
                    }
                    Some(SessionEvent::BackpressureDetached) => {
                        let _ = send.finish();
                        break;
                    }
                    Some(SessionEvent::Terminated) => {
                        session_ended = true;
                        let _ = send.finish();
                        break;
                    }
                    None => {
                        let _ = send.finish();
                        break;
                    }
                }
            }
            maybe_async = assist.recv_async_message(), if assist.is_active() => {
                if let Some(msg) = maybe_async {
                    assist.observe_async_message(&msg);
                    match encode_shell_assist_payload(&msg, enable_zstd) {
                        Ok(wire) => {
                            if write_message(&mut send, &wire).await.is_err() {
                                break;
                            }
                        }
                        Err(err) => {
                            warn!(error = %err, "failed encoding async ShellAssistPayload");
                        }
                    }
                }
            }
            maybe_in = in_rx.recv(), if !client_eof => {
                match maybe_in {
                    Some(OxMessage::SessionInput { seq, payload }) => {
                        if assist.is_probing() {
                            let out = assist.handle_user_input();
                            if !dispatch_shell_assist_outputs(out, &att, &mut send, enable_zstd, &mut timers).await {
                                break;
                            }
                        }
                        if idle_probe_armed {
                            idle_probe_armed = false;
                        }
                        let _ = att.send_input(seq, payload).await;
                    }
                    Some(OxMessage::SessionAck { acked_offset }) => {
                        let _ = att.send_ack(acked_offset.saturating_sub(offset_shift)).await;
                    }
                    Some(OxMessage::WindowChange { size }) => {
                        let _ = att.resize(size).await;
                        assist.handle_resize(size);
                    }
                    Some(OxMessage::SignalRequest { signal }) => {
                        let _ = att.send_signal(&signal).await;
                    }
                    Some(OxMessage::ScreenDiffControl {
                        enabled,
                        request_full_resync,
                    }) => {
                        if enabled {
                            let _ = att.take_replay_chunks();
                        }
                        if let Err(err) = att.set_screen_diff(enabled, request_full_resync).await {
                            debug!(error = %err, "ScreenDiffControl ignored");
                        }
                    }
                    Some(OxMessage::ShellAssistConfig {
                        enabled,
                        nested_passthrough,
                        max_history,
                    }) => {
                        let mut out = assist.handle_config(enabled, nested_passthrough, max_history);
                        let flushed = std::mem::take(&mut out.clean_pty_bytes);
                        if !flushed.is_empty() {
                            let msg = OxMessage::SessionData {
                                offset: offset_shift,
                                is_stderr: false,
                                compressed_zstd: false,
                                payload: flushed,
                            };
                            if write_message(&mut send, &msg).await.is_err() {
                                break;
                            }
                        }
                        if !dispatch_shell_assist_outputs(out, &att, &mut send, enable_zstd, &mut timers).await {
                            break;
                        }
                        if assist.should_schedule_idle_probe() {
                            idle_probe_armed = true;
                            idle_probe_sleep
                                .as_mut()
                                .reset(tokio::time::Instant::now() + DEFAULT_IDLE_PROBE_DELAY);
                        } else {
                            idle_probe_armed = false;
                        }
                    }
                    Some(OxMessage::ShellAssistPrefetch {
                        prefix,
                        is_filepath,
                        max_candidates,
                        max_depth,
                    }) => {
                        let out = assist
                            .handle_prefetch(prefix, is_filepath, max_candidates, max_depth, &att)
                            .await;
                        if !dispatch_shell_assist_outputs(out, &att, &mut send, enable_zstd, &mut timers).await {
                            break;
                        }
                    }
                    Some(msg @ OxMessage::ShellAssistPayload { .. }) => {
                        if let Ok(Some(inner)) = decode_shell_assist_payload(&msg) {
                            let out = assist.handle_inbound_client_payload(inner);
                            if !dispatch_shell_assist_outputs(
                                out,
                                &att,
                                &mut send,
                                enable_zstd,
                                &mut timers,
                            )
                            .await
                            {
                                break;
                            }
                        }
                    }
                    Some(OxMessage::SessionEnd { .. }) => {
                        let _ = att.terminate().await;
                        reader_task.abort();
                        let _ = send.finish();
                        return true;
                    }
                    Some(_) => {}
                    None => {
                        // Client finished its send stream (stdin EOF); keep draining output until exit!
                        client_eof = true;
                    }
                }
            }
            _ = timers.settle_sleep.as_mut(), if *timers.settle_armed => {
                *timers.settle_armed = false;
                let out = assist.handle_probe_settle(&att).await;
                if !dispatch_shell_assist_outputs(out, &att, &mut send, enable_zstd, &mut timers).await {
                    break;
                }
            }
            _ = timers.fg_check_sleep.as_mut(), if *timers.fg_check_armed => {
                *timers.fg_check_armed = false;
                let fg_out = assist.sync_foreground_shell_status(&att, true).await;
                if !dispatch_shell_assist_outputs(fg_out, &att, &mut send, enable_zstd, &mut timers).await {
                    break;
                }
            }
            _ = &mut idle_probe_sleep, if idle_probe_armed => {
                idle_probe_armed = false;
                let out = assist.handle_idle_probe_tick(&att).await;
                if !dispatch_shell_assist_outputs(out, &att, &mut send, enable_zstd, &mut timers).await {
                    break;
                }
            }
        }
    }

    reader_task.abort();
    if !persist || session_ended {
        let _ = att.terminate().await;
        session_ended = true;
    } else {
        // Explicit detach leaves the SessionHolder + child running with OutputRingBuffer intact!
        let _ = att.detach().await;
    }
    session_ended
}
