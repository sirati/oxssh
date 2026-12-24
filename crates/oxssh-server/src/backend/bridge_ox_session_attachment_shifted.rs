use super::*;

#[allow(clippy::too_many_arguments)]
pub(crate) async fn bridge_ox_session_attachment_shifted(
    mut att: SessionAttachment,
    mut send: quinn::SendStream,
    mut recv: quinn::RecvStream,
    enable_zstd: bool,
    persist: bool,
    offset_shift: u64,
    mut assist: ShellAssistController,
    is_resumed: bool,
    initial_screen_diff_active: bool,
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
    let idle_delay = if idle_probe_armed { DEFAULT_IDLE_PROBE_DELAY } else { Duration::from_secs(3600) };
    let idle_probe_sleep = tokio::time::sleep(idle_delay);
    tokio::pin!(idle_probe_sleep);
    let send_stopped = send.stopped();
    tokio::pin!(send_stopped);

    let mut timers = AssistTimers {
        settle_armed: &mut settle_armed,
        settle_sleep: settle_sleep.as_mut(),
        fg_check_armed: &mut fg_check_armed,
        fg_check_sleep: fg_check_sleep.as_mut(),
    };

    let mut highest_sent_offset = att.replay_from_offset().saturating_add(offset_shift);
    let mut screen_diff_active = initial_screen_diff_active;
    let mut client_eof = false;
    let mut session_ended = false;
    let mut drain_send_on_exit = false;

    if !sync_nested_state_on_activation(
        &mut assist,
        &att,
        is_resumed,
        &mut highest_sent_offset,
        screen_diff_active,
        &mut send,
        enable_zstd,
        &mut timers,
    )
    .await
    {
        reader_task.abort();
        if !persist {
            let _ = att.terminate().await;
            return true;
        }
        let _ = att.detach().await;
        return false;
    }

    loop {
        let next_is_replay = att.has_pending_replay();
        tokio::select! {
            biased;
            ev = att.next_event() => {
                match ev {
                    Some(SessionEvent::Data(mut chunk)) => {
                        let chunk_end = chunk.offset.saturating_add(offset_shift).saturating_add(chunk.payload.len() as u64);
                        highest_sent_offset = highest_sent_offset.max(chunk_end);
                        if screen_diff_active && !chunk.is_stderr {
                            continue;
                        }
                        if next_is_replay && is_resumed {
                            if !chunk.is_stderr && assist.is_pty() {
                                let mut clean = assist.handle_replayed_pty_output(&chunk.payload);
                                if !att.has_pending_replay() {
                                    clean.extend_from_slice(&assist.finish_replay_sanitizer());
                                }
                                if clean.is_empty() {
                                    continue;
                                }
                                chunk.payload = clean;
                            }
                            chunk.offset = chunk.offset.saturating_add(offset_shift);
                            let msg = chunk.to_ox_message(enable_zstd, ZSTD_MIN_COMPRESS_BYTES);
                            if write_message(&mut send, &msg).await.is_err() {
                                break;
                            }
                        } else if !chunk.is_stderr && assist.is_active() {
                            let mut out = assist.handle_pty_output(&chunk.payload, &att).await;
                            let clean = std::mem::take(&mut out.clean_pty_bytes);
                            if !dispatch_shell_assist_outputs(out, &att, &mut send, enable_zstd, &mut timers).await {
                                break;
                            }
                            let mut fg_out = assist.sync_foreground_shell_status(&att, false).await;
                            let fg_flushed = std::mem::take(&mut fg_out.clean_pty_bytes);
                            if !dispatch_shell_assist_outputs(fg_out, &att, &mut send, enable_zstd, &mut timers).await {
                                break;
                            }
                            let mut combined = clean;
                            combined.extend_from_slice(&fg_flushed);
                            if !combined.is_empty() {
                                chunk.offset = chunk.offset.saturating_add(offset_shift);
                                chunk.payload = combined;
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
                            chunk.offset = chunk.offset.saturating_add(offset_shift);
                            let msg = chunk.to_ox_message(enable_zstd, ZSTD_MIN_COMPRESS_BYTES);
                            if write_message(&mut send, &msg).await.is_err() {
                                break;
                            }
                        }
                    }
                    Some(SessionEvent::ScreenDiff(mut chunk)) => {
                        highest_sent_offset = highest_sent_offset.max(chunk.offset.saturating_add(offset_shift));
                        if assist.is_shell_assist_enabled() || assist.has_active_nested_session() {
                            let mut fg_out = assist.sync_foreground_shell_status(&att, false).await;
                            let _ = std::mem::take(&mut fg_out.clean_pty_bytes);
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
                        let out = if assist.is_probing() && assist.is_shell_assist_enabled() {
                            Some(assist.handle_probe_pty_bytes(&raw, &att).await)
                        } else if !assist.is_probing() && assist.is_active() {
                            let mut o = assist.handle_pty_output(&raw, &att).await;
                            o.clean_pty_bytes.clear();
                            Some(o)
                        } else {
                            None
                        };
                        if let Some(out) = out
                            && !dispatch_shell_assist_outputs(out, &att, &mut send, enable_zstd, &mut timers).await
                        {
                            break;
                        }
                    }
                    Some(SessionEvent::NestedSocketMsg { conn_id, payload }) => {
                        let mut out = assist.handle_nested_socket_message(conn_id, &payload, &att).await;
                        let flushed = std::mem::take(&mut out.clean_pty_bytes);
                        if !flush_clean_pty_bytes(flushed, &mut highest_sent_offset, screen_diff_active, &mut send).await {
                            break;
                        }
                        if !dispatch_shell_assist_outputs(out, &att, &mut send, enable_zstd, &mut timers).await {
                            break;
                        }
                    }
                    Some(SessionEvent::NestedSocketClosed { conn_id }) => {
                        let mut out = assist.handle_nested_socket_closed(conn_id);
                        let flushed = std::mem::take(&mut out.clean_pty_bytes);
                        if !flush_clean_pty_bytes(flushed, &mut highest_sent_offset, screen_diff_active, &mut send).await {
                            break;
                        }
                        if !dispatch_shell_assist_outputs(out, &att, &mut send, enable_zstd, &mut timers).await {
                            break;
                        }
                    }
                    Some(SessionEvent::ExitStatus(code)) => {
                        if write_message(&mut send, &OxMessage::ExitStatus { code }).await.is_ok() {
                            session_ended = true;
                            drain_send_on_exit = true;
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
                    Some(_) => {}
                    None => {
                        let _ = send.finish();
                        break;
                    }
                }
            }
            maybe_async = assist.recv_async_message(), if assist.is_active() => {
                if let Some(msg) = maybe_async {
                    assist.observe_async_message(&msg);
                    if let Ok(wire) = encode_shell_assist_payload(&msg, enable_zstd)
                        && write_message(&mut send, &wire).await.is_err()
                    {
                        break;
                    }
                }
            }
            maybe_in = in_rx.recv(), if !client_eof => {
                match maybe_in {
                    Some(msg) => {
                        match handle_bridge_client_msg(
                            msg,
                            &mut att,
                            &mut assist,
                            is_resumed,
                            offset_shift,
                            &mut highest_sent_offset,
                            &mut screen_diff_active,
                            &mut idle_probe_armed,
                            idle_probe_sleep.as_mut(),
                            &mut send,
                            enable_zstd,
                            &mut timers,
                        )
                        .await
                        {
                            BridgeClientAction::Continue => {}
                            BridgeClientAction::Break => break,
                            BridgeClientAction::TerminateNow => {
                                let _ = att.terminate().await;
                                reader_task.abort();
                                let _ = send.finish();
                                return true;
                            }
                        }
                    }
                    None => client_eof = true,
                }
            }
            _ = &mut send_stopped, if client_eof => break,
            _ = timers.settle_sleep.as_mut(), if *timers.settle_armed => {
                *timers.settle_armed = false;
                let out = assist.handle_probe_settle(&att).await;
                if !dispatch_shell_assist_outputs(out, &att, &mut send, enable_zstd, &mut timers).await {
                    break;
                }
            }
            _ = timers.fg_check_sleep.as_mut(), if *timers.fg_check_armed => {
                *timers.fg_check_armed = false;
                let mut fg_out = assist.sync_foreground_shell_status(&att, true).await;
                let fg_flushed = std::mem::take(&mut fg_out.clean_pty_bytes);
                if !flush_clean_pty_bytes(fg_flushed, &mut highest_sent_offset, screen_diff_active, &mut send).await
                    || !dispatch_shell_assist_outputs(fg_out, &att, &mut send, enable_zstd, &mut timers).await
                {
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

    if drain_send_on_exit {
        drain_send_before_drop_recv(send, in_rx, reader_task, client_eof).await;
    } else {
        reader_task.abort();
    }
    if !persist || session_ended {
        let _ = att.terminate().await;
        session_ended = true;
    } else {
        let _ = att.detach().await;
    }
    session_ended
}
