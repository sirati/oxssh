use super::*;

pub(super) async fn bridge_ox_session_attachment(
    att: SessionAttachment,
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    enable_zstd: bool,
    persist: bool,
) {
    bridge_ox_session_attachment_shifted(
        att,
        send,
        recv,
        enable_zstd,
        persist,
        0,
        ShellAssistController::new(ShellAssistSessionConfig::default()),
        false,
        false,
    )
    .await;
}

pub(super) async fn flush_clean_pty_bytes(
    flushed: Vec<u8>,
    highest_sent_offset: &mut u64,
    screen_diff_active: bool,
    send: &mut quinn::SendStream,
) -> bool {
    if flushed.is_empty() || screen_diff_active {
        return true;
    }
    let offset = *highest_sent_offset;
    *highest_sent_offset = offset.saturating_add(flushed.len() as u64);
    let msg = OxMessage::SessionData {
        offset,
        is_stderr: false,
        compressed_zstd: false,
        payload: flushed,
    };
    write_message(send, &msg).await.is_ok()
}

pub(super) async fn dispatch_shell_assist_outputs(
    out: ShellAssistOutputs,
    att: &SessionAttachment,
    send: &mut quinn::SendStream,
    enable_zstd: bool,
    timers: &mut AssistTimers<'_>,
) -> bool {
    if out.set_probe_suppression == Some(true) {
        let _ = att.set_probe_suppression(true).await;
    }
    for raw in out.pty_writes {
        let _ = att.send_raw_pty_input(raw).await;
    }
    if out.set_probe_suppression == Some(false) {
        let _ = att.set_probe_suppression(false).await;
    }
    if let Some(hops) = out.persist_nested_hops {
        let _ = att.set_nested_state(hops).await;
    }
    for (conn_id, reply) in out.nested_socket_replies {
        match serde_json::to_vec(&reply) {
            Ok(json) => {
                let _ = att.send_nested_reply(conn_id, json).await;
            }
            Err(err) => {
                warn!(error = %err, "failed serializing nested socket reply");
            }
        }
    }
    if out.replay_unacked_nested_beacons {
        let _ = att.replay_unacked_nested_beacons().await;
    }
    for msg in out.upstream_messages {
        match encode_shell_assist_payload(&msg, enable_zstd) {
            Ok(wire) => {
                if write_message(send, &wire).await.is_err() {
                    return false;
                }
            }
            Err(err) => {
                warn!(error = %err, "failed encoding ShellAssistPayload");
            }
        }
    }
    if out.cancel_settle_timer {
        *timers.settle_armed = false;
    }
    if let Some(delay) = out.arm_settle_timer {
        *timers.settle_armed = true;
        timers
            .settle_sleep
            .as_mut()
            .reset(tokio::time::Instant::now() + delay);
    }
    if out.cancel_fg_check_timer {
        *timers.fg_check_armed = false;
    }
    if let Some(delay) = out.arm_fg_check_timer {
        let new_dl = tokio::time::Instant::now() + delay;
        if !*timers.fg_check_armed || new_dl < timers.fg_check_sleep.deadline() {
            *timers.fg_check_armed = true;
            timers.fg_check_sleep.as_mut().reset(new_dl);
        }
    }
    true
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn sync_nested_state_on_activation(
    assist: &mut ShellAssistController,
    att: &SessionAttachment,
    is_resumed: bool,
    highest_sent_offset: &mut u64,
    screen_diff_active: bool,
    send: &mut quinn::SendStream,
    enable_zstd: bool,
    timers: &mut AssistTimers<'_>,
) -> bool {
    if assist.has_synced_nested_state() || !assist.is_active() {
        return true;
    }
    let mut resync_out = assist.resync_nested_state_from_holder(att, is_resumed).await;
    let flushed = std::mem::take(&mut resync_out.clean_pty_bytes);
    if !flush_clean_pty_bytes(flushed, highest_sent_offset, screen_diff_active, send).await {
        return false;
    }
    if !dispatch_shell_assist_outputs(resync_out, att, send, enable_zstd, timers).await {
        return false;
    }
    if is_resumed {
        let mut fg_out = assist.sync_foreground_shell_status(att, true).await;
        let fg_flushed = std::mem::take(&mut fg_out.clean_pty_bytes);
        if !flush_clean_pty_bytes(fg_flushed, highest_sent_offset, screen_diff_active, send).await {
            return false;
        }
        if !dispatch_shell_assist_outputs(fg_out, att, send, enable_zstd, timers).await {
            return false;
        }
    }
    true
}

pub(super) enum BridgeClientAction {
    Continue,
    Break,
    TerminateNow,
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_bridge_client_msg(
    msg: OxMessage,
    att: &mut SessionAttachment,
    assist: &mut ShellAssistController,
    is_resumed: bool,
    offset_shift: u64,
    highest_sent_offset: &mut u64,
    screen_diff_active: &mut bool,
    idle_probe_armed: &mut bool,
    idle_probe_sleep: Pin<&mut tokio::time::Sleep>,
    send: &mut quinn::SendStream,
    enable_zstd: bool,
    timers: &mut AssistTimers<'_>,
) -> BridgeClientAction {
    match msg {
        OxMessage::SessionInput { seq, payload } => {
            if assist.is_probing() {
                let out = assist.handle_user_input();
                if !dispatch_shell_assist_outputs(out, att, send, enable_zstd, timers).await {
                    return BridgeClientAction::Break;
                }
            }
            *idle_probe_armed = false;
            let _ = att.send_input(seq, payload).await;
        }
        OxMessage::SessionAck { acked_offset } => {
            let _ = att.send_ack(acked_offset.saturating_sub(offset_shift)).await;
        }
        OxMessage::WindowChange { size } => {
            let _ = att.resize(size).await;
            assist.handle_resize(size);
        }
        OxMessage::SignalRequest { signal } => {
            let _ = att.send_signal(&signal).await;
        }
        OxMessage::ScreenDiffControl {
            enabled,
            request_full_resync,
        } => {
            let effective_enabled = enabled && assist.allows_screen_diff();
            if effective_enabled {
                let _ = att.take_replay_chunks();
            }
            if att
                .set_screen_diff(effective_enabled, request_full_resync && effective_enabled)
                .await
                .is_ok()
            {
                *screen_diff_active = effective_enabled;
                let out = assist.set_local_screen_diff_active(effective_enabled);
                if !dispatch_shell_assist_outputs(out, att, send, enable_zstd, timers).await {
                    return BridgeClientAction::Break;
                }
            }
        }
        OxMessage::ShellAssistConfig {
            enabled,
            nested_passthrough,
            max_history,
        } => {
            let mut out = assist.handle_config(enabled, nested_passthrough, max_history);
            let flushed = std::mem::take(&mut out.clean_pty_bytes);
            if !flush_clean_pty_bytes(flushed, highest_sent_offset, *screen_diff_active, send).await
                || !dispatch_shell_assist_outputs(out, att, send, enable_zstd, timers).await
                || !sync_nested_state_on_activation(
                    assist,
                    att,
                    is_resumed,
                    highest_sent_offset,
                    *screen_diff_active,
                    send,
                    enable_zstd,
                    timers,
                )
                .await
            {
                return BridgeClientAction::Break;
            }
            *idle_probe_armed = assist.should_schedule_idle_probe();
            if *idle_probe_armed {
                idle_probe_sleep.reset(tokio::time::Instant::now() + DEFAULT_IDLE_PROBE_DELAY);
            }
        }
        OxMessage::ShellAssistPrefetch {
            prefix,
            is_filepath,
            max_candidates,
            max_depth,
        } => {
            let out = assist
                .handle_prefetch(prefix, is_filepath, max_candidates, max_depth, att)
                .await;
            if !dispatch_shell_assist_outputs(out, att, send, enable_zstd, timers).await {
                return BridgeClientAction::Break;
            }
        }
        msg @ OxMessage::ShellAssistPayload { .. } => {
            if let Ok(Some(inner)) = decode_shell_assist_payload(&msg) {
                let mut out = assist.handle_inbound_client_payload(inner);
                let flushed = std::mem::take(&mut out.clean_pty_bytes);
                if !flush_clean_pty_bytes(flushed, highest_sent_offset, *screen_diff_active, send)
                    .await
                    || !dispatch_shell_assist_outputs(out, att, send, enable_zstd, timers).await
                    || !sync_nested_state_on_activation(
                        assist,
                        att,
                        is_resumed,
                        highest_sent_offset,
                        *screen_diff_active,
                        send,
                        enable_zstd,
                        timers,
                    )
                    .await
                {
                    return BridgeClientAction::Break;
                }
            }
        }
        OxMessage::SessionEnd { .. } => {
            return BridgeClientAction::TerminateNow;
        }
        _ => {}
    }
    BridgeClientAction::Continue
}
