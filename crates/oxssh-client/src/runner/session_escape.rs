use super::*;

pub(super) async fn handle_session_escape(
    state: &mut LiveSessionIo<'_>,
    stdin_rx: &mut Option<mpsc::Receiver<StdinChunk>>,
    event_rx: &mut mpsc::Receiver<OxSessionEvent>,
    ev: EscapeEvent,
) -> Result<Option<OxIoOutcome>> {
    match ev {
        EscapeEvent::ForwardBytes(data) => return forward_interactive_input(state, event_rx, data),
        EscapeEvent::Disconnect => {
            state.enhance.revert_alert_flash();
            let _ = write_local_stderr(b"\r\nConnection closed by escape sequence.\r\n");
            return Ok(Some(OxIoOutcome::UserDisconnect));
        }
        EscapeEvent::PrintHelp => {
            if state.enhance.can_render_floating_overlay() {
                let overlay = build_help_modal_overlay(
                    state.client,
                    state.session_id,
                    state.opts,
                    state.jump_specs,
                    *state.current_handoff,
                    state.enhance,
                    state.forward_registry,
                );
                let _ = request_open_overlay(state.enhance, overlay, state.event_tx);
            } else {
                let mut help = format_escape_help(state.opts.escape_char);
                help.push_str(&format_ox_quic_connection_status(
                    state.client,
                    state.session_id,
                    state.opts,
                    state.jump_specs,
                    *state.current_handoff,
                    state.enhance,
                ));
                help.push_str(&forward_help(state.forward_registry, state.opts));
                let _ = state.enhance.write_system_notice_stderr(help.as_bytes());
            }
        }
        EscapeEvent::ToggleStatsOverlay => {
            if state.enhance.active_overlay_kind() == Some(OverlayKind::StatsHud) {
                let _ = state.enhance.dismiss_floating_overlay();
            } else if state.enhance.can_render_floating_overlay() {
                state.enhance.stats_hud_mouse_capture = !state.enhance.remote_mouse_active();
                let overlay = build_stats_hud_overlay(
                    state.client,
                    state.session_id,
                    state.opts,
                    state.jump_specs,
                    *state.current_handoff,
                    state.enhance,
                );
                let _ = request_open_overlay(state.enhance, overlay, state.event_tx);
            } else {
                let mut status = format_ox_quic_connection_status(
                    state.client,
                    state.session_id,
                    state.opts,
                    state.jump_specs,
                    *state.current_handoff,
                    state.enhance,
                );
                status.push_str(
                                                "[oxssh: enable --screen-diff yes or press ~D for draggable floating stats HUD]\r\n",
                                            );
                let _ = state.enhance.write_system_notice_stderr(status.as_bytes());
            }
        }
        EscapeEvent::ToggleScreenDiff => {
            let msg = state.enhance.apply_live_feature_toggle(
                EscapeFeature::ScreenDiff,
                None,
                state.client.capabilities(),
                state.writer_tx,
                &mut state.pending_writes,
                &mut state.pending_tab_gen,
                *state.stdin_eof_sent,
            );
            let _ = state.enhance.write_system_notice_stderr(msg.as_bytes());
        }
        EscapeEvent::TogglePredictiveEcho => {
            let msg = state.enhance.apply_live_feature_toggle(
                EscapeFeature::PredictiveEcho,
                None,
                state.client.capabilities(),
                state.writer_tx,
                &mut state.pending_writes,
                &mut state.pending_tab_gen,
                *state.stdin_eof_sent,
            );
            let _ = state.enhance.write_system_notice_stderr(msg.as_bytes());
        }
        EscapeEvent::ToggleShellAssist => {
            let msg = state.enhance.apply_live_feature_toggle(
                EscapeFeature::ShellAssist,
                None,
                state.client.capabilities(),
                state.writer_tx,
                &mut state.pending_writes,
                &mut state.pending_tab_gen,
                *state.stdin_eof_sent,
            );
            let _ = state.enhance.write_system_notice_stderr(msg.as_bytes());
        }
        EscapeEvent::DisableAllEnhancements => {
            let msg = state.enhance.apply_live_feature_toggle(
                EscapeFeature::All,
                Some(false),
                state.client.capabilities(),
                state.writer_tx,
                &mut state.pending_writes,
                &mut state.pending_tab_gen,
                *state.stdin_eof_sent,
            );
            let _ = state.enhance.write_system_notice_stderr(msg.as_bytes());
        }
        EscapeEvent::ListForwards => {
            let text = forward_help(state.forward_registry, state.opts);
            let _ = state.enhance.write_system_notice_stderr(text.as_bytes());
        }
        EscapeEvent::Suspend => {
            let _ = state.enhance.dismiss_floating_overlay();
            state.enhance.revert_alert_flash();
            {
                let _pause = state.escape_ctrl.map(|c| EscapePauseGuard::enter(c));
                suspend_client_tty();
            }
            state.escape_proc.reset_line_start();
            if let Ok(sz) = local_window_size() {
                state.enhance.on_resize(sz);
                let _ = state.writer_tx.try_send(SessionWriteCmd::WindowChange(sz));
            }
        }
        EscapeEvent::OpenCommandLine => {
            let _ = state.enhance.dismiss_floating_overlay();
            state.enhance.revert_alert_flash();
            if let Some((feature, enabled)) = handle_escape_command_line(
                stdin_rx,
                CommandTarget::Registry(state.forward_registry),
                state.escape_ctrl,
            )
            .await
            {
                if feature == EscapeFeature::StatsOverlay {
                    let want_on = enabled.unwrap_or(
                        state.enhance.active_overlay_kind() != Some(OverlayKind::StatsHud),
                    );
                    if want_on {
                        if state.enhance.can_render_floating_overlay() {
                            state.enhance.stats_hud_mouse_capture =
                                !state.enhance.remote_mouse_active();
                            let overlay = build_stats_hud_overlay(
                                state.client,
                                state.session_id,
                                state.opts,
                                state.jump_specs,
                                *state.current_handoff,
                                state.enhance,
                            );
                            let _ = request_open_overlay(state.enhance, overlay, state.event_tx);
                        } else {
                            let mut status = format_ox_quic_connection_status(
                                state.client,
                                state.session_id,
                                state.opts,
                                state.jump_specs,
                                *state.current_handoff,
                                state.enhance,
                            );
                            status.push_str(
                                                            "[oxssh: enable --screen-diff yes or press ~D for draggable floating stats HUD]\r\n",
                                                        );
                            let _ = state.enhance.write_system_notice_stderr(status.as_bytes());
                        }
                    } else {
                        let _ = state.enhance.dismiss_floating_overlay();
                    }
                } else {
                    let msg = state.enhance.apply_live_feature_toggle(
                        feature,
                        enabled,
                        state.client.capabilities(),
                        state.writer_tx,
                        &mut state.pending_writes,
                        &mut state.pending_tab_gen,
                        *state.stdin_eof_sent,
                    );
                    let _ = state.enhance.write_system_notice_stderr(msg.as_bytes());
                }
            }
            state.escape_proc.reset_line_start();
        }
    }
    Ok(None)
}

pub(super) fn route_alert_modal_tokens(
    state: &mut LiveSessionIo<'_>,
    tokens: &[InputToken],
    remaining: &mut Vec<u8>,
) {
    use crate::overlay_input::{AlertInputAction, AlertMouseAction};

    let mut dismissed = false;
    for tok in tokens {
        if dismissed {
            match tok {
                InputToken::Keys(k) | InputToken::CprReply { raw: k, .. } => {
                    remaining.extend_from_slice(k);
                }
                InputToken::FocusEvent(f) => {
                    if state.enhance.current_remote_modes().focus_in_out {
                        remaining.extend_from_slice(f);
                    }
                }
                InputToken::Mouse(ev) => remaining.extend_from_slice(&ev.raw),
            }
            continue;
        }
        match tok {
            InputToken::Keys(k) => match state.enhance.alert_overlay.on_key_bytes(k) {
                AlertInputAction::Consumed => {}
                AlertInputAction::ArmEscTimer { gen_id, delay_ms } => {
                    spawn_alert_esc_timer(gen_id, delay_ms, state.event_tx);
                }
                AlertInputAction::ForwardToRemote {
                    bytes,
                    idle_gen_id,
                    idle_delay_ms,
                } => {
                    remaining.extend_from_slice(&bytes);
                    spawn_alert_idle_timer(idle_gen_id, idle_delay_ms, state.event_tx);
                }
                AlertInputAction::Dismiss {
                    reset_escape_line_start,
                } => {
                    dismissed = true;
                    let _ = state.enhance.dismiss_floating_overlay();
                    if reset_escape_line_start {
                        state.escape_proc.reset_line_start();
                        if let Some(ctrl) = state.escape_ctrl {
                            ctrl.reset_line_start.store(true, Ordering::Release);
                        }
                    }
                }
            },
            InputToken::FocusEvent(f) => {
                if state.enhance.current_remote_modes().focus_in_out {
                    remaining.extend_from_slice(f);
                }
            }
            InputToken::CprReply { raw, .. } => {
                remaining.extend_from_slice(raw);
            }
            InputToken::Mouse(ev) => {
                let rect = state
                    .enhance
                    .screen_decoder
                    .as_ref()
                    .and_then(ClientScreenDecoder::active_overlay_rect_screen);
                let remote_modes = state.enhance.current_remote_modes();
                if let Some(rect) = rect {
                    match state.enhance.alert_overlay.route_mouse(
                        ev.clone(),
                        rect,
                        remote_modes,
                        &mut state.enhance.overlay_drag,
                    ) {
                        AlertMouseAction::Close => {
                            dismissed = true;
                            let _ = state.enhance.dismiss_floating_overlay();
                        }
                        AlertMouseAction::MoveTo { col, row } => {
                            let _ = state.enhance.move_floating_overlay(col, row);
                        }
                        AlertMouseAction::Consume => {}
                        AlertMouseAction::ForwardToRemote(raw) => {
                            remaining.extend_from_slice(&raw);
                        }
                    }
                } else {
                    remaining.extend_from_slice(&ev.raw);
                }
            }
        }
    }
}
