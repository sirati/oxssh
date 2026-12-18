use super::*;

pub(super) async fn handle_session_escape(
    state: &mut LiveSessionIo<'_>,
    stdin_rx: &mut Option<mpsc::Receiver<StdinChunk>>,
    ev: EscapeEvent,
) -> Result<Option<OxIoOutcome>> {
    match ev {
        EscapeEvent::ForwardBytes(data) => return forward_interactive_input(state, data),
        EscapeEvent::Disconnect => {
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
            let list = tokio::time::timeout(
                Duration::from_secs(2),
                state.forward_registry.list_forwards(),
            )
            .await
            .ok()
            .and_then(|r| r.ok())
            .unwrap_or_default();
            let text = format_active_forwards(&list);
            let _ = state.enhance.write_system_notice_stderr(text.as_bytes());
        }
        EscapeEvent::Suspend => {
            let _ = state.enhance.dismiss_floating_overlay();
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
