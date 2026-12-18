use super::*;

pub(super) async fn filter_overlay_input(state: &mut LiveSessionIo<'_>, bytes: Vec<u8>) -> Vec<u8> {
    let clean_bytes = if let Some(ref mut parser) = state.enhance.apc_stdin_parser {
        let (clean, ext_msgs) = parser.feed(&bytes);
        for ext_msg in ext_msgs {
            state.enhance.handle_nested_server_ack(ext_msg).await;
        }
        clean
    } else {
        bytes
    };

    // Route mouse / CPR / dismissal input through active floating overlays
    // (`~?` modal popup and `~S` draggable live stats HUD).
    if state.enhance.pending_cpr_overlay.is_some() || state.enhance.has_active_overlay() {
        let expect_cpr = state.enhance.pending_cpr_overlay.is_some();
        let tokens = state.enhance.overlay_input.feed(&clean_bytes, expect_cpr);
        let mut remaining = Vec::new();
        let mut non_cpr_tokens = Vec::new();
        for tok in tokens {
            match tok {
                InputToken::CprReply { row, .. } if state.enhance.pending_cpr_overlay.is_some() => {
                    if let Some(ov) = state.enhance.pending_cpr_overlay.take() {
                        let _ = state.enhance.open_floating_overlay(ov, Some(row));
                    }
                }
                other => non_cpr_tokens.push(other),
            }
        }

        match state.enhance.active_overlay_kind() {
            Some(OverlayKind::HelpModal) => {
                if should_dismiss_help_modal(&non_cpr_tokens) {
                    let _ = state.enhance.dismiss_floating_overlay();
                    state.escape_proc.reset_line_start();
                    if let Some(ctrl) = state.escape_ctrl {
                        ctrl.reset_line_start.store(true, Ordering::Release);
                    }
                }
            }
            Some(OverlayKind::StatsHud) => {
                for tok in non_cpr_tokens {
                    match tok {
                        InputToken::Keys(k) => {
                            remaining.extend_from_slice(&k);
                        }
                        InputToken::FocusEvent(f) => {
                            if state
                                .enhance
                                .screen_decoder
                                .as_ref()
                                .is_some_and(|d| d.snapshot().modes.focus_in_out)
                            {
                                remaining.extend_from_slice(&f);
                            }
                        }
                        InputToken::CprReply { raw, .. } => {
                            remaining.extend_from_slice(&raw);
                        }
                        InputToken::Mouse(ev) => {
                            let rect_and_modes =
                                state.enhance.screen_decoder.as_ref().and_then(|d| {
                                    d.active_overlay_rect_screen()
                                        .map(|r| (r, d.snapshot().modes))
                                });
                            if let Some((rect, remote_modes)) = rect_and_modes {
                                match state
                                    .enhance
                                    .overlay_drag
                                    .route_mouse(ev, rect, remote_modes)
                                {
                                    HudMouseAction::Close => {
                                        let _ = state.enhance.dismiss_floating_overlay();
                                    }
                                    HudMouseAction::MoveTo { col, row } => {
                                        let _ = state.enhance.move_floating_overlay(col, row);
                                    }
                                    HudMouseAction::Consume => {}
                                    HudMouseAction::ReleaseCapture => {
                                        if state.enhance.stats_hud_mouse_capture {
                                            state.enhance.stats_hud_mouse_capture = false;
                                            let updated = build_stats_hud_overlay(
                                                state.client,
                                                state.session_id,
                                                state.opts,
                                                state.jump_specs,
                                                *state.current_handoff,
                                                state.enhance,
                                            );
                                            let _ = state.enhance.update_floating_overlay(updated);
                                        }
                                    }
                                    HudMouseAction::ForwardToRemote(raw) => {
                                        remaining.extend_from_slice(&raw);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            None => {
                for tok in non_cpr_tokens {
                    match tok {
                        InputToken::Keys(k)
                        | InputToken::FocusEvent(k)
                        | InputToken::CprReply { raw: k, .. } => {
                            remaining.extend_from_slice(&k);
                        }
                        InputToken::Mouse(ev) => {
                            remaining.extend_from_slice(&ev.raw);
                        }
                    }
                }
            }
        }
        remaining
    } else {
        clean_bytes
    }
}

pub(super) async fn handle_session_input(
    state: &mut LiveSessionIo<'_>,
    stdin_rx: &mut Option<mpsc::Receiver<StdinChunk>>,
    maybe_in: Option<StdinChunk>,
) -> Result<Option<OxIoOutcome>> {
    match maybe_in {
        Some(StdinChunk::Data(bytes)) => {
            if state.opts.allocate_pty {
                let clean_bytes = filter_overlay_input(state, bytes).await;
                let mut pending_events = VecDeque::from(state.escape_proc.feed(&clean_bytes));
                while let Some(ev) = pending_events.pop_front() {
                    if let Some(outcome) = handle_session_escape(state, stdin_rx, ev).await? {
                        return Ok(Some(outcome));
                    }
                }
            } else {
                let seq = *state.next_input_seq;
                *state.next_input_seq = state.next_input_seq.saturating_add(1);
                *state.bytes_sent = state.bytes_sent.saturating_add(bytes.len() as u64);
                state.recent_inputs.push(seq, bytes.clone());
                if let Err(err) = enqueue_write(
                    state.writer_tx,
                    &mut state.pending_writes,
                    SessionWriteCmd::Input {
                        seq,
                        payload: bytes,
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
        Some(StdinChunk::TtyRevoked) => {
            if state.opts.allocate_pty && state.opts.persist_session {
                return Ok(Some(OxIoOutcome::LocalDetached));
            }
            *state.stdin_eof_sent = true;
            let _ = enqueue_write(
                state.writer_tx,
                &mut state.pending_writes,
                SessionWriteCmd::Finish,
            );
        }
        Some(StdinChunk::Eof) | None => {
            *state.stdin_eof_sent = true;
            let _ = enqueue_write(
                state.writer_tx,
                &mut state.pending_writes,
                SessionWriteCmd::Finish,
            );
        }
    }
    Ok(None)
}

pub(super) fn forward_interactive_input(
    state: &mut LiveSessionIo<'_>,
    data: Vec<u8>,
) -> Result<Option<OxIoOutcome>> {
    let mut wire_data = data;
    let mut handled_by_readline = false;

    let rl_active = state
        .enhance
        .local_readline
        .as_ref()
        .is_some_and(LocalReadline::is_active);
    if rl_active {
        if let Some(ref mut rl) = state.enhance.local_readline {
            let action = rl.handle_input(&wire_data);
            let local_render = action.local_render;
            let prefetch_hint = action.prefetch_hint;
            let history_page_request = action.history_page_request;
            if action.handled {
                handled_by_readline = true;
                wire_data = action.wire_bytes;
            }
            if !local_render.is_empty() {
                state.enhance.write_local_readline_render(&local_render)?;
            }
            if let Some(hint) = prefetch_hint {
                enqueue_prefetch_hint(state.writer_tx, hint);
            }
            if let Some((before_offset, limit)) = history_page_request {
                let req = AnsiExtMessage::HistoryPageRequest {
                    before_offset,
                    limit,
                };
                if let Ok(payload) = serde_json::to_vec(&req) {
                    let _ = state.writer_tx.try_send(SessionWriteCmd::ShellAssistPayload {
                        compressed_zstd: false,
                        payload,
                    });
                }
            }
            if state.enhance.has_pending_tab() {
                arm_pending_tab_timer(&mut state.pending_tab_gen, state.event_tx);
            } else {
                state.pending_tab_gen = state.pending_tab_gen.saturating_add(1);
            }
        }
    } else if let Some(ref mut rl) = state.enhance.local_readline {
        let owned_snap;
        let snap_ref = if let Some(ref dec) = state.enhance.screen_decoder
            && dec.is_initialized()
        {
            Some(dec.snapshot())
        } else if state.enhance.shell_mirror_has_output
            && wire_data.iter().any(|&b| b == b'\r' || b == b'\n')
            && let Some(ref mirror) = state.enhance.shell_mirror
        {
            owned_snap = mirror.snapshot();
            Some(&owned_snap)
        } else {
            None
        };
        let _ = rl.observe_passthrough_input(&wire_data, snap_ref);
    }

    if !handled_by_readline
        && !wire_data.is_empty()
        && let Some(ref mut pred) = state.enhance.predictor
    {
        let m = *state.flaky_rx.borrow();
        let overlay = pred.on_user_input(
            *state.next_input_seq,
            &wire_data,
            m.srtt_ms,
            m.raw_loss_rate,
        );
        if !overlay.is_empty() {
            write_local_stdout(&overlay)?;
        }
    }

    if !wire_data.is_empty() {
        if let Some(ref tx) = state.chaff_tx {
            let _ = tx.try_send(wire_data);
        } else {
            let seq = *state.next_input_seq;
            *state.next_input_seq = state.next_input_seq.saturating_add(1);
            *state.bytes_sent = state.bytes_sent.saturating_add(wire_data.len() as u64);
            state.recent_inputs.push(seq, wire_data.clone());
            if let Err(err) = enqueue_write(
                state.writer_tx,
                &mut state.pending_writes,
                SessionWriteCmd::Input {
                    seq,
                    payload: wire_data,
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
    Ok(None)
}
