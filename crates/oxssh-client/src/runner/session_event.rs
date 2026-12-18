use super::*;

pub(super) fn handle_session_event(
    state: &mut LiveSessionIo<'_>,
    maybe_ev: Option<OxSessionEvent>,
) -> Result<Option<OxIoOutcome>> {
    let Some(ev) = maybe_ev else {
        if state.client.connection().close_reason().is_some() && state.opts.persist_session {
            return Ok(Some(OxIoOutcome::ReconnectNeeded {
                retry_after: None,
                reason: describe_disconnect(state.client, None),
                prefer_tcp_qmux: false,
            }));
        }
        return Ok(Some(OxIoOutcome::Exited(0)));
    };

    match ev {
        OxSessionEvent::SignalDetach => {
            if state.opts.persist_session {
                return Ok(Some(OxIoOutcome::LocalDetached));
            }
            return Ok(Some(OxIoOutcome::UserDisconnect));
        }
        OxSessionEvent::WriteFailed(err) => {
            debug!(error = %err, "OxQuic session writer failed");
            if state.opts.persist_session {
                return Ok(Some(OxIoOutcome::ReconnectNeeded {
                    retry_after: None,
                    reason: describe_disconnect(state.client, Some(&err)),
                    prefer_tcp_qmux: false,
                }));
            }
            return Err(err);
        }
        OxSessionEvent::SessionHandoff(h) => {
            if *state.current_handoff != Some(h) {
                *state.current_handoff = Some(h);
                state.handoff_watch_tx.send_replace(*state.current_handoff);
            }
        }
        OxSessionEvent::UdpStalled => {
            return Ok(Some(OxIoOutcome::ReconnectNeeded {
                retry_after: Some(Duration::ZERO),
                reason: Some("UDP path stalled; failing over to TCP QMUX".into()),
                prefer_tcp_qmux: true,
            }));
        }
        OxSessionEvent::UdpUpgrade(new_udp) => {
            return Ok(Some(OxIoOutcome::UpgradeTransport(new_udp)));
        }
        OxSessionEvent::GracefulRestart(retry_ms) => {
            return Ok(Some(OxIoOutcome::ReconnectNeeded {
                retry_after: Some(Duration::from_millis(u64::from(retry_ms))),
                reason: Some("server requested graceful restart".into()),
                prefer_tcp_qmux: false,
            }));
        }
        OxSessionEvent::SystemNotice(notice) => {
            let formatted = format_system_notice(&state.opts.host, &notice);
            let _ = state
                .enhance
                .write_system_notice_stderr(formatted.as_bytes());
            if notice.kind == SystemNoticeKind::Resume {
                info!(
                    host = %state.opts.host,
                    message = %notice.message,
                    "remote host resumed from sleep/hibernate; triggering QUIC keepalive check"
                );
                let ping_client = state.client.clone();
                let persist = state.opts.persist_session;
                tokio::spawn(async move {
                    match tokio::time::timeout(Duration::from_secs(8), ping_client.ping()).await {
                        Ok(Ok(rtt)) => {
                            info!(
                                rtt_ms = rtt.as_millis() as u64,
                                "post-resume QUIC keepalive check succeeded"
                            );
                        }
                        Ok(Err(err)) => {
                            debug!(
                                error = %err,
                                "post-resume QUIC keepalive check failed"
                            );
                            if persist {
                                ping_client.close();
                            }
                        }
                        Err(_) => {
                            debug!("post-resume QUIC keepalive check timed out");
                            if persist {
                                ping_client.close();
                            }
                        }
                    }
                });
            }
        }
        OxSessionEvent::FlakyMetrics(m) => {
            let high_loss = m.raw_loss_rate >= 0.01;
            if m.redundancy_factor != state.last_logged_redundancy
                || high_loss != state.last_logged_high_loss
            {
                state.last_logged_redundancy = m.redundancy_factor;
                state.last_logged_high_loss = high_loss;
                diag_debug2!(
                    "Flaky-link transition: srtt={:.1}ms, raw_loss={:.2}%, redundancy={}x.",
                    m.srtt_ms,
                    m.raw_loss_rate * 100.0,
                    m.redundancy_factor
                );
            }
            if state.watch_auto_screen_diff
                && state.enhance.screen_diff_mode == ScreenDiffMode::Auto
                && !state.enhance.screen_diff_active
                && !*state.stdin_eof_sent
                && (m.srtt_ms >= SCREEN_DIFF_AUTO_RTT_MS
                    || m.raw_loss_rate >= SCREEN_DIFF_AUTO_LOSS_RATE)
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
                    diag_debug1!(
                        "ScreenDiff auto-activated (srtt={:.1}ms, loss={:.2}%).",
                        m.srtt_ms,
                        m.raw_loss_rate * 100.0
                    );
                    if let Some(ref mut rl) = state.enhance.local_readline {
                        rl.set_screen_diff_active(true);
                    }
                }
            }
        }
        OxSessionEvent::PendingTabTimeout(gen_id) => {
            if gen_id == state.pending_tab_gen && state.enhance.has_pending_tab() {
                let fallback_wire = state.enhance.fallback_pending_tab_to_remote()?;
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
        OxSessionEvent::OverlayCprTimeout(gen_id) => {
            if gen_id == state.enhance.overlay_cpr_gen
                && let Some(ov) = state.enhance.pending_cpr_overlay.take()
            {
                let _ = state.enhance.open_floating_overlay(ov, None);
            }
        }
        OxSessionEvent::AckTick => {
            if !*state.stdin_eof_sent
                && *state.last_acked_offset > state.last_sent_ack
                && state
                    .writer_tx
                    .try_send(SessionWriteCmd::Ack(*state.last_acked_offset))
                    .is_ok()
            {
                state.last_sent_ack = *state.last_acked_offset;
            }
            // Live-refresh RTT / packet-drop / path stats inside any open floating
            // overlay every ~600 ms with zero flicker (only changed digits repaint).
            if let Some(kind) = state.enhance.active_overlay_kind() {
                state.enhance.overlay_refresh_ticks =
                    state.enhance.overlay_refresh_ticks.wrapping_add(1);
                if state.enhance.overlay_refresh_ticks.is_multiple_of(3) {
                    let updated = match kind {
                        OverlayKind::HelpModal => build_help_modal_overlay(
                            state.client,
                            state.session_id,
                            state.opts,
                            state.jump_specs,
                            *state.current_handoff,
                            state.enhance,
                        ),
                        OverlayKind::StatsHud => build_stats_hud_overlay(
                            state.client,
                            state.session_id,
                            state.opts,
                            state.jump_specs,
                            *state.current_handoff,
                            state.enhance,
                        ),
                    };
                    let _ = state.enhance.update_floating_overlay(updated);
                }
            }
        }
        OxSessionEvent::ChaffFrame(frame) => match frame {
            ChaffFrame::Data { payload, .. } => {
                *state.bytes_sent = state.bytes_sent.saturating_add(payload.len() as u64);
                let seq = *state.next_input_seq;
                *state.next_input_seq = state.next_input_seq.saturating_add(1);
                state.recent_inputs.push(seq, payload.clone());
                if let Err(err) = enqueue_write(
                    state.writer_tx,
                    &mut state.pending_writes,
                    SessionWriteCmd::Input { seq, payload },
                ) {
                    return Ok(Some(OxIoOutcome::ReconnectNeeded {
                        retry_after: None,
                        reason: describe_disconnect(state.client, Some(&err)),
                        prefer_tcp_qmux: false,
                    }));
                }
            }
            ChaffFrame::Chaff { padding } => {
                let c = state.client.clone();
                tokio::spawn(async move {
                    let _ = c.send_keystroke_chaff(padding).await;
                });
            }
        },

        OxSessionEvent::RemoteMessage(msg) => return handle_session_message(state, msg),
    }
    Ok(None)
}
