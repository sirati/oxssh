use super::*;

pub(super) fn handle_session_event(
    state: &mut LiveSessionIo<'_>,
    event_rx: &mut mpsc::Receiver<OxSessionEvent>,
    maybe_ev: Option<OxSessionEvent>,
) -> Result<Option<OxIoOutcome>> {
    let Some(ev) = maybe_ev else {
        return handle_event_channel_closed(
            state.client.connection().close_reason(),
            state.opts.persist_session,
        );
    };

    match ev {
        OxSessionEvent::SignalDetach => {
            if state.opts.persist_session {
                return Ok(Some(OxIoOutcome::LocalDetached));
            }
            return Ok(Some(OxIoOutcome::UserDisconnect));
        }
        OxSessionEvent::WriteFailed(err) => {
            let close_reason = state.client.connection().close_reason();
            if let Some(ref reason) = close_reason {
                diag_debug1!("OxQuic session writer failed (QUIC close_reason={reason}): {err}");
            }
            debug!(error = %err, ?close_reason, "OxQuic session writer failed");
            return handle_writer_closed_with_fallback(state, event_rx, err);
        }
        OxSessionEvent::WriterStoppedByPeer => {
            state.mark_writer_stopped_by_peer();
        }
        OxSessionEvent::SessionHandoff(h) => {
            if *state.current_handoff != Some(h) {
                *state.current_handoff = Some(h);
                state.handoff_watch_tx.send_replace(*state.current_handoff);
            }
        }
        OxSessionEvent::UdpStalled => {
            let prefer_tcp = state.allow_tcp_qmux_failover;
            let reason = if prefer_tcp {
                "UDP path stalled; failing over to TCP QMUX"
            } else {
                "UDP path stalled; reconnecting direct UDP QUIC"
            };
            return Ok(Some(OxIoOutcome::ReconnectNeeded {
                retry_after: Some(Duration::ZERO),
                reason: Some(reason.into()),
                prefer_tcp_qmux: prefer_tcp,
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
            let title = format!("System Notice from {} ({})", state.opts.host, notice.kind);
            let body = sanitize_alert_text(&notice.message);
            let relayed = state.enhance.nested_client.is_hosted()
                && state
                    .enhance
                    .nested_client
                    .send_nested_alert(title.clone(), body.clone());
            let shown_overlay = if !relayed && state.opts.allocate_pty && io::stdout().is_terminal()
            {
                state
                    .enhance
                    .open_alert_overlay(title, body, state.event_tx)
                    .unwrap_or(false)
            } else {
                false
            };
            if !relayed && !shown_overlay {
                let formatted = format_system_notice(&state.opts.host, &notice);
                let _ = state
                    .enhance
                    .write_system_notice_stderr(formatted.as_bytes());
            }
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
            let (eff_srtt, eff_loss) = state
                .enhance
                .effective_predict_metrics(m.srtt_ms, m.raw_loss_rate);
            if state.enhance.nested_client.is_hosted() {
                // Report ONLY this hop's own QUIC metrics tagged with this hop's nonce;
                // downstream hop metrics are relayed separately under their own nonces.
                let rtt_u32 = m.srtt_ms.round().clamp(0.0, 10_000.0) as u32;
                let loss_u32 = (m.raw_loss_rate * 1_000_000.0)
                    .round()
                    .clamp(0.0, 1_000_000.0) as u32;
                let frame = state
                    .enhance
                    .nested_client
                    .on_transport_metrics(rtt_u32, loss_u32);
                if !frame.is_empty() {
                    let _ = write_local_stdout(&frame);
                }
            }
            if state.watch_auto_screen_diff
                && !state.enhance.nested_client.is_hosted()
                && state.enhance.screen_diff_mode == ScreenDiffMode::Auto
                && !state.enhance.screen_diff_active
                && !*state.stdin_eof_sent
                && (eff_srtt >= SCREEN_DIFF_AUTO_RTT_MS || eff_loss >= SCREEN_DIFF_AUTO_LOSS_RATE)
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
                return queue_keyboard(state, event_rx, fallback_wire);
            }
        }
        OxSessionEvent::OverlayCprTimeout(gen_id) => {
            if gen_id == state.enhance.overlay_cpr_gen
                && let Some(ov) = state.enhance.pending_cpr_overlay.take()
            {
                let _ = finish_pending_cpr_overlay(state.enhance, ov, None);
            }
        }
        OxSessionEvent::AlertIdleTimeout(gen_id) => handle_alert_idle_timeout(state, gen_id),
        OxSessionEvent::AlertEscTimeout(gen_id) => handle_alert_esc_timeout(state, gen_id),
        OxSessionEvent::AlertFlashTimeout(gen_id) => handle_alert_flash_timeout(state, gen_id),
        OxSessionEvent::ClientAlert(notice) => handle_client_alert_event(state, &notice),
        OxSessionEvent::AckTick => {
            if state.opts.persist_session
                && !*state.stdin_eof_sent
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
                        OverlayKind::HelpModal => Some(build_help_modal_overlay(
                            state.client,
                            state.session_id,
                            state.opts,
                            state.jump_specs,
                            *state.current_handoff,
                            state.enhance,
                            state.forward_registry,
                        )),
                        OverlayKind::StatsHud => Some(build_stats_hud_overlay(
                            state.client,
                            state.session_id,
                            state.opts,
                            state.jump_specs,
                            *state.current_handoff,
                            state.enhance,
                        )),
                        OverlayKind::AlertModal => {
                            let modes = state.enhance.current_remote_modes();
                            let now_mouse = modes.any_mouse();
                            if now_mouse != state.enhance.alert_last_remote_mouse
                                && state.enhance.alert_overlay.is_active()
                            {
                                state.enhance.alert_last_remote_mouse = now_mouse;
                                Some(state.enhance.alert_overlay.build_overlay(modes))
                            } else {
                                None
                            }
                        }
                        _ => None,
                    };
                    if let Some(updated) = updated {
                        let _ = state.enhance.update_floating_overlay(updated);
                    }
                }
            }
        }
        OxSessionEvent::ChaffFrame(frame) => match frame {
            ChaffFrame::Data { payload, .. } => return write_keyboard(state, event_rx, payload),
            ChaffFrame::Chaff { padding } => {
                let c = state.client.clone();
                tokio::spawn(async move {
                    let _ = c.send_keystroke_chaff(padding).await;
                });
            }
        },

        OxSessionEvent::RemoteMessage(msg) => return handle_session_message(state, event_rx, msg),
    }
    Ok(None)
}
