use super::*;

impl InteractiveEnhanceState {
    pub(super) fn on_shell_assist_message(&mut self, msg: &AnsiExtMessage) -> Result<Vec<u8>> {
        let clear_local_on_fallback = !self.screen_diff_active;
        let action = if let Some(ref mut rl) = self.local_readline {
            if matches!(
                msg,
                AnsiExtMessage::HistorySync { .. }
                    | AnsiExtMessage::HistoryPage { .. }
                    | AnsiExtMessage::CompletionCacheUpdate { .. }
                    | AnsiExtMessage::ShellHookHello { .. }
                    | AnsiExtMessage::ShellAssistStatus { .. }
            ) {
                rl.set_server_confirmed(true);
            }
            let action = rl.apply_server_message_action(msg, clear_local_on_fallback);
            if matches!(
                msg,
                AnsiExtMessage::ShellAssistStatus { active: true, .. }
                    | AnsiExtMessage::HistorySync { .. }
                    | AnsiExtMessage::HistoryPage { .. }
                    | AnsiExtMessage::ShellHookHello { .. }
                    | AnsiExtMessage::CompletionCacheUpdate { .. }
            ) {
                if (self.screen_diff_active || !self.shell_mirror_has_output)
                    && let Some(ref dec) = self.screen_decoder
                    && dec.is_initialized()
                {
                    rl.sync_from_snapshot(dec.snapshot());
                } else if self.shell_mirror_has_output
                    && let Some(ref mirror) = self.shell_mirror
                {
                    let snap = mirror.snapshot();
                    rl.sync_from_snapshot(&snap);
                }
            }
            action
        } else {
            Default::default()
        };
        if !action.local_render.is_empty() {
            self.write_local_readline_render(&action.local_render)?;
        }
        Ok(action.wire_bytes)
    }

    pub(super) async fn handle_nested_server_ack(&mut self, msg: AnsiExtMessage) {
        if let AnsiExtMessage::ServerAck {
            session_nonce,
            request_grid_probe: true,
            ..
        } = msg
            && session_nonce == self.nested_session_nonce
            && io::stdout().is_terminal()
        {
            let probe_id = self.next_probe_id;
            self.next_probe_id = self.next_probe_id.wrapping_add(1).max(1);
            let sz = local_window_size().unwrap_or_default();
            let cols = sz.cols.clamp(1, u32::from(u16::MAX)) as u16;
            let rows = sz.rows.clamp(1, u32::from(u16::MAX)) as u16;

            let begin = AnsiExtMessage::GridProbeBegin {
                session_nonce,
                probe_id,
                cols,
                rows,
            };
            if let Ok(frame) = encode_nested_frame(&begin, self.is_tmux) {
                let _ = write_local_stdout(&frame);
            }
            let grid = render_discovery_grid(probe_id, cols, rows);
            if !grid.is_empty() {
                let _ = write_local_stdout(&grid);
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
            let end = AnsiExtMessage::GridProbeEnd {
                session_nonce,
                probe_id,
            };
            if let Ok(frame) = encode_nested_frame(&end, self.is_tmux) {
                let _ = write_local_stdout(&frame);
            }
            let _ = write_local_stdout(render_discovery_grid_restore());
        }
    }
}

pub(super) fn build_local_echo_predictor(
    opts: &PrimarySessionOptions,
    size: WindowSize,
) -> Option<LocalEchoPredictor> {
    build_local_echo_predictor_from_parts(
        opts.allocate_pty,
        opts.predictive_echo,
        opts.predict_underline,
        opts.predict_threshold_ms,
        size,
    )
}

pub(super) fn build_local_echo_predictor_from_parts(
    allocate_pty: bool,
    predictive_echo: PredictiveEchoConfigMode,
    predict_underline: bool,
    predict_threshold_ms: u32,
    size: WindowSize,
) -> Option<LocalEchoPredictor> {
    if !allocate_pty || predictive_echo == PredictiveEchoConfigMode::No {
        return None;
    }
    let mode = match predictive_echo {
        PredictiveEchoConfigMode::No => PredictiveEchoMode::Off,
        PredictiveEchoConfigMode::Auto => PredictiveEchoMode::Auto,
        PredictiveEchoConfigMode::Yes => PredictiveEchoMode::Always,
    };
    Some(
        LocalEchoPredictor::new(size)
            .with_mode(mode)
            .with_underline_predictions(predict_underline)
            .with_auto_rtt_threshold_ms(f64::from(predict_threshold_ms)),
    )
}

/// Live predictive echo toggle helper for SSHv2 / SSH3 interactive sessions.
pub(super) fn toggle_predictor_only(
    predictor: &mut Option<LocalEchoPredictor>,
    opts: &PrimarySessionOptions,
    feature: EscapeFeature,
    enabled: Option<bool>,
) -> String {
    match feature {
        EscapeFeature::ScreenDiff => {
            "\r\n[oxssh: screen-diff buffering is only available on oxssh/1 QUIC sessions]\r\n"
                .to_owned()
        }
        EscapeFeature::ShellAssist => {
            "\r\n[oxssh: shell-assist is only available on oxssh/1 QUIC sessions]\r\n".to_owned()
        }
        EscapeFeature::StatsOverlay => {
            "\r\n[oxssh: draggable live stats HUD requires oxssh/1 with --screen-diff yes; use ~? or ~S for connection status]\r\n"
                .to_owned()
        }
        EscapeFeature::PredictiveEcho => {
            let target = enabled.unwrap_or(predictor.is_none());
            if target {
                let mode = if opts.predictive_echo == PredictiveEchoConfigMode::No {
                    PredictiveEchoConfigMode::Auto
                } else {
                    opts.predictive_echo
                };
                *predictor = build_local_echo_predictor_from_parts(
                    true,
                    mode,
                    opts.predict_underline,
                    opts.predict_threshold_ms,
                    local_window_size().unwrap_or_default(),
                );
                format!("\r\n[oxssh: predictive local echo ON ({mode})]\r\n")
            } else {
                if let Some(pred) = predictor.as_mut() {
                    let clear = pred.clear_predictions();
                    if !clear.is_empty() {
                        let _ = write_local_stdout(&clear);
                    }
                }
                *predictor = None;
                "\r\n[oxssh: predictive local echo OFF]\r\n".to_owned()
            }
        }
        EscapeFeature::All => {
            if let Some(pred) = predictor.as_mut() {
                let clear = pred.clear_predictions();
                if !clear.is_empty() {
                    let _ = write_local_stdout(&clear);
                }
            }
            *predictor = None;
            "\r\n[oxssh: raw passthrough (predict=off)]\r\n".to_owned()
        }
    }
}

pub(super) fn encode_nested_frame(msg: &AnsiExtMessage, is_tmux: bool) -> Result<Vec<u8>> {
    if is_tmux {
        encode_tmux_passthrough_frame(msg)
    } else {
        encode_apc_frame(msg)
    }
}

pub(super) fn decode_shell_assist_payload(raw: &[u8]) -> Option<AnsiExtMessage> {
    if let Ok(msg) = serde_json::from_slice::<AnsiExtMessage>(raw) {
        return Some(msg);
    }
    if let Ok(msg) = decode_apc_frame(raw) {
        return Some(msg);
    }
    oxssh_proto::decode_payload::<AnsiExtMessage>(raw).ok()
}

pub(super) fn enqueue_prefetch_hint(writer_tx: &mpsc::Sender<SessionWriteCmd>, hint: PrefetchHint) {
    let (prefix, is_filepath, max_candidates, max_depth) = match hint {
        PrefetchHint::PrefixCommands { prefix, .. } => (prefix, false, 10u16, 1u8),
        PrefetchHint::Subcommands { prefix, level, .. } => {
            (prefix, false, 1000u16, level.clamp(1, 2))
        }
        PrefetchHint::FilePath { prefix, .. } => (prefix, true, 1000u16, 1u8),
    };
    let _ = writer_tx.try_send(SessionWriteCmd::ShellAssistPrefetch {
        prefix,
        is_filepath,
        max_candidates,
        max_depth,
    });
}

/// Best-effort non-blocking replenishment of the RAM-only, session-scoped 0-RTT reconnect pool.
/// Authenticates purely with `(session_id, resume_secret)` — never touches SSH pubkeys/agents or disk.
pub(super) fn spawn_session_reconnect_replenish(
    client: OxQuicClient,
    session_id: SessionId,
    resume_secret: ResumeSecret,
    device_binding: [u8; 32],
    requested_count: u8,
    tx: mpsc::Sender<SessionChallengeReplenishItem>,
) {
    if requested_count == 0 {
        return;
    }
    tokio::spawn(async move {
        match client
            .request_session_zero_rtt_challenges(
                session_id,
                &resume_secret,
                device_binding,
                requested_count,
            )
            .await
        {
            Ok(item) => {
                let _ = tx.send(item).await;
            }
            Err(e) => {
                debug!(
                    error = %e,
                    "in-memory session-scoped 0-RTT replenish skipped (1-RTT SessionResume remains active)"
                );
            }
        }
    });
}

pub(super) fn drain_session_reconnect_replenish(
    pool: &mut Option<InMemorySessionReconnectPool>,
    rx: &mut mpsc::Receiver<SessionChallengeReplenishItem>,
) {
    while let Ok((host_fp, server_x25519_pub, challenges)) = rx.try_recv() {
        if let Some(p) = pool.as_mut() {
            match p.ingest_challenges(&host_fp, server_x25519_pub, challenges) {
                Ok(added) => {
                    diag_debug2!(
                        "Pre-prepared {} in-memory session-scoped 0-RTT reconnect batch(es) ({} ready, backend={}).",
                        added,
                        p.available_batches(),
                        p.backend_name()
                    );
                }
                Err(e) => {
                    debug!(error = %e, "failed to pre-seal in-memory session reconnect batch");
                }
            }
        }
    }
}
