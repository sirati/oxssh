use super::*;

impl InteractiveEnhanceState {
    #[cfg(test)]
    pub(super) fn on_shell_assist_message(&mut self, msg: &AnsiExtMessage) -> Result<Vec<u8>> {
        self.on_shell_assist_message_with_metrics(msg, 0.0, 0.0)
    }

    pub(super) fn on_shell_assist_message_with_metrics(
        &mut self,
        msg: &AnsiExtMessage,
        outer_srtt_ms: f64,
        outer_loss_rate: f64,
    ) -> Result<Vec<u8>> {
        if self.on_nested_downstream_message(msg, outer_srtt_ms, outer_loss_rate)? {
            return Ok(Vec::new());
        }
        if self.nested_client.is_hosted() {
            if self.nested_client.outer_opt_in()
                && self.nested_passthrough_enabled
                && matches!(
                    msg,
                    AnsiExtMessage::HistorySync { .. }
                        | AnsiExtMessage::HistoryPage { .. }
                        | AnsiExtMessage::CompletionCacheUpdate { .. }
                        | AnsiExtMessage::ShellAssistStatus { .. }
                        | AnsiExtMessage::NestedScreenDiff { .. }
                )
            {
                let frame = self.nested_client.send_upstream_msg(msg);
                if !frame.is_empty() {
                    write_local_stdout(&frame)?;
                }
            }
            return Ok(Vec::new());
        }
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

    pub(super) fn init_local_readline_for_shell_assist(&mut self, server_confirmed: bool) {
        let size = local_window_size().unwrap_or_default();
        let term_cols = size.cols.clamp(1, u32::from(u16::MAX)) as u16;
        let mut rl = LocalReadline::new(LocalReadlineConfig {
            enabled: true,
            max_history: self.shell_assist_max_history,
            term_cols,
            ..LocalReadlineConfig::default()
        });
        rl.set_server_confirmed(server_confirmed);
        rl.set_screen_diff_active(self.screen_diff_active);
        if let Some(ref dec) = self.screen_decoder
            && dec.is_initialized()
        {
            rl.sync_from_snapshot(dec.snapshot());
        }
        if self.nested_downstream.has_non_shell_assist_hop() {
            rl.set_host_shell_active(false);
        }
        self.local_readline = Some(rl);
        if !self.screen_diff_active && self.shell_mirror.is_none() {
            self.shell_mirror = Some(TerminalMirror::new(size));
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
