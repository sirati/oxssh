use super::*;

pub(super) struct InitialConnection {
    pub(super) transport: ClientTransport,
    pub(super) base_params: ConnectParams,
    pub(super) jump_specs: Vec<JumpConnectSpec>,
    pub(super) saved_attach: Option<SavedSessionRecord>,
    pub(super) zero_rtt_replenish_task: Option<tokio::task::JoinHandle<()>>,
}
pub(super) struct ActiveForwards {
    pub(super) forward_registry: ForwardRegistryHandle,
    pub(super) aux_stop_tx: watch::Sender<bool>,
    pub(super) aux_stop_rx: watch::Receiver<bool>,
    pub(super) agent_override: Option<Option<PathBuf>>,
    pub(super) x11_config: Option<X11ForwardConfig>,
}

// ============================================================================
// Primary Session Drivers (OxQuic + Seamless Reconnect, SSH2, SSH3, Mux Slave)
// ============================================================================

pub(super) struct PrimarySessionOptions {
    pub(super) command: Option<String>,
    pub(super) is_subsystem: bool,
    pub(super) allocate_pty: bool,
    pub(super) stdin_null: bool,
    pub(super) escape_char: EscapeChar,
    pub(super) obscure_keystroke_timing: ObscureKeystrokeTiming,
    pub(super) env_vars: Vec<(String, String)>,
    pub(super) forward_agent: bool,
    pub(super) x11: Option<X11ForwardConfig>,
    pub(super) persist_session: bool,
    pub(super) attach_name: Option<String>,
    pub(super) saved_attach: Option<SavedSessionRecord>,
    pub(super) zero_rtt: bool,
    pub(super) host: String,
    pub(super) quic_port: u16,
    pub(super) screen_diff: ScreenDiffMode,
    pub(super) predictive_echo: PredictiveEchoConfigMode,
    pub(super) predict_underline: bool,
    pub(super) predict_threshold_ms: u32,
    pub(super) shell_assist: bool,
    pub(super) shell_assist_max_history: usize,
    pub(super) nested_terminal_passthrough: bool,
    pub(super) tcp_companion: TcpCompanionMode,
}

/// Auto-activation SRTT threshold (ms) for `ScreenDiffMode::Auto`.
pub(super) const SCREEN_DIFF_AUTO_RTT_MS: f64 = 40.0;
/// Auto-activation loss rate threshold for `ScreenDiffMode::Auto`.
pub(super) const SCREEN_DIFF_AUTO_LOSS_RATE: f64 = 0.02;

/// Single-owner interactive enhancement state for PTY sessions (ZERO LOCKS).
///
/// Strictly empty / zero-overhead when all opt-in flags (`ScreenDiff`, `PredictiveEcho`,
/// `ShellAssist`, `NestedTerminalPassthrough`) are left at their default OFF state.
pub(super) struct InteractiveEnhanceState {
    pub(super) screen_decoder: Option<ClientScreenDecoder>,
    pub(super) screen_diff_active: bool,
    pub(super) screen_diff_mode: ScreenDiffMode,
    pub(super) server_screen_diff_disabled: bool,
    pub(super) predictor: Option<LocalEchoPredictor>,
    pub(super) predict_mode: PredictiveEchoConfigMode,
    pub(super) saved_predict_mode: PredictiveEchoConfigMode,
    pub(super) predict_underline: bool,
    pub(super) predict_threshold_ms: u32,
    pub(super) local_readline: Option<LocalReadline>,
    pub(super) shell_mirror: Option<TerminalMirror>,
    pub(super) shell_mirror_has_output: bool,
    pub(super) shell_assist_enabled: bool,
    pub(super) server_shell_assist_disabled: bool,
    pub(super) shell_assist_max_history: usize,
    pub(super) nested_passthrough_enabled: bool,
    pub(super) nested_client: NestedHopClient,
    pub(super) nested_downstream: NestedDownstreamState,
    pub(super) stdout_sanitizer: Option<AnsiExtStreamParser>,
    pub(super) stderr_sanitizer: Option<AnsiExtStreamParser>,
    pub(super) initial_stream_configured: bool,
    pub(super) overlay_cleanup: Arc<OverlayCleanupFlags>,
    pub(super) overlay_input: OverlayInputSplitter,
    pub(super) overlay_drag: OverlayDragState,
    pub(super) alert_overlay: crate::overlay_input::AlertOverlayState,
    pub(super) local_viewport_mirror: Option<oxssh_term::LocalViewportMirror>,
    pub(super) alert_last_remote_mouse: bool,
    pub(super) stats_hud_anchor: Option<(u16, u16)>,
    pub(super) pending_cpr_overlay: Option<FloatingOverlay>,
    pub(super) overlay_cpr_gen: u64,
    pub(super) overlay_refresh_ticks: u8,
    /// Temporary client-side mouse capture for a freshly opened `StatsHud` on a non-mouse shell.
    /// Released immediately when the user clicks outside the title bar or scrolls, restoring
    /// native terminal scrollback (e.g. macOS Terminal.app).
    pub(super) stats_hud_mouse_capture: bool,
    #[cfg(test)]
    pub(super) force_stdout_tty_for_test: bool,
}

pub(super) fn spawn_alert_idle_timer(
    gen_id: u64,
    delay_ms: u64,
    event_tx: &mpsc::Sender<OxSessionEvent>,
) {
    spawn_alert_timer(delay_ms, OxSessionEvent::AlertIdleTimeout(gen_id), event_tx);
}

pub(super) fn spawn_alert_esc_timer(
    gen_id: u64,
    delay_ms: u64,
    event_tx: &mpsc::Sender<OxSessionEvent>,
) {
    spawn_alert_timer(delay_ms, OxSessionEvent::AlertEscTimeout(gen_id), event_tx);
}

pub(super) fn spawn_alert_flash_timer(
    gen_id: u64,
    delay_ms: u64,
    event_tx: &mpsc::Sender<OxSessionEvent>,
) {
    spawn_alert_timer(delay_ms, OxSessionEvent::AlertFlashTimeout(gen_id), event_tx);
}

fn spawn_alert_timer(delay_ms: u64, ev: OxSessionEvent, event_tx: &mpsc::Sender<OxSessionEvent>) {
    let tx = event_tx.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        let _ = tx.send(ev).await;
    });
}

pub(super) fn sanitize_alert_text(raw: &str) -> String {
    let mut clean = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\r' => {}
            '\n' | '\t' => clean.push(ch),
            c if c.is_control() => {}
            c => clean.push(c),
        }
    }
    clean
}

pub(super) fn request_open_overlay(
    enhance: &mut InteractiveEnhanceState,
    overlay: FloatingOverlay,
    event_tx: &mpsc::Sender<OxSessionEvent>,
) -> Result<bool> {
    if !enhance.can_render_overlay_kind(overlay.kind) {
        return Ok(false);
    }
    #[cfg(test)]
    let stdout_tty = enhance.force_stdout_tty_for_test || io::stdout().is_terminal();
    #[cfg(not(test))]
    let stdout_tty = io::stdout().is_terminal();
    if enhance.needs_cpr_for_overlay_kind(overlay.kind) && stdout_tty {
        enhance.overlay_cpr_gen = enhance.overlay_cpr_gen.saturating_add(1);
        let gen_id = enhance.overlay_cpr_gen;
        enhance.pending_cpr_overlay = Some(overlay);
        let _ = write_local_stdout(b"\x1b[6n");
        let tx = event_tx.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(35)).await;
            let _ = tx.send(OxSessionEvent::OverlayCprTimeout(gen_id)).await;
        });
        return Ok(true);
    }
    enhance.open_floating_overlay(overlay, None)
}

pub(super) fn finish_pending_cpr_overlay(
    enhance: &mut InteractiveEnhanceState,
    overlay: FloatingOverlay,
    cpr_cursor_row_0based: Option<u16>,
) -> Result<(bool, Option<String>)> {
    let fallback = (overlay.kind == OverlayKind::AlertModal)
        .then(|| crate::overlay_input::format_alert_fallback_notice(&overlay));
    let shown = enhance.open_floating_overlay(overlay, cpr_cursor_row_0based)?;
    let emitted_fallback = if !shown { fallback } else { None };
    if let Some(ref notice) = emitted_fallback {
        let _ = enhance.write_system_notice_stderr(notice.as_bytes());
    }
    Ok((shown, emitted_fallback))
}

pub(super) fn drain_pending_cpr_overlay_on_exit(
    enhance: &mut InteractiveEnhanceState,
    outcome: &Result<OxIoOutcome>,
    persist_session: bool,
) -> Option<String> {
    let ov = enhance.pending_cpr_overlay.take()?;
    let session_continues = matches!(outcome, Ok(OxIoOutcome::UpgradeTransport(_)))
        || matches!(outcome, Ok(OxIoOutcome::ReconnectNeeded { .. }) if persist_session);
    if session_continues {
        finish_pending_cpr_overlay(enhance, ov, None)
            .ok()
            .and_then(|(_, fallback)| fallback)
    } else {
        enhance.clear_dropped_overlay_state();
        enhance.sync_overlay_cleanup_flags();
        None
    }
}

pub(super) fn handle_alert_idle_timeout(state: &mut LiveSessionIo<'_>, gen_id: u64) {
    let modes = state.enhance.current_remote_modes();
    if let crate::overlay_input::AlertTimerAction::UpdateOverlay(ov) =
        state.enhance.alert_overlay.on_idle_timer(gen_id, modes)
    {
        state.enhance.alert_last_remote_mouse = modes.any_mouse();
        let _ = state.enhance.update_floating_overlay(ov);
    }
}

pub(super) fn rearm_alert_overlay_on_loop_start(
    enhance: &mut InteractiveEnhanceState,
    event_tx: &mpsc::Sender<OxSessionEvent>,
) {
    if enhance.active_overlay_kind() == Some(OverlayKind::AlertModal)
        && let Some((idle_gen, delay_ms)) = enhance.alert_overlay.rearm_after_loop_restart()
    {
        spawn_alert_idle_timer(idle_gen, delay_ms, event_tx);
    }
}

pub(super) fn handle_alert_esc_timeout(state: &mut LiveSessionIo<'_>, gen_id: u64) {
    if matches!(
        state.enhance.alert_overlay.on_esc_timer(gen_id),
        crate::overlay_input::AlertTimerAction::Dismiss
    ) {
        let _ = state.enhance.dismiss_floating_overlay();
        state.escape_proc.reset_line_start();
        if let Some(ctrl) = state.escape_ctrl {
            ctrl.reset_line_start.store(true, Ordering::Release);
        }
    }
}

pub(super) fn handle_alert_flash_timeout(state: &mut LiveSessionIo<'_>, gen_id: u64) {
    if let Some(ansi) = state
        .enhance
        .alert_overlay
        .on_flash_timer(gen_id, &state.enhance.overlay_cleanup)
    {
        let _ = write_local_stdout(ansi);
    }
}

pub(super) fn display_client_alert(state: &mut LiveSessionIo<'_>, title: String, body: String) {
    if state.enhance.nested_client.is_hosted()
        && state
            .enhance
            .nested_client
            .send_nested_alert(title.clone(), body.clone())
    {
        return;
    }
    let shown_overlay = if state.opts.allocate_pty && io::stdout().is_terminal() {
        state
            .enhance
            .open_alert_overlay(title.clone(), body.clone(), state.event_tx)
            .unwrap_or(false)
    } else {
        false
    };
    if !shown_overlay {
        let fallback = format!("\r\n[oxssh: {title}: {body}]\r\n");
        let _ = state
            .enhance
            .write_system_notice_stderr(fallback.as_bytes());
    }
}

pub(super) fn handle_client_alert_event(
    state: &mut LiveSessionIo<'_>,
    notice: &crate::forwards::ClientNotice,
) {
    display_client_alert(
        state,
        sanitize_alert_text(&notice.title),
        sanitize_alert_text(&notice.message),
    );
}
