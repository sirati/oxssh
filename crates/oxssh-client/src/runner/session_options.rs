use super::*;

pub(super) struct InitialConnection {
    pub(super) transport: ClientTransport,
    pub(super) base_params: ConnectParams,
    pub(super) jump_specs: Vec<JumpConnectSpec>,
    pub(super) saved_attach: Option<SavedSessionRecord>,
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
    pub(super) agent_override: Option<PathBuf>,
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
    pub(super) predictor: Option<LocalEchoPredictor>,
    pub(super) predict_mode: PredictiveEchoConfigMode,
    pub(super) saved_predict_mode: PredictiveEchoConfigMode,
    pub(super) predict_underline: bool,
    pub(super) predict_threshold_ms: u32,
    pub(super) local_readline: Option<LocalReadline>,
    pub(super) shell_mirror: Option<TerminalMirror>,
    pub(super) shell_mirror_has_output: bool,
    pub(super) shell_assist_enabled: bool,
    pub(super) shell_assist_max_history: usize,
    pub(super) nested_passthrough_enabled: bool,
    pub(super) apc_stdin_parser: Option<AnsiExtStreamParser>,
    pub(super) nested_session_nonce: u64,
    pub(super) next_probe_id: u32,
    pub(super) is_tmux: bool,
    pub(super) beacon_sent: bool,
    pub(super) overlay_cleanup: Arc<OverlayCleanupFlags>,
    pub(super) overlay_input: OverlayInputSplitter,
    pub(super) overlay_drag: OverlayDragState,
    pub(super) stats_hud_anchor: Option<(u16, u16)>,
    pub(super) pending_cpr_overlay: Option<FloatingOverlay>,
    pub(super) overlay_cpr_gen: u64,
    pub(super) overlay_refresh_ticks: u8,
    /// Temporary client-side mouse capture for a freshly opened `StatsHud` on a non-mouse shell.
    /// Released immediately when the user clicks outside the title bar or scrolls, restoring
    /// native terminal scrollback (e.g. macOS Terminal.app).
    pub(super) stats_hud_mouse_capture: bool,
}
