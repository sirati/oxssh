//! Inner-hop nested OxSSH coordination state machine shared by SSHv2, SSH3,
//! ControlMaster mux slaves, and `oxssh/1` QUIC interactive sessions (zero locks).

use std::sync::atomic::AtomicU64;

use oxssh_term::ScreenSnapshot;

use super::*;

/// Grace window (ms) after emitting APC `ClientBeacon` while awaiting `ServerAck`
/// before allowing local predictive overlays or `LocalReadline` to render.
pub(super) const NESTED_ACK_GRACE_MS: u64 = 180;
/// Bounded timeout (ms) after emitting APC `ClientBeacon` before disabling & flushing `stdin_parser`.
pub(super) const NESTED_APC_PROBE_TIMEOUT_MS: u64 = 200;
/// Bounded flush interval (ms) for buffered unconfirmed stdin escape prefixes (`0x1b`, `Alt-*`)
/// while the brief APC probe window is open.
pub(super) const NESTED_STDIN_FLUSH_MS: u64 = 20;
/// Debounce window (ms) for transient cursor hides (`\x1b[?25l`..`\x1b[?25h`) before
/// emitting `NestedTermState { cursor_visible: false }`.
pub(super) const CURSOR_HIDE_DEBOUNCE_MS: u64 = 20;
/// Minimum interval (ms) between periodic `LinkMetricsHint` updates emitted upstream.
pub(super) const NESTED_METRICS_INTERVAL_MS: u64 = 500;
/// Minimum RTT delta (ms) before emitting a refreshed `LinkMetricsHint`.
pub(super) const NESTED_METRICS_MIN_DELTA_MS: u32 = 10;

/// Returns `true` when fallback in-band APC probing is allowed (when `OXSSH_NESTED_SOCK`
/// is absent/unreachable): strictly opt-in via `--nested-passthrough`, NEVER on direct
/// non-nested sessions or generic `SSH_CONNECTION`/`TMUX`/`STY` environments.
pub(super) fn should_probe_nested_apc(allocate_pty: bool, nested_passthrough_opt_in: bool) -> bool {
    allocate_pty && nested_passthrough_opt_in
}

/// Atomic cleanup handle ensuring `NestedSessionEnd` is emitted even on emergency `~.` disconnect.
pub(super) struct NestedEndGuard {
    active_nonce: AtomicU64,
    via_socket: AtomicBool,
    is_tmux: bool,
}

impl NestedEndGuard {
    pub(super) fn new(is_tmux: bool) -> Self {
        Self {
            active_nonce: AtomicU64::new(0),
            via_socket: AtomicBool::new(false),
            is_tmux,
        }
    }

    pub(super) fn arm(&self, nonce: u64) {
        self.via_socket.store(false, Ordering::Release);
        self.active_nonce.store(nonce, Ordering::Release);
    }

    pub(super) fn arm_socket(&self, nonce: u64) {
        self.via_socket.store(true, Ordering::Release);
        self.active_nonce.store(nonce, Ordering::Release);
    }

    pub(super) fn take_active_nonce(&self) -> u64 {
        self.active_nonce.swap(0, Ordering::AcqRel)
    }

    pub(super) fn take_end_frame(&self) -> Vec<u8> {
        let nonce = self.active_nonce.swap(0, Ordering::AcqRel);
        if nonce == 0 || self.via_socket.load(Ordering::Acquire) {
            return Vec::new();
        }
        encode_nested_frame(
            &AnsiExtMessage::NestedSessionEnd {
                session_nonce: nonce,
            },
            self.is_tmux,
        )
        .unwrap_or_default()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ObservedTermState {
    pub(super) alt_screen: bool,
    pub(super) password_prompt: bool,
    pub(super) cursor_visible: bool,
    pub(super) mouse_mode: bool,
}

impl ObservedTermState {
    pub(super) fn from_snapshot(snap: &ScreenSnapshot) -> Self {
        Self {
            alt_screen: snap.alt_screen,
            password_prompt: oxssh_term::is_password_prompt_snapshot(snap),
            cursor_visible: snap.cursor.visible,
            mouse_mode: snap.modes.any_mouse(),
        }
    }
}

#[derive(Debug, Default)]
pub(super) struct NestedStdinResult {
    pub(super) clean_bytes: Vec<u8>,
    pub(super) newly_hosted: bool,
    pub(super) outer_features_updated: bool,
    pub(super) request_grid_probe: bool,
    pub(super) stdout_frames: Vec<u8>,
    pub(super) consumed_control_frame: bool,
}

#[derive(Debug, Default)]
pub(super) struct NestedTimerOutput {
    pub(super) flushed_stdin: Vec<u8>,
    pub(super) stdout_frames: Vec<u8>,
}

pub(super) struct NestedHopClient {
    pub(super) probe_enabled: bool,
    pub(super) is_tmux: bool,
    pub(super) session_nonce: u64,
    pub(super) beacon_sent: bool,
    pub(super) beacon_sent_at: Option<Instant>,
    pub(super) hosted_by_outer: bool,
    pub(super) outer_opt_in: bool,
    pub(super) outer_features_known: bool,
    pub(super) outer_screen_diff_active: bool,
    pub(super) outer_screen_diff_wanted: bool,
    pub(super) outer_predict_active: bool,
    pub(super) outer_shell_assist_active: bool,
    pub(super) outer_shell_assist_wanted: bool,
    pub(super) last_beacon_shell_assist_opt_in: bool,
    pub(super) sock: Option<NestedSockClient>,
    pub(super) sock_dormant_confirmed: bool,
    pub(super) apc_probe_closed: bool,
    pub(super) pending_stdin_since: Option<Instant>,
    pub(super) pending_cursor_hide_since: Option<Instant>,
    pub(super) pending_cursor_hide_state: Option<ObservedTermState>,
    pub(super) stdin_parser: AnsiExtStreamParser,
    pub(super) term_mirror: Option<TerminalMirror>,
    pub(super) last_term_state: Option<ObservedTermState>,
    pub(super) measured_rtt_ms: Option<u32>,
    pub(super) measured_loss_ppm: u32,
    pub(super) pending_echo_sent_at: Option<Instant>,
    pub(super) last_metrics_sent_at: Option<Instant>,
    pub(super) last_sent_rtt_ms: Option<u32>,
    pub(super) last_sent_loss_ppm: u32,
    pub(super) next_probe_id: u32,
    pub(super) end_guard: Arc<NestedEndGuard>,
}

impl NestedHopClient {
    pub(super) fn new(
        probe_enabled: bool,
        is_tmux: bool,
        initial_size: WindowSize,
        initial_rtt_ms: Option<u32>,
        end_guard: Arc<NestedEndGuard>,
    ) -> Self {
        let nonce = if probe_enabled {
            gen_nonzero_nonce()
        } else {
            0
        };
        Self::with_nonce(
            probe_enabled,
            is_tmux,
            initial_size,
            initial_rtt_ms,
            nonce,
            end_guard,
        )
    }

    pub(super) fn with_nonce(
        probe_enabled: bool,
        is_tmux: bool,
        initial_size: WindowSize,
        initial_rtt_ms: Option<u32>,
        session_nonce: u64,
        end_guard: Arc<NestedEndGuard>,
    ) -> Self {
        Self {
            probe_enabled,
            is_tmux,
            session_nonce,
            beacon_sent: false,
            beacon_sent_at: None,
            hosted_by_outer: false,
            outer_opt_in: false,
            outer_features_known: false,
            outer_screen_diff_active: true,
            outer_screen_diff_wanted: false,
            outer_predict_active: true,
            outer_shell_assist_active: false,
            outer_shell_assist_wanted: false,
            last_beacon_shell_assist_opt_in: false,
            sock: None,
            sock_dormant_confirmed: false,
            apc_probe_closed: !probe_enabled,
            pending_stdin_since: None,
            pending_cursor_hide_since: None,
            pending_cursor_hide_state: None,
            stdin_parser: AnsiExtStreamParser::new(probe_enabled),
            term_mirror: probe_enabled.then(|| TerminalMirror::new(initial_size)),
            last_term_state: None,
            measured_rtt_ms: initial_rtt_ms,
            measured_loss_ppm: 0,
            pending_echo_sent_at: None,
            last_metrics_sent_at: None,
            last_sent_rtt_ms: None,
            last_sent_loss_ppm: 0,
            next_probe_id: 1,
            end_guard,
        }
    }

    pub(super) const fn is_probe_enabled(&self) -> bool {
        self.probe_enabled
    }

    pub(super) const fn is_hosted(&self) -> bool {
        self.hosted_by_outer
    }

    pub(super) const fn outer_opt_in(&self) -> bool {
        self.outer_opt_in
    }

    pub(super) const fn outer_screen_diff_active(&self) -> bool {
        self.outer_screen_diff_active
    }

    pub(super) const fn confirmed_outer_screen_diff_active(&self) -> bool {
        self.outer_features_known && self.outer_screen_diff_active
    }

    pub(super) const fn outer_screen_diff_wanted(&self) -> bool {
        self.outer_screen_diff_wanted
    }

    pub(super) const fn outer_shell_assist_wanted(&self) -> bool {
        self.outer_shell_assist_wanted
    }

    pub(super) const fn has_socket(&self) -> bool {
        self.sock.is_some()
    }

    pub(super) const fn session_nonce(&self) -> u64 {
        self.session_nonce
    }

    pub(super) fn next_probe_id(&mut self) -> u32 {
        let id = self.next_probe_id;
        self.next_probe_id = self.next_probe_id.wrapping_add(1).max(1);
        id
    }

    pub(super) fn should_defer_local_predict(&self) -> bool {
        if self.hosted_by_outer {
            return true;
        }
        if self.sock_dormant_confirmed || self.apc_probe_closed {
            return false;
        }
        self.beacon_sent
            && self
                .beacon_sent_at
                .is_some_and(|t| t.elapsed() < Duration::from_millis(NESTED_ACK_GRACE_MS))
    }

    pub(super) async fn recv_socket_msg(&mut self) -> Option<AnsiExtMessage> {
        match self.sock.as_mut() {
            Some(sock) => {
                let msg = sock.recv().await;
                if msg.is_none() {
                    self.sock = None;
                }
                msg
            }
            None => std::future::pending().await,
        }
    }

    pub(super) fn handle_socket_message(&mut self, msg: AnsiExtMessage) -> NestedStdinResult {
        let mut res = NestedStdinResult::default();
        self.apply_control_message(msg, true, &mut res);
        res
    }
}

pub(super) fn gen_nonzero_nonce() -> u64 {
    let n = rand::rng().next_u64();
    if n == 0 { 1 } else { n }
}
