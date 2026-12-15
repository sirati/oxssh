//! Opt-in server-side Bash/Zsh `ShellAssist` and `NestedTerminalPassthrough` controller.
//!
//! # Architectural & Security Invariants
//! - `#![forbid(unsafe_code)]` and **zero locks** (`Mutex`/`RwLock`): owned exclusively by
//!   a single session bridge task; bounded background trusted-helper lookups report results
//!   strictly back over an `mpsc` channel.
//! - **Strictly dormant by default**: when `shell_assist_enabled == false` AND
//!   `nested_passthrough_enabled == false`, performs zero APC interception, zero PTY probing,
//!   and zero `TerminalMirror` / `snapshot_terminal()` work — preserving 100% raw byte-exact
//!   PTY passthrough.
//! - **Dual opt-in gate for nested OxSSH/tmux relay**: `NestedRelayState` only activates
//!   when BOTH the outer client (`nested_passthrough_enabled == true`) AND the inner
//!   `ClientBeacon { nested_passthrough_opt_in: true }` explicitly opt in.
//! - **Root-verified shell helpers**: any `shell_binary_path` reported by `ShellHookHello`
//!   MUST pass [`oxssh_shell::verify_trusted_shell_binary`] (root-owned, non-writable
//!   ancestor chain, strict allowlist) before executing `build_trusted_history_command` or
//!   `build_trusted_completion_command`. Untrusted/user-writable paths are rejected and
//!   logged without ever being executed.
//! - **Instant yield on user input**: any inbound `SessionInput` immediately aborts any
//!   in-flight `PtyShellProber` step and emits cleanup bytes before forwarding the keystroke.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use oxssh_core::{OxError, Result, WindowSize};
use oxssh_proto::OxMessage;
use oxssh_session::{SessionAttachment, decompress_output, maybe_compress_output};
use oxssh_shell::{
    AnsiExtMessage, AnsiExtStreamParser, BandwidthTier, CompletionCandidate,
    DEFAULT_HOOK_RECENT_HISTORY, MAX_ANSI_FRAME_BYTES, NestedRelayAction, NestedRelayState,
    PrefetchHint, ProbeAction, ProbeConfig, PtyShellProber, ShellKind, TrustedShellCommand,
    build_trusted_completion_command, build_trusted_history_command, detect_viewport_in_snapshot,
    effective_history_limit, encode_apc_frame, inspect_prompt, looks_like_filepath_list,
    looks_like_filepath_token, parse_hook_completion_output, parse_hook_history_output,
    verify_trusted_shell_binary,
};
use oxssh_term::{ScreenSnapshot, TerminalMirror};
use tokio::io::AsyncReadExt;
use tokio::process::Command;
use tokio::sync::mpsc;
use tracing::{debug, warn};

/// Minimum JSON payload size before zstd compression is applied to `OxMessage::ShellAssistPayload`.
pub const SHELL_ASSIST_MIN_COMPRESS_BYTES: usize = 512;

/// Maximum time a root-verified shell helper subprocess may run before being killed.
const TRUSTED_HELPER_TIMEOUT: Duration = Duration::from_secs(2);

/// Maximum stdout bytes read from a root-verified shell helper subprocess.
const TRUSTED_HELPER_MAX_STDOUT: usize = 256 * 1024;

/// Maximum top completion candidates returned per prefetch request (spec hard cap).
const MAX_PREFETCH_CANDIDATES: usize = 10;

/// Maximum subcommand completion recursion depth (spec hard cap).
const MAX_SUBCOMMAND_DEPTH: u8 = 2;

/// Default idle delay before starting an opt-in non-hook `PtyShellProber` check.
pub const DEFAULT_IDLE_PROBE_DELAY: Duration = Duration::from_millis(150);

/// Encode an [`AnsiExtMessage`] into an `oxssh/1` [`OxMessage::ShellAssistPayload`],
/// optionally applying bounded zstd compression when `enable_zstd` is `true`.
pub fn encode_shell_assist_payload(msg: &AnsiExtMessage, enable_zstd: bool) -> Result<OxMessage> {
    let json = serde_json::to_vec(msg).map_err(|e| {
        OxError::Protocol(format!("failed serializing ShellAssistPayload JSON: {e}"))
    })?;
    if json.len() > MAX_ANSI_FRAME_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: json.len(),
            max: MAX_ANSI_FRAME_BYTES,
        });
    }
    let (compressed_zstd, payload) = if enable_zstd {
        maybe_compress_output(&json, SHELL_ASSIST_MIN_COMPRESS_BYTES)
    } else {
        (false, json)
    };
    Ok(OxMessage::ShellAssistPayload {
        compressed_zstd,
        payload,
    })
}

/// Decode an [`OxMessage::ShellAssistPayload`] (with bounded zstd decompression) back into
/// an [`AnsiExtMessage`]. Returns `Ok(None)` for unrelated [`OxMessage`] variants.
pub fn decode_shell_assist_payload(msg: &OxMessage) -> Result<Option<AnsiExtMessage>> {
    let OxMessage::ShellAssistPayload {
        compressed_zstd,
        payload,
    } = msg
    else {
        return Ok(None);
    };
    let raw = if *compressed_zstd {
        decompress_output(payload, MAX_ANSI_FRAME_BYTES)?
    } else {
        if payload.len() > MAX_ANSI_FRAME_BYTES {
            return Err(OxError::FrameTooLarge {
                actual: payload.len(),
                max: MAX_ANSI_FRAME_BYTES,
            });
        }
        payload.clone()
    };
    let decoded: AnsiExtMessage = serde_json::from_slice(&raw).map_err(|e| {
        OxError::Protocol(format!("failed deserializing ShellAssistPayload JSON: {e}"))
    })?;
    Ok(Some(decoded))
}

/// Session-scoped configuration for [`ShellAssistController`].
#[derive(Debug, Clone)]
pub struct ShellAssistSessionConfig {
    pub is_pty: bool,
    pub initial_size: WindowSize,
    pub shell_assist_enabled: bool,
    pub nested_passthrough_enabled: bool,
    pub max_history: usize,
    pub default_cwd: Option<PathBuf>,
    pub user_home_dir: Option<PathBuf>,
    pub user_uid: Option<u32>,
    pub user_gid: Option<u32>,
    pub enable_zstd: bool,
    pub bandwidth_tier: BandwidthTier,
}

impl Default for ShellAssistSessionConfig {
    fn default() -> Self {
        Self {
            is_pty: false,
            initial_size: WindowSize::default(),
            shell_assist_enabled: false,
            nested_passthrough_enabled: false,
            max_history: 1000,
            default_cwd: None,
            user_home_dir: None,
            user_uid: None,
            user_gid: None,
            enable_zstd: false,
            bandwidth_tier: BandwidthTier::Fast,
        }
    }
}

/// Side-effect-free outputs returned by [`ShellAssistController`] methods for the
/// single-owner session bridge loop to dispatch.
#[derive(Debug, Default)]
pub struct ShellAssistOutputs {
    /// Clean terminal bytes to forward as `OxMessage::SessionData`.
    pub clean_pty_bytes: Vec<u8>,
    /// Outbound `AnsiExtMessage`s to encode as `OxMessage::ShellAssistPayload`.
    pub upstream_messages: Vec<AnsiExtMessage>,
    /// Raw bytes to inject directly into the session PTY via `att.send_raw_pty_input`.
    pub pty_writes: Vec<Vec<u8>>,
    /// If `Some(delay)`, arm/reset the probe settle timer to `now + delay`.
    pub arm_settle_timer: Option<Duration>,
    /// If `true`, cancel any armed probe settle timer.
    pub cancel_settle_timer: bool,
}

/// Single-owner, zero-lock controller orchestrating opt-in Bash/Zsh `ShellAssist`
/// (`.bashrc`/`.zshrc` hook + root-verified helpers + `PtyShellProber`) and dual-opt-in
/// `NestedTerminalPassthrough` (`AnsiExtStreamParser` + `NestedRelayState`).
pub struct ShellAssistController {
    is_pty: bool,
    shell_assist_enabled: bool,
    nested_passthrough_enabled: bool,
    max_history: usize,
    bandwidth_tier: BandwidthTier,
    enable_zstd: bool,
    default_cwd: Option<PathBuf>,
    user_home_dir: Option<PathBuf>,
    user_uid: Option<u32>,
    user_gid: Option<u32>,
    started_at: Instant,
    settle_timeout: Duration,
    parser: AnsiExtStreamParser,
    nested_relay: NestedRelayState,
    prober: PtyShellProber,
    mirror: TerminalMirror,
    mirror_has_output: bool,
    initial_probe_started: bool,
    pending_grid_probe: Option<(u64, u32, u16, u16)>,
    verified_hook_binary: Option<(ShellKind, PathBuf)>,
    hook_cwd: Option<PathBuf>,
    full_hook_history_fetched: bool,
    async_msg_tx: mpsc::Sender<AnsiExtMessage>,
    async_msg_rx: mpsc::Receiver<AnsiExtMessage>,
}

impl ShellAssistController {
    /// Construct a new per-session controller.
    ///
    /// When `cfg.shell_assist_enabled == false && cfg.nested_passthrough_enabled == false`
    /// (or `!cfg.is_pty`), the controller is strictly dormant with zero probing or interception.
    pub fn new(cfg: ShellAssistSessionConfig) -> Self {
        let is_pty = cfg.is_pty;
        let shell_assist_enabled = is_pty && cfg.shell_assist_enabled;
        let nested_passthrough_enabled = is_pty && cfg.nested_passthrough_enabled;
        let max_history = cfg.max_history.clamp(1, 50_000);
        let probe_cfg = ProbeConfig {
            max_history,
            max_top_candidates: MAX_PREFETCH_CANDIDATES,
            max_subcommand_depth: MAX_SUBCOMMAND_DEPTH,
            ..ProbeConfig::default()
        };
        let settle_timeout = Duration::from_millis(probe_cfg.settle_timeout_ms.max(1));
        let mut nested_relay = NestedRelayState::new(
            nested_passthrough_enabled,
            clamp_u16(cfg.initial_size.cols),
            clamp_u16(cfg.initial_size.rows),
            max_history,
        );
        match cfg.bandwidth_tier {
            BandwidthTier::Fast => {
                nested_relay.update_link_metrics(10, 0);
            }
            BandwidthTier::Medium => {
                nested_relay.update_link_metrics(100, 0);
            }
            BandwidthTier::Slow => {
                nested_relay.update_link_metrics(400, 0);
            }
        }
        let (async_msg_tx, async_msg_rx) = mpsc::channel(64);
        Self {
            is_pty,
            shell_assist_enabled,
            nested_passthrough_enabled,
            max_history,
            bandwidth_tier: cfg.bandwidth_tier,
            enable_zstd: cfg.enable_zstd,
            default_cwd: cfg.default_cwd,
            user_home_dir: cfg.user_home_dir,
            user_uid: cfg.user_uid,
            user_gid: cfg.user_gid,
            started_at: Instant::now(),
            settle_timeout,
            parser: AnsiExtStreamParser::new(shell_assist_enabled || nested_passthrough_enabled),
            nested_relay,
            prober: PtyShellProber::new(probe_cfg, shell_assist_enabled),
            mirror: TerminalMirror::new(cfg.initial_size),
            mirror_has_output: false,
            initial_probe_started: false,
            pending_grid_probe: None,
            verified_hook_binary: None,
            hook_cwd: None,
            full_hook_history_fetched: false,
            async_msg_tx,
            async_msg_rx,
        }
    }

    /// Returns `true` when either `ShellAssist` or `NestedTerminalPassthrough` is opted in on a PTY.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.is_pty && (self.shell_assist_enabled || self.nested_passthrough_enabled)
    }

    /// Returns `true` when `ShellAssist` is currently enabled on this PTY session.
    #[must_use]
    pub const fn is_shell_assist_enabled(&self) -> bool {
        self.is_pty && self.shell_assist_enabled
    }

    /// Returns `true` when outer `NestedTerminalPassthrough` is enabled on this PTY session.
    #[must_use]
    pub const fn is_nested_passthrough_enabled(&self) -> bool {
        self.is_pty && self.nested_passthrough_enabled
    }

    /// Returns `true` when BOTH outer and inner nested sessions have opted into relay.
    #[must_use]
    pub const fn is_nested_relay_active(&self) -> bool {
        self.nested_relay.is_relay_active()
    }

    /// Returns `true` if a server-side `PtyShellProber` step is currently in flight.
    #[must_use]
    pub fn is_probing(&self) -> bool {
        self.is_pty && self.prober.is_probing()
    }

    /// Returns `true` if an idle initial PTY probe should be scheduled.
    #[must_use]
    pub fn should_schedule_idle_probe(&self) -> bool {
        self.is_pty
            && self.shell_assist_enabled
            && !self.prober.is_hook_active()
            && !self.prober.is_probing()
            && !self.initial_probe_started
    }

    /// Whether zstd compression is enabled for `OxMessage::ShellAssistPayload`.
    #[must_use]
    pub const fn enable_zstd(&self) -> bool {
        self.enable_zstd
    }

    /// Verified hook binary path, if a `ShellHookHello` reported a trusted system shell.
    #[must_use]
    pub fn verified_hook_binary(&self) -> Option<(ShellKind, &Path)> {
        self.verified_hook_binary
            .as_ref()
            .map(|(k, p)| (*k, p.as_path()))
    }

    /// Receive the next asynchronously computed message from a root-verified helper task.
    pub async fn recv_async_message(&mut self) -> Option<AnsiExtMessage> {
        self.async_msg_rx.recv().await
    }

    /// Update link metrics and recompute the active [`BandwidthTier`].
    pub fn update_link_metrics(&mut self, rtt_ms: u32, loss_ppm: u32) {
        self.bandwidth_tier = self.nested_relay.update_link_metrics(rtt_ms, loss_ppm);
    }

    /// Handle inbound `OxMessage::ShellAssistConfig` from the client.
    pub fn handle_config(
        &mut self,
        enabled: bool,
        nested_passthrough: bool,
        max_history: u32,
    ) -> ShellAssistOutputs {
        let mut out = ShellAssistOutputs::default();
        if !self.is_pty {
            return out;
        }

        let prev_assist = self.shell_assist_enabled;
        self.shell_assist_enabled = enabled;
        self.nested_passthrough_enabled = nested_passthrough;
        if max_history > 0 {
            self.max_history = (max_history as usize).clamp(1, 50_000);
        }

        let intercept = self.shell_assist_enabled || self.nested_passthrough_enabled;
        let flushed = self.parser.set_intercept_enabled(intercept);
        if !flushed.is_empty() {
            out.clean_pty_bytes.extend_from_slice(&flushed);
        }

        self.nested_relay
            .set_outer_opt_in(self.nested_passthrough_enabled);

        let probe_actions = self.prober.set_enabled(self.shell_assist_enabled);
        self.apply_probe_actions(probe_actions, &mut out);

        if !prev_assist && self.shell_assist_enabled && !self.prober.is_hook_active() {
            self.initial_probe_started = false;
        }
        if !self.shell_assist_enabled {
            out.cancel_settle_timer = true;
        }
        out
    }

    /// Handle terminal resize (`OxMessage::WindowChange`).
    pub fn handle_resize(&mut self, size: WindowSize) {
        if !self.is_pty {
            return;
        }
        self.mirror.resize(size);
        self.nested_relay
            .update_outer_size(clamp_u16(size.cols), clamp_u16(size.rows));
    }

    /// Handle inbound `OxMessage::SessionInput` from the user: immediately abort any
    /// active PTY probe and emit cleanup bytes before forwarding the real keystroke.
    pub fn handle_user_input(&mut self) -> ShellAssistOutputs {
        let mut out = ShellAssistOutputs::default();
        if !self.is_pty || !self.prober.is_probing() {
            return out;
        }
        let actions = self.prober.on_user_input();
        self.apply_probe_actions(actions, &mut out);
        out.cancel_settle_timer = true;
        out
    }

    /// Handle inbound `OxMessage::ShellAssistPayload` sent by the client (e.g. `LinkMetricsHint`).
    pub fn handle_inbound_client_payload(&mut self, msg: AnsiExtMessage) {
        if !self.is_active() {
            return;
        }
        if let AnsiExtMessage::LinkMetricsHint {
            rtt_ms, loss_ppm, ..
        } = msg
        {
            self.update_link_metrics(rtt_ms, loss_ppm);
        }
    }

    /// Process raw PTY stdout bytes.
    ///
    /// When dormant (`!is_active()`), returns `raw_bytes` completely unmodified with zero
    /// APC scanning and zero side effects.
    pub async fn handle_pty_output(
        &mut self,
        raw_bytes: &[u8],
        att: &SessionAttachment,
    ) -> ShellAssistOutputs {
        let mut out = ShellAssistOutputs::default();
        if !self.is_active() {
            out.clean_pty_bytes = raw_bytes.to_vec();
            return out;
        }

        let (clean, messages) = self.parser.feed(raw_bytes);
        if !clean.is_empty() {
            self.mirror.feed(&clean);
            self.mirror_has_output = true;
            if self.prober.is_probing() {
                out.arm_settle_timer = Some(self.settle_timeout);
            }
        }
        out.clean_pty_bytes = clean;

        for msg in messages {
            self.handle_intercepted_apc_message(msg, att, &mut out)
                .await;
        }
        out
    }

    /// Run an idle prompt inspection against `att.snapshot_terminal()` and start initial
    /// `PtyShellProber` history discovery when safe (non-hook mode only).
    pub async fn handle_idle_probe_tick(&mut self, att: &SessionAttachment) -> ShellAssistOutputs {
        let mut out = ShellAssistOutputs::default();
        if !self.should_schedule_idle_probe() {
            return out;
        }

        let Ok(Some(snap)) = att.snapshot_terminal().await else {
            return out;
        };
        let info = inspect_prompt(&snap);
        if !info.safe_to_probe {
            debug!(
                alt_screen = info.is_alt_screen,
                password = info.is_password_like,
                repl = info.is_non_shell_repl,
                cursor_visible = info.cursor_visible,
                "skipping opt-in PTY probe on unsafe/non-shell prompt"
            );
            return out;
        }

        self.initial_probe_started = true;
        if !self.mirror_has_output {
            seed_mirror_from_snapshot(&mut self.mirror, &snap);
            self.mirror_has_output = true;
        }

        let actions = self.prober.begin_initial_probe(&self.mirror, self.now_ms());
        self.apply_probe_actions(actions, &mut out);
        out
    }

    /// Advance `PtyShellProber` once PTY output settles after an injected probe write.
    pub async fn handle_probe_settle(&mut self, att: &SessionAttachment) -> ShellAssistOutputs {
        let mut out = ShellAssistOutputs::default();
        if !self.is_shell_assist_enabled() {
            return out;
        }
        if !self.mirror_has_output
            && let Ok(Some(snap)) = att.snapshot_terminal().await
        {
            seed_mirror_from_snapshot(&mut self.mirror, &snap);
            self.mirror_has_output = true;
        }

        let actions = self.prober.on_pty_settled(&self.mirror, self.now_ms());
        self.apply_probe_actions(actions, &mut out);

        if !self.prober.is_probing() {
            let next_actions = self.prober.pump_next_probe(&self.mirror);
            self.apply_probe_actions(next_actions, &mut out);
        }
        out
    }

    /// Handle `OxMessage::ShellAssistPrefetch` from the client.
    ///
    /// Enforces hard caps: top-10 candidates, max depth 2 for subcommands, strict level-1
    /// stop rule for file paths. Uses the root-verified shell helper when available,
    /// falling back to `PtyShellProber`.
    pub async fn handle_prefetch(
        &mut self,
        prefix: String,
        is_filepath: bool,
        max_candidates: u16,
        max_depth: u8,
        att: &SessionAttachment,
    ) -> ShellAssistOutputs {
        let mut out = ShellAssistOutputs::default();
        if !self.is_shell_assist_enabled() {
            return out;
        }

        let max_cands = usize::from(max_candidates).clamp(1, MAX_PREFETCH_CANDIDATES);
        let is_path_query = is_filepath || looks_like_filepath_token(&prefix);
        let clamped_level = if is_path_query {
            1
        } else {
            max_depth.clamp(1, MAX_SUBCOMMAND_DEPTH)
        };

        // Prefer root-verified shell helper when a ShellHookHello verified binary is active.
        if let Some((shell, ref bin_path)) = self.verified_hook_binary {
            let cwd = self
                .hook_cwd
                .as_deref()
                .or(self.default_cwd.as_deref());
            match build_trusted_completion_command(shell, bin_path, cwd, &prefix, max_cands) {
                Ok(cmd) => {
                    spawn_trusted_completion_task(
                        cmd,
                        self.user_home_dir.clone(),
                        self.user_uid,
                        self.user_gid,
                        prefix,
                        clamped_level,
                        is_path_query,
                        max_cands,
                        self.async_msg_tx.clone(),
                    );
                    return out;
                }
                Err(err) => {
                    warn!(
                        error = %err,
                        binary = %bin_path.display(),
                        "trusted shell completion helper rejected; falling back to PTY prober"
                    );
                }
            }
        }

        // Fallback: queue bounded prefetch in PtyShellProber.
        let hint = build_prefetch_hint(prefix, is_path_query, clamped_level);
        self.prober.enqueue_prefetch(hint);

        if !self.prober.is_probing()
            && let Ok(Some(snap)) = att.snapshot_terminal().await
            && inspect_prompt(&snap).safe_to_probe
        {
            if !self.mirror_has_output {
                seed_mirror_from_snapshot(&mut self.mirror, &snap);
                self.mirror_has_output = true;
            }
            let actions = self.prober.pump_next_probe(&self.mirror);
            self.apply_probe_actions(actions, &mut out);
        }
        out
    }

    async fn handle_intercepted_apc_message(
        &mut self,
        msg: AnsiExtMessage,
        att: &SessionAttachment,
        out: &mut ShellAssistOutputs,
    ) {
        match msg {
            AnsiExtMessage::ShellHookHello {
                shell,
                shell_binary_path,
                cwd,
                prompt_epoch,
                recent_history,
            } => {
                if !self.shell_assist_enabled {
                    return;
                }
                self.prober
                    .on_shell_hook_hello(shell, prompt_epoch, &recent_history);
                self.hook_cwd = cwd
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from);

                // Immediately forward the lightweight recent history (up to last 5 items).
                let capped: Vec<String> = if recent_history.len() > DEFAULT_HOOK_RECENT_HISTORY {
                    recent_history[recent_history.len() - DEFAULT_HOOK_RECENT_HISTORY..].to_vec()
                } else {
                    recent_history
                };
                if !capped.is_empty() {
                    out.upstream_messages.push(AnsiExtMessage::HistorySync {
                        epoch: prompt_epoch,
                        total_available: capped.len(),
                        entries: capped,
                        incremental: true,
                    });
                }

                // STRICT TRUST GATE: verify `shell_binary_path` before ever spawning a helper!
                if let Some(bin_path) = shell_binary_path {
                    match verify_trusted_shell_binary(Path::new(&bin_path)) {
                        Ok(canonical) => {
                            self.verified_hook_binary = Some((shell, canonical.clone()));
                            if !self.full_hook_history_fetched
                                && self.bandwidth_tier != BandwidthTier::Slow
                            {
                                let limit =
                                    effective_history_limit(self.bandwidth_tier, self.max_history);
                                match build_trusted_history_command(shell, &canonical, None, limit)
                                {
                                    Ok(cmd) => {
                                        self.full_hook_history_fetched = true;
                                        spawn_trusted_history_task(
                                            cmd,
                                            self.user_home_dir.clone(),
                                            self.user_uid,
                                            self.user_gid,
                                            prompt_epoch,
                                            limit,
                                            self.async_msg_tx.clone(),
                                        );
                                    }
                                    Err(err) => {
                                        warn!(
                                            path = %canonical.display(),
                                            error = %err,
                                            "failed building trusted history command"
                                        );
                                    }
                                }
                            }
                        }
                        Err(err) => {
                            self.verified_hook_binary = None;
                            warn!(
                                path = %bin_path,
                                error = %err,
                                "rejecting untrusted shell_binary_path from ShellHookHello; binary will NOT be executed"
                            );
                        }
                    }
                }
            }
            AnsiExtMessage::ClientBeacon { .. } => {
                let action = self.nested_relay.handle_inner_message(msg, None);
                apply_nested_relay_action(action, out);
            }
            AnsiExtMessage::GridProbeBegin {
                session_nonce,
                probe_id,
                cols,
                rows,
            } => {
                self.pending_grid_probe = Some((session_nonce, probe_id, cols, rows));
                let action = self.nested_relay.handle_inner_message(msg, None);
                apply_nested_relay_action(action, out);
            }
            AnsiExtMessage::GridProbeEnd {
                session_nonce,
                probe_id,
            } => {
                let pending = self.pending_grid_probe.take();
                let snap_mirror = if let Some((p_nonce, p_id, cols, rows)) = pending
                    && p_nonce == session_nonce
                    && p_id == probe_id
                    && let Ok(Some(snap)) = att.snapshot_terminal().await
                    && detect_viewport_in_snapshot(&snap, probe_id, cols, rows).is_some()
                {
                    Some(mirror_from_snapshot(&snap))
                } else {
                    None
                };
                let mirror_ref = snap_mirror.as_ref().unwrap_or(&self.mirror);
                let action = self
                    .nested_relay
                    .handle_inner_message(msg, Some(mirror_ref));
                apply_nested_relay_action(action, out);
            }
            AnsiExtMessage::HistorySync { .. } | AnsiExtMessage::CompletionCacheUpdate { .. } => {
                if self.nested_relay.hop_depth() > 0 {
                    // Nested OxSSH session: strictly obey the dual opt-in gate!
                    let action = self.nested_relay.handle_inner_message(msg, None);
                    apply_nested_relay_action(action, out);
                } else if self.shell_assist_enabled && self.prober.is_hook_active() {
                    // Direct local `.bashrc`/`.zshrc` hook emission (no nested beacon).
                    out.upstream_messages.push(msg);
                }
            }
            AnsiExtMessage::NestedScreenDiff { .. } | AnsiExtMessage::LinkMetricsHint { .. } => {
                let action = self.nested_relay.handle_inner_message(msg, None);
                apply_nested_relay_action(action, out);
            }
            AnsiExtMessage::ServerAck { .. }
            | AnsiExtMessage::ViewportResolved { .. }
            | AnsiExtMessage::ShellHookRequestFull { .. } => {
                // Server-to-inner messages are not forwarded upstream.
            }
        }
    }

    fn apply_probe_actions(&self, actions: Vec<ProbeAction>, out: &mut ShellAssistOutputs) {
        for act in actions {
            match act {
                ProbeAction::WritePty(bytes) => {
                    out.pty_writes.push(bytes);
                    out.arm_settle_timer = Some(self.settle_timeout);
                }
                ProbeAction::EmitMessage(msg) => {
                    out.upstream_messages.push(msg);
                }
                ProbeAction::ProbeAbortedSlow { rtt_ms } => {
                    debug!(rtt_ms, "opt-in PTY history probe aborted due to high latency");
                }
                ProbeAction::YieldedToUser => {
                    out.cancel_settle_timer = true;
                }
            }
        }
    }

    fn now_ms(&self) -> u64 {
        self.started_at.elapsed().as_millis() as u64
    }
}

fn apply_nested_relay_action(action: NestedRelayAction, out: &mut ShellAssistOutputs) {
    for reply in action.reply_to_inner {
        match encode_apc_frame(&reply) {
            Ok(frame) => out.pty_writes.push(frame),
            Err(err) => warn!(error = %err, "failed encoding nested APC reply"),
        }
    }
    out.upstream_messages.extend(action.forward_upstream);
}

fn build_prefetch_hint(prefix: String, is_filepath: bool, level: u8) -> PrefetchHint {
    if is_filepath {
        let token = prefix
            .split_whitespace()
            .last()
            .unwrap_or(&prefix)
            .to_owned();
        return PrefetchHint::FilePath { prefix, token };
    }
    if prefix.contains(' ') {
        let mut parts = prefix.split_whitespace();
        let program = parts.next().unwrap_or("").to_owned();
        let subcommand = parts.next().map(ToOwned::to_owned);
        if !program.is_empty() {
            return PrefetchHint::Subcommands {
                program,
                subcommand,
                prefix,
                level: level.clamp(1, MAX_SUBCOMMAND_DEPTH),
            };
        }
    }
    PrefetchHint::PrefixCommands {
        prefix,
        top_commands: Vec::new(),
    }
}

fn clamp_u16(v: u32) -> u16 {
    v.min(u32::from(u16::MAX)) as u16
}

/// Build a [`TerminalMirror`] initialized with the visible character grid and cursor of `snap`.
fn mirror_from_snapshot(snap: &ScreenSnapshot) -> TerminalMirror {
    let mut mirror = TerminalMirror::new(WindowSize {
        cols: u32::from(snap.cols),
        rows: u32::from(snap.rows),
        pixel_width: 0,
        pixel_height: 0,
    });
    seed_mirror_from_snapshot(&mut mirror, snap);
    mirror
}

/// Synchronize `mirror` with the visible characters and cursor position of `snap`.
fn seed_mirror_from_snapshot(mirror: &mut TerminalMirror, snap: &ScreenSnapshot) {
    mirror.resize(WindowSize {
        cols: u32::from(snap.cols),
        rows: u32::from(snap.rows),
        pixel_width: 0,
        pixel_height: 0,
    });
    let mut seq = String::with_capacity(usize::from(snap.cols) * usize::from(snap.rows) + 64);
    seq.push_str("\x1b[0m\x1b[2J\x1b[?7l");
    for r in 0..snap.rows {
        let _ = write!(seq, "\x1b[{};1H", r + 1);
        if let Some(cells) = snap.row_cells(r) {
            for cell in cells {
                if !cell.wide_spacer {
                    seq.push(cell.ch);
                }
            }
        }
    }
    seq.push_str("\x1b[?7h");
    if snap.cursor.visible {
        seq.push_str("\x1b[?25h");
    } else {
        seq.push_str("\x1b[?25l");
    }
    let _ = write!(seq, "\x1b[{};{}H", snap.cursor.row + 1, snap.cursor.col + 1);
    mirror.feed(seq.as_bytes());
}

fn spawn_trusted_history_task(
    cmd: TrustedShellCommand,
    user_home_dir: Option<PathBuf>,
    user_uid: Option<u32>,
    user_gid: Option<u32>,
    prompt_epoch: u64,
    limit: usize,
    tx: mpsc::Sender<AnsiExtMessage>,
) {
    tokio::spawn(async move {
        let Ok(output) = run_trusted_helper_command(cmd, user_home_dir, user_uid, user_gid).await
        else {
            return;
        };
        let entries = parse_hook_history_output(&output, limit);
        if !entries.is_empty() {
            let _ = tx
                .send(AnsiExtMessage::HistorySync {
                    epoch: prompt_epoch,
                    total_available: entries.len(),
                    entries,
                    incremental: false,
                })
                .await;
        }
    });
}

#[allow(clippy::too_many_arguments)]
fn spawn_trusted_completion_task(
    cmd: TrustedShellCommand,
    user_home_dir: Option<PathBuf>,
    user_uid: Option<u32>,
    user_gid: Option<u32>,
    prefix: String,
    level: u8,
    is_path_query: bool,
    max_candidates: usize,
    tx: mpsc::Sender<AnsiExtMessage>,
) {
    tokio::spawn(async move {
        let output = run_trusted_helper_command(cmd, user_home_dir, user_uid, user_gid)
            .await
            .unwrap_or_default();
        let mut candidates: Vec<CompletionCandidate> =
            parse_hook_completion_output(&output, max_candidates);
        let is_filepath = is_path_query || looks_like_filepath_list(&candidates);
        if is_filepath {
            for c in &mut candidates {
                c.is_filepath = true;
            }
        }
        candidates.truncate(max_candidates);
        let _ = tx
            .send(AnsiExtMessage::CompletionCacheUpdate {
                prefix,
                level: if is_filepath { 1 } else { level },
                is_filepath,
                candidates,
                exhausted: is_filepath || level >= MAX_SUBCOMMAND_DEPTH,
            })
            .await;
    });
}

async fn run_trusted_helper_command(
    trusted: TrustedShellCommand,
    user_home_dir: Option<PathBuf>,
    user_uid: Option<u32>,
    user_gid: Option<u32>,
) -> Result<String> {
    let mut cmd = Command::new(&trusted.program);
    cmd.args(&trusted.args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    if let Some(home) = user_home_dir {
        cmd.env("HOME", home);
    }

    // If running as root for an unprivileged user, drop UID/GID using safe std `CommandExt`.
    #[cfg(unix)]
    if oxssh_platform::current_euid() == 0
        && let (Some(uid), Some(gid)) = (user_uid, user_gid)
        && uid != 0
    {
        cmd.gid(gid).uid(uid);
    }
    #[cfg(not(unix))]
    let _ = (user_uid, user_gid);

    let mut child = cmd.spawn()?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| OxError::Io(std::io::Error::other("trusted helper stdout missing")))?;

    let read_fut = async {
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = stdout.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            let remain = TRUSTED_HELPER_MAX_STDOUT.saturating_sub(out.len());
            if remain == 0 {
                break;
            }
            out.extend_from_slice(&buf[..n.min(remain)]);
        }
        let _ = child.wait().await;
        Ok::<Vec<u8>, std::io::Error>(out)
    };

    let bytes = tokio::time::timeout(TRUSTED_HELPER_TIMEOUT, read_fut)
        .await
        .map_err(|_| OxError::Timeout("trusted shell helper timed out".into()))??;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_assist_payload_roundtrip_plain_and_zstd() {
        let msg = AnsiExtMessage::HistorySync {
            epoch: 3,
            total_available: 2,
            entries: vec!["git status".into(), "cargo test".into()],
            incremental: true,
        };
        let encoded_plain = encode_shell_assist_payload(&msg, false).unwrap();
        assert_eq!(decode_shell_assist_payload(&encoded_plain).unwrap(), Some(msg.clone()));

        let large = AnsiExtMessage::HistorySync {
            epoch: 4,
            total_available: 100,
            entries: (0..100).map(|i| format!("cargo test --package oxssh-server -- test_{i}")).collect(),
            incremental: false,
        };
        let encoded_zstd = encode_shell_assist_payload(&large, true).unwrap();
        assert!(matches!(
            encoded_zstd,
            OxMessage::ShellAssistPayload {
                compressed_zstd: true,
                ..
            }
        ));
        assert_eq!(decode_shell_assist_payload(&encoded_zstd).unwrap(), Some(large));
    }

    #[test]
    fn dormant_controller_has_zero_side_effects() {
        let cfg = ShellAssistSessionConfig {
            is_pty: true,
            ..ShellAssistSessionConfig::default()
        };
        let ctrl = ShellAssistController::new(cfg);
        assert!(!ctrl.is_active());
        assert!(!ctrl.is_shell_assist_enabled());
        assert!(!ctrl.is_nested_passthrough_enabled());
        assert!(!ctrl.should_schedule_idle_probe());
    }
}
