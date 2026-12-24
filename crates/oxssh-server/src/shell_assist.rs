//! Opt-in server-side Bash/Zsh `ShellAssist` and `NestedTerminalPassthrough` controller.
//!
//! # Architectural & Security Invariants
//! - `#![forbid(unsafe_code)]` and **zero locks** (`Mutex`/`RwLock`): owned exclusively by
//!   a single session bridge task; bounded background trusted-helper lookups report results
//!   strictly back over an `mpsc` channel.
//! - **Strictly dormant by default**: when `shell_assist_enabled == false`,
//!   `nested_passthrough_enabled == false`, `nested_coordination_enabled == false`, and no
//!   nested hop is active, performs zero APC interception, zero PTY probing, and zero
//!   `TerminalMirror` / `snapshot_terminal()` work — preserving 100% raw byte-exact
//!   PTY passthrough. Over `OXSSH_NESTED_SOCK`, dormant sessions still answer `ClientBeacon`
//!   with an all-false `NestedHostConfig` out-of-band without touching PTY bytes.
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

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use oxssh_core::{OxError, Result, WindowSize};
use oxssh_proto::OxMessage;
use oxssh_session::{NestedHopEntry, SessionAttachment, decompress_output, maybe_compress_output};
use oxssh_shell::{
    AnsiExtMessage, AnsiExtStreamParser, BandwidthTier, CompletionCandidate,
    DEFAULT_HOOK_RECENT_HISTORY, MAX_ANSI_FRAME_BYTES, NestedHopRecord, NestedRelayAction,
    NestedRelayState, ProbeAction, ProbeConfig, PtyShellProber, ShellKind, TrustedShellCommand,
    build_trusted_command_inventory_command, build_trusted_completion_command,
    build_trusted_history_command, detect_viewport_in_snapshot, encode_apc_frame, inspect_prompt,
    is_tmux_or_pane_suspected, looks_like_filepath_list, looks_like_filepath_token,
    parse_hook_completion_output, parse_hook_history_output, verify_trusted_shell_binary,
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
const TRUSTED_HELPER_MAX_STDOUT: usize = 4 * 1024 * 1024;

/// Maximum history entries loaded into the server-side paging store from the user's history file.
const FULL_HISTORY_LOAD_CAP: usize = 50_000;

/// Maximum top completion candidates returned per prefetch request.
const MAX_PREFETCH_CANDIDATES: usize = 1000;

/// Minimum interval (ms) between background foreground-process checks on PTY output.
const FG_CHECK_MIN_INTERVAL_MS: u64 = 100;

/// Cooldown (ms) before an identical `(cwd, prefix)` prefetch key may be re-evaluated.
const PREFETCH_DEDUP_TTL_MS: u64 = 3_000;

/// Maximum top likely commands proactively prefetched while typing the first word.
const MAX_PROACTIVE_PREFIX_COMMANDS: usize = 10;

/// Maximum trusted command inventory size synced once on session start.
const MAX_COMMAND_INVENTORY: usize = 4000;

/// Maximum cached `(cwd, prefix)` prefetch dedup keys retained per session.
const MAX_PREFETCH_DEDUP_KEYS: usize = 512;

/// Maximum subcommand completion recursion depth (spec hard cap).
const MAX_SUBCOMMAND_DEPTH: u8 = 2;

/// Default idle delay before starting an opt-in non-hook `PtyShellProber` check.
pub const DEFAULT_IDLE_PROBE_DELAY: Duration = Duration::from_millis(150);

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
    /// If `Some(delay)`, arm a deferred foreground-shell status re-check once the
    /// minimum check interval elapses (so fast transitions like command exit -> prompt
    /// in `< 100 ms` are never dropped by throttling).
    pub arm_fg_check_timer: Option<Duration>,
    /// If `true`, cancel any pending deferred foreground-shell status re-check timer.
    pub cancel_fg_check_timer: bool,
    /// If `Some(active)`, toggle `SessionAttachment::set_probe_suppression(active)`.
    pub set_probe_suppression: Option<bool>,
    /// Outbound `AnsiExtMessage` replies written directly over `OXSSH_NESTED_SOCK`
    /// to `(conn_id, msg)` (never injected into PTY stdin).
    pub nested_socket_replies: Vec<(u64, AnsiExtMessage)>,
    /// If `Some(hops)`, persist the updated active nested hop stack in `SessionHolder`.
    pub persist_nested_hops: Option<Vec<NestedHopEntry>>,
    /// If `true`, ask `SessionHolder` to replay any live un-acknowledged socket beacons.
    pub replay_unacked_nested_beacons: bool,
}

/// Internal async helper event delivered back to [`ShellAssistController`].
pub(super) enum AsyncAssistEvent {
    Wire(AnsiExtMessage),
    FullHistory { epoch: u64, entries: Vec<String> },
}

/// Single-owner, zero-lock controller orchestrating opt-in Bash/Zsh `ShellAssist`
/// (`.bashrc`/`.zshrc` hook + root-verified helpers + `PtyShellProber`) and dual-opt-in
/// `NestedTerminalPassthrough` (`AnsiExtStreamParser` + `NestedRelayState`).
pub struct ShellAssistController {
    is_pty: bool,
    allow_screen_diff: bool,
    allow_local_shell_assist: bool,
    shell_assist_enabled: bool,
    nested_passthrough_enabled: bool,
    nested_coordination_enabled: bool,
    nested_fg_was_non_shell: bool,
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
    prefetched_keys: HashMap<(Option<PathBuf>, String), u64>,
    last_host_shell_active: Option<bool>,
    last_fg_cwd: Option<PathBuf>,
    last_fg_check_ms: u64,
    history_commands: Vec<String>,
    /// Complete deduplicated history loaded from the user's shell history file (oldest-first),
    /// kept in memory on the server to serve instant on-demand `HistoryPageRequest`s.
    full_history: Vec<String>,
    recent_hook_commands: Vec<String>,
    known_commands: Vec<String>,
    async_msg_tx: mpsc::Sender<AsyncAssistEvent>,
    async_msg_rx: mpsc::Receiver<AsyncAssistEvent>,
    active_socket_conn_id: Option<u64>,
    nested_state_synced: bool,
    replay_sanitizer: AnsiExtStreamParser,
}

#[cfg(test)]
mod nested_audit3a_tests;
#[cfg(test)]
mod tests;

mod assist;
pub use assist::*;
mod shell_assist_controller_intercepted_apc_message;
mod shell_assist_controller_nested;
mod shell_assist_controller_new;
mod shell_assist_controller_probe_settle;
mod shell_assist_controller_rank_host_likely_commands;
mod shell_assist_controller_socket;
mod trusted_helper_command;
use trusted_helper_command::*;
