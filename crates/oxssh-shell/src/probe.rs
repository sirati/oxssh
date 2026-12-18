//! Server-side local Bash/Zsh PTY prober and speculative completion engine.
//!
//! Operates strictly against the server's PTY byte stream + [`TerminalMirror`]
//! so it works seamlessly even when the remote shell runs inside Docker, a VM,
//! a chroot, or nested plain SSH.
//!
//! Safety invariants:
//! - Strictly opt-in (`shell_assist_enabled == false` by default).
//! - Never probes while alt-screen is active, cursor is hidden, or prompt looks
//!   like a password/passphrase prompt or non-shell REPL.
//! - Immediately aborts and yields to real user input the moment a keystroke arrives.
//! - Measures first Up-arrow RTT and aborts slow history traversal when above
//!   `max_step_latency_ms`.
//! - Caps speculative branching to `max_top_candidates` (default 10), explores
//!   up to `max_subcommand_depth` (default 2) for typed programs, and NEVER
//!   recurses past level 1 for file paths.
//!
//! Pure Rust, zero locks, `#![forbid(unsafe_code)]`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::{Duration, Instant};

use oxssh_core::WindowSize;
use oxssh_term::{ScreenSnapshot, TerminalMirror};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::ansi_proto::AnsiExtMessage;
use crate::shell_init::parse_hook_history_output;

/// Detected or advertised interactive shell flavor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShellKind {
    #[default]
    Unknown,
    Bash,
    Zsh,
}

/// Single completion candidate returned by probing or shell-hook completion.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CompletionCandidate {
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_dir: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_filepath: bool,
}

/// Configuration for [`PtyShellProber`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeConfig {
    /// Maximum history entries to harvest (configurable from client SSH config).
    pub max_history: usize,
    /// Abort Up-arrow history walk if the first Up-arrow RTT exceeds this threshold (ms).
    pub max_step_latency_ms: u64,
    /// Total time budget for Up-arrow history traversal (ms).
    pub max_history_budget_ms: u64,
    /// Top N most likely commands / candidates per completion level (default 10).
    pub max_top_candidates: usize,
    /// Maximum speculative subcommand depth once a program is typed (default 2).
    pub max_subcommand_depth: u8,
    /// Optional fallback to space-prefixed ` history N` / ` fc -ln -N` when Up-arrow is too slow.
    pub allow_history_command_fallback: bool,
    /// Whether to run `a`..`z` double-tab command inventory when TTY latency is low and no hook is active.
    pub probe_command_inventory: bool,
    /// Quiet window (ms) in [`drive_pty_probe`] before considering PTY output settled.
    pub settle_timeout_ms: u64,
}

/// Hint emitted by client readline (or server heuristics) requesting speculative
/// server-side completion prefetching.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PrefetchHint {
    /// Prefetch level-1 completions for up to top-10 likely commands matching `prefix`.
    PrefixCommands {
        prefix: String,
        top_commands: Vec<String>,
    },
    /// Prefetch subcommand completions (up to depth 2) for a typed program.
    Subcommands {
        program: String,
        subcommand: Option<String>,
        prefix: String,
        level: u8,
    },
    /// Prefetch strictly 1 level (top 10 candidates) for a file path token.
    FilePath { prefix: String, token: String },
}

/// Result of inspecting a [`ScreenSnapshot`] for shell prompt readiness and safety.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromptInspection {
    pub is_alt_screen: bool,
    pub is_password_like: bool,
    pub is_non_shell_repl: bool,
    pub cursor_visible: bool,
    pub detected_shell_hint: ShellKind,
    pub prompt_row: u16,
    pub prompt_end_col: u16,
    pub prompt_prefix: String,
    pub safe_to_probe: bool,
}

/// Individual queued completion probe request.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CompletionProbeTask {
    prefix: String,
    level: u8,
    is_filepath_query: bool,
    program: Option<String>,
    subcommand: Option<String>,
    filter_token: Option<String>,
}

/// Internal state machine phase of [`PtyShellProber`].
#[derive(Debug, Clone)]
enum ProbePhase {
    Idle,
    AwaitingFirstUp {
        sent_ms: u64,
    },
    WalkingHistory {
        sent_ms: u64,
        started_ms: u64,
        last_line: String,
    },
    HistoryFallbackRunning {
        sentinel_begin: String,
        sentinel_end: String,
        started_ms: u64,
    },
    ProbingInventory {
        letter: u8,
        before_snap: Box<ScreenSnapshot>,
    },
    ProbingCompletion {
        task: CompletionProbeTask,
        before_snap: Box<ScreenSnapshot>,
    },
}

/// Action emitted by [`PtyShellProber`] for the caller or async driver to execute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeAction {
    /// Bytes to write directly into the server-side PTY master.
    WritePty(Vec<u8>),
    /// Protocol message to forward upstream to the client.
    EmitMessage(AnsiExtMessage),
    /// Up-arrow latency exceeded `max_step_latency_ms`; slow walk was aborted.
    ProbeAbortedSlow { rtt_ms: u64 },
    /// An active probe was aborted immediately to yield to user input.
    YieldedToUser,
}

/// Deterministic server-side PTY prober state machine (zero locks).
///
/// Strictly disabled unless `shell_assist_enabled == true`.
#[derive(Debug, Clone)]
pub struct PtyShellProber {
    config: ProbeConfig,
    shell_assist_enabled: bool,
    shell_kind: ShellKind,
    hook_active: bool,
    prompt_epoch: u64,
    prompt_prefix: String,
    prompt_row: u16,
    phase: ProbePhase,
    first_output_ms: Option<u64>,
    first_probe_rtt_ms: Option<u64>,
    latency_ok: bool,
    collected_up_history: Vec<String>,
    history: Vec<String>,
    command_freq: BTreeMap<String, usize>,
    command_inventory: BTreeSet<String>,
    inventory_queue: VecDeque<u8>,
    completion_queue: VecDeque<CompletionProbeTask>,
    probed_prefixes: BTreeSet<String>,
    fallback_seq: u32,
}

/// Commands accepted by the lock-free async [`drive_pty_probe`] actor task.
#[derive(Debug, Clone)]
pub enum ProberDriverCommand {
    /// Raw PTY output bytes observed from the shell.
    PtyOutput(Vec<u8>),
    /// Real user keystroke arrived; abort any in-flight probe immediately.
    UserInput,
    /// Client requested speculative completion prefetching.
    Prefetch(PrefetchHint),
    /// A `.bashrc`/`.zshrc` shell hook emitted [`AnsiExtMessage::ShellHookHello`].
    ShellHookHello {
        shell: ShellKind,
        prompt_epoch: u64,
        recent_history: Vec<String>,
    },
    /// Terminal resized.
    Resize(WindowSize),
    /// Toggle opt-in shell assistance dynamically.
    SetEnabled(bool),
    /// Trigger initial prompt / history discovery probe.
    TriggerInitialProbe,
    /// Enqueue `a`..`z` command inventory probing when idle.
    TriggerCommandInventory,
    /// Shut down the actor cleanly.
    Shutdown,
}

#[cfg(test)]
mod tests;

fn is_false(v: &bool) -> bool {
    !*v
}

impl CompletionCandidate {
    /// Construct a simple candidate, automatically flagging directories and file paths.
    #[must_use]
    pub fn new(text: impl Into<String>) -> Self {
        let text = text.into();
        let is_dir = text.ends_with('/');
        let is_filepath = is_dir || looks_like_filepath_token(&text);
        Self {
            text,
            description: None,
            is_dir,
            is_filepath,
        }
    }
}

mod inspect_prompt;
pub use inspect_prompt::*;
mod parse_tab_completion_output;
pub use parse_tab_completion_output::*;
mod pty_shell_prober_enqueue_prefetch;
mod pty_shell_prober_new;
mod pty_shell_prober_on_pty_settled;
mod pty_shell_prober_pump_next_probe_from_snap;
pub use pty_shell_prober_pump_next_probe_from_snap::*;
