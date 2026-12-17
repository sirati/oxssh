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

fn is_false(v: &bool) -> bool {
    !*v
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

impl Default for ProbeConfig {
    fn default() -> Self {
        Self {
            max_history: 1000,
            max_step_latency_ms: 40,
            max_history_budget_ms: 1500,
            max_top_candidates: 10,
            max_subcommand_depth: 2,
            allow_history_command_fallback: false,
            probe_command_inventory: true,
            settle_timeout_ms: 25,
        }
    }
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

/// Returns `true` if `token` appears to be a filesystem path token.
#[must_use]
pub fn looks_like_filepath_token(token: &str) -> bool {
    if token.is_empty() {
        return false;
    }
    token == "."
        || token == ".."
        || token.starts_with("./")
        || token.starts_with("../")
        || token.starts_with("~/")
        || token.starts_with('/')
        || token.contains('/')
        || token.contains('\\')
}

/// Heuristic check for an individual completion candidate looking like a filename or directory.
fn is_filepath_like_candidate(cand: &CompletionCandidate) -> bool {
    if cand.is_filepath || cand.is_dir {
        return true;
    }
    let t = cand.text.as_str();
    if t.is_empty() {
        return false;
    }
    if looks_like_filepath_token(t) || t.ends_with('/') {
        return true;
    }
    // Dotfiles like `.gitignore`, `.env` (not flags like `--all`).
    if t.starts_with('.') && t.len() > 1 && !t.starts_with("..") {
        return true;
    }
    // Common extensionless project files.
    if matches!(
        t,
        "Makefile" | "Dockerfile" | "LICENSE" | "README" | "Vagrantfile" | "Justfile"
    ) {
        return true;
    }
    // Filename with short alphanumeric extension (excluding CLI options starting with `-`).
    if !t.starts_with('-')
        && let Some((stem, ext)) = t.rsplit_once('.')
        && !stem.is_empty()
        && !ext.is_empty()
        && ext.len() <= 6
        && ext.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return true;
    }
    false
}

/// Returns `true` when a completion candidate list looks like filesystem paths
/// so speculative completion probing MUST NOT recurse deeper.
#[must_use]
pub fn looks_like_filepath_list(candidates: &[CompletionCandidate]) -> bool {
    if candidates.is_empty() {
        return false;
    }
    let mut file_like = 0usize;
    for c in candidates {
        if c.is_dir || c.is_filepath || c.text.contains('/') || c.text.ends_with('/') {
            return true;
        }
        if is_filepath_like_candidate(c) {
            file_like += 1;
        }
    }
    file_like * 2 >= candidates.len()
}

/// Extract exact character slice `[0..end_col)` on `row` (preserving trailing spaces).
fn raw_row_prefix(snap: &ScreenSnapshot, row: u16, end_col: u16) -> String {
    let Some(cells) = snap.row_cells(row) else {
        return String::new();
    };
    let limit = usize::from(end_col).min(cells.len());
    let mut out = String::with_capacity(limit);
    for cell in &cells[..limit] {
        if !cell.wide_spacer {
            out.push(cell.ch);
        }
    }
    out
}

/// Extract trimmed text on `row` starting at `start_col`.
fn row_text_after_col(snap: &ScreenSnapshot, row: u16, start_col: u16) -> String {
    let Some(cells) = snap.row_cells(row) else {
        return String::new();
    };
    let start = usize::from(start_col).min(cells.len());
    let mut out = String::with_capacity(cells.len().saturating_sub(start));
    for cell in &cells[start..] {
        if !cell.wide_spacer {
            out.push(cell.ch);
        }
    }
    out.trim_end().to_owned()
}

/// Check if a prompt line text resembles a password, passphrase, PIN, or secret prompt.
#[must_use]
pub fn is_password_prompt_text(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    const PATTERNS: &[&str] = &[
        "password",
        "passphrase",
        "[sudo]",
        "enter pin",
        "pin:",
        "secret:",
        "token:",
        "verification code",
        "two-factor",
        "otp:",
        "keyphrase",
    ];
    PATTERNS.iter().any(|p| lower.contains(p))
}

/// Check if a prompt line resembles a non-shell interactive REPL (Python, gdb, sqlite, etc.).
#[must_use]
pub fn is_non_shell_repl_text(line: &str) -> bool {
    let trimmed = line.trim_start();
    const REPL_PREFIXES: &[&str] = &[
        ">>>",
        "...",
        "(gdb)",
        "sqlite>",
        "mysql>",
        "mariadb>",
        "irb(",
        "In [",
        "redis>",
        "postgres=#",
        "postgres=>",
    ];
    REPL_PREFIXES.iter().any(|p| trimmed.starts_with(p))
}

/// Inspect the current [`ScreenSnapshot`] to decide whether it is safe to run
/// non-destructive PTY shell probes.
#[must_use]
pub fn inspect_prompt(snap: &ScreenSnapshot) -> PromptInspection {
    let prompt_row = snap.cursor.row;
    let prompt_end_col = snap.cursor.col;
    let prompt_prefix = raw_row_prefix(snap, prompt_row, prompt_end_col);
    let full_row = snap.row_text(prompt_row);

    let is_alt_screen = snap.alt_screen;
    let cursor_visible = snap.cursor.visible;
    let is_password_like = is_password_prompt_text(&full_row) || !cursor_visible;
    let is_non_shell_repl = is_non_shell_repl_text(&full_row);

    let trimmed = prompt_prefix.trim_end();
    let detected_shell_hint = if trimmed.ends_with('%')
        || trimmed.ends_with('❯')
        || trimmed.ends_with('➜')
    {
        ShellKind::Zsh
    } else if trimmed.ends_with('$') || trimmed.ends_with('#') {
        ShellKind::Bash
    } else {
        ShellKind::Unknown
    };

    let has_prompt_marker = !trimmed.is_empty()
        && (trimmed.ends_with('$')
            || trimmed.ends_with('#')
            || trimmed.ends_with('%')
            || trimmed.ends_with('❯')
            || trimmed.ends_with('➜')
            || trimmed.ends_with('>'));

    let trailing_text = row_text_after_col(snap, prompt_row, prompt_end_col);
    let safe_to_probe = !is_alt_screen
        && !is_password_like
        && !is_non_shell_repl
        && cursor_visible
        && has_prompt_marker
        && trailing_text.is_empty();

    PromptInspection {
        is_alt_screen,
        is_password_like,
        is_non_shell_repl,
        cursor_visible,
        detected_shell_hint,
        prompt_row,
        prompt_end_col,
        prompt_prefix,
        safe_to_probe,
    }
}

/// Check if Bash/Zsh displayed a confirmation pager such as
/// `Display all 184 possibilities? (y or n)`.
fn has_completion_pager_prompt(snap: &ScreenSnapshot) -> bool {
    let start_row = snap.cursor.row.saturating_sub(2);
    for r in start_row..=snap.cursor.row {
        let lower = snap.row_text(r).to_ascii_lowercase();
        if lower.contains("display all ") && lower.contains("possibilities")
            || lower.contains("do you wish to see all ")
            || lower == "--more--"
        {
            return true;
        }
    }
    false
}

/// Parse Tab-completion output by comparing `before` and `after` [`ScreenSnapshot`]s.
///
/// Handles:
/// 1. Multi-column candidate tables printed below the prompt (Bash),
/// 2. `candidate -- description` lines (Zsh),
/// 3. Single inline completion extending `sent_input` on the prompt row.
#[must_use]
pub fn parse_tab_completion_output(
    before: &ScreenSnapshot,
    after: &ScreenSnapshot,
    prompt_prefix: &str,
    sent_input: &str,
) -> Vec<CompletionCandidate> {
    if has_completion_pager_prompt(after) {
        return Vec::new();
    }

    let prompt_end_col = prompt_prefix.chars().count() as u16;
    let prompt_trim = prompt_prefix.trim_end();

    // Locate all rows matching the shell prompt prefix up through the cursor row.
    let mut prompt_rows = Vec::new();
    for r in 0..=after.cursor.row.min(after.rows.saturating_sub(1)) {
        let row_pref = raw_row_prefix(after, r, prompt_end_col);
        if row_pref == prompt_prefix
            || (!prompt_trim.is_empty() && after.row_text(r).starts_with(prompt_trim))
        {
            prompt_rows.push(r);
        }
    }

    let mut candidates = Vec::new();
    let mut seen = BTreeSet::new();

    // Case 1 & 2: Candidate listing printed between the sent prompt row and the redrawn prompt row.
    if prompt_rows.len() >= 2 {
        let prev_row = prompt_rows[prompt_rows.len() - 2];
        let cur_row = prompt_rows[prompt_rows.len() - 1];
        if cur_row > prev_row + 1 {
            parse_candidate_rows(after, prev_row + 1, cur_row, &mut seen, &mut candidates);
        }
    } else if let Some(&cur_row) = prompt_rows.last() {
        // Check if candidates were printed on rows strictly below the cursor (e.g. Zsh menu below prompt)
        // or scrolled above `cur_row` when `before` had the prompt earlier.
        if cur_row > before.cursor.row + 1 {
            parse_candidate_rows(
                after,
                before.cursor.row + 1,
                cur_row,
                &mut seen,
                &mut candidates,
            );
        }
        if candidates.is_empty() && cur_row + 1 < after.rows {
            let mut below_changed = false;
            for r in (cur_row + 1)..after.rows {
                if after.row_text(r) != before.row_text(r) && !after.row_text(r).is_empty() {
                    below_changed = true;
                    break;
                }
            }
            if below_changed {
                parse_candidate_rows(after, cur_row + 1, after.rows, &mut seen, &mut candidates);
            }
        }
    }

    if !candidates.is_empty() {
        return candidates;
    }

    // Case 3: Single inline completion extending `sent_input` on the active prompt row.
    let cur_row = prompt_rows
        .last()
        .copied()
        .unwrap_or(after.cursor.row);
    let edited = row_text_after_col(after, cur_row, prompt_end_col);
    let sent_trimmed = sent_input.trim_end();
    if edited.len() > sent_trimmed.len() && edited.starts_with(sent_trimmed) {
        let completed_token = if sent_input.ends_with(' ') {
            edited
                .strip_prefix(sent_input)
                .unwrap_or_default()
                .split_whitespace()
                .next()
                .unwrap_or("")
        } else {
            edited.split_whitespace().last().unwrap_or("")
        };
        if !completed_token.is_empty() {
            candidates.push(CompletionCandidate::new(completed_token));
        }
    }

    candidates
}

fn parse_candidate_rows(
    snap: &ScreenSnapshot,
    start_row: u16,
    end_row_excl: u16,
    seen: &mut BTreeSet<String>,
    out: &mut Vec<CompletionCandidate>,
) {
    for r in start_row..end_row_excl {
        let line = snap.row_text(r);
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("display all ") || lower == "--more--" {
            continue;
        }
        // Zsh `candidate -- description` format.
        if let Some((lhs, rhs)) = trimmed.split_once(" -- ") {
            let token = lhs.trim();
            if !token.is_empty() && seen.insert(token.to_owned()) {
                let mut cand = CompletionCandidate::new(token);
                let desc = rhs.trim();
                if !desc.is_empty() {
                    cand.description = Some(desc.to_owned());
                }
                out.push(cand);
            }
        } else {
            for token in trimmed.split_whitespace() {
                if seen.insert(token.to_owned()) {
                    out.push(CompletionCandidate::new(token));
                }
            }
        }
    }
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

impl PtyShellProber {
    /// Create a new prober. `shell_assist_enabled` should default to `false`
    /// until the client explicitly opts in.
    #[must_use]
    pub fn new(config: ProbeConfig, shell_assist_enabled: bool) -> Self {
        Self {
            config,
            shell_assist_enabled,
            shell_kind: ShellKind::Unknown,
            hook_active: false,
            prompt_epoch: 0,
            prompt_prefix: String::new(),
            prompt_row: 0,
            phase: ProbePhase::Idle,
            first_output_ms: None,
            first_probe_rtt_ms: None,
            latency_ok: true,
            collected_up_history: Vec::new(),
            history: Vec::new(),
            command_freq: BTreeMap::new(),
            command_inventory: BTreeSet::new(),
            inventory_queue: VecDeque::new(),
            completion_queue: VecDeque::new(),
            probed_prefixes: BTreeSet::new(),
            fallback_seq: 1,
        }
    }

    /// Returns whether client opt-in shell assistance is enabled.
    #[must_use]
    pub const fn is_enabled(&self) -> bool {
        self.shell_assist_enabled
    }

    /// Enable or disable shell assistance. Disabling aborts any active probe.
    pub fn set_enabled(&mut self, enabled: bool) -> Vec<ProbeAction> {
        self.shell_assist_enabled = enabled;
        if !enabled {
            self.on_user_input()
        } else {
            Vec::new()
        }
    }

    /// Returns `true` if a probe is currently in flight against the PTY.
    #[must_use]
    pub fn is_probing(&self) -> bool {
        !matches!(self.phase, ProbePhase::Idle)
    }

    /// Detected shell kind (`Bash`, `Zsh`, or `Unknown`).
    #[must_use]
    pub const fn shell_kind(&self) -> ShellKind {
        self.shell_kind
    }

    /// Measured RTT (ms) of the initial Up-arrow probe, if run.
    #[must_use]
    pub const fn first_probe_rtt_ms(&self) -> Option<u64> {
        self.first_probe_rtt_ms
    }

    /// Returns `true` when a `.bashrc`/`.zshrc` shell hook is active.
    #[must_use]
    pub const fn is_hook_active(&self) -> bool {
        self.hook_active
    }

    /// Harvested command history in chronological order (oldest first, newest last).
    #[must_use]
    pub fn history(&self) -> &[String] {
        &self.history
    }

    /// Discovered command inventory (from `a`..`z` double-tab probing and history).
    #[must_use]
    pub fn command_inventory(&self) -> &BTreeSet<String> {
        &self.command_inventory
    }

    /// Incorporate a [`AnsiExtMessage::ShellHookHello`] received from `.bashrc`/`.zshrc`.
    ///
    /// Marks hook mode active so redundant `a`..`z` TTY probing is skipped.
    pub fn on_shell_hook_hello(
        &mut self,
        shell: ShellKind,
        prompt_epoch: u64,
        recent_history: &[String],
    ) {
        self.hook_active = true;
        if shell != ShellKind::Unknown {
            self.shell_kind = shell;
        }
        self.prompt_epoch = prompt_epoch;
        self.inventory_queue.clear();
        for cmd in recent_history {
            self.record_history_entry(cmd);
        }
    }

    /// Record the timestamp of the first PTY output byte arriving after an injected
    /// probe write so RTT measures actual shell response latency rather than including
    /// the quiet settle window (`settle_timeout_ms`).
    pub fn note_pty_output(&mut self, now_ms: u64) {
        if self.is_probing() && self.first_output_ms.is_none() {
            self.first_output_ms = Some(now_ms);
        }
    }

    /// Immediately abort any in-flight PTY probe and yield to real user input.
    ///
    /// Emits cleanup bytes (`\x07\x15` for completion probes to dismiss any
    /// `Display all N possibilities? (y or n)` pager, or `\x1b>\x15` for history
    /// walks to return Bash/Zsh to the end of history without mutating entries).
    pub fn on_user_input(&mut self) -> Vec<ProbeAction> {
        let prev_phase = std::mem::replace(&mut self.phase, ProbePhase::Idle);
        self.first_output_ms = None;
        if matches!(prev_phase, ProbePhase::Idle) {
            return Vec::new();
        }
        self.collected_up_history.clear();
        let cleanup = match prev_phase {
            ProbePhase::AwaitingFirstUp { .. } | ProbePhase::WalkingHistory { .. } => {
                b"\x1b>\x15".to_vec()
            }
            ProbePhase::ProbingInventory { .. } | ProbePhase::ProbingCompletion { .. } => {
                b"\x07\x15".to_vec()
            }
            ProbePhase::HistoryFallbackRunning { .. } => b"\x03".to_vec(),
            ProbePhase::Idle => Vec::new(),
        };
        vec![ProbeAction::WritePty(cleanup), ProbeAction::YieldedToUser]
    }

    /// Start the initial idle prompt check and Up-arrow latency + history probe.
    pub fn begin_initial_probe(&mut self, mirror: &TerminalMirror, now_ms: u64) -> Vec<ProbeAction> {
        if !self.shell_assist_enabled || self.is_probing() {
            return Vec::new();
        }
        let snap = mirror.snapshot();
        let info = inspect_prompt(&snap);
        if !info.safe_to_probe {
            return Vec::new();
        }
        if self.shell_kind == ShellKind::Unknown && info.detected_shell_hint != ShellKind::Unknown {
            self.shell_kind = info.detected_shell_hint;
        }
        self.prompt_prefix = info.prompt_prefix;
        self.prompt_row = info.prompt_row;
        self.collected_up_history.clear();
        self.first_output_ms = None;
        self.phase = ProbePhase::AwaitingFirstUp { sent_ms: now_ms };

        vec![ProbeAction::WritePty(b"\x1b[A".to_vec())]
    }

    /// Enqueue `a`..`z` double-tab command inventory probing (only when enabled,
    /// latency is acceptable, and no shell hook is active).
    pub fn enqueue_command_inventory(&mut self) {
        if !self.shell_assist_enabled
            || !self.config.probe_command_inventory
            || self.hook_active
            || !self.latency_ok
        {
            return;
        }
        if self.inventory_queue.is_empty() {
            for letter in b'a'..=b'z' {
                self.inventory_queue.push_back(letter);
            }
        }
    }

    /// Rank up to `config.max_top_candidates` (default 10) most likely commands
    /// matching `prefix` by combining synced history frequency/recency with the
    /// indexed command inventory.
    #[must_use]
    pub fn rank_likely_commands(&self, prefix: &str) -> Vec<String> {
        let mut scores: BTreeMap<String, usize> = BTreeMap::new();

        // History commands: base frequency * 100 + recency bonus.
        for (idx, line) in self.history.iter().enumerate() {
            if let Some(cmd) = line.split_whitespace().next()
                && cmd.starts_with(prefix)
            {
                let freq = self.command_freq.get(cmd).copied().unwrap_or(1);
                let recency = idx + 1;
                let score = freq.saturating_mul(100).saturating_add(recency);
                let entry = scores.entry(cmd.to_owned()).or_insert(0);
                if score > *entry {
                    *entry = score;
                }
            }
        }

        // Command inventory fallback score.
        for cmd in &self.command_inventory {
            if cmd.starts_with(prefix) {
                scores.entry(cmd.clone()).or_insert(1);
            }
        }

        let mut ranked: Vec<(String, usize)> = scores.into_iter().collect();
        ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        ranked.truncate(self.config.max_top_candidates);
        ranked.into_iter().map(|(cmd, _)| cmd).collect()
    }

    /// Queue speculative completion probes derived from a [`PrefetchHint`].
    pub fn enqueue_prefetch(&mut self, hint: PrefetchHint) {
        if !self.shell_assist_enabled {
            return;
        }
        match hint {
            PrefetchHint::PrefixCommands {
                prefix,
                top_commands,
            } => {
                let mut chosen = Vec::new();
                for cmd in top_commands {
                    if !cmd.is_empty() && !chosen.contains(&cmd) {
                        chosen.push(cmd);
                    }
                    if chosen.len() >= self.config.max_top_candidates {
                        break;
                    }
                }
                if chosen.len() < self.config.max_top_candidates {
                    for cmd in self.rank_likely_commands(&prefix) {
                        if !chosen.contains(&cmd) {
                            chosen.push(cmd);
                        }
                        if chosen.len() >= self.config.max_top_candidates {
                            break;
                        }
                    }
                }
                for cmd in chosen {
                    let probe_prefix = format!("{cmd} ");
                    self.push_unique_completion_task(CompletionProbeTask {
                        prefix: probe_prefix,
                        level: 1,
                        is_filepath_query: false,
                        program: Some(cmd),
                        subcommand: None,
                        filter_token: None,
                    });
                }
            }
            PrefetchHint::Subcommands {
                program,
                subcommand,
                prefix,
                level,
            } => {
                let clamped_level = level.max(1);
                if clamped_level > self.config.max_subcommand_depth {
                    return;
                }
                let norm_prefix = if prefix.ends_with(' ') {
                    prefix
                } else {
                    match &subcommand {
                        Some(sub) => format!("{program} {sub} "),
                        None => format!("{program} "),
                    }
                };
                self.push_unique_completion_task(CompletionProbeTask {
                    prefix: norm_prefix,
                    level: clamped_level,
                    is_filepath_query: false,
                    program: Some(program),
                    subcommand,
                    filter_token: None,
                });
            }
            PrefetchHint::FilePath { prefix, token } => {
                // Strictly 1 level, top 10 matching candidates, NEVER recurse.
                self.push_unique_completion_task(CompletionProbeTask {
                    prefix,
                    level: 1,
                    is_filepath_query: true,
                    program: None,
                    subcommand: None,
                    filter_token: Some(token),
                });
            }
        }
    }

    fn push_unique_completion_task(&mut self, task: CompletionProbeTask) {
        // These bytes are typed directly into an interactive PTY before Tab.
        if std::iter::once(&task.prefix)
            .chain(task.program.iter())
            .chain(task.subcommand.iter())
            .chain(task.filter_token.iter())
            .any(|value| crate::shell_init::validate_prefix(value).is_err())
            || self.completion_queue.len() >= 256
            || self.probed_prefixes.contains(&task.prefix)
        {
            return;
        }
        if self.completion_queue.iter().any(|t| t.prefix == task.prefix) {
            return;
        }
        self.completion_queue.push_back(task);
    }

    /// Advance the state machine when PTY output has settled after the last probe write.
    pub fn on_pty_settled(&mut self, mirror: &TerminalMirror, now_ms: u64) -> Vec<ProbeAction> {
        if !self.shell_assist_enabled {
            return Vec::new();
        }

        let snap = mirror.snapshot();
        if snap.alt_screen {
            self.phase = ProbePhase::Idle;
            return Vec::new();
        }

        let phase = std::mem::replace(&mut self.phase, ProbePhase::Idle);
        let observed_first_ms = self.first_output_ms.take();
        match phase {
            ProbePhase::Idle => self.pump_next_probe_from_snap(&snap),
            ProbePhase::AwaitingFirstUp { sent_ms } => {
                let rtt_ms = observed_first_ms.unwrap_or(now_ms).saturating_sub(sent_ms);
                self.first_probe_rtt_ms = Some(rtt_ms);

                if rtt_ms > self.config.max_step_latency_ms {
                    self.latency_ok = false;
                    let mut actions = vec![
                        ProbeAction::WritePty(b"\x1b>\x15".to_vec()),
                        ProbeAction::ProbeAbortedSlow { rtt_ms },
                    ];
                    if self.config.allow_history_command_fallback {
                        let cmd_actions = self.start_history_fallback(now_ms);
                        actions.extend(cmd_actions);
                    }
                    return actions;
                }

                self.latency_ok = true;
                let recalled = self.extract_current_command_line(&snap);
                if recalled.is_empty() {
                    return self.finish_up_history_walk(&snap);
                }

                self.collected_up_history.push(recalled.clone());
                if self.collected_up_history.len() >= self.config.max_history {
                    return self.finish_up_history_walk(&snap);
                }

                self.first_output_ms = None;
                self.phase = ProbePhase::WalkingHistory {
                    sent_ms: now_ms,
                    started_ms: sent_ms,
                    last_line: recalled,
                };
                vec![ProbeAction::WritePty(b"\x1b[A".to_vec())]
            }
            ProbePhase::WalkingHistory {
                sent_ms,
                started_ms,
                last_line,
            } => {
                let step_rtt = observed_first_ms.unwrap_or(now_ms).saturating_sub(sent_ms);
                let elapsed = now_ms.saturating_sub(started_ms);
                let recalled = self.extract_current_command_line(&snap);

                // Stop at end of history (empty or identical consecutive line),
                // step latency spike, max_history, or overall budget.
                if recalled.is_empty() || recalled == last_line {
                    return self.finish_up_history_walk(&snap);
                }

                self.collected_up_history.push(recalled.clone());

                if self.collected_up_history.len() >= self.config.max_history
                    || step_rtt > self.config.max_step_latency_ms.saturating_mul(3)
                    || elapsed >= self.config.max_history_budget_ms
                {
                    return self.finish_up_history_walk(&snap);
                }

                self.first_output_ms = None;
                self.phase = ProbePhase::WalkingHistory {
                    sent_ms: now_ms,
                    started_ms,
                    last_line: recalled,
                };
                vec![ProbeAction::WritePty(b"\x1b[A".to_vec())]
            }
            ProbePhase::HistoryFallbackRunning {
                sentinel_begin,
                sentinel_end,
                started_ms,
            } => {
                let lines = collect_mirror_lines(mirror);
                if let Some(begin_idx) = lines.iter().position(|l| l.trim() == sentinel_begin)
                    && let Some(rel_end) = lines[begin_idx + 1..]
                        .iter()
                        .position(|l| l.trim() == sentinel_end)
                {
                    let body = lines[begin_idx + 1..begin_idx + 1 + rel_end].join("\n");
                    let parsed = parse_hook_history_output(&body, self.config.max_history);
                    self.replace_history(parsed);
                    self.prompt_epoch = self.prompt_epoch.saturating_add(1);
                    return vec![ProbeAction::EmitMessage(AnsiExtMessage::HistorySync {
                        epoch: self.prompt_epoch,
                        total_available: self.history.len(),
                        entries: self.history.clone(),
                        incremental: false,
                    })];
                }
                if now_ms.saturating_sub(started_ms) < self.config.max_history_budget_ms {
                    self.phase = ProbePhase::HistoryFallbackRunning {
                        sentinel_begin,
                        sentinel_end,
                        started_ms,
                    };
                }
                Vec::new()
            }
            ProbePhase::ProbingInventory {
                letter,
                before_snap,
            } => {
                let sent = format!("{}", letter as char);
                let pager = has_completion_pager_prompt(&snap);
                let cands =
                    parse_tab_completion_output(&before_snap, &snap, &self.prompt_prefix, &sent);
                for cand in cands {
                    let cmd = cand.text.trim_end_matches('/');
                    if !cmd.is_empty() {
                        self.command_inventory.insert(cmd.to_owned());
                    }
                }
                let clear_bytes = if pager {
                    b"n\x07\x15".to_vec()
                } else {
                    b"\x15".to_vec()
                };
                vec![ProbeAction::WritePty(clear_bytes)]
            }
            ProbePhase::ProbingCompletion { task, before_snap } => {
                let pager = has_completion_pager_prompt(&snap);
                let mut cands = parse_tab_completion_output(
                    &before_snap,
                    &snap,
                    &self.prompt_prefix,
                    &task.prefix,
                );
                let clear_bytes = if pager {
                    b"n\x07\x15".to_vec()
                } else {
                    b"\x15".to_vec()
                };

                if self.probed_prefixes.len() >= 4096 {
                    self.probed_prefixes.clear();
                }
                self.probed_prefixes.insert(task.prefix.clone());

                let is_filepath = task.is_filepath_query || looks_like_filepath_list(&cands);
                if let Some(ref filter) = task.filter_token
                    && !filter.is_empty()
                {
                    let filtered: Vec<_> = cands
                        .iter()
                        .filter(|c| c.text.starts_with(filter.as_str()))
                        .cloned()
                        .collect();
                    if !filtered.is_empty() {
                        cands = filtered;
                    }
                }

                let mut actions = vec![ProbeAction::WritePty(clear_bytes)];

                if is_filepath {
                    // File-path stop rule: keep ONLY top N matching candidates and DO NOT recurse!
                    for c in &mut cands {
                        c.is_filepath = true;
                    }
                    cands.truncate(self.config.max_top_candidates);
                    actions.push(ProbeAction::EmitMessage(
                        AnsiExtMessage::CompletionCacheUpdate {
                            prefix: task.prefix,
                            level: task.level,
                            is_filepath: true,
                            candidates: cands,
                            exhausted: true,
                        },
                    ));
                    return actions;
                }

                let can_recurse =
                    task.level < self.config.max_subcommand_depth && task.program.is_some();
                let exhausted = !can_recurse;

                if can_recurse {
                    let prog = task.program.clone().unwrap_or_default();
                    let next_level = task.level.saturating_add(1);
                    for sub in cands.iter().take(self.config.max_top_candidates) {
                        if sub.is_dir
                            || sub.is_filepath
                            || looks_like_filepath_token(&sub.text)
                            || sub.text.starts_with('-')
                        {
                            continue;
                        }
                        let next_prefix = format!("{prog} {} ", sub.text);
                        self.push_unique_completion_task(CompletionProbeTask {
                            prefix: next_prefix,
                            level: next_level,
                            is_filepath_query: false,
                            program: Some(prog.clone()),
                            subcommand: Some(sub.text.clone()),
                            filter_token: None,
                        });
                    }
                }

                actions.push(ProbeAction::EmitMessage(
                    AnsiExtMessage::CompletionCacheUpdate {
                        prefix: task.prefix,
                        level: task.level,
                        is_filepath: false,
                        candidates: cands,
                        exhausted,
                    },
                ));
                actions
            }
        }
    }

    /// Start the next queued completion or command-inventory probe when idle.
    pub fn pump_next_probe(&mut self, mirror: &TerminalMirror) -> Vec<ProbeAction> {
        if !self.shell_assist_enabled || self.is_probing() {
            return Vec::new();
        }
        let snap = mirror.snapshot();
        self.pump_next_probe_from_snap(&snap)
    }

    fn pump_next_probe_from_snap(&mut self, snap: &ScreenSnapshot) -> Vec<ProbeAction> {
        if !self.shell_assist_enabled || self.is_probing() {
            return Vec::new();
        }
        let info = inspect_prompt(snap);
        if !info.safe_to_probe {
            return Vec::new();
        }
        if self.prompt_prefix.is_empty() {
            self.prompt_prefix = info.prompt_prefix;
            self.prompt_row = info.prompt_row;
        }

        if let Some(task) = self.completion_queue.pop_front() {
            let mut bytes = task.prefix.as_bytes().to_vec();
            bytes.extend_from_slice(b"\t\t");
            self.phase = ProbePhase::ProbingCompletion {
                task,
                before_snap: Box::new(snap.clone()),
            };
            return vec![ProbeAction::WritePty(bytes)];
        }

        if !self.hook_active
            && self.latency_ok
            && let Some(letter) = self.inventory_queue.pop_front()
        {
            let bytes = vec![letter, b'\t', b'\t'];
            self.phase = ProbePhase::ProbingInventory {
                letter,
                before_snap: Box::new(snap.clone()),
            };
            return vec![ProbeAction::WritePty(bytes)];
        }

        Vec::new()
    }

    fn start_history_fallback(&mut self, now_ms: u64) -> Vec<ProbeAction> {
        let seq = self.fallback_seq;
        self.fallback_seq = self.fallback_seq.wrapping_add(1);
        let sentinel_begin = format!("__OXH_B_{seq}__");
        let sentinel_end = format!("__OXH_E_{seq}__");
        let n = self.config.max_history.max(1);
        // Leading space leverages HISTCONTROL=ignorespace / HIST_IGNORE_SPACE.
        let cmd = match self.shell_kind {
            ShellKind::Zsh => format!(
                " printf '{sentinel_begin}\\n'; fc -ln -{n}; printf '{sentinel_end}\\n'\r"
            ),
            ShellKind::Bash | ShellKind::Unknown => format!(
                " printf '{sentinel_begin}\\n'; HISTTIMEFORMAT='' history {n}; printf '{sentinel_end}\\n'\r"
            ),
        };
        self.phase = ProbePhase::HistoryFallbackRunning {
            sentinel_begin,
            sentinel_end,
            started_ms: now_ms,
        };
        vec![ProbeAction::WritePty(cmd.into_bytes())]
    }

    fn finish_up_history_walk(&mut self, _snap: &ScreenSnapshot) -> Vec<ProbeAction> {
        // `collected_up_history` was gathered newest -> oldest; reverse to chronological order.
        let mut chronological: Vec<String> = self
            .collected_up_history
            .drain(..)
            .rev()
            .collect();
        dedup_consecutive(&mut chronological);
        self.replace_history(chronological);
        self.prompt_epoch = self.prompt_epoch.saturating_add(1);
        self.phase = ProbePhase::Idle;

        vec![
            ProbeAction::WritePty(b"\x1b>\x15".to_vec()),
            ProbeAction::EmitMessage(AnsiExtMessage::HistorySync {
                epoch: self.prompt_epoch,
                total_available: self.history.len(),
                entries: self.history.clone(),
                incremental: false,
            }),
        ]
    }

    fn extract_current_command_line(&self, snap: &ScreenSnapshot) -> String {
        let prompt_end_col = self.prompt_prefix.chars().count() as u16;
        let row = snap.cursor.row;
        let row_pref = raw_row_prefix(snap, row, prompt_end_col);
        if row_pref == self.prompt_prefix {
            return row_text_after_col(snap, row, prompt_end_col);
        }
        // Fallback: strip trimmed prompt prefix if cursor moved to another row.
        let full = snap.row_text(row);
        let trim_pref = self.prompt_prefix.trim_end();
        if !trim_pref.is_empty()
            && let Some(rest) = full.strip_prefix(trim_pref)
        {
            return rest.to_owned();
        }
        String::new()
    }

    fn record_history_entry(&mut self, entry: &str) {
        let Some(trimmed) = crate::shell_init::history_command(entry) else {
            return;
        };
        if self.history.last().is_some_and(|last| last == trimmed) {
            return;
        }
        self.history.push(trimmed.to_owned());
        if let Some(cmd) = trimmed.split_whitespace().next() {
            *self.command_freq.entry(cmd.to_owned()).or_insert(0) += 1;
            self.command_inventory.insert(cmd.to_owned());
        }
        if self.history.len() > self.config.max_history {
            let excess = self.history.len() - self.config.max_history;
            self.history.drain(0..excess);
        }
    }

    fn replace_history(&mut self, entries: Vec<String>) {
        self.history.clear();
        self.command_freq.clear();
        for entry in entries {
            self.record_history_entry(&entry);
        }
    }
}

fn dedup_consecutive(items: &mut Vec<String>) {
    items.dedup();
}

fn collect_mirror_lines(mirror: &TerminalMirror) -> Vec<String> {
    let mut lines = mirror.scrollback_lines(4096);
    let snap = mirror.snapshot();
    for r in 0..snap.rows {
        lines.push(snap.row_text(r));
    }
    lines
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

/// Single-owner lock-free Tokio actor driving [`PtyShellProber`] over `mpsc` channels.
pub async fn drive_pty_probe(
    config: ProbeConfig,
    shell_assist_enabled: bool,
    initial_size: WindowSize,
    mut cmd_rx: mpsc::Receiver<ProberDriverCommand>,
    pty_write_tx: mpsc::Sender<Vec<u8>>,
    msg_tx: mpsc::Sender<AnsiExtMessage>,
) {
    let settle_delay = Duration::from_millis(config.settle_timeout_ms.max(1));
    let mut mirror = TerminalMirror::new(initial_size);
    let mut prober = PtyShellProber::new(config, shell_assist_enabled);
    let started = Instant::now();

    let mut settle_pending = false;
    let settle_sleep = tokio::time::sleep(settle_delay);
    tokio::pin!(settle_sleep);

    loop {
        tokio::select! {
            maybe_cmd = cmd_rx.recv() => {
                let Some(cmd) = maybe_cmd else {
                    break;
                };
                let now_ms = started.elapsed().as_millis() as u64;
                let actions = match cmd {
                    ProberDriverCommand::PtyOutput(bytes) => {
                        mirror.feed(&bytes);
                        if prober.is_probing() {
                            prober.note_pty_output(now_ms);
                            settle_pending = true;
                            settle_sleep.as_mut().reset(tokio::time::Instant::now() + settle_delay);
                        }
                        Vec::new()
                    }
                    ProberDriverCommand::UserInput => {
                        settle_pending = false;
                        prober.on_user_input()
                    }
                    ProberDriverCommand::Prefetch(hint) => {
                        prober.enqueue_prefetch(hint);
                        prober.pump_next_probe(&mirror)
                    }
                    ProberDriverCommand::ShellHookHello { shell, prompt_epoch, recent_history } => {
                        prober.on_shell_hook_hello(shell, prompt_epoch, &recent_history);
                        Vec::new()
                    }
                    ProberDriverCommand::Resize(size) => {
                        mirror.resize(size);
                        Vec::new()
                    }
                    ProberDriverCommand::SetEnabled(en) => {
                        if !en {
                            settle_pending = false;
                        }
                        prober.set_enabled(en)
                    }
                    ProberDriverCommand::TriggerInitialProbe => {
                        prober.begin_initial_probe(&mirror, now_ms)
                    }
                    ProberDriverCommand::TriggerCommandInventory => {
                        prober.enqueue_command_inventory();
                        prober.pump_next_probe(&mirror)
                    }
                    ProberDriverCommand::Shutdown => break,
                };
                dispatch_probe_actions(actions, &pty_write_tx, &msg_tx).await;
            }
            () = &mut settle_sleep, if settle_pending => {
                settle_pending = false;
                let now_ms = started.elapsed().as_millis() as u64;
                let mut actions = prober.on_pty_settled(&mirror, now_ms);
                if !prober.is_probing() {
                    actions.extend(prober.pump_next_probe(&mirror));
                }
                dispatch_probe_actions(actions, &pty_write_tx, &msg_tx).await;
            }
        }
    }
}

async fn dispatch_probe_actions(
    actions: Vec<ProbeAction>,
    pty_write_tx: &mpsc::Sender<Vec<u8>>,
    msg_tx: &mpsc::Sender<AnsiExtMessage>,
) {
    for action in actions {
        match action {
            ProbeAction::WritePty(bytes) => {
                let _ = pty_write_tx.send(bytes).await;
            }
            ProbeAction::EmitMessage(msg) => {
                let _ = msg_tx.send(msg).await;
            }
            ProbeAction::ProbeAbortedSlow { .. } | ProbeAction::YieldedToUser => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn win_size(cols: u32, rows: u32) -> WindowSize {
        WindowSize {
            cols,
            rows,
            pixel_width: 0,
            pixel_height: 0,
        }
    }

    #[test]
    fn filepath_heuristics_distinguish_subcommands_from_paths() {
        let git_subcommands: Vec<_> = [
            "add", "branch", "checkout", "commit", "diff", "fetch", "log", "merge", "pull",
            "push", "rebase", "status",
        ]
        .into_iter()
        .map(CompletionCandidate::new)
        .collect();
        assert!(!looks_like_filepath_list(&git_subcommands));

        let files: Vec<_> = ["src/", "Cargo.toml", "README.md", "tests/"]
            .into_iter()
            .map(CompletionCandidate::new)
            .collect();
        assert!(looks_like_filepath_list(&files));

        let relative_files: Vec<_> = ["./src/lib.rs", "./src/probe.rs"]
            .into_iter()
            .map(CompletionCandidate::new)
            .collect();
        assert!(looks_like_filepath_list(&relative_files));

        assert!(looks_like_filepath_token("./src/"));
        assert!(looks_like_filepath_token("../foo"));
        assert!(looks_like_filepath_token("~/docs"));
        assert!(looks_like_filepath_token("/etc/hosts"));
        assert!(!looks_like_filepath_token("commit"));
    }

    #[test]
    fn prompt_inspection_blocks_password_alt_screen_and_repl() {
        let mut m = TerminalMirror::new(win_size(80, 24));
        m.feed(b"user@host:~$ ");
        let ok = inspect_prompt(&m.snapshot());
        assert!(ok.safe_to_probe);
        assert_eq!(ok.detected_shell_hint, ShellKind::Bash);

        let mut pw = TerminalMirror::new(win_size(80, 24));
        pw.feed(b"[sudo] password for alice: ");
        let pw_info = inspect_prompt(&pw.snapshot());
        assert!(!pw_info.safe_to_probe);
        assert!(pw_info.is_password_like);

        let mut alt = TerminalMirror::new(win_size(80, 24));
        alt.feed(b"\x1b[?1049huser@host:~$ ");
        assert!(!inspect_prompt(&alt.snapshot()).safe_to_probe);

        let mut py = TerminalMirror::new(win_size(80, 24));
        py.feed(b">>> ");
        assert!(!inspect_prompt(&py.snapshot()).safe_to_probe);
    }

    #[test]
    fn disabled_prober_never_writes_to_pty() {
        let mut m = TerminalMirror::new(win_size(80, 24));
        m.feed(b"user@host:~$ ");
        let mut prober = PtyShellProber::new(ProbeConfig::default(), false);
        assert!(prober.begin_initial_probe(&m, 0).is_empty());
        prober.enqueue_prefetch(PrefetchHint::Subcommands {
            program: "git".into(),
            subcommand: None,
            prefix: "git ".into(),
            level: 1,
        });
        assert!(prober.pump_next_probe(&m).is_empty());
    }

    #[test]
    fn reject_unsafe_probe_input_and_mismatched_inline_prefix() {
        let mut prober = PtyShellProber::new(ProbeConfig::default(), true);
        for prefix in ["bad\r", "bad\t", "bad\x03", "bad\x1b", "bad\u{009b}"] {
            prober.enqueue_prefetch(PrefetchHint::FilePath {
                prefix: prefix.into(),
                token: "file".into(),
            });
        }
        assert!(prober.completion_queue.is_empty());
        prober.record_history_entry(" private");
        assert!(prober.history().is_empty());

        let mut mirror = TerminalMirror::new(win_size(80, 24));
        mirror.feed(b"$ ");
        let before = mirror.snapshot();
        mirror.feed("git界".as_bytes());
        assert!(parse_tab_completion_output(&before, &mirror.snapshot(), "$ ", "git ").is_empty());
    }

    #[test]
    fn fast_up_arrow_history_harvest_and_slow_abort() {
        // Fast PTY (< 20ms per step) harvests full history in chronological order.
        let mut mirror = TerminalMirror::new(win_size(80, 24));
        mirror.feed(b"user@host:~$ ");
        let mut prober = PtyShellProber::new(ProbeConfig::default(), true);

        let a0 = prober.begin_initial_probe(&mirror, 100);
        assert_eq!(a0, vec![ProbeAction::WritePty(b"\x1b[A".to_vec())]);

        // Simulate Bash walking back through 3 commands: newest -> oldest, then sticking on oldest.
        let steps = ["cargo test", "git status", "ls -la", "ls -la"];
        let mut t = 100u64;
        let mut synced = None;
        for recalled in steps {
            t += 4; // 4ms RTT (< 20ms)
            mirror.feed(format!("\r\x1b[2Kuser@host:~$ {recalled}").as_bytes());
            let acts = prober.on_pty_settled(&mirror, t);
            for act in acts {
                if let ProbeAction::EmitMessage(AnsiExtMessage::HistorySync { entries, .. }) = act {
                    synced = Some(entries);
                }
            }
        }
        assert_eq!(
            synced,
            Some(vec![
                "ls -la".to_owned(),
                "git status".to_owned(),
                "cargo test".to_owned(),
            ])
        );

        // Slow PTY (> 40ms) aborts immediately and restores history pointer + clears line.
        let mut slow_mirror = TerminalMirror::new(win_size(80, 24));
        slow_mirror.feed(b"user@host:~$ ");
        let mut slow_prober = PtyShellProber::new(ProbeConfig::default(), true);
        assert!(!slow_prober.begin_initial_probe(&slow_mirror, 1000).is_empty());
        slow_mirror.feed(b"\r\x1b[2Kuser@host:~$ cargo test");
        let acts = slow_prober.on_pty_settled(&slow_mirror, 1060);
        assert!(acts.contains(&ProbeAction::WritePty(b"\x1b>\x15".to_vec())));
        assert!(acts.contains(&ProbeAction::ProbeAbortedSlow { rtt_ms: 60 }));
        assert!(!slow_prober.is_probing());

        // Fast PTY reply (2ms) followed by 35ms settle window must measure 2ms RTT, NOT 37ms!
        let mut rtt_mirror = TerminalMirror::new(win_size(80, 24));
        rtt_mirror.feed(b"user@host:~$ ");
        let mut rtt_prober = PtyShellProber::new(ProbeConfig::default(), true);
        assert!(!rtt_prober.begin_initial_probe(&rtt_mirror, 500).is_empty());
        rtt_prober.note_pty_output(502);
        rtt_mirror.feed(b"\r\x1b[2Kuser@host:~$ ls");
        let rtt_acts = rtt_prober.on_pty_settled(&rtt_mirror, 550);
        assert_eq!(rtt_prober.first_probe_rtt_ms(), Some(2));
        assert!(
            !rtt_acts
                .iter()
                .any(|a| matches!(a, ProbeAction::ProbeAbortedSlow { .. }))
        );
    }

    #[test]
    fn user_input_yields_immediately() {
        let mut mirror = TerminalMirror::new(win_size(80, 24));
        mirror.feed(b"user@host:~$ ");
        let mut prober = PtyShellProber::new(ProbeConfig::default(), true);
        let _ = prober.begin_initial_probe(&mirror, 10);
        assert!(prober.is_probing());

        let yield_acts = prober.on_user_input();
        assert!(!prober.is_probing());
        assert!(yield_acts.contains(&ProbeAction::YieldedToUser));
        assert!(yield_acts.contains(&ProbeAction::WritePty(b"\x1b>\x15".to_vec())));
    }
}
