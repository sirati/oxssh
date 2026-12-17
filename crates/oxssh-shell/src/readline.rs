//! Client-side local Bash Emacs readline & ZLE emulator with instant zero-RTT
//! line editing, synced history browsing, `Ctrl-R`/`Ctrl-S` incremental search,
//! local Tab completion + double-Tab candidate menus, and automatic safety
//! suspension in alt-screen, password/no-echo, or non-shell modes.
//!
//! Strictly opt-in (`enabled == false` by default) and requires server
//! confirmation before intercepting input.
//!
//! Pure Rust, zero locks, `#![forbid(unsafe_code)]`.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use oxssh_term::{
    SYNC_OUTPUT_BEGIN, SYNC_OUTPUT_END, ScreenSnapshot, render_snapshot_row_range_ansi,
};
use serde::{Deserialize, Serialize};

use crate::ansi_proto::AnsiExtMessage;
use crate::probe::{
    CompletionCandidate, PrefetchHint, inspect_prompt, is_non_shell_repl_text,
    is_password_prompt_text, looks_like_filepath_token,
};
use crate::shell_init::{history_command, validate_prefix};

/// Configuration for [`LocalReadline`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalReadlineConfig {
    /// Client opt-in flag. OFF (`false`) by default.
    pub enabled: bool,
    /// Maximum history entries kept in the local ring.
    pub max_history: usize,
    /// Maximum kill-ring entries retained.
    pub max_kill_ring: usize,
    /// Maximum undo snapshots retained.
    pub max_undo: usize,
    /// Current terminal width in columns (for double-Tab column formatting).
    pub term_cols: u16,
}

impl Default for LocalReadlineConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_history: 1000,
            max_kill_ring: 32,
            max_undo: 64,
            term_cols: 80,
        }
    }
}

/// Reason why local readline emulation is currently suspended (passing raw bytes through).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReadlineSuspendReason {
    /// Client opt-in flag is disabled.
    Disabled,
    /// Remote server has not confirmed shell assistance is active.
    ServerNotActive,
    /// Remote terminal is in alternate screen buffer (`vim`, `less`, `htop`, etc.).
    AltScreen,
    /// Remote prompt is password/passphrase/no-echo or cursor is hidden.
    PasswordOrNoEcho,
    /// Remote foreground program is not a supported interactive shell prompt.
    NonShellProgram,
}

/// Cached completion entry keyed by normalized prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedCompletionEntry {
    pub level: u8,
    pub is_filepath: bool,
    pub candidates: Vec<CompletionCandidate>,
    pub exhausted: bool,
}

/// Multi-level local completion cache searchable in microseconds.
#[derive(Debug, Clone, Default)]
pub struct CompletionCache {
    entries: BTreeMap<String, CachedCompletionEntry>,
}

impl CompletionCache {
    /// Create an empty completion cache.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Clear all cached completion entries (e.g. on `cwd` change).
    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Number of distinct cached prefix buckets.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no completion prefixes are cached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Insert or replace a completion bucket from a server update.
    pub fn insert(
        &mut self,
        prefix: String,
        level: u8,
        is_filepath: bool,
        candidates: Vec<CompletionCandidate>,
        exhausted: bool,
    ) {
        if validate_prefix(&prefix).is_err() {
            return;
        }
        let mut candidates = candidates;
        candidates.retain(|candidate| {
            !candidate.text.is_empty()
                && !candidate.text.chars().any(char::is_control)
                && !candidate
                    .description
                    .as_deref()
                    .is_some_and(|s| s.chars().any(char::is_control))
        });
        // Limit retained remote buckets across repeated updates.
        if self.entries.len() >= 256 && !self.entries.contains_key(&prefix) {
            self.entries.pop_first();
        }
        self.entries.insert(
            prefix,
            CachedCompletionEntry {
                level,
                is_filepath,
                candidates,
                exhausted,
            },
        );
    }

    /// Apply a [`AnsiExtMessage::CompletionCacheUpdate`] directly into the cache.
    pub fn apply_message(&mut self, msg: &AnsiExtMessage) -> bool {
        if let AnsiExtMessage::CompletionCacheUpdate {
            prefix,
            level,
            is_filepath,
            candidates,
            exhausted,
        } = msg
        {
            if validate_prefix(prefix).is_err() {
                return false;
            }
            self.insert(
                prefix.clone(),
                *level,
                *is_filepath,
                candidates.clone(),
                *exhausted,
            );
            true
        } else {
            false
        }
    }

    /// Returns `true` if the cache already contains a server-supplied entry covering the
    /// active token of `line_before_cursor` (even if its candidate list is empty or none match).
    #[must_use]
    pub fn has_covering_entry(&self, line_before_cursor: &str) -> bool {
        let mut best_key: Option<&str> = None;
        for key in self.entries.keys() {
            if line_before_cursor.starts_with(key.as_str())
                && best_key.is_none_or(|prev| key.len() > prev.len())
            {
                best_key = Some(key.as_str());
            }
        }
        if let Some(key) = best_key {
            let suffix = &line_before_cursor[key.len()..];
            if !suffix.contains(char::is_whitespace) {
                return true;
            }
        }
        let token = current_token(line_before_cursor);
        if !token.is_empty() {
            for key in self.entries.keys() {
                if !key.is_empty() && token.starts_with(key.as_str()) {
                    return true;
                }
            }
        }
        false
    }

    /// Look up matching completion candidates for `line_before_cursor`.
    ///
    /// Finds the longest cached prefix matching `line_before_cursor` and filters
    /// its candidates against the remaining token suffix.
    #[must_use]
    pub fn lookup(&self, line_before_cursor: &str) -> Vec<CompletionCandidate> {
        let mut best_key: Option<&str> = None;
        for key in self.entries.keys() {
            if line_before_cursor.starts_with(key.as_str())
                && best_key.is_none_or(|prev| key.len() > prev.len())
            {
                best_key = Some(key.as_str());
            }
        }

        if let Some(key) = best_key
            && let Some(entry) = self.entries.get(key)
        {
            let suffix = &line_before_cursor[key.len()..];
            // If suffix contains whitespace, we moved past the token this key covers.
            if !suffix.contains(char::is_whitespace) {
                let token = current_token(line_before_cursor);
                return entry
                    .candidates
                    .iter()
                    .filter(|c| {
                        c.text.starts_with(suffix)
                            || (!token.is_empty() && c.text.starts_with(token))
                    })
                    .cloned()
                    .collect();
            }
        }

        // Exact token lookup (e.g. filepath prefix `./src/` cached directly).
        // Never match the empty first-word command inventory `""` against non-first-word tokens.
        let token = current_token(line_before_cursor);
        if !token.is_empty() {
            let mut best_tok: Option<&str> = None;
            for key in self.entries.keys() {
                if key.is_empty() {
                    continue;
                }
                if token.starts_with(key.as_str())
                    && best_tok.is_none_or(|prev| key.len() > prev.len())
                {
                    best_tok = Some(key.as_str());
                }
            }
            if let Some(key) = best_tok
                && let Some(entry) = self.entries.get(key)
            {
                let rem = &token[key.len()..];
                return entry
                    .candidates
                    .iter()
                    .filter(|c| c.text.starts_with(token) || c.text.starts_with(rem))
                    .cloned()
                    .collect();
            }
        }

        Vec::new()
    }

    /// Compute the longest common UTF-8 prefix across all `candidates`.
    #[must_use]
    pub fn longest_common_prefix(candidates: &[CompletionCandidate]) -> String {
        let Some(first) = candidates.first() else {
            return String::new();
        };
        let mut prefix: Vec<char> = first.text.chars().collect();
        for cand in &candidates[1..] {
            let mut matched = 0usize;
            for (a, b) in prefix.iter().zip(cand.text.chars()) {
                if *a == b {
                    matched += 1;
                } else {
                    break;
                }
            }
            prefix.truncate(matched);
            if prefix.is_empty() {
                break;
            }
        }
        prefix.into_iter().collect()
    }

    /// Format completion candidates into aligned columns matching Bash/Zsh double-Tab output.
    #[must_use]
    pub fn format_candidate_columns(candidates: &[CompletionCandidate], term_cols: u16) -> String {
        if candidates.is_empty() {
            return String::new();
        }
        let width = usize::from(term_cols.max(20));
        let max_item = candidates
            .iter()
            .map(|c| c.text.chars().count())
            .max()
            .unwrap_or(1);
        let col_width = (max_item + 2).min(width);
        let num_cols = (width / col_width).max(1);

        let mut out = String::new();
        for (idx, cand) in candidates.iter().enumerate() {
            let col_idx = idx % num_cols;
            if col_idx == num_cols - 1 || idx + 1 == candidates.len() {
                out.push_str(&cand.text);
                out.push_str("\r\n");
            } else {
                out.push_str(&cand.text);
                let pad = col_width.saturating_sub(cand.text.chars().count());
                for _ in 0..pad {
                    out.push(' ');
                }
            }
        }
        out
    }
}

/// Direction of incremental history search (`Ctrl-R` vs `Ctrl-S`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchDirection {
    Reverse,
    Forward,
}

/// Live incremental history search state (`Ctrl-R` / `Ctrl-S`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchState {
    pub direction: SearchDirection,
    pub query: String,
    pub saved_line: String,
    pub saved_cursor: usize,
    /// Indices into `LocalReadline::history`, ordered newest-first.
    pub matches: Vec<usize>,
    /// Current cursor inside `matches`.
    pub match_pos: usize,
}

impl SearchState {
    /// Currently highlighted history index, if any.
    #[must_use]
    pub fn current_history_index(&self) -> Option<usize> {
        self.matches.get(self.match_pos).copied()
    }
}

/// Result returned by [`LocalReadline::handle_input`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReadlineAction {
    /// Instant ANSI update for the user's local terminal.
    pub local_render: Vec<u8>,
    /// Authoritative bytes to transmit to the remote shell.
    pub wire_bytes: Vec<u8>,
    /// Optional speculative completion prefetch hint for the server.
    pub prefetch_hint: Option<PrefetchHint>,
    /// `true` if local readline handled the input; `false` means pass raw bytes unmodified.
    pub handled: bool,
}

/// Decoded logical input key from raw terminal bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
enum DecodedKey {
    Char(char),
    Ctrl(u8),
    Alt(char),
    Enter,
    Tab,
    Backspace,
    Delete,
    Escape,
    Up,
    Down,
    Left,
    Right,
    CtrlLeft,
    CtrlRight,
    Home,
    End,
    Unknown(Vec<u8>),
}

/// Pending post-Enter command capture for passthrough input whose trailing characters
/// may still have been echoing when `Enter` was sent to the remote shell.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingPassthroughCapture {
    prompt_prefix: Option<String>,
    prompt_col: Option<u16>,
    tentative: Option<String>,
}

/// Client-side local Bash Emacs readline & ZLE emulator (zero locks).
#[derive(Debug, Clone)]
pub struct LocalReadline {
    config: LocalReadlineConfig,
    server_confirmed: bool,
    /// `true` while the remote server reports a trusted interactive host shell (or opted-in
    /// nested OxSSH relay) owns the foreground PTY. Set `false` when `ssh`, `vim`, `btop`,
    /// `docker`, etc. owns the foreground PTY so keystrokes pass through natively.
    host_shell_active: bool,
    /// `true` after a Tab cache miss handed the current command line over to the underlying
    /// remote shell; resets automatically on Enter, Ctrl-C, or Ctrl-D.
    handed_off_to_remote: bool,
    /// Mirrors whether `--screen-diff` is currently active on the client so Tab fallback
    /// erases the local draft only in raw mode (in screen-diff mode `ClientScreenDecoder`
    /// already tracks local output via `note_local_output`).
    screen_diff_active: bool,
    alt_screen: bool,
    password_mode: bool,
    non_shell_mode: bool,
    mouse_mode: bool,
    prompt_display: String,
    /// Full SGR-styled ANSI reconstruction of cells `[0..prompt_col)` on the prompt row.
    prompt_ansi: Option<Vec<u8>>,
    /// Exact visual terminal column where the prompt ends (`None` if set via plain text).
    prompt_col: Option<u16>,
    /// Visual display width of the prompt in columns.
    prompt_display_width: usize,
    /// `true` when columns `0..prompt_col` on the current terminal row still hold the
    /// original styled prompt so normal redraws only erase from `prompt_col` onward.
    prompt_preserved_on_screen: bool,
    /// Most recently captured safe shell prompt prefix (preserved across buffer resets
    /// and Tab handoffs so remote passthrough command extraction still knows where the
    /// prompt ends).
    last_known_prompt_prefix: Option<String>,
    /// Most recently captured safe shell prompt end column.
    last_known_prompt_col: Option<u16>,
    /// Tracks whether the most recent synced remote [`ScreenSnapshot`] displayed a
    /// complete, ready shell prompt (`None` until `sync_from_snapshot` is first called).
    snapshot_prompt_ready: Option<bool>,
    /// Number of wrapped rows below `prompt_row` where the last render left the cursor.
    last_cursor_row_offset: u16,
    /// Whether the last rendered edit line wrapped past `term_cols`.
    last_line_wrapped: bool,
    /// Deferred Tab completion waiting for an in-flight server prefetch response:
    /// `(line, cursor, double_tab)`.
    pending_tab: Option<(String, usize, bool)>,
    history: Vec<String>,
    /// Chronological commands recorded during the current session (re-merged onto the tail
    /// whenever a non-incremental `HistorySync` arrives from `~/.bash_history` / `~/.zsh_history`).
    session_history: Vec<String>,
    history_index: Option<usize>,
    saved_draft: String,
    cache: CompletionCache,
    line: String,
    /// Character index (0..=line.chars().count()), UTF-8 safe.
    cursor: usize,
    kill_ring: Vec<String>,
    undo_stack: Vec<(String, usize)>,
    search: Option<SearchState>,
    last_was_tab: bool,
    /// Tracks consecutive `Alt-.` / `Alt-_` cycling: `(history_idx, start_char, inserted_chars)`.
    last_arg_cycle: Option<(usize, usize, usize)>,
    /// `true` after non-Enter bytes passed through to the host shell while readline was inactive.
    saw_passthrough_typing: bool,
    /// Pending post-echo reconciliation after a passthrough Enter.
    pending_passthrough_capture: Option<PendingPassthroughCapture>,
}

impl Default for LocalReadline {
    fn default() -> Self {
        Self::new(LocalReadlineConfig::default())
    }
}

impl LocalReadline {
    /// Create a new local readline emulator.
    #[must_use]
    pub fn new(config: LocalReadlineConfig) -> Self {
        Self {
            config,
            server_confirmed: false,
            host_shell_active: true,
            handed_off_to_remote: false,
            screen_diff_active: false,
            alt_screen: false,
            password_mode: false,
            non_shell_mode: false,
            mouse_mode: false,
            prompt_display: "$ ".to_owned(),
            prompt_ansi: None,
            prompt_col: None,
            prompt_display_width: 2,
            prompt_preserved_on_screen: false,
            last_known_prompt_prefix: None,
            last_known_prompt_col: None,
            snapshot_prompt_ready: None,
            last_cursor_row_offset: 0,
            last_line_wrapped: false,
            pending_tab: None,
            history: Vec::new(),
            session_history: Vec::new(),
            history_index: None,
            saved_draft: String::new(),
            cache: CompletionCache::new(),
            line: String::new(),
            cursor: 0,
            kill_ring: Vec::new(),
            undo_stack: Vec::new(),
            search: None,
            last_was_tab: false,
            last_arg_cycle: None,
            saw_passthrough_typing: false,
            pending_passthrough_capture: None,
        }
    }

    /// Returns the reason local readline is suspended, or `None` if active.
    #[must_use]
    pub const fn suspend_reason(&self) -> Option<ReadlineSuspendReason> {
        if !self.config.enabled {
            return Some(ReadlineSuspendReason::Disabled);
        }
        if !self.server_confirmed {
            return Some(ReadlineSuspendReason::ServerNotActive);
        }
        if self.alt_screen {
            return Some(ReadlineSuspendReason::AltScreen);
        }
        if self.password_mode {
            return Some(ReadlineSuspendReason::PasswordOrNoEcho);
        }
        if self.non_shell_mode
            || self.mouse_mode
            || !self.host_shell_active
            || self.handed_off_to_remote
            || matches!(self.snapshot_prompt_ready, Some(false))
        {
            return Some(ReadlineSuspendReason::NonShellProgram);
        }
        None
    }

    /// Returns `true` only when opted in, confirmed by server, and not suspended.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.suspend_reason().is_none()
    }

    /// Enable or disable the client opt-in flag.
    pub fn set_enabled(&mut self, enabled: bool) {
        self.config.enabled = enabled;
        if !enabled {
            self.saw_passthrough_typing = false;
            self.pending_passthrough_capture = None;
            self.reset_edit_buffer();
        }
    }

    /// Mark whether the remote server has confirmed shell assistance is active.
    pub fn set_server_confirmed(&mut self, confirmed: bool) {
        self.server_confirmed = confirmed;
        if !confirmed {
            self.handed_off_to_remote = false;
            self.saw_passthrough_typing = false;
            self.pending_passthrough_capture = None;
            self.reset_edit_buffer();
        }
    }

    /// Update whether a trusted host shell currently owns the remote foreground PTY.
    pub fn set_host_shell_active(&mut self, active: bool) {
        self.host_shell_active = active;
        if !active {
            self.handed_off_to_remote = false;
            self.saw_passthrough_typing = false;
            self.reset_edit_buffer();
        }
    }

    /// Record whether `--screen-diff` mode is currently active on the client.
    pub fn set_screen_diff_active(&mut self, active: bool) {
        self.screen_diff_active = active;
    }

    /// Returns `true` when a Tab completion is waiting for an in-flight server prefetch reply.
    #[must_use]
    pub const fn has_pending_tab(&self) -> bool {
        self.pending_tab.is_some()
    }

    /// Flush a timed-out or unresolved pending Tab directly to the underlying remote shell
    /// and yield the current command line to it so native shell completion always works.
    pub fn fallback_pending_tab_to_remote(&mut self, clear_local_line: bool) -> ReadlineAction {
        if !self.is_active() || self.pending_tab.is_none() {
            self.pending_tab = None;
            return ReadlineAction::default();
        }
        self.pending_tab = None;
        let mut action = ReadlineAction {
            handled: true,
            ..ReadlineAction::default()
        };
        self.handoff_line_to_remote_with_tab(&mut action, clear_local_line);
        action
    }

    /// Re-render the active local edit line after a remote `ScreenDiffFrame` repaints the
    /// screen, preventing locally typed text from disappearing when a remote frame redraws
    /// the prompt or clears an earlier completion menu.
    #[must_use]
    pub fn render_overlay_after_remote_diff(&mut self) -> Vec<u8> {
        if !self.is_active() || (self.line.is_empty() && self.search.is_none()) {
            return Vec::new();
        }
        self.last_cursor_row_offset = 0;
        self.last_line_wrapped = false;
        self.prompt_preserved_on_screen =
            self.prompt_preserved_on_screen && self.prompt_col.is_some();
        let rendered = self.render_line();
        self.record_after_render();
        rendered
    }

    /// Update terminal width used for double-Tab candidate menus.
    pub fn set_term_cols(&mut self, cols: u16) {
        self.config.term_cols = cols.max(1);
    }

    /// Set the local prompt string rendered before the edit line.
    pub fn set_prompt_display(&mut self, prompt: impl Into<String>) {
        self.prompt_display = prompt.into();
        self.prompt_ansi = None;
        self.prompt_col = None;
        self.prompt_display_width = str_display_width(&self.prompt_display);
        self.prompt_preserved_on_screen = false;
    }

    /// Explicitly toggle alt-screen suspension.
    pub fn set_alt_screen(&mut self, active: bool) {
        self.alt_screen = active;
        if active {
            self.saw_passthrough_typing = false;
            self.pending_passthrough_capture = None;
            self.reset_edit_buffer();
        }
    }

    /// Explicitly toggle password / no-echo suspension.
    pub fn set_password_mode(&mut self, active: bool) {
        self.password_mode = active;
        if active {
            self.saw_passthrough_typing = false;
            self.pending_passthrough_capture = None;
            self.reset_edit_buffer();
        }
    }

    /// Explicitly toggle non-shell foreground program suspension.
    pub fn set_non_shell_mode(&mut self, active: bool) {
        self.non_shell_mode = active;
        if active {
            self.saw_passthrough_typing = false;
            self.pending_passthrough_capture = None;
            self.reset_edit_buffer();
        }
    }

    /// Automatically update suspension flags and styled prompt geometry from the
    /// latest confirmed remote [`ScreenSnapshot`].
    pub fn sync_from_snapshot(&mut self, snap: &ScreenSnapshot) {
        let info = inspect_prompt(snap);
        self.alt_screen = info.is_alt_screen;
        self.password_mode = info.is_password_like;
        self.non_shell_mode = info.is_non_shell_repl;
        self.mouse_mode = snap.modes.any_mouse();

        // Always inspect and capture/refresh styled prompt geometry from the
        // authoritative remote snapshot BEFORE checking `self.is_active()`, so a
        // `ScreenDiffFrame` arriving ahead of `ShellAssistStatus { active: true }`
        // (or while editing) never drops the new prompt or keeps a stale shorter
        // `prompt_col` / `prompt_ansi`.
        let screen_safe = !info.is_alt_screen
            && !info.is_password_like
            && !info.is_non_shell_repl
            && !self.mouse_mode;
        if !screen_safe {
            self.saw_passthrough_typing = false;
            self.pending_passthrough_capture = None;
        }
        if screen_safe && info.safe_to_probe && !info.prompt_prefix.is_empty() {
            // Reconcile any pending passthrough Enter against the executed prompt row
            // above the new prompt BEFORE overwriting `last_known_prompt_prefix`.
            if self.config.enabled
                && self.server_confirmed
                && self.host_shell_active
                && let Some(pending) = self.pending_passthrough_capture.take()
            {
                self.reconcile_pending_passthrough_capture(snap, info.prompt_row, &pending);
            }
            self.saw_passthrough_typing = false;
            self.last_known_prompt_prefix = Some(info.prompt_prefix.clone());
            self.last_known_prompt_col = Some(info.prompt_end_col);
            self.prompt_display = info.prompt_prefix;
            let styled = render_snapshot_row_range_ansi(
                snap,
                info.prompt_row,
                0,
                info.prompt_end_col,
            );
            self.prompt_ansi = if styled.is_empty() { None } else { Some(styled) };
            self.prompt_col = Some(info.prompt_end_col);
            self.prompt_display_width = usize::from(info.prompt_end_col);
            self.prompt_preserved_on_screen = true;
            self.snapshot_prompt_ready = Some(true);
            if self.line.is_empty() && self.search.is_none() {
                self.last_cursor_row_offset = 0;
                self.last_line_wrapped = false;
            }
        } else {
            self.prompt_preserved_on_screen = false;
            if !screen_safe || (self.line.is_empty() && self.search.is_none()) {
                self.clear_captured_prompt();
                self.snapshot_prompt_ready = Some(false);
            }
        }

        if !self.is_active() {
            self.clear_edit_buffer_only();
            if self.snapshot_prompt_ready != Some(true) {
                self.clear_captured_prompt();
            }
        }
    }

    /// Extract and record the executed command line currently visible on `snap`'s
    /// shell prompt row into local session history.
    ///
    /// Ignores alt-screen, mouse mode, hidden-cursor, password, non-shell REPL, and
    /// non-host-shell states, as well as empty or leading-space secret commands.
    pub fn record_remote_command_from_snapshot(&mut self, snap: &ScreenSnapshot) -> Option<String> {
        let raw_cmd = self.extract_remote_command_from_snapshot(snap)?;
        self.record_session_command(&raw_cmd)
    }

    /// Observe raw user input bytes passing straight through to the remote shell while
    /// local readline is handed off (`Tab` fallback) or temporarily suspended.
    ///
    /// Resets `handed_off_to_remote` on `Enter`, `Ctrl-C`, or `Ctrl-D`, and captures the
    /// executed command on `Enter` from `snap` (plus post-echo reconciliation on the next
    /// prompt snapshot if trailing keystrokes were still in flight) so Up-arrow and
    /// `Ctrl-R` never miss commands executed on the remote shell.
    pub fn observe_passthrough_input(
        &mut self,
        raw_bytes: &[u8],
        snap: Option<&ScreenSnapshot>,
    ) -> Option<String> {
        if raw_bytes.is_empty() {
            return None;
        }
        if raw_bytes.iter().any(|&b| b == 0x03 || b == 0x04) {
            self.handed_off_to_remote = false;
            self.saw_passthrough_typing = false;
            self.pending_passthrough_capture = None;
            if self.snapshot_prompt_ready.is_some() {
                self.snapshot_prompt_ready = Some(false);
            }
            return None;
        }

        let Some(enter_idx) = raw_bytes.iter().position(|&b| b == b'\r' || b == b'\n') else {
            let snap_safe = snap
                .is_none_or(|s| !s.alt_screen && !s.modes.any_mouse() && s.cursor.visible);
            if self.config.enabled
                && self.server_confirmed
                && self.host_shell_active
                && !self.alt_screen
                && !self.password_mode
                && !self.non_shell_mode
                && !self.mouse_mode
                && snap_safe
            {
                self.saw_passthrough_typing = true;
            }
            return None;
        };

        let was_handed_off = self.handed_off_to_remote;
        let had_typing = self.saw_passthrough_typing || enter_idx > 0;
        self.handed_off_to_remote = false;
        self.saw_passthrough_typing = false;
        if self.snapshot_prompt_ready.is_some() {
            self.snapshot_prompt_ready = Some(false);
        }

        let snap_unsafe =
            snap.is_some_and(|s| s.alt_screen || s.modes.any_mouse() || !s.cursor.visible);
        if !self.config.enabled
            || !self.server_confirmed
            || !self.host_shell_active
            || self.alt_screen
            || self.password_mode
            || self.non_shell_mode
            || self.mouse_mode
            || snap_unsafe
        {
            self.pending_passthrough_capture = None;
            return None;
        }

        let capture_prompt_prefix = self
            .prompt_col
            .map(|_| self.prompt_display.clone())
            .or_else(|| self.last_known_prompt_prefix.clone());
        let capture_prompt_col = self.prompt_col.or(self.last_known_prompt_col);

        let extracted = snap.and_then(|s| self.extract_remote_command_from_snapshot(s));
        let snap_shows_secret = extracted
            .as_deref()
            .is_some_and(|raw| raw.starts_with(char::is_whitespace));
        let recorded = if snap_shows_secret {
            None
        } else {
            extracted
                .as_deref()
                .and_then(|raw| self.record_session_command(raw))
        };

        let empty_enter_on_ready_prompt = recorded.is_none()
            && !had_typing
            && !was_handed_off
            && snap.is_some_and(|s| inspect_prompt(s).safe_to_probe);

        if !snap_shows_secret
            && !empty_enter_on_ready_prompt
            && (recorded.is_some() || had_typing || was_handed_off)
        {
            self.pending_passthrough_capture = Some(PendingPassthroughCapture {
                prompt_prefix: capture_prompt_prefix,
                prompt_col: capture_prompt_col,
                tentative: recorded.clone(),
            });
        } else {
            self.pending_passthrough_capture = None;
        }

        recorded
    }

    /// Apply a server-sent [`AnsiExtMessage`] (`HistorySync`, `CompletionCacheUpdate`,
    /// or `ShellHookHello`) to update local history and completion caches.
    pub fn apply_server_message(&mut self, msg: &AnsiExtMessage) {
        let _ = self.apply_server_message_with_render(msg);
    }

    /// Apply a server-sent [`AnsiExtMessage`] and, if a deferred `Tab` completion was
    /// waiting on a cache fill for the current edit line, immediately complete and
    /// return the local ANSI render bytes.
    pub fn apply_server_message_with_render(&mut self, msg: &AnsiExtMessage) -> Vec<u8> {
        self.apply_server_message_action(msg, false).local_render
    }

    /// Apply a server-sent [`AnsiExtMessage`] and return a full [`ReadlineAction`].
    ///
    /// If a deferred `Tab` was waiting on a server prefetch and the arrived
    /// `CompletionCacheUpdate` still produced no local match, immediately hands the
    /// line + `\t` off to the underlying remote shell via `wire_bytes` so Tab is never lost.
    pub fn apply_server_message_action(
        &mut self,
        msg: &AnsiExtMessage,
        clear_local_line_on_fallback: bool,
    ) -> ReadlineAction {
        match msg {
            AnsiExtMessage::ShellAssistStatus { active, .. } => {
                self.set_host_shell_active(*active);
                ReadlineAction::default()
            }
            AnsiExtMessage::HistorySync {
                entries,
                incremental,
                ..
            } => {
                if *incremental {
                    for entry in entries {
                        if let Some(trimmed) = history_command(entry) {
                            push_history_ring(
                                &mut self.session_history,
                                trimmed,
                                self.config.max_history,
                            );
                        }
                    }
                }
                self.sync_history(entries.clone(), *incremental);
                ReadlineAction::default()
            }
            AnsiExtMessage::ShellHookHello {
                recent_history, ..
            } => {
                for entry in recent_history {
                    if let Some(trimmed) = history_command(entry) {
                        push_history_ring(
                            &mut self.session_history,
                            trimmed,
                            self.config.max_history,
                        );
                    }
                }
                self.sync_history(recent_history.clone(), true);
                ReadlineAction::default()
            }
            AnsiExtMessage::CompletionCacheUpdate { .. } => {
                let updated = self.cache.apply_message(msg);
                if updated
                    && self.is_active()
                    && self.search.is_none()
                    && let Some((ref p_line, p_cursor, p_double)) = self.pending_tab
                    && p_line == &self.line
                    && p_cursor == self.cursor
                {
                    let prev_double = self.last_was_tab;
                    self.last_was_tab = p_double;
                    let mut action = ReadlineAction {
                        handled: true,
                        ..ReadlineAction::default()
                    };
                    let mut needs_redraw = false;
                    if self.try_apply_cached_tab(&mut action, &mut needs_redraw) {
                        self.pending_tab = None;
                        if needs_redraw {
                            let rendered = self.render_line();
                            action.local_render.extend_from_slice(&rendered);
                            self.record_after_render();
                        }
                        return action;
                    }
                    self.last_was_tab = prev_double;
                    // Server answered for this prefix and produced no local match:
                    // immediately pass the current line + Tab through to the remote shell!
                    let before_byte = char_to_byte_idx(&self.line, self.cursor);
                    let before_cursor = &self.line[..before_byte];
                    if self.cache.has_covering_entry(before_cursor) {
                        self.pending_tab = None;
                        self.handoff_line_to_remote_with_tab(
                            &mut action,
                            clear_local_line_on_fallback,
                        );
                        return action;
                    }
                }
                ReadlineAction::default()
            }
            _ => ReadlineAction::default(),
        }
    }

    /// Synchronize command history (full replacement or incremental append).
    ///
    /// Full (`incremental == false`) syncs preserve any locally recorded session
    /// commands not yet flushed to `~/.bash_history` / `~/.zsh_history`, deduplicating
    /// any overlap between the tail of `entries` and the head of `session_history`.
    pub fn sync_history(&mut self, entries: Vec<String>, incremental: bool) {
        if !incremental {
            let mut merged = Vec::with_capacity(entries.len() + self.session_history.len());
            for entry in entries {
                let Some(trimmed) = history_command(&entry) else {
                    continue;
                };
                if merged.last().is_some_and(|last| last == trimmed) {
                    continue;
                }
                merged.push(trimmed.to_owned());
            }
            if !self.session_history.is_empty() {
                let max_overlap = merged.len().min(self.session_history.len());
                let mut overlap = 0usize;
                for k in (1..=max_overlap).rev() {
                    if merged[merged.len() - k..] == self.session_history[..k] {
                        overlap = k;
                        break;
                    }
                }
                for cmd in &self.session_history[overlap..] {
                    if merged.last().is_some_and(|last| last == cmd) {
                        continue;
                    }
                    merged.push(cmd.clone());
                }
            }
            if merged.len() > self.config.max_history {
                let excess = merged.len() - self.config.max_history;
                merged.drain(0..excess);
            }
            self.history = merged;
            if let Some(idx) = self.history_index
                && idx >= self.history.len()
            {
                self.history_index = None;
            }
            self.last_arg_cycle = None;
            return;
        }

        for entry in entries {
            let Some(trimmed) = history_command(&entry) else {
                continue;
            };
            push_history_ring(&mut self.history, trimmed, self.config.max_history);
        }
    }

    /// Borrow the local synced history ring (oldest first, newest last).
    #[must_use]
    pub fn history(&self) -> &[String] {
        &self.history
    }

    /// Borrow the local completion cache.
    #[must_use]
    pub const fn completion_cache(&self) -> &CompletionCache {
        &self.cache
    }

    /// Mutably borrow the local completion cache.
    pub fn completion_cache_mut(&mut self) -> &mut CompletionCache {
        &mut self.cache
    }

    /// Current edit buffer string.
    #[must_use]
    pub fn line(&self) -> &str {
        &self.line
    }

    /// Captured prompt end column from the latest synced snapshot, if any.
    #[must_use]
    pub const fn prompt_col(&self) -> Option<u16> {
        self.prompt_col
    }

    /// Current plain-text prompt display string.
    #[must_use]
    pub fn prompt_display(&self) -> &str {
        &self.prompt_display
    }

    /// Current cursor position as a char index (`0..=line.chars().count()`).
    #[must_use]
    pub const fn cursor(&self) -> usize {
        self.cursor
    }

    /// Current incremental search state, if active.
    #[must_use]
    pub const fn search_state(&self) -> Option<&SearchState> {
        self.search.as_ref()
    }

    /// Borrow the kill ring (most recent kill last).
    #[must_use]
    pub fn kill_ring(&self) -> &[String] {
        &self.kill_ring
    }

    /// Process raw user keystroke bytes from the local terminal.
    ///
    /// When inactive or suspended, returns `handled: false` with the original
    /// `raw_bytes` untouched in `wire_bytes`.
    pub fn handle_input(&mut self, raw_bytes: &[u8]) -> ReadlineAction {
        if self.handed_off_to_remote {
            let _ = self.observe_passthrough_input(raw_bytes, None);
            return ReadlineAction {
                local_render: Vec::new(),
                wire_bytes: raw_bytes.to_vec(),
                prefetch_hint: None,
                handled: false,
            };
        }
        if !self.is_active() {
            return ReadlineAction {
                local_render: Vec::new(),
                wire_bytes: raw_bytes.to_vec(),
                prefetch_hint: None,
                handled: false,
            };
        }

        let keys = decode_keys(raw_bytes);
        if keys.is_empty() {
            return ReadlineAction {
                local_render: Vec::new(),
                wire_bytes: Vec::new(),
                prefetch_hint: None,
                handled: true,
            };
        }

        let mut action = ReadlineAction {
            local_render: Vec::new(),
            wire_bytes: Vec::new(),
            prefetch_hint: None,
            handled: true,
        };

        let mut needs_redraw = false;
        let mut any_handled = false;

        for key in keys {
            if self.search.is_some() {
                any_handled = true;
                self.handle_search_key(key, &mut action, &mut needs_redraw);
                continue;
            }

            // Reset Alt-. cycle tracking on any key other than Alt-. / Alt-_.
            if !matches!(key, DecodedKey::Alt('.') | DecodedKey::Alt('_')) {
                self.last_arg_cycle = None;
            }
            if !matches!(key, DecodedKey::Tab) {
                self.last_was_tab = false;
                self.pending_tab = None;
            }

            match key {
                DecodedKey::Char(ch) => {
                    any_handled = true;
                    self.push_undo();
                    self.insert_char_at_cursor(ch);
                    self.history_index = None;
                    needs_redraw = true;
                    action.prefetch_hint = self.compute_prefetch_hint();
                }
                DecodedKey::Enter => {
                    any_handled = true;
                    let committed = self.line.clone();
                    let _ = self.record_session_command(&committed);
                    self.pending_passthrough_capture = None;
                    self.saw_passthrough_typing = false;
                    if committed.is_empty() {
                        action.wire_bytes.push(b'\r');
                    } else {
                        action.wire_bytes.push(0x15); // Ctrl-U clears any stale remote partial line
                        action.wire_bytes.extend_from_slice(committed.as_bytes());
                        action.wire_bytes.push(b'\r');
                    }
                    action.local_render.extend_from_slice(b"\r\n");
                    self.reset_edit_buffer();
                    if self.snapshot_prompt_ready.is_some() {
                        self.snapshot_prompt_ready = Some(false);
                    }
                    needs_redraw = false;
                }
                DecodedKey::Ctrl(0x03) => {
                    // Ctrl-C: cancel current line locally and forward SIGINT byte to remote.
                    any_handled = true;
                    self.pending_passthrough_capture = None;
                    self.saw_passthrough_typing = false;
                    action.wire_bytes.push(0x03);
                    action.local_render.extend_from_slice(b"^C\r\n");
                    self.reset_edit_buffer();
                    if self.snapshot_prompt_ready.is_some() {
                        self.snapshot_prompt_ready = Some(false);
                    }
                    needs_redraw = false;
                }
                DecodedKey::Ctrl(0x04) => {
                    // Ctrl-D: delete char forward if non-empty; forward EOF on empty line.
                    any_handled = true;
                    if self.line.is_empty() {
                        action.wire_bytes.push(0x04);
                        needs_redraw = false;
                    } else {
                        self.delete_char_forward();
                        needs_redraw = true;
                    }
                }
                DecodedKey::Delete => {
                    any_handled = true;
                    self.delete_char_forward();
                    needs_redraw = true;
                }
                DecodedKey::Backspace | DecodedKey::Ctrl(0x08) => {
                    any_handled = true;
                    self.backspace_char();
                    needs_redraw = true;
                    action.prefetch_hint = self.compute_prefetch_hint();
                }
                DecodedKey::Up | DecodedKey::Ctrl(0x10) => {
                    if self.history.is_empty() && self.line.is_empty() {
                        // History has not synced yet (or shell history is empty): forward
                        // Up-arrow / Ctrl-P to the remote shell so history still works!
                        if matches!(key, DecodedKey::Up) {
                            action.wire_bytes.extend_from_slice(b"\x1b[A");
                        } else {
                            action.wire_bytes.push(0x10);
                        }
                    } else {
                        any_handled = true;
                        self.history_prev();
                        needs_redraw = true;
                    }
                }
                DecodedKey::Down | DecodedKey::Ctrl(0x0E) => {
                    if self.history.is_empty() && self.line.is_empty() {
                        if matches!(key, DecodedKey::Down) {
                            action.wire_bytes.extend_from_slice(b"\x1b[B");
                        } else {
                            action.wire_bytes.push(0x0E);
                        }
                    } else {
                        any_handled = true;
                        self.history_next();
                        needs_redraw = true;
                    }
                }
                DecodedKey::Ctrl(0x12) => {
                    any_handled = true;
                    self.enter_search(SearchDirection::Reverse);
                    needs_redraw = true;
                }
                DecodedKey::Ctrl(0x13) => {
                    any_handled = true;
                    self.enter_search(SearchDirection::Forward);
                    needs_redraw = true;
                }
                DecodedKey::Ctrl(0x07) => {
                    // Ctrl-G outside search: clear bell/noop.
                    any_handled = true;
                    needs_redraw = true;
                }
                DecodedKey::Tab => {
                    any_handled = true;
                    self.handle_tab(&mut action, &mut needs_redraw);
                }
                DecodedKey::Ctrl(0x01) | DecodedKey::Home => {
                    any_handled = true;
                    self.cursor = 0;
                    needs_redraw = true;
                }
                DecodedKey::Ctrl(0x05) | DecodedKey::End => {
                    any_handled = true;
                    self.cursor = self.char_len();
                    needs_redraw = true;
                }
                DecodedKey::Left | DecodedKey::Ctrl(0x02) => {
                    any_handled = true;
                    self.cursor = self.cursor.saturating_sub(1);
                    needs_redraw = true;
                }
                DecodedKey::Right | DecodedKey::Ctrl(0x06) => {
                    any_handled = true;
                    let len = self.char_len();
                    if self.cursor < len {
                        self.cursor += 1;
                    }
                    needs_redraw = true;
                }
                DecodedKey::Alt('b') | DecodedKey::Alt('B') | DecodedKey::CtrlLeft => {
                    any_handled = true;
                    self.cursor = backward_word_pos(&self.line, self.cursor);
                    needs_redraw = true;
                }
                DecodedKey::Alt('f') | DecodedKey::Alt('F') | DecodedKey::CtrlRight => {
                    any_handled = true;
                    self.cursor = forward_word_pos(&self.line, self.cursor);
                    needs_redraw = true;
                }
                DecodedKey::Ctrl(0x17) => {
                    // Ctrl-W: kill backward whitespace-delimited word.
                    any_handled = true;
                    self.kill_backward_word();
                    needs_redraw = true;
                }
                DecodedKey::Alt('d') | DecodedKey::Alt('D') => {
                    // Alt-D: kill forward alphanumeric word.
                    any_handled = true;
                    self.kill_forward_word();
                    needs_redraw = true;
                }
                DecodedKey::Ctrl(0x15) => {
                    // Ctrl-U: kill from cursor to BOL.
                    any_handled = true;
                    self.kill_to_bol();
                    needs_redraw = true;
                }
                DecodedKey::Ctrl(0x0B) => {
                    // Ctrl-K: kill from cursor to EOL.
                    any_handled = true;
                    self.kill_to_eol();
                    needs_redraw = true;
                }
                DecodedKey::Ctrl(0x19) => {
                    // Ctrl-Y: yank from top of kill ring.
                    any_handled = true;
                    self.yank();
                    needs_redraw = true;
                }
                DecodedKey::Ctrl(0x14) => {
                    // Ctrl-T: transpose characters.
                    any_handled = true;
                    self.transpose_chars();
                    needs_redraw = true;
                }
                DecodedKey::Alt('t') | DecodedKey::Alt('T') => {
                    // Alt-T: transpose words.
                    any_handled = true;
                    self.transpose_words();
                    needs_redraw = true;
                }
                DecodedKey::Alt('.') | DecodedKey::Alt('_') => {
                    // Alt-. / Alt-_: insert last arg of previous history command.
                    any_handled = true;
                    self.insert_last_history_arg();
                    needs_redraw = true;
                }
                DecodedKey::Ctrl(0x1F) => {
                    // Ctrl-_: undo.
                    any_handled = true;
                    self.undo();
                    needs_redraw = true;
                }
                DecodedKey::Ctrl(0x0C) => {
                    // Ctrl-L: clear screen & redraw locally with full colored prompt.
                    any_handled = true;
                    self.prompt_preserved_on_screen = false;
                    self.last_cursor_row_offset = 0;
                    self.last_line_wrapped = false;
                    action.local_render.extend_from_slice(b"\x1b[2J\x1b[H");
                    needs_redraw = true;
                }
                DecodedKey::Escape => {
                    // Standalone Escape in normal Emacs mode: no-op.
                    any_handled = true;
                }
                DecodedKey::Ctrl(other) => {
                    action.wire_bytes.push(other);
                }
                DecodedKey::Alt(ch) => {
                    action.wire_bytes.push(0x1b);
                    let mut buf = [0u8; 4];
                    action
                        .wire_bytes
                        .extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                }
                DecodedKey::Unknown(bytes) => {
                    action.wire_bytes.extend_from_slice(&bytes);
                }
            }
        }

        action.handled = any_handled;

        if needs_redraw {
            let rendered = self.render_line();
            action.local_render.extend_from_slice(&rendered);
            self.record_after_render();
        }

        action
    }

    /// Render the current prompt + edit buffer (or incremental search banner)
    /// wrapped in Synchronized Output (`?2026h` / `?2026l`), preserving all
    /// shell prompt ANSI colors and styling.
    #[must_use]
    pub fn render_line(&self) -> Vec<u8> {
        let prompt_len = self
            .prompt_ansi
            .as_ref()
            .map_or(self.prompt_display.len(), Vec::len);
        let mut out = Vec::with_capacity(prompt_len + self.line.len() + 64);
        out.extend_from_slice(SYNC_OUTPUT_BEGIN);

        // If the previous edit wrapped across multiple lines, move back up to the prompt row first.
        if self.last_cursor_row_offset > 0 {
            let mut up = String::with_capacity(8);
            let _ = write!(up, "\x1b[{}A", self.last_cursor_row_offset);
            out.extend_from_slice(up.as_bytes());
        }

        if let Some(ref search) = self.search {
            out.extend_from_slice(b"\r\x1b[m\x1b[2K");
            if self.last_line_wrapped {
                out.extend_from_slice(b"\x1b[J");
            }
            let matched = search
                .current_history_index()
                .and_then(|idx| self.history.get(idx))
                .map(String::as_str);
            let label = match (search.direction, matched.is_some() || search.query.is_empty()) {
                (SearchDirection::Reverse, true) => "(reverse-i-search)",
                (SearchDirection::Reverse, false) => "(failed reverse-i-search)",
                (SearchDirection::Forward, true) => "(i-search)",
                (SearchDirection::Forward, false) => "(failed i-search)",
            };
            let shown = matched.unwrap_or(&search.saved_line);
            let banner = format!("{label}'{}': {shown}", search.query);
            out.extend_from_slice(banner.as_bytes());
        } else {
            if self.prompt_preserved_on_screen
                && let Some(pcol) = self.prompt_col
            {
                // Preserve columns `0..pcol` untouched on screen so all shell prompt
                // colors/bold/RGB formatting stay 100% intact with zero flicker!
                let mut goto = String::with_capacity(12);
                let _ = write!(goto, "\x1b[{}G", usize::from(pcol) + 1);
                out.extend_from_slice(goto.as_bytes());
                out.extend_from_slice(b"\x1b[m");
                if self.last_line_wrapped {
                    out.extend_from_slice(b"\x1b[J");
                } else {
                    out.extend_from_slice(b"\x1b[K");
                }
            } else if let Some(ref styled_prompt) = self.prompt_ansi {
                // Prompt row was overwritten (e.g. by Ctrl-R, Ctrl-L, or double-Tab menu):
                // repaint the exact original styled prompt with all ANSI SGR colors intact!
                out.extend_from_slice(b"\r\x1b[m\x1b[2K");
                if self.last_line_wrapped {
                    out.extend_from_slice(b"\x1b[J");
                }
                out.extend_from_slice(styled_prompt);
                out.extend_from_slice(b"\x1b[m");
            } else {
                out.extend_from_slice(b"\r\x1b[m\x1b[2K");
                if self.last_line_wrapped {
                    out.extend_from_slice(b"\x1b[J");
                }
                out.extend_from_slice(self.prompt_display.as_bytes());
            }

            out.extend_from_slice(self.line.as_bytes());

            let term_cols = usize::from(self.config.term_cols.max(1));
            let prompt_w = self.prompt_display_width;
            let cursor_byte = char_to_byte_idx(&self.line, self.cursor);
            let total_abs = prompt_w + str_display_width(&self.line);
            let target_abs = prompt_w + str_display_width(&self.line[..cursor_byte]);

            let end_row = total_abs / term_cols;
            let target_row = target_abs / term_cols;
            let target_col = target_abs % term_cols;

            let mut pos = String::with_capacity(20);
            if end_row > target_row {
                let _ = write!(pos, "\x1b[{}A", end_row - target_row);
            }
            pos.push('\r');
            if target_col > 0 {
                let _ = write!(pos, "\x1b[{target_col}C");
            }
            out.extend_from_slice(pos.as_bytes());
        }

        out.extend_from_slice(SYNC_OUTPUT_END);
        out
    }

    fn record_after_render(&mut self) {
        if self.search.is_some() {
            self.prompt_preserved_on_screen = false;
            self.last_cursor_row_offset = 0;
            self.last_line_wrapped = false;
        } else {
            let term_cols = usize::from(self.config.term_cols.max(1));
            let prompt_w = self.prompt_display_width;
            let cursor_byte = char_to_byte_idx(&self.line, self.cursor);
            let total_abs = prompt_w + str_display_width(&self.line);
            let target_abs = prompt_w + str_display_width(&self.line[..cursor_byte]);
            self.last_line_wrapped = total_abs >= term_cols;
            self.last_cursor_row_offset = (target_abs / term_cols).min(usize::from(u16::MAX)) as u16;
            self.prompt_preserved_on_screen = self.prompt_col.is_some();
        }
    }

    fn clear_edit_buffer_only(&mut self) {
        self.line.clear();
        self.cursor = 0;
        self.history_index = None;
        self.saved_draft.clear();
        self.undo_stack.clear();
        self.search = None;
        self.last_was_tab = false;
        self.pending_tab = None;
        self.last_arg_cycle = None;
        self.last_cursor_row_offset = 0;
        self.last_line_wrapped = false;
    }

    fn clear_captured_prompt(&mut self) {
        self.prompt_display = "$ ".to_owned();
        self.prompt_ansi = None;
        self.prompt_col = None;
        self.prompt_display_width = 2;
        self.prompt_preserved_on_screen = false;
    }

    fn reset_edit_buffer(&mut self) {
        self.clear_edit_buffer_only();
        self.clear_captured_prompt();
    }

    fn char_len(&self) -> usize {
        self.line.chars().count()
    }

    fn push_undo(&mut self) {
        let state = (self.line.clone(), self.cursor);
        if self.undo_stack.last() == Some(&state) {
            return;
        }
        self.undo_stack.push(state);
        if self.undo_stack.len() > self.config.max_undo {
            let excess = self.undo_stack.len() - self.config.max_undo;
            self.undo_stack.drain(0..excess);
        }
    }

    fn push_kill(&mut self, killed: String) {
        if killed.is_empty() {
            return;
        }
        self.kill_ring.push(killed);
        if self.kill_ring.len() > self.config.max_kill_ring {
            let excess = self.kill_ring.len() - self.config.max_kill_ring;
            self.kill_ring.drain(0..excess);
        }
    }

    fn insert_char_at_cursor(&mut self, ch: char) {
        let byte_idx = char_to_byte_idx(&self.line, self.cursor);
        self.line.insert(byte_idx, ch);
        self.cursor += 1;
    }

    fn insert_str_at_cursor(&mut self, s: &str) {
        let byte_idx = char_to_byte_idx(&self.line, self.cursor);
        self.line.insert_str(byte_idx, s);
        self.cursor += s.chars().count();
    }

    fn backspace_char(&mut self) {
        if self.cursor == 0 {
            return;
        }
        self.push_undo();
        let end_b = char_to_byte_idx(&self.line, self.cursor);
        let start_b = char_to_byte_idx(&self.line, self.cursor - 1);
        self.line.replace_range(start_b..end_b, "");
        self.cursor -= 1;
        self.history_index = None;
    }

    fn delete_char_forward(&mut self) {
        let len = self.char_len();
        if self.cursor >= len {
            return;
        }
        self.push_undo();
        let start_b = char_to_byte_idx(&self.line, self.cursor);
        let end_b = char_to_byte_idx(&self.line, self.cursor + 1);
        self.line.replace_range(start_b..end_b, "");
        self.history_index = None;
    }

    fn history_prev(&mut self) {
        if self.history.is_empty() {
            return;
        }
        match self.history_index {
            None => {
                self.saved_draft = self.line.clone();
                let idx = self.history.len() - 1;
                self.history_index = Some(idx);
                self.line = self.history[idx].clone();
                self.cursor = self.char_len();
            }
            Some(idx) if idx > 0 => {
                let next = idx - 1;
                self.history_index = Some(next);
                self.line = self.history[next].clone();
                self.cursor = self.char_len();
            }
            Some(_) => {}
        }
    }

    fn history_next(&mut self) {
        let Some(idx) = self.history_index else {
            return;
        };
        if idx + 1 < self.history.len() {
            let next = idx + 1;
            self.history_index = Some(next);
            self.line = self.history[next].clone();
            self.cursor = self.char_len();
        } else {
            self.history_index = None;
            self.line = std::mem::take(&mut self.saved_draft);
            self.cursor = self.char_len();
        }
    }

    fn kill_backward_word(&mut self) {
        if self.cursor == 0 {
            return;
        }
        let chars: Vec<char> = self.line.chars().collect();
        let mut start = self.cursor;
        while start > 0 && chars[start - 1].is_whitespace() {
            start -= 1;
        }
        while start > 0 && !chars[start - 1].is_whitespace() {
            start -= 1;
        }
        if start == self.cursor {
            return;
        }
        self.push_undo();
        let start_b = char_to_byte_idx(&self.line, start);
        let end_b = char_to_byte_idx(&self.line, self.cursor);
        let killed = self.line[start_b..end_b].to_owned();
        self.line.replace_range(start_b..end_b, "");
        self.cursor = start;
        self.push_kill(killed);
    }

    fn kill_forward_word(&mut self) {
        let end = forward_word_pos(&self.line, self.cursor);
        if end <= self.cursor {
            return;
        }
        self.push_undo();
        let start_b = char_to_byte_idx(&self.line, self.cursor);
        let end_b = char_to_byte_idx(&self.line, end);
        let killed = self.line[start_b..end_b].to_owned();
        self.line.replace_range(start_b..end_b, "");
        self.push_kill(killed);
    }

    fn kill_to_bol(&mut self) {
        if self.cursor == 0 {
            return;
        }
        self.push_undo();
        let end_b = char_to_byte_idx(&self.line, self.cursor);
        let killed = self.line[..end_b].to_owned();
        self.line.replace_range(..end_b, "");
        self.cursor = 0;
        self.push_kill(killed);
    }

    fn kill_to_eol(&mut self) {
        let len = self.char_len();
        if self.cursor >= len {
            return;
        }
        self.push_undo();
        let start_b = char_to_byte_idx(&self.line, self.cursor);
        let killed = self.line[start_b..].to_owned();
        self.line.truncate(start_b);
        self.push_kill(killed);
    }

    fn yank(&mut self) {
        let Some(top) = self.kill_ring.last().cloned() else {
            return;
        };
        self.push_undo();
        self.insert_str_at_cursor(&top);
    }

    fn transpose_chars(&mut self) {
        let mut chars: Vec<char> = self.line.chars().collect();
        let len = chars.len();
        if len < 2 || self.cursor == 0 {
            return;
        }
        self.push_undo();
        if self.cursor >= len {
            chars.swap(len - 2, len - 1);
            self.cursor = len;
        } else {
            chars.swap(self.cursor - 1, self.cursor);
            self.cursor += 1;
        }
        self.line = chars.into_iter().collect();
    }

    fn transpose_words(&mut self) {
        let spans = word_spans(&self.line);
        if spans.len() < 2 {
            return;
        }
        // Choose pair (w1, w2) matching GNU Readline:
        // If cursor is after or inside the last word, swap the final two words;
        // otherwise swap the word preceding cursor and the word at/following cursor.
        let second_idx = match spans.iter().position(|&(_, end)| end > self.cursor) {
            Some(0) => 1,
            Some(i) => i,
            None => spans.len() - 1,
        };
        let first_idx = second_idx - 1;
        let (s1, e1) = spans[first_idx];
        let (s2, e2) = spans[second_idx];

        self.push_undo();
        let chars: Vec<char> = self.line.chars().collect();
        let mut rebuilt = String::with_capacity(self.line.len());
        rebuilt.extend(&chars[..s1]);
        rebuilt.extend(&chars[s2..e2]);
        rebuilt.extend(&chars[e1..s2]);
        rebuilt.extend(&chars[s1..e1]);
        rebuilt.extend(&chars[e2..]);
        self.line = rebuilt;
        self.cursor = e2;
    }

    fn insert_last_history_arg(&mut self) {
        if self.history.is_empty() {
            return;
        }

        if let Some((prev_hist_idx, start_char, prev_len)) = self.last_arg_cycle {
            if prev_hist_idx == 0 {
                return;
            }
            // Walk backward to find an earlier history command with at least one token.
            let mut next_idx = prev_hist_idx - 1;
            let found = loop {
                if let Some(arg) = self.history[next_idx].split_whitespace().last() {
                    break Some((next_idx, arg.to_owned()));
                }
                if next_idx == 0 {
                    break None;
                }
                next_idx -= 1;
            };
            if let Some((hist_idx, arg)) = found {
                self.push_undo();
                let start_b = char_to_byte_idx(&self.line, start_char);
                let end_b = char_to_byte_idx(&self.line, start_char + prev_len);
                self.line.replace_range(start_b..end_b, &arg);
                let new_len = arg.chars().count();
                self.cursor = start_char + new_len;
                self.last_arg_cycle = Some((hist_idx, start_char, new_len));
            }
            return;
        }

        // First press: start from the newest history entry.
        let mut idx = self.history.len() - 1;
        let found = loop {
            if let Some(arg) = self.history[idx].split_whitespace().last() {
                break Some((idx, arg.to_owned()));
            }
            if idx == 0 {
                break None;
            }
            idx -= 1;
        };
        if let Some((hist_idx, arg)) = found {
            self.push_undo();
            let start_char = self.cursor;
            let arg_len = arg.chars().count();
            self.insert_str_at_cursor(&arg);
            self.last_arg_cycle = Some((hist_idx, start_char, arg_len));
        }
    }

    fn undo(&mut self) {
        if let Some((prev_line, prev_cursor)) = self.undo_stack.pop() {
            self.line = prev_line;
            self.cursor = prev_cursor.min(self.char_len());
        }
    }

    fn enter_search(&mut self, direction: SearchDirection) {
        let saved_line = self.line.clone();
        let saved_cursor = self.cursor;
        let matches = self.find_search_matches("");
        self.search = Some(SearchState {
            direction,
            query: String::new(),
            saved_line,
            saved_cursor,
            matches,
            match_pos: 0,
        });
    }

    fn find_search_matches(&self, query: &str) -> Vec<usize> {
        // Order newest -> oldest so Ctrl-R walks backward through history naturally.
        self.history
            .iter()
            .enumerate()
            .rev()
            .filter(|(_, entry)| query.is_empty() || entry.contains(query))
            .map(|(idx, _)| idx)
            .collect()
    }

    fn handle_search_key(
        &mut self,
        key: DecodedKey,
        action: &mut ReadlineAction,
        needs_redraw: &mut bool,
    ) {
        match key {
            DecodedKey::Ctrl(0x12) => {
                // Repeat Ctrl-R: cycle to next older match.
                if let Some(ref mut s) = self.search {
                    s.direction = SearchDirection::Reverse;
                    if !s.matches.is_empty() && s.match_pos + 1 < s.matches.len() {
                        s.match_pos += 1;
                    }
                }
                *needs_redraw = true;
            }
            DecodedKey::Ctrl(0x13) => {
                // Repeat Ctrl-S: cycle forward toward newer match.
                if let Some(ref mut s) = self.search {
                    s.direction = SearchDirection::Forward;
                    if s.match_pos > 0 {
                        s.match_pos -= 1;
                    }
                }
                *needs_redraw = true;
            }
            DecodedKey::Ctrl(0x07) => {
                // Ctrl-G: abort search and restore original draft line & cursor.
                if let Some(s) = self.search.take() {
                    self.line = s.saved_line;
                    self.cursor = s.saved_cursor;
                }
                *needs_redraw = true;
            }
            DecodedKey::Ctrl(0x03) => {
                // Ctrl-C aborts search & resets line, forwarding SIGINT byte.
                self.pending_passthrough_capture = None;
                self.saw_passthrough_typing = false;
                self.reset_edit_buffer();
                if self.snapshot_prompt_ready.is_some() {
                    self.snapshot_prompt_ready = Some(false);
                }
                action.wire_bytes.push(0x03);
                action.local_render.extend_from_slice(b"^C\r\n");
                *needs_redraw = false;
            }
            DecodedKey::Backspace | DecodedKey::Ctrl(0x08) => {
                let next_query = self.search.as_mut().map(|s| {
                    s.query.pop();
                    s.query.clone()
                });
                if let Some(q) = next_query {
                    let matches = self.find_search_matches(&q);
                    if let Some(ref mut s) = self.search {
                        s.matches = matches;
                        s.match_pos = 0;
                    }
                }
                *needs_redraw = true;
            }
            DecodedKey::Char(ch) => {
                let next_query = self.search.as_mut().map(|s| {
                    s.query.push(ch);
                    s.query.clone()
                });
                if let Some(q) = next_query {
                    let matches = self.find_search_matches(&q);
                    if let Some(ref mut s) = self.search {
                        s.matches = matches;
                        s.match_pos = 0;
                    }
                }
                *needs_redraw = true;
            }
            DecodedKey::Enter => {
                let accepted = self
                    .search
                    .take()
                    .and_then(|s| {
                        s.current_history_index()
                            .and_then(|idx| self.history.get(idx).cloned())
                            .or(Some(s.saved_line))
                    })
                    .unwrap_or_default();
                let _ = self.record_session_command(&accepted);
                self.pending_passthrough_capture = None;
                self.saw_passthrough_typing = false;
                if accepted.is_empty() {
                    action.wire_bytes.push(b'\r');
                } else {
                    action.wire_bytes.push(0x15);
                    action.wire_bytes.extend_from_slice(accepted.as_bytes());
                    action.wire_bytes.push(b'\r');
                }
                action.local_render.extend_from_slice(b"\r\n");
                self.reset_edit_buffer();
                if self.snapshot_prompt_ready.is_some() {
                    self.snapshot_prompt_ready = Some(false);
                }
                *needs_redraw = false;
            }
            DecodedKey::Escape
            | DecodedKey::Left
            | DecodedKey::Right
            | DecodedKey::Ctrl(0x01)
            | DecodedKey::Ctrl(0x05) => {
                if let Some(s) = self.search.take() {
                    if let Some(idx) = s.current_history_index()
                        && let Some(found) = self.history.get(idx)
                    {
                        self.line = found.clone();
                        self.cursor = self.char_len();
                    } else {
                        self.line = s.saved_line;
                        self.cursor = s.saved_cursor;
                    }
                }
                match key {
                    DecodedKey::Left => self.cursor = self.cursor.saturating_sub(1),
                    DecodedKey::Ctrl(0x01) => self.cursor = 0,
                    DecodedKey::Ctrl(0x05) => self.cursor = self.char_len(),
                    _ => {}
                }
                *needs_redraw = true;
            }
            _ => {
                // Any other navigation key exits search accepting the match.
                if let Some(s) = self.search.take()
                    && let Some(idx) = s.current_history_index()
                    && let Some(found) = self.history.get(idx)
                {
                    self.line = found.clone();
                    self.cursor = self.char_len();
                }
                *needs_redraw = true;
            }
        }
    }

    fn handle_tab(&mut self, action: &mut ReadlineAction, needs_redraw: &mut bool) {
        action.prefetch_hint = self.compute_prefetch_hint();
        if self.try_apply_cached_tab(action, needs_redraw) {
            self.pending_tab = None;
            return;
        }
        let before_byte = char_to_byte_idx(&self.line, self.cursor);
        let before_cursor = &self.line[..before_byte];
        if self.cache.has_covering_entry(before_cursor) {
            // The server already answered for this prefix and returned no local matches:
            // hand the command line + Tab directly to the underlying remote shell immediately!
            self.pending_tab = None;
            self.handoff_line_to_remote_with_tab(action, !self.screen_diff_active);
            *needs_redraw = false;
            return;
        }
        // Cache miss with prefetch in flight: record deferred Tab so either the arriving
        // prefetch completes it immediately or the short client fallback timer hands it
        // directly to the underlying remote shell.
        self.pending_tab = Some((self.line.clone(), self.cursor, self.last_was_tab));
        self.last_was_tab = true;
        *needs_redraw = true;
    }

    /// Flush the locally buffered command line + `\t` to the underlying remote shell and
    /// suspend `LocalReadline` until Enter/Ctrl-C/Ctrl-D so native remote completion
    /// (including double-Tab menus and subsequent edits) works seamlessly.
    fn handoff_line_to_remote_with_tab(
        &mut self,
        action: &mut ReadlineAction,
        clear_local_line: bool,
    ) {
        if clear_local_line {
            if self.last_cursor_row_offset > 0 {
                let mut up = String::with_capacity(8);
                let _ = write!(up, "\x1b[{}A", self.last_cursor_row_offset);
                action.local_render.extend_from_slice(up.as_bytes());
            }
            if let Some(pcol) = self.prompt_col {
                let mut clear_seq = String::with_capacity(24);
                let _ = write!(clear_seq, "\x1b[{}G\x1b[m\x1b[K", usize::from(pcol) + 1);
                action.local_render.extend_from_slice(clear_seq.as_bytes());
                if self.last_line_wrapped {
                    action.local_render.extend_from_slice(b"\x1b[J");
                }
            }
        }
        let line_chars = self.char_len();
        let trailing_chars = line_chars.saturating_sub(self.cursor);
        if !self.line.is_empty() {
            action.wire_bytes.push(0x15); // Ctrl-U clears any stale remote partial line
            action.wire_bytes.extend_from_slice(self.line.as_bytes());
            for _ in 0..trailing_chars {
                action.wire_bytes.extend_from_slice(b"\x1b[D");
            }
        }
        action.wire_bytes.push(b'\t');
        self.reset_edit_buffer();
        self.handed_off_to_remote = true;
    }

    /// Try to satisfy Tab completion strictly from the local cache + synced history.
    /// Returns `true` if at least one matching candidate was found.
    fn try_apply_cached_tab(&mut self, action: &mut ReadlineAction, needs_redraw: &mut bool) -> bool {
        let before_byte = char_to_byte_idx(&self.line, self.cursor);
        let before_cursor = self.line[..before_byte].to_owned();
        let token = current_token(&before_cursor).to_owned();
        let token_start_byte = before_byte - token.len();

        let mut candidates = self.cache.lookup(&before_cursor);
        // Fallback to first-word commands from synced history if cache empty and on first word.
        if candidates.is_empty() && !before_cursor.contains(char::is_whitespace) {
            let mut seen = std::collections::BTreeSet::new();
            for entry in &self.history {
                if let Some(cmd) = entry.split_whitespace().next()
                    && cmd.starts_with(&token)
                    && seen.insert(cmd.to_owned())
                {
                    candidates.push(CompletionCandidate::new(cmd));
                }
            }
        }

        if candidates.is_empty() {
            return false;
        }

        if candidates.len() == 1 {
            let cand = &candidates[0];
            let mut replacement = cand.text.clone();
            let at_eol = before_byte == self.line.len();
            let next_is_space = self.line[before_byte..].starts_with(' ');
            if !cand.is_dir && (at_eol || !next_is_space) {
                replacement.push(' ');
            }
            self.push_undo();
            self.line
                .replace_range(token_start_byte..before_byte, &replacement);
            self.cursor = self.line[..token_start_byte].chars().count()
                + replacement.chars().count();
            self.last_was_tab = false;
            action.prefetch_hint = self.compute_prefetch_hint();
            *needs_redraw = true;
            return true;
        }

        let lcp = CompletionCache::longest_common_prefix(&candidates);
        if lcp.len() > token.len() && lcp.starts_with(&token) {
            self.push_undo();
            self.line.replace_range(token_start_byte..before_byte, &lcp);
            self.cursor =
                self.line[..token_start_byte].chars().count() + lcp.chars().count();
            self.last_was_tab = true;
            *needs_redraw = true;
            return true;
        }

        if self.last_was_tab {
            // Double-Tab: render formatted candidate columns locally, then repaint
            // the full colored prompt on the fresh line below!
            let cols = CompletionCache::format_candidate_columns(
                &candidates,
                self.config.term_cols,
            );
            action.local_render.extend_from_slice(b"\r\n");
            action.local_render.extend_from_slice(cols.as_bytes());
            self.prompt_preserved_on_screen = false;
            self.last_cursor_row_offset = 0;
            self.last_line_wrapped = false;
            self.last_was_tab = false;
            *needs_redraw = true;
        } else {
            self.last_was_tab = true;
            *needs_redraw = true;
        }
        true
    }

    fn compute_prefetch_hint(&self) -> Option<PrefetchHint> {
        let before_byte = char_to_byte_idx(&self.line, self.cursor);
        let before = &self.line[..before_byte];
        // Avoid transmitting private command fragments through speculative completion.
        if before.is_empty() || before.starts_with(char::is_whitespace) {
            return None;
        }
        let token = current_token(before);

        // Rule: typing a file path -> prefetch ONLY 1 level, top 10 matching candidates.
        if looks_like_filepath_token(token) {
            let dir_prefix = match token.rfind('/') {
                Some(pos) => token[..=pos].to_owned(),
                None => token.to_owned(),
            };
            return Some(PrefetchHint::FilePath {
                prefix: dir_prefix,
                token: token.to_owned(),
            });
        }

        let words: Vec<&str> = before.split_whitespace().collect();
        let trailing_space = before.ends_with(char::is_whitespace);

        match (words.as_slice(), trailing_space) {
            ([prog], false) => {
                // Typing first word: predict top-10 likely commands from local history.
                let mut freq: BTreeMap<&str, usize> = BTreeMap::new();
                for (idx, h) in self.history.iter().enumerate() {
                    if let Some(cmd) = h.split_whitespace().next()
                        && cmd.starts_with(*prog)
                    {
                        let e = freq.entry(cmd).or_insert(0);
                        *e = e.saturating_add(100 + idx);
                    }
                }
                let mut ranked: Vec<(&str, usize)> = freq.into_iter().collect();
                ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
                ranked.truncate(10);
                Some(PrefetchHint::PrefixCommands {
                    prefix: (*prog).to_owned(),
                    top_commands: ranked.into_iter().map(|(c, _)| c.to_owned()).collect(),
                })
            }
            ([prog], true) => Some(PrefetchHint::Subcommands {
                program: (*prog).to_owned(),
                subcommand: None,
                prefix: format!("{prog} "),
                level: 1,
            }),
            ([prog, sub], false) => Some(PrefetchHint::Subcommands {
                program: (*prog).to_owned(),
                subcommand: Some((*sub).to_owned()),
                prefix: format!("{prog} "),
                level: 1,
            }),
            ([prog, sub], true) | ([prog, sub, ..], _) => Some(PrefetchHint::Subcommands {
                program: (*prog).to_owned(),
                subcommand: Some((*sub).to_owned()),
                prefix: format!("{prog} {sub} "),
                level: 2,
            }),
            _ => None,
        }
    }

    fn record_session_command(&mut self, raw_cmd: &str) -> Option<String> {
        let trimmed = history_command(raw_cmd)?;
        push_history_ring(&mut self.session_history, trimmed, self.config.max_history);
        push_history_ring(&mut self.history, trimmed, self.config.max_history);
        Some(trimmed.to_owned())
    }

    fn replace_tentative_session_command(&mut self, old: &str, new_cmd: &str) {
        let Some(trimmed) = history_command(new_cmd) else {
            return;
        };
        if self.session_history.last().is_some_and(|last| last == old) {
            self.session_history.pop();
        }
        if self.history.last().is_some_and(|last| last == old) {
            self.history.pop();
        }
        push_history_ring(&mut self.session_history, trimmed, self.config.max_history);
        push_history_ring(&mut self.history, trimmed, self.config.max_history);
    }

    fn extract_remote_command_from_snapshot(&self, snap: &ScreenSnapshot) -> Option<String> {
        if !self.config.enabled || !self.server_confirmed || !self.host_shell_active {
            return None;
        }
        if snap.alt_screen
            || snap.modes.any_mouse()
            || !snap.cursor.visible
            || snap.rows == 0
            || snap.cols == 0
            || snap.cursor.row >= snap.rows
        {
            return None;
        }
        let known_prefix = self
            .prompt_col
            .map(|_| self.prompt_display.as_str())
            .or(self.last_known_prompt_prefix.as_deref());
        let known_col = self.prompt_col.or(self.last_known_prompt_col);
        extract_command_ending_at_row(snap, snap.cursor.row, known_prefix, known_col, true)
    }

    fn reconcile_pending_passthrough_capture(
        &mut self,
        snap: &ScreenSnapshot,
        new_prompt_row: u16,
        pending: &PendingPassthroughCapture,
    ) {
        if new_prompt_row == 0 || snap.alt_screen || snap.modes.any_mouse() || !snap.cursor.visible
        {
            return;
        }
        let allow_generic = pending.prompt_prefix.is_none();
        for r in (0..new_prompt_row).rev() {
            let Some(pcol) = match_prompt_col_on_row(
                snap,
                r,
                pending.prompt_prefix.as_deref(),
                pending.prompt_col,
                allow_generic,
            ) else {
                continue;
            };
            let row_text = snap.row_text(r);
            if is_password_prompt_text(&row_text) || is_non_shell_repl_text(&row_text) {
                return;
            }
            // Extract command from `(r, pcol)` plus any wrapped continuation rows strictly
            // before `new_prompt_row`.
            let mut end_row = r;
            while end_row + 1 < new_prompt_row && row_appears_wrapped(snap, end_row) {
                let next_r = end_row + 1;
                if match_prompt_col_on_row(
                    snap,
                    next_r,
                    pending.prompt_prefix.as_deref(),
                    pending.prompt_col,
                    allow_generic,
                )
                .is_some()
                {
                    break;
                }
                end_row = next_r;
            }
            let raw_cmd = if end_row == r {
                row_raw_after_col(snap, r, pcol)
            } else {
                let mut combined = row_raw_untrimmed_from(snap, r, pcol);
                for mid in (r + 1)..end_row {
                    combined.push_str(&row_raw_untrimmed_from(snap, mid, 0));
                }
                combined.push_str(&row_raw_after_col(snap, end_row, 0));
                combined
            };
            if raw_cmd.is_empty() || raw_cmd.starts_with(char::is_whitespace) {
                return;
            }
            let extracted = raw_cmd.trim_end();
            if extracted.is_empty() {
                return;
            }
            if let Some(ref tent) = pending.tentative {
                if extracted != tent
                    && (extracted.starts_with(tent.as_str()) || same_first_token(tent, extracted))
                {
                    self.replace_tentative_session_command(tent, extracted);
                }
            } else {
                let _ = self.record_session_command(extracted);
            }
            return;
        }
    }
}

fn push_history_ring(ring: &mut Vec<String>, entry: &str, max_history: usize) {
    if entry.is_empty() || max_history == 0 {
        return;
    }
    if ring.last().is_some_and(|last| last == entry) {
        return;
    }
    ring.push(entry.to_owned());
    if ring.len() > max_history {
        let excess = ring.len() - max_history;
        ring.drain(0..excess);
    }
}

fn same_first_token(a: &str, b: &str) -> bool {
    match (a.split_whitespace().next(), b.split_whitespace().next()) {
        (Some(ta), Some(tb)) => ta == tb,
        _ => false,
    }
}

/// Extract exact cell characters in `[0..end_col)` on `row`.
fn row_raw_prefix(snap: &ScreenSnapshot, row: u16, end_col: u16) -> String {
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

/// Extract raw text on `row` starting at `start_col`, preserving leading whitespace
/// (so leading-space secret commands stay detectable) and trimming trailing empty cells.
fn row_raw_after_col(snap: &ScreenSnapshot, row: u16, start_col: u16) -> String {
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

/// Extract raw text on `row` starting at `start_col` without trimming trailing spaces
/// (used for non-final wrapped continuation rows).
fn row_raw_untrimmed_from(snap: &ScreenSnapshot, row: u16, start_col: u16) -> String {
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
    out
}

fn row_appears_wrapped(snap: &ScreenSnapshot, row: u16) -> bool {
    let Some(cells) = snap.row_cells(row) else {
        return false;
    };
    if cells.len() < 2 {
        return false;
    }
    let last = cells[cells.len() - 1];
    let prev = cells[cells.len() - 2];
    (!last.wide_spacer && last.ch != ' ')
        || last.wide_spacer
        || (!prev.wide_spacer && prev.ch != ' ')
}

fn is_shell_prompt_marker(ch: char) -> bool {
    matches!(ch, '$' | '#' | '%' | '❯' | '➜' | '>')
}

/// Locate the column immediately after the shell prompt prefix on `row`, if `row` begins
/// with a recognized interactive shell prompt.
fn match_prompt_col_on_row(
    snap: &ScreenSnapshot,
    row: u16,
    known_prefix: Option<&str>,
    known_col: Option<u16>,
    allow_generic_fallback: bool,
) -> Option<u16> {
    let cells = snap.row_cells(row)?;
    let row_trimmed = snap.row_text(row);
    if row_trimmed.is_empty()
        || is_password_prompt_text(&row_trimmed)
        || is_non_shell_repl_text(&row_trimmed)
    {
        return None;
    }

    if let (Some(pref), Some(pcol)) = (known_prefix, known_col)
        && !pref.is_empty()
    {
        if row_raw_prefix(snap, row, pcol) == pref {
            return Some(pcol);
        }
        // Handle cwd changes within the same prompt style (e.g. `@host:~$ ` -> `@host:~/dir$ `).
        let pref_trimmed = pref.trim_end();
        let trailing_spaces = pref.len().saturating_sub(pref_trimmed.len());
        if let Some(marker) = pref_trimmed.chars().last().filter(|&c| is_shell_prompt_marker(c))
            && let Some(colon_idx) = pref_trimmed.find(':')
        {
            let head = &pref_trimmed[..=colon_idx];
            if row_trimmed.starts_with(head) {
                let mut seen_bytes = 0usize;
                let mut i = 0usize;
                while i < cells.len() {
                    let cell = cells[i];
                    if cell.wide_spacer {
                        i += 1;
                        continue;
                    }
                    let ch = cell.ch;
                    let ch_end_byte = seen_bytes + ch.len_utf8();
                    let next_col = i + 1 + usize::from(i + 1 < cells.len() && cells[i + 1].wide_spacer);
                    if seen_bytes >= head.len() && ch == marker {
                        let prompt_end = if trailing_spaces > 0 {
                            if next_col < cells.len() && cells[next_col].ch == ' ' {
                                next_col + 1
                            } else {
                                i = next_col;
                                seen_bytes = ch_end_byte;
                                continue;
                            }
                        } else {
                            next_col
                        };
                        return u16::try_from(prompt_end).ok();
                    }
                    seen_bytes = ch_end_byte;
                    i = next_col;
                }
            }
        }
    }

    if !allow_generic_fallback {
        return None;
    }

    // Generic unambiguous shell prompt fallback (no whitespace before `$`/`#`/`%`/`❯`/`➜`,
    // OR a `user@host:` / `@host:` prefix before the first whitespace followed by a prompt
    // marker + space; intentionally excludes `>` to avoid shell redirections).
    let mut saw_whitespace = false;
    let mut saw_host_colon = false;
    let mut i = 0usize;
    while i < cells.len() {
        let cell = cells[i];
        if cell.wide_spacer {
            i += 1;
            continue;
        }
        let ch = cell.ch;
        let next_col = i + 1 + usize::from(i + 1 < cells.len() && cells[i + 1].wide_spacer);
        if matches!(ch, '$' | '#' | '%' | '❯' | '➜') && (!saw_whitespace || saw_host_colon) {
            if next_col < cells.len() && cells[next_col].ch == ' ' {
                return u16::try_from(next_col + 1).ok();
            }
            return None;
        }
        if !saw_whitespace && ch == ':' {
            saw_host_colon = true;
        }
        if ch.is_whitespace() {
            saw_whitespace = true;
            if !saw_host_colon {
                break;
            }
        }
        i = next_col;
    }
    None
}

fn extract_command_ending_at_row(
    snap: &ScreenSnapshot,
    end_row: u16,
    known_prefix: Option<&str>,
    known_col: Option<u16>,
    allow_generic_fallback: bool,
) -> Option<String> {
    let end_text = snap.row_text(end_row);
    if is_password_prompt_text(&end_text) || is_non_shell_repl_text(&end_text) {
        return None;
    }

    if let Some(pcol) =
        match_prompt_col_on_row(snap, end_row, known_prefix, known_col, allow_generic_fallback)
    {
        let raw = row_raw_after_col(snap, end_row, pcol);
        return (!raw.is_empty()).then_some(raw);
    }

    // Wrapped multi-line command: walk upward across full-width continuation rows to find
    // the originating prompt row.
    let min_row = end_row.saturating_sub(8);
    for r in (min_row..end_row).rev() {
        if !row_appears_wrapped(snap, r) {
            break;
        }
        if let Some(pcol) =
            match_prompt_col_on_row(snap, r, known_prefix, known_col, allow_generic_fallback)
        {
            let mut combined = row_raw_untrimmed_from(snap, r, pcol);
            for mid in (r + 1)..end_row {
                combined.push_str(&row_raw_untrimmed_from(snap, mid, 0));
            }
            combined.push_str(&row_raw_after_col(snap, end_row, 0));
            return (!combined.is_empty()).then_some(combined);
        }
    }
    None
}

/// Compute terminal display column width of a UTF-8 string.
fn str_display_width(s: &str) -> usize {
    s.chars().map(char_display_width).sum()
}

fn char_display_width(c: char) -> usize {
    let cp = c as u32;
    if cp < 0x20 || (0x7F..0xA0).contains(&cp) {
        return 0;
    }
    if cp < 0x0300 {
        return 1;
    }
    if matches!(
        cp,
        0x0300..=0x036F
            | 0x0483..=0x0489
            | 0x1AB0..=0x1AFF
            | 0x1DC0..=0x1DFF
            | 0x200B..=0x200F
            | 0x20D0..=0x20FF
            | 0xFE00..=0xFE0F
            | 0xFE20..=0xFE2F
    ) {
        return 0;
    }
    if matches!(
        cp,
        0x1100..=0x115F
            | 0x2329..=0x232A
            | 0x2E80..=0x303E
            | 0x3040..=0xA4CF
            | 0xAC00..=0xD7A3
            | 0xF900..=0xFAFF
            | 0xFE10..=0xFE19
            | 0xFE30..=0xFE6F
            | 0xFF00..=0xFF60
            | 0xFFE0..=0xFFE6
            | 0x1F300..=0x1FAFF
            | 0x20000..=0x3FFFD
    ) {
        return 2;
    }
    1
}

/// Convert a UTF-8 char index (`0..=s.chars().count()`) to a byte offset in `s`.
fn char_to_byte_idx(s: &str, char_idx: usize) -> usize {
    if char_idx == 0 {
        return 0;
    }
    s.char_indices()
        .nth(char_idx)
        .map_or(s.len(), |(byte_idx, _)| byte_idx)
}

/// Extract the trailing non-whitespace token ending at the end of `s`.
fn current_token(s: &str) -> &str {
    match s.rfind(char::is_whitespace) {
        Some(pos) => &s[pos + s[pos..].chars().next().map_or(1, char::len_utf8)..],
        None => s,
    }
}

/// Compute char index after moving backward one alphanumeric word (`Alt-B` / `Ctrl-Left`).
fn backward_word_pos(s: &str, cursor: usize) -> usize {
    let chars: Vec<char> = s.chars().collect();
    let mut pos = cursor.min(chars.len());
    while pos > 0 && !chars[pos - 1].is_alphanumeric() {
        pos -= 1;
    }
    while pos > 0 && chars[pos - 1].is_alphanumeric() {
        pos -= 1;
    }
    pos
}

/// Compute char index after moving forward one alphanumeric word (`Alt-F` / `Ctrl-Right`).
fn forward_word_pos(s: &str, cursor: usize) -> usize {
    let chars: Vec<char> = s.chars().collect();
    let len = chars.len();
    let mut pos = cursor.min(len);
    while pos < len && !chars[pos].is_alphanumeric() {
        pos += 1;
    }
    while pos < len && chars[pos].is_alphanumeric() {
        pos += 1;
    }
    pos
}

/// Return `(start_char, end_char)` spans of all alphanumeric words in `s`.
fn word_spans(s: &str) -> Vec<(usize, usize)> {
    let chars: Vec<char> = s.chars().collect();
    let mut spans = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        while i < chars.len() && !chars[i].is_alphanumeric() {
            i += 1;
        }
        let start = i;
        while i < chars.len() && chars[i].is_alphanumeric() {
            i += 1;
        }
        if start < i {
            spans.push((start, i));
        }
    }
    spans
}

/// Decode raw terminal input bytes into logical [`DecodedKey`] events.
fn decode_keys(bytes: &[u8]) -> Vec<DecodedKey> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        match b {
            0x1b => {
                if i + 1 >= bytes.len() {
                    out.push(DecodedKey::Escape);
                    i += 1;
                } else if bytes[i + 1] == b'[' {
                    // X10/normal mouse event (`ESC [ M <cb> <cx> <cy>`, 6 raw bytes).
                    if bytes[i..].starts_with(b"\x1b[M") && i + 6 <= bytes.len() {
                        out.push(DecodedKey::Unknown(bytes[i..i + 6].to_vec()));
                        i += 6;
                        continue;
                    }
                    // CSI sequence.
                    let start = i;
                    i += 2;
                    while i < bytes.len() && !(0x40..=0x7E).contains(&bytes[i]) {
                        i += 1;
                    }
                    if i < bytes.len() {
                        i += 1;
                    }
                    let seq = &bytes[start..i];
                    let key = match seq {
                        b"\x1b[A" => DecodedKey::Up,
                        b"\x1b[B" => DecodedKey::Down,
                        b"\x1b[C" => DecodedKey::Right,
                        b"\x1b[D" => DecodedKey::Left,
                        b"\x1b[H" | b"\x1b[1~" | b"\x1b[7~" => DecodedKey::Home,
                        b"\x1b[F" | b"\x1b[4~" | b"\x1b[8~" => DecodedKey::End,
                        b"\x1b[3~" => DecodedKey::Delete,
                        b"\x1b[1;5D" | b"\x1b[5D" => DecodedKey::CtrlLeft,
                        b"\x1b[1;5C" | b"\x1b[5C" => DecodedKey::CtrlRight,
                        other => DecodedKey::Unknown(other.to_vec()),
                    };
                    out.push(key);
                } else if bytes[i + 1] == b'O' && i + 2 < bytes.len() {
                    // SS3 application cursor sequences.
                    let key = match bytes[i + 2] {
                        b'A' => DecodedKey::Up,
                        b'B' => DecodedKey::Down,
                        b'C' => DecodedKey::Right,
                        b'D' => DecodedKey::Left,
                        b'H' => DecodedKey::Home,
                        b'F' => DecodedKey::End,
                        _ => DecodedKey::Unknown(bytes[i..i + 3].to_vec()),
                    };
                    out.push(key);
                    i += 3;
                } else {
                    // Alt + character (`ESC <char>`).
                    if let Ok(rest) = std::str::from_utf8(&bytes[i + 1..])
                        && let Some(ch) = rest.chars().next()
                    {
                        out.push(DecodedKey::Alt(ch));
                        i += 1 + ch.len_utf8();
                    } else {
                        out.push(DecodedKey::Unknown(bytes[i..i + 2].to_vec()));
                        i += 2;
                    }
                }
            }
            b'\r' | b'\n' => {
                out.push(DecodedKey::Enter);
                i += 1;
            }
            b'\t' => {
                out.push(DecodedKey::Tab);
                i += 1;
            }
            0x7F => {
                out.push(DecodedKey::Backspace);
                i += 1;
            }
            0x00..=0x1F => {
                out.push(DecodedKey::Ctrl(b));
                i += 1;
            }
            _ => {
                // Decode one UTF-8 scalar value cleanly.
                let slice = &bytes[i..];
                match std::str::from_utf8(slice) {
                    Ok(valid) => {
                        if let Some(ch) = valid.chars().next() {
                            out.push(DecodedKey::Char(ch));
                            i += ch.len_utf8();
                        } else {
                            i += 1;
                        }
                    }
                    Err(err) => {
                        let valid_len = err.valid_up_to();
                        if valid_len > 0
                            && let Ok(valid) = std::str::from_utf8(&slice[..valid_len])
                            && let Some(ch) = valid.chars().next()
                        {
                            out.push(DecodedKey::Char(ch));
                            i += ch.len_utf8();
                        } else {
                            out.push(DecodedKey::Unknown(vec![b]));
                            i += 1;
                        }
                    }
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn active_readline() -> LocalReadline {
        let mut rl = LocalReadline::new(LocalReadlineConfig {
            enabled: true,
            ..LocalReadlineConfig::default()
        });
        rl.set_server_confirmed(true);
        rl
    }

    #[test]
    fn disabled_and_suspended_pass_bytes_through_unmodified() {
        let mut default_rl = LocalReadline::default();
        assert_eq!(
            default_rl.suspend_reason(),
            Some(ReadlineSuspendReason::Disabled)
        );
        let a = default_rl.handle_input(b"abc");
        assert!(!a.handled);
        assert_eq!(a.wire_bytes, b"abc");
        assert!(a.local_render.is_empty());

        let mut rl = active_readline();
        rl.set_alt_screen(true);
        assert_eq!(rl.suspend_reason(), Some(ReadlineSuspendReason::AltScreen));
        assert!(!rl.handle_input(b"j").handled);

        rl.set_alt_screen(false);
        rl.set_password_mode(true);
        assert_eq!(
            rl.suspend_reason(),
            Some(ReadlineSuspendReason::PasswordOrNoEcho)
        );
        let pw = rl.handle_input(b"s3cr3t");
        assert!(!pw.handled);
        assert_eq!(pw.wire_bytes, b"s3cr3t");
        assert!(pw.local_render.is_empty());
    }

    #[test]
    fn remote_history_and_completions_are_single_line() {
        let mut rl = active_readline();
        let private = rl.handle_input(b" private ./file");
        assert!(private.prefetch_hint.is_none());
        rl.handle_input(b"\x03");
        let entries = vec![
            " private".into(),
            "x\ry".into(),
            "x\x1by".into(),
            "café".into(),
        ];
        rl.sync_history(entries.clone(), false);
        assert_eq!(rl.history(), ["café"]);
        rl.apply_server_message(&AnsiExtMessage::HistorySync {
            entries,
            epoch: 1,
            total_available: 4,
            incremental: true,
        });
        rl.sync_history(vec![], false);
        assert_eq!(rl.history(), ["café"]);
        rl.cache.insert(
            "git ".into(),
            1,
            false,
            vec![
                CompletionCandidate::new("bad\nline"),
                CompletionCandidate::new("bad\x1b[2J"),
                CompletionCandidate::new("status"),
            ],
            true,
        );
        assert_eq!(
            rl.cache.entries["git "].candidates,
            [CompletionCandidate::new("status")]
        );
    }

    #[test]
    fn history_up_down_preserves_draft() {
        let mut rl = active_readline();
        rl.sync_history(
            vec!["ls -la".into(), "git status".into(), "cargo test".into()],
            false,
        );

        rl.handle_input(b"my draft");
        assert_eq!(rl.line(), "my draft");

        rl.handle_input(b"\x1b[A");
        assert_eq!(rl.line(), "cargo test");
        rl.handle_input(b"\x10"); // Ctrl-P
        assert_eq!(rl.line(), "git status");
        rl.handle_input(b"\x0E"); // Ctrl-N
        assert_eq!(rl.line(), "cargo test");
        rl.handle_input(b"\x1b[B"); // Down restores draft
        assert_eq!(rl.line(), "my draft");
    }

    #[test]
    fn ctrl_r_incremental_search_cycle_cancel_and_accept() {
        let mut rl = active_readline();
        rl.sync_history(
            vec![
                "git clone foo".into(),
                "cargo build".into(),
                "git status".into(),
            ],
            false,
        );
        rl.handle_input(b"draft");

        // Start reverse search, type "git" -> matches newest "git status".
        let r1 = rl.handle_input(b"\x12git");
        let rendered = String::from_utf8_lossy(&r1.local_render);
        assert!(rendered.contains("(reverse-i-search)'git': git status"));

        // Press Ctrl-R again -> cycles to older "git clone foo".
        let r2 = rl.handle_input(b"\x12");
        let rendered2 = String::from_utf8_lossy(&r2.local_render);
        assert!(rendered2.contains("git clone foo"));

        // Ctrl-G cancels and restores original draft.
        rl.handle_input(b"\x07");
        assert!(rl.search_state().is_none());
        assert_eq!(rl.line(), "draft");

        // Search again and press Enter -> commits match directly on wire.
        rl.handle_input(b"\x12cargo");
        let run = rl.handle_input(b"\r");
        assert_eq!(run.wire_bytes, b"\x15cargo build\r");
        assert_eq!(rl.line(), "");
    }

    #[test]
    fn tab_lcp_and_double_tab_menu() {
        let mut rl = active_readline();
        rl.completion_cache_mut().insert(
            "git ".into(),
            1,
            false,
            vec![
                CompletionCandidate::new("checkout"),
                CompletionCandidate::new("cherry-pick"),
            ],
            false,
        );

        rl.handle_input(b"git ch");
        // First Tab extends to longest common prefix "che".
        rl.handle_input(b"\t");
        assert_eq!(rl.line(), "git che");

        // Next Tab shows the formatted menu locally (since last_was_tab was set after LCP).
        let menu = rl.handle_input(b"\t");
        let out = String::from_utf8_lossy(&menu.local_render);
        assert!(out.contains("checkout"));
        assert!(out.contains("cherry-pick"));
    }

    #[test]
    fn emacs_editing_kill_yank_transpose_alt_dot_and_undo() {
        let mut rl = active_readline();
        rl.sync_history(
            vec!["echo first_arg".into(), "cat /etc/hosts".into()],
            false,
        );

        rl.handle_input(b"hello world");
        rl.handle_input(b"\x01"); // Ctrl-A
        assert_eq!(rl.cursor(), 0);
        rl.handle_input(b"\x05"); // Ctrl-E
        assert_eq!(rl.cursor(), 11);

        // Ctrl-W kills "world", Ctrl-Y yanks it back.
        rl.handle_input(b"\x17");
        assert_eq!(rl.line(), "hello ");
        rl.handle_input(b"\x19");
        assert_eq!(rl.line(), "hello world");

        // Ctrl-A, Alt-F (end of "hello"), Ctrl-K kills " world".
        rl.handle_input(b"\x01\x1bf\x0B");
        assert_eq!(rl.line(), "hello");

        // Ctrl-_ undoes Ctrl-K (restoring line AND cursor at index 5).
        rl.handle_input(b"\x1F");
        assert_eq!(rl.line(), "hello world");
        assert_eq!(rl.cursor(), 5);

        // Ctrl-U kills from cursor (5) to BOL, leaving " world"; Ctrl-E + Ctrl-U clears the rest.
        rl.handle_input(b"\x15");
        assert_eq!(rl.line(), " world");
        rl.handle_input(b"\x05\x15");
        assert_eq!(rl.line(), "");

        // Alt-. inserts "/etc/hosts", second Alt-. cycles to "first_arg".
        rl.handle_input(b"vim \x1b.");
        assert_eq!(rl.line(), "vim /etc/hosts");
        rl.handle_input(b"\x1b.");
        assert_eq!(rl.line(), "vim first_arg");

        // Ctrl-T transposes last two chars ("rg" -> "gr").
        rl.handle_input(b"\x14");
        assert_eq!(rl.line(), "vim first_agr");

        // Alt-T transposes alphanumeric words ("first" <-> "agr" across '_').
        rl.handle_input(b"\x1bt");
        assert_eq!(rl.line(), "vim agr_first");

        // Alt-T on plain whitespace-separated words ("foo" <-> "bar").
        rl.handle_input(b"\x05\x15foo bar\x1bt");
        assert_eq!(rl.line(), "bar foo");
    }

    #[test]
    fn colored_prompt_preserved_across_typing_search_clear_and_double_tab() {
        use oxssh_term::{TermColor, TerminalMirror};
        use oxssh_core::WindowSize;

        let dims = WindowSize {
            cols: 80,
            rows: 24,
            pixel_width: 0,
            pixel_height: 0,
        };
        let mut tty = TerminalMirror::new(dims);
        // Exact style of user's NixOS prompt.sh: green bold host + blue bold path + `$ `
        tty.feed(b"@\x1b[32;1mpapa\x1b[0m:\x1b[34;1m~/devel\x1b[0m$ ");

        let mut rl = active_readline();
        rl.set_term_cols(80);
        rl.sync_from_snapshot(&tty.snapshot());
        rl.sync_history(vec!["systemctl status".into(), "git status".into()], false);
        rl.completion_cache_mut().insert(
            "git ".into(),
            1,
            false,
            vec![
                CompletionCandidate::new("checkout"),
                CompletionCandidate::new("cherry-pick"),
            ],
            false,
        );

        // 1. Type characters -> colored prompt cells MUST remain intact (green+bold & blue+bold)!
        let a1 = rl.handle_input(b"git ch");
        tty.feed(&a1.local_render);
        let s1 = tty.snapshot();
        assert_eq!(s1.cell(1, 0).unwrap().ch, 'p');
        assert_eq!(s1.cell(1, 0).unwrap().style.fg, TermColor::Named(2));
        assert!(s1.cell(1, 0).unwrap().style.bold);
        assert_eq!(s1.cell(6, 0).unwrap().ch, '~');
        assert_eq!(s1.cell(6, 0).unwrap().style.fg, TermColor::Named(4));
        assert!(s1.cell(6, 0).unwrap().style.bold);
        assert!(s1.row_text(0).contains("@papa:~/devel$ git ch"));

        // 2. Ctrl-R search then Ctrl-G cancel -> prompt MUST be repainted WITH ALL COLORS!
        let a2 = rl.handle_input(b"\x12sys");
        tty.feed(&a2.local_render);
        let a3 = rl.handle_input(b"\x07");
        tty.feed(&a3.local_render);
        let s3 = tty.snapshot();
        assert_eq!(s3.cell(1, 0).unwrap().style.fg, TermColor::Named(2));
        assert!(s3.cell(1, 0).unwrap().style.bold);
        assert_eq!(s3.cell(6, 0).unwrap().style.fg, TermColor::Named(4));
        assert!(s3.cell(6, 0).unwrap().style.bold);
        assert!(s3.row_text(0).contains("@papa:~/devel$ git ch"));

        // 3. Double-Tab menu prints candidates and repaints full colored prompt below!
        let a4 = rl.handle_input(b"\t\t");
        tty.feed(&a4.local_render);
        let s4 = tty.snapshot();
        let prompt_row = s4.cursor.row;
        assert!(prompt_row >= 2);
        assert_eq!(s4.cell(1, prompt_row).unwrap().ch, 'p');
        assert_eq!(s4.cell(1, prompt_row).unwrap().style.fg, TermColor::Named(2));
        assert!(s4.cell(1, prompt_row).unwrap().style.bold);
        assert_eq!(s4.cell(6, prompt_row).unwrap().style.fg, TermColor::Named(4));
        assert!(s4.cell(6, prompt_row).unwrap().style.bold);

        // 4. Ctrl-L clear screen repaints colored prompt at row 0!
        let a5 = rl.handle_input(b"\x0C");
        tty.feed(&a5.local_render);
        let s5 = tty.snapshot();
        assert_eq!(s5.cell(1, 0).unwrap().style.fg, TermColor::Named(2));
        assert!(s5.cell(1, 0).unwrap().style.bold);
        assert_eq!(s5.cell(6, 0).unwrap().style.fg, TermColor::Named(4));
        assert!(s5.cell(6, 0).unwrap().style.bold);
    }

    #[test]
    fn empty_history_forwards_up_down_and_deferred_tab_auto_completes() {
        let mut rl = active_readline();
        // No history synced yet -> Up/Down MUST pass through to remote shell!
        let up = rl.handle_input(b"\x1b[A");
        assert!(!up.handled);
        assert_eq!(up.wire_bytes, b"\x1b[A");

        // Command inventory `""` completes first word, never leaks into 2nd word.
        rl.completion_cache_mut().insert(
            String::new(),
            1,
            false,
            vec![
                CompletionCandidate::new("systemctl"),
                CompletionCandidate::new("systemd-analyze"),
            ],
            false,
        );
        assert_eq!(rl.completion_cache().lookup("systemc").len(), 1);
        assert!(rl.completion_cache().lookup("ls systemc").is_empty());

        // Type `systemctl st` and press Tab before server prefetch returns -> deferred Tab!
        rl.handle_input(b"systemctl st");
        let tab = rl.handle_input(b"\t");
        assert!(tab.prefetch_hint.is_some());
        assert_eq!(rl.line(), "systemctl st");

        // Server reply arrives -> deferred Tab auto-completes immediately!
        let render = rl.apply_server_message_with_render(&AnsiExtMessage::CompletionCacheUpdate {
            prefix: "systemctl ".into(),
            level: 1,
            is_filepath: false,
            candidates: vec![CompletionCandidate::new("status")],
            exhausted: false,
        });
        assert!(!render.is_empty());
        assert_eq!(rl.line(), "systemctl status ");
    }

    #[test]
    fn mouse_mode_suspends_readline_and_x10_mouse_passes_through_intact() {
        use oxssh_core::WindowSize;
        use oxssh_term::TerminalMirror;

        let mut rl = active_readline();
        // Even on primary screen, X10 mouse bytes (`\x1b[M` + 3 raw bytes) pass through intact!
        let x10 = b"\x1b[M !#";
        let res = rl.handle_input(x10);
        assert!(!res.handled);
        assert_eq!(res.wire_bytes, x10);

        // Enabling `?1003h` mouse tracking auto-suspends local readline cleanly.
        let mut m = TerminalMirror::new(WindowSize {
            cols: 80,
            rows: 24,
            pixel_width: 0,
            pixel_height: 0,
        });
        m.feed(b"user@host:~$ \x1b[?1003h\x1b[?1006h");
        rl.sync_from_snapshot(&m.snapshot());
        assert!(!rl.is_active());
    }

    #[test]
    fn tab_cache_miss_falls_back_to_remote_shell_and_resumes_after_enter() {
        let mut rl = active_readline();
        rl.set_screen_diff_active(true);

        // User types `ssh h` and presses Tab before any completion cache exists.
        rl.handle_input(b"ssh h");
        let tab = rl.handle_input(b"\t");
        assert!(tab.prefetch_hint.is_some());
        assert!(rl.has_pending_tab());

        // Server answers with 0 matches -> MUST immediately hand off line + Tab to remote shell!
        let act = rl.apply_server_message_action(
            &AnsiExtMessage::CompletionCacheUpdate {
                prefix: "ssh ".into(),
                level: 1,
                is_filepath: false,
                candidates: Vec::new(),
                exhausted: true,
            },
            false,
        );
        assert!(!rl.has_pending_tab());
        assert_eq!(act.wire_bytes, b"\x15ssh h\t");
        assert!(!rl.is_active(), "must yield current line to remote shell");

        // Subsequent Tab and edits pass straight through to remote shell until Enter!
        let tab2 = rl.handle_input(b"\t");
        assert!(!tab2.handled);
        assert_eq!(tab2.wire_bytes, b"\t");

        let enter = rl.handle_input(b"\r");
        assert!(!enter.handled);
        assert_eq!(enter.wire_bytes, b"\r");
        assert!(rl.is_active(), "must re-activate on next prompt after Enter");
    }

    #[test]
    fn host_shell_status_suspends_on_nested_ssh_and_diff_overlay_keeps_typed_line() {
        use oxssh_core::WindowSize;
        use oxssh_term::TerminalMirror;

        let mut rl = active_readline();
        let mut tty = TerminalMirror::new(WindowSize {
            cols: 80,
            rows: 24,
            pixel_width: 0,
            pixel_height: 0,
        });
        tty.feed(b"\x1b[1;32muser@papa\x1b[m:$ ");
        rl.sync_from_snapshot(&tty.snapshot());

        // Type `ssh hetzner1` locally, then simulate a remote ScreenDiff repainting the prompt.
        let typed = rl.handle_input(b"ssh hetzner1");
        tty.feed(&typed.local_render);
        tty.feed(b"\x1b[1;1H\x1b[1;32muser@papa\x1b[m:$ \x1b[K");
        let re_overlay = rl.render_overlay_after_remote_diff();
        assert!(!re_overlay.is_empty());
        tty.feed(&re_overlay);
        assert!(
            tty.snapshot().row_text(0).contains("ssh hetzner1"),
            "typed command line must remain visible after remote ScreenDiff repaint"
        );

        // When user launches `ssh hetzner1`, server sends ShellAssistStatus { active: false }.
        rl.apply_server_message_action(
            &AnsiExtMessage::ShellAssistStatus {
                active: false,
                shell: crate::probe::ShellKind::Unknown,
            },
            false,
        );
        assert!(!rl.is_active());
        let raw = rl.handle_input(b"ls -la\t");
        assert!(!raw.handled);
        assert_eq!(raw.wire_bytes, b"ls -la\t");

        // When `ssh hetzner1` exits, server sends ShellAssistStatus { active: true }.
        rl.apply_server_message_action(
            &AnsiExtMessage::ShellAssistStatus {
                active: true,
                shell: crate::probe::ShellKind::Bash,
            },
            false,
        );
        assert!(rl.is_active());
    }

    #[test]
    fn full_history_sync_preserves_session_commands_and_deduplicates_overlap() {
        let mut rl = active_readline();

        // User executes commands BEFORE delayed initial `HistorySync { incremental: false }` arrives.
        rl.handle_input(b"btop\r");
        rl.handle_input(b"systemctl status --user t3\r");
        assert_eq!(rl.history(), &["btop", "systemctl status --user t3"]);

        // Delayed `~/.bash_history` full sync arrives (does NOT yet include session commands).
        rl.apply_server_message(&AnsiExtMessage::HistorySync {
            epoch: 1,
            total_available: 2,
            entries: vec!["ls -la".into(), "git status".into()],
            incremental: false,
        });
        assert_eq!(
            rl.history(),
            &["ls -la", "git status", "btop", "systemctl status --user t3"]
        );

        // Up arrow MUST show `systemctl status --user t3`, then `btop`, then `git status`!
        rl.handle_input(b"\x1b[A");
        assert_eq!(rl.line(), "systemctl status --user t3");
        rl.handle_input(b"\x1b[A");
        assert_eq!(rl.line(), "btop");
        rl.handle_input(b"\x1b[A");
        assert_eq!(rl.line(), "git status");

        // If a later full sync already ends with `btop` (e.g. `history -a`), overlap is deduplicated.
        rl.apply_server_message(&AnsiExtMessage::HistorySync {
            epoch: 2,
            total_available: 3,
            entries: vec!["ls -la".into(), "git status".into(), "btop".into()],
            incremental: false,
        });
        assert_eq!(
            rl.history(),
            &["ls -la", "git status", "btop", "systemctl status --user t3"]
        );
    }

    #[test]
    fn tab_handoff_and_post_btop_passthrough_commands_captured_for_up_arrow() {
        use oxssh_core::WindowSize;
        use oxssh_term::TerminalMirror;

        let dims = WindowSize {
            cols: 80,
            rows: 24,
            pixel_width: 0,
            pixel_height: 0,
        };
        let mut tty = TerminalMirror::new(dims);
        let mut rl = active_readline();
        rl.set_screen_diff_active(true);

        // Initial prompt on papa.
        tty.feed(b"@papa-nixos-desktop2026:~$ ");
        rl.sync_from_snapshot(&tty.snapshot());
        assert!(rl.is_active());

        // 1. Run `btop` -> enters alt-screen + mouse mode + host_shell_active=false.
        rl.handle_input(b"btop\r");
        tty.feed(b"btop\r\n\x1b[?1049h\x1b[?1003h\x1b[?25lBTOP UI");
        rl.sync_from_snapshot(&tty.snapshot());
        rl.set_host_shell_active(false);
        assert!(!rl.is_active());
        // Keys inside btop must NEVER be captured into history.
        assert_eq!(rl.observe_passthrough_input(b"q\r", Some(&tty.snapshot())), None);

        // 2. Exit btop -> primary screen restored, empty Enter, new prompt.
        tty.feed(b"\x1b[?25h\x1b[?1003l\x1b[?1049l@papa-nixos-desktop2026:~$ \r\n@papa-nixos-desktop2026:~$ ");
        rl.set_host_shell_active(true);
        rl.sync_from_snapshot(&tty.snapshot());
        assert!(rl.is_active());

        // 3. User types `systemctl status --user t` and presses Tab -> pending Tab falls back
        //    to remote Bash (`handed_off_to_remote = true`).
        rl.handle_input(b"systemctl status --user t");
        let _tab = rl.handle_input(b"\t");
        assert!(rl.has_pending_tab());
        let handoff = rl.fallback_pending_tab_to_remote(false);
        assert_eq!(handoff.wire_bytes, b"\x15systemctl status --user t\t");
        assert!(!rl.is_active());

        // Remote Bash echoes completion `systemctl status --user t3`.
        tty.feed(b"systemctl status --user t3");
        rl.sync_from_snapshot(&tty.snapshot());
        assert!(!rl.is_active());

        // User presses Enter -> passthrough observation resets handoff AND captures command!
        let captured = rl.observe_passthrough_input(b"\r", Some(&tty.snapshot()));
        assert_eq!(captured.as_deref(), Some("systemctl status --user t3"));

        // Command prints error and Bash renders fresh prompt.
        tty.feed(
            b"\r\nFailed to connect to user scope bus via local transport\r\n@papa-nixos-desktop2026:~$ ",
        );
        rl.sync_from_snapshot(&tty.snapshot());
        assert!(rl.is_active());

        // Even if a delayed full HistorySync arrives right now, session commands stay on top!
        rl.apply_server_message(&AnsiExtMessage::HistorySync {
            epoch: 1,
            total_available: 1,
            entries: vec!["uname -a".into()],
            incremental: false,
        });

        // Pressing Up arrow MUST show `systemctl status --user t3`!
        rl.handle_input(b"\x1b[A");
        assert_eq!(rl.line(), "systemctl status --user t3");
        rl.handle_input(b"\x1b[A");
        assert_eq!(rl.line(), "btop");
        rl.handle_input(b"\x1b[A");
        assert_eq!(rl.line(), "uname -a");
    }

    #[test]
    fn passthrough_typeahead_reconciles_full_command_and_ignores_secrets_and_non_shell() {
        use oxssh_core::WindowSize;
        use oxssh_term::TerminalMirror;

        let dims = WindowSize {
            cols: 80,
            rows: 24,
            pixel_width: 0,
            pixel_height: 0,
        };
        let mut tty = TerminalMirror::new(dims);
        let mut rl = active_readline();

        tty.feed(b"@papa:~$ ");
        rl.sync_from_snapshot(&tty.snapshot());

        // Simulate high-RTT typeahead while suspended (`snapshot_prompt_ready == Some(false)`):
        // at Enter time only `systemctl status --user ` has echoed; `t3` echoes with the next frame.
        tty.feed(b"systemctl status --user ");
        rl.sync_from_snapshot(&tty.snapshot());
        assert!(!rl.is_active());
        let tentative = rl.observe_passthrough_input(b"t3\r", Some(&tty.snapshot()));
        assert_eq!(tentative.as_deref(), Some("systemctl status --user"));

        tty.feed(b"t3\r\nerror line\r\n@papa:~$ ");
        rl.sync_from_snapshot(&tty.snapshot());
        assert_eq!(rl.history(), &["systemctl status --user t3"]);

        // Empty Enter must NOT duplicate `systemctl status --user t3` or add empty entries.
        let empty_enter = rl.observe_passthrough_input(b"\r", Some(&tty.snapshot()));
        assert_eq!(empty_enter, None);
        tty.feed(b"\r\n@papa:~$ ");
        rl.sync_from_snapshot(&tty.snapshot());
        assert_eq!(rl.history(), &["systemctl status --user t3"]);

        // Leading-space secret command (both local Enter and passthrough Enter) MUST be ignored!
        rl.handle_input(b" export API_TOKEN=secret\r");
        assert_eq!(rl.history(), &["systemctl status --user t3"]);

        tty.feed(b" export OTHER_SECRET=1");
        rl.sync_from_snapshot(&tty.snapshot());
        assert_eq!(rl.observe_passthrough_input(b"\r", Some(&tty.snapshot())), None);
        tty.feed(b"\r\n@papa:~$ ");
        rl.sync_from_snapshot(&tty.snapshot());
        assert_eq!(rl.history(), &["systemctl status --user t3"]);

        // Password prompt MUST be ignored!
        tty.feed(b"\r\n[sudo] password for sirati: ");
        rl.sync_from_snapshot(&tty.snapshot());
        assert_eq!(
            rl.observe_passthrough_input(b"hunter2\r", Some(&tty.snapshot())),
            None
        );

        // Non-shell REPL (`>>> `) MUST be ignored!
        tty.feed(b"\r\n>>> print(1)");
        rl.sync_from_snapshot(&tty.snapshot());
        assert_eq!(rl.observe_passthrough_input(b"\r", Some(&tty.snapshot())), None);

        // Non-host shell (`host_shell_active == false`, e.g. nested `ssh hetzner1`) MUST be ignored!
        tty.feed(b"\r\nuser@hetzner1:~$ reboot");
        rl.set_host_shell_active(false);
        rl.sync_from_snapshot(&tty.snapshot());
        assert_eq!(rl.observe_passthrough_input(b"\r", Some(&tty.snapshot())), None);

        // Ctrl-C during Tab handoff resets handoff without recording the cancelled command.
        tty.feed(b"\r\n@papa:~$ ");
        rl.set_host_shell_active(true);
        rl.sync_from_snapshot(&tty.snapshot());
        rl.handle_input(b"rm -rf /tmp/foo");
        let _ = rl.handle_input(b"\t");
        let _ = rl.apply_server_message_action(
            &AnsiExtMessage::CompletionCacheUpdate {
                prefix: "rm -rf ".into(),
                level: 2,
                is_filepath: false,
                candidates: Vec::new(),
                exhausted: true,
            },
            false,
        );
        assert!(!rl.is_active());
        tty.feed(b"rm -rf /tmp/foo");
        rl.sync_from_snapshot(&tty.snapshot());
        assert_eq!(
            rl.observe_passthrough_input(b"\x03", Some(&tty.snapshot())),
            None
        );
        tty.feed(b"^C\r\n@papa:~$ ");
        rl.sync_from_snapshot(&tty.snapshot());
        assert!(rl.is_active());
        assert_eq!(rl.history(), &["systemctl status --user t3"]);
    }

    #[test]
    fn passthrough_captures_wrapped_multiline_command() {
        use oxssh_core::WindowSize;
        use oxssh_term::TerminalMirror;

        let dims = WindowSize {
            cols: 40,
            rows: 10,
            pixel_width: 0,
            pixel_height: 0,
        };
        let mut tty = TerminalMirror::new(dims);
        let mut rl = active_readline();

        tty.feed(b"@papa:~$ ");
        rl.sync_from_snapshot(&tty.snapshot());

        // 45-char command wraps onto row 1 on a 40-column terminal (`@papa:~$ ` is 9 cols).
        let long_cmd = "systemctl --user status very-long-service-name";
        tty.feed(long_cmd.as_bytes());
        rl.sync_from_snapshot(&tty.snapshot());
        assert_eq!(tty.snapshot().cursor.row, 1);

        let captured = rl.observe_passthrough_input(b"\r", Some(&tty.snapshot()));
        assert_eq!(captured.as_deref(), Some(long_cmd));
        assert_eq!(rl.history(), &[long_cmd]);

        // Prompt with git-status Unicode indicators and changed cwd still captures cleanly.
        let mut tty2 = TerminalMirror::new(WindowSize {
            cols: 120,
            rows: 10,
            pixel_width: 0,
            pixel_height: 0,
        });
        let mut rl2 = active_readline();
        tty2.feed(
            "@papa-nixos-desktop2026:~/sirati-nixos/ ●10✚24…2⚑1$ systemctl status --user t3"
                .as_bytes(),
        );
        assert_eq!(
            rl2.record_remote_command_from_snapshot(&tty2.snapshot())
                .as_deref(),
            Some("systemctl status --user t3")
        );
    }
}
