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

/// Minimum number of older cached history items kept ahead of the user's Up-arrow cursor
/// before proactively requesting the next older page from the remote host.
pub const HISTORY_LOOKAHEAD_BUFFER: usize = 20;

/// Default number of older history entries fetched per on-demand page request.
pub const HISTORY_PAGE_SIZE: usize = 200;

/// Result returned by [`LocalReadline::handle_input`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReadlineAction {
    /// Instant ANSI update for the user's local terminal.
    pub local_render: Vec<u8>,
    /// Authoritative bytes to transmit to the remote shell.
    pub wire_bytes: Vec<u8>,
    /// Optional speculative completion prefetch hint for the server.
    pub prefetch_hint: Option<PrefetchHint>,
    /// Optional `(before_offset, limit)` request to fetch older history entries from the server.
    pub history_page_request: Option<(usize, usize)>,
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
    /// Total history entries available on the remote host as reported by `HistorySync` / `HistoryPage`.
    remote_history_total: usize,
    /// Number of newest remote-file history entries currently loaded into `self.history`.
    remote_history_loaded: usize,
    /// `true` while an older history page request is already in flight.
    history_page_in_flight: bool,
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

#[cfg(test)]
mod tests;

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

mod completion_cache;

impl SearchState {
    /// Currently highlighted history index, if any.
    #[must_use]
    pub fn current_history_index(&self) -> Option<usize> {
        self.matches.get(self.match_pos).copied()
    }
}

mod local_readline_apply_cached_tab;
mod local_readline_history;
mod local_readline_input;
mod local_readline_kill_forward_word;
mod local_readline_new;
mod local_readline_observe_passthrough_input;
mod local_readline_render_line;
mod local_readline_search_key;
mod match_prompt_col_on_row;
use match_prompt_col_on_row::*;
mod decode_keys;
use decode_keys::*;
