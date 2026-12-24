//! Opt-in Bash/Zsh local shell assistance, server-side PTY probing,
//! root-verified shell-hook integration, and nested OxSSH/tmux geometry
//! discovery + relay over a private unused ECMA-48 APC ANSI extension.
//!
//! Strictly opt-in on the client (OFF by default); server always supports it.
//! Zero locks, `#![forbid(unsafe_code)]`.

#![forbid(unsafe_code)]

pub mod ansi_proto;
pub mod nested;
pub mod probe;
pub mod readline;
pub mod shell_init;
pub mod trust;

pub use ansi_proto::{
    ANSI_EXT_PROTOCOL_VERSION, APC_PREFIX, APC_ST, AnsiExtMessage, AnsiExtStreamParser,
    DEFAULT_HOOK_RECENT_HISTORY, MAX_ANSI_FRAME_BYTES, MAX_TMUX_WRAP_DEPTH, TMUX_DCS_PREFIX,
    crc32_ieee, decode_apc_frame, encode_apc_frame, encode_tmux_passthrough_frame,
    unwrap_tmux_passthrough, wrap_tmux_passthrough,
};
pub use nested::{
    BandwidthTier, CSI_REPORT_TEXT_AREA_SIZE, DISCOVERY_GRID_RESTORE, MAX_NESTED_HOP_DEPTH,
    NestedHopRecord, NestedRelayAction, NestedRelayState, NestedViewport, decode_nested_screen_diff,
    detect_viewport_in_mirror, detect_viewport_in_snapshot, effective_history_limit,
    encode_nested_screen_diff, format_csi_18t_response, is_tmux_or_pane_suspected,
    parse_csi_18t_response, render_discovery_grid, render_discovery_grid_restore,
};
pub use probe::{
    CompletionCandidate, PrefetchHint, ProbeAction, ProbeConfig, ProberDriverCommand,
    PromptInspection, PtyShellProber, ShellKind, drive_pty_probe, inspect_prompt,
    is_non_shell_repl_text, is_password_prompt_snapshot, is_password_prompt_text,
    looks_like_filepath_list, looks_like_filepath_token, parse_tab_completion_output,
};
pub use readline::{
    CachedCompletionEntry, CompletionCache, LocalReadline, LocalReadlineConfig, ReadlineAction,
    ReadlineSuspendReason, SearchDirection, SearchState,
};
pub use shell_init::{
    MAX_TRUSTED_PREFIX_LEN, TrustedShellCommand, build_trusted_command_inventory_command,
    build_trusted_completion_command, build_trusted_history_command, generate_bash_init,
    generate_zsh_init, parse_hook_completion_output, parse_hook_history_output,
};
pub use trust::{
    TRUSTED_BINARY_ALLOWLIST, is_allowlisted_basename, verify_trusted_shell_binary,
};
