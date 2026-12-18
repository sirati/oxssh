//! End-to-end integration tests for `oxssh-shell`.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use oxssh_core::WindowSize;
use oxssh_shell::{
    ANSI_EXT_PROTOCOL_VERSION, AnsiExtMessage, AnsiExtStreamParser, BandwidthTier,
    CompletionCandidate, LocalReadline, LocalReadlineConfig, NestedRelayState, NestedViewport,
    PrefetchHint, ProbeAction, ProbeConfig, ProberDriverCommand, PtyShellProber,
    ReadlineSuspendReason, ShellKind, build_trusted_completion_command, decode_apc_frame,
    decode_nested_screen_diff, detect_viewport_in_mirror, drive_pty_probe, effective_history_limit,
    encode_apc_frame, encode_nested_screen_diff, encode_tmux_passthrough_frame,
    format_csi_18t_response, generate_bash_init, generate_zsh_init, is_tmux_or_pane_suspected,
    looks_like_filepath_list, parse_csi_18t_response, render_discovery_grid,
    render_discovery_grid_restore, verify_trusted_shell_binary, wrap_tmux_passthrough,
};
use oxssh_term::TerminalMirror;
use tokio::sync::mpsc;

fn win_size(cols: u32, rows: u32) -> WindowSize {
    WindowSize {
        cols,
        rows,
        pixel_width: 0,
        pixel_height: 0,
    }
}

#[cfg(unix)]
fn find_system_bash() -> Option<PathBuf> {
    for candidate in [
        "/bin/bash",
        "/usr/bin/bash",
        "/run/current-system/sw/bin/bash",
    ] {
        let p = Path::new(candidate);
        if p.exists() {
            return Some(p.to_path_buf());
        }
    }
    if let Ok(path_env) = std::env::var("PATH") {
        for dir in std::env::split_paths(&path_env) {
            let p = dir.join("bash");
            if p.exists() {
                return Some(p);
            }
        }
    }
    None
}

/// Deterministic simulated Bash PTY supporting Up-arrow history and double-Tab completions.
struct SimulatedBashPty {
    prompt: String,
    history: Vec<String>,
    hist_cursor: Option<usize>,
    completions: BTreeMap<String, Vec<String>>,
    mirror: TerminalMirror,
}

#[cfg(unix)]
#[path = "shell_assist_e2e/e2e_bash_init_script_emits_tests.rs"]
mod e2e_bash_init_script_emits_tests;
#[path = "shell_assist_e2e/e2e_local_readline_full_workflow_tests.rs"]
mod e2e_local_readline_full_workflow_tests;
#[path = "shell_assist_e2e/e2e_nested_relay_dual_opt_tests.rs"]
mod e2e_nested_relay_dual_opt_tests;
#[path = "shell_assist_e2e/e2e_nixos_rebuild_prompt_capture_tests.rs"]
mod e2e_nixos_rebuild_prompt_capture_tests;
#[path = "shell_assist_e2e/e2e_prober_command_inventory_and_tests.rs"]
mod e2e_prober_command_inventory_and_tests;
#[path = "shell_assist_e2e/e2e_pty_prober_history_slow_tests.rs"]
mod e2e_pty_prober_history_slow_tests;
#[path = "shell_assist_e2e/e2e_tmux_size_mismatch_and_tests.rs"]
mod e2e_tmux_size_mismatch_and_tests;
#[cfg(unix)]
#[path = "shell_assist_e2e/e2e_verify_trusted_shell_binary_tests.rs"]
mod e2e_verify_trusted_shell_binary_tests;
#[path = "shell_assist_e2e/simulated_bash_pty.rs"]
mod simulated_bash_pty;
