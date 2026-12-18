//! Single-source-of-truth shell completions (Bash, Zsh, Fish) for `oxssh` / `ssh`.
//!
//! All public CLI flags, short options, enum values, algorithm names, and `-o`
//! configuration directives are generated from declarative tables verified
//! directly against `cli.rs` and `oxssh_config::CLIENT_CONFIG_OPTIONS`.
//!
//! Zero locks, zero `unsafe` code.

use std::fmt::Write as _;

use oxssh_config::{CLIENT_CONFIG_OPTIONS, ConfigValueKind};
use oxssh_ssh2::kex::{OXSSH_CIPHER_ORDER, OXSSH_KEX_ORDER, OXSSH_KEY_ORDER, OXSSH_MAC_ORDER};

use crate::cli::CompletionShell;

/// Supported `-O <ctl_cmd>` values (matches `ControlCommand::from_str`).
pub const CONTROL_COMMANDS: &[&str] = &["check", "forward", "cancel", "exit", "stop"];

/// Supported `shell-init` shell names (matches `parse_shell_init_kind`).
pub const SHELL_INIT_TARGETS: &[&str] = &["bash", "zsh"];

/// Supported `--completions` shell names (matches `parse_completion_shell`).
pub const COMPLETION_SHELLS: &[&str] = &["bash", "zsh", "fish"];

/// Hidden internal/legacy long flags accepted by `cli.rs` for backward compatibility
/// that MUST NEVER appear in `--help` or shell completions.
pub const HIDDEN_LONG_OPTIONS: &[&str] = &[
    "restore-terminal-session",
    "install-macos-reconnect",
    "uninstall-macos-reconnect",
];

/// Legacy OpenSSH no-op short flags accepted by `cli.rs` that are omitted from completions.
pub const HIDDEN_SHORT_OPTIONS: &[char] = &['2', 'k', 'K'];

#[cfg(test)]
mod tests;

mod public_long_options_types;
pub use public_long_options_types::*;
mod public_short_options_types;
pub use public_short_options_types::*;
mod bash;
use bash::*;
mod zsh;
use zsh::*;
mod fish;
use fish::*;
