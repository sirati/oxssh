//! Single-source-of-truth shell completions (Bash, Zsh, Fish) for `oxsshd`.
//!
//! All public CLI flags and `-o` server directives are verified directly against
//! `OxsshdCli::command()` (clap reflection) and `apply_cli_option` in `cli.rs`.
//!
//! Zero locks, zero `unsafe` code.

use std::fmt::Write as _;

use oxssh_config::{ConfigOptionSpec, ConfigValueKind};

use crate::cli::CompletionShell;

/// Supported `--completions` shell names.
pub const SERVER_COMPLETION_SHELLS: &[&str] = &["bash", "zsh", "fish"];

#[cfg(test)]
mod tests;

mod oxsshd_public_options_types;
pub use oxsshd_public_options_types::*;
mod generate;
pub use generate::*;
