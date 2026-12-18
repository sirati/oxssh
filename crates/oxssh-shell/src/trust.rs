//! Root-owned, non-writable binary path verification for server-side shell
//! hook helpers.
//!
//! Security invariant: before the server ever executes a binary referenced or
//! triggered by a shell hook or ANSI extension message, it MUST pass
//! [`verify_trusted_shell_binary`].
//!
//! Pure Rust, zero locks, `#![forbid(unsafe_code)]`.

use std::path::{Component, Path, PathBuf};

use oxssh_core::{OxError, Result};

/// Strict allowlist of executable basenames permitted for server-side helper invocation.
pub const TRUSTED_BINARY_ALLOWLIST: &[&str] = &["bash", "zsh", "oxssh", "oxsshd"];

/// Maximum symlink indirection depth permitted while verifying a path chain.
#[cfg(unix)]
const MAX_SYMLINK_DEPTH: usize = 40;

/// Directories explicitly forbidden as ancestors of trusted shell binaries.
#[cfg(unix)]
const FORBIDDEN_UNIX_PREFIXES: &[&str] = &["/tmp", "/var/tmp", "/dev/shm"];

#[cfg(test)]
mod tests;

mod verify_trusted_shell_binary;
pub use verify_trusted_shell_binary::*;
#[cfg(unix)]
mod unix;
#[cfg(unix)]
use unix::*;
#[cfg(unix)]
mod verify_path_chain_unix;
#[cfg(unix)]
use verify_path_chain_unix::*;
#[cfg(windows)]
mod verify_windows;
#[cfg(windows)]
use verify_windows::*;
