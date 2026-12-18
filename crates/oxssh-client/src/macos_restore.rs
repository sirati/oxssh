//! Automatic macOS Terminal.app & iTerm2 tab reconnect across reboots.
//!
//! When macOS reboots or Terminal.app restarts with Resume enabled, macOS
//! preserves each tab's `TERM_SESSION_ID` (Apple Terminal) or `ITERM_SESSION_ID`
//! (iTerm2) and launches a login shell in each restored tab.
//!
//! While an interactive persistent `oxssh` QUIC session is running in a tab with
//! `TERM_SESSION_ID` or `ITERM_SESSION_ID`, OxSSH records a `0600` atomic JSON
//! manifest under `<config_dir>/terminal_sessions/<sanitized-id>.json`:
//! - Removed on clean remote exit (`exit` / `Ctrl-D`) or explicit `~.`.
//! - Preserved on `SIGHUP`, `SIGTERM`, revoked TTY (`EIO`), `SIGKILL`, or reboot.
//!
//! On reboot, the lightweight shell hook checks `[ -f "<dir>/<id>.json" ]` (one
//! stat syscall, zero overhead on normal tabs) and invokes
//! `oxssh --restore-terminal-session`, which waits for Wi-Fi / Tailscale / SSH
//! agent unlock (cancellable via `Ctrl-C`) and reattaches directly into the live
//! remote persistent session with full 0-RTT & screen resync.
//!
//! Pure Rust, `#![forbid(unsafe_code)]`, zero locks.

use crate::private_state;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

use oxssh_core::{OxError, Result, ResumeSecret, SessionId, paths};
use serde::{Deserialize, Serialize};

/// Guard environment variable preventing recursive `--restore-terminal-session` calls.
pub const ENV_OXSSH_IN_RESTORE: &str = "OXSSH_IN_RESTORE";
/// Opt-out environment variable disabling automatic restore for a shell invocation.
pub const ENV_OXSSH_NO_AUTO_RESTORE: &str = "OXSSH_NO_AUTO_RESTORE";

const HOOK_START_MARKER: &str = "# >>> oxssh macos-terminal-reconnect >>>";
const HOOK_END_MARKER: &str = "# <<< oxssh macos-terminal-reconnect <<<";

/// Persistent per-terminal-tab session restore record (`0600` JSON).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalSessionRestoreRecord {
    #[serde(default)]
    pub remote_user: Option<String>,
    pub term_session_id: String,
    pub host: String,
    pub quic_port: u16,
    pub session_id: SessionId,
    pub name: Option<String>,
    pub resume_secret: ResumeSecret,
    pub server_x25519_pub: Option<[u8; 32]>,
    #[serde(default)]
    pub host_key_fingerprint: Option<String>,
    pub oxssh_bin: PathBuf,
    /// Original CLI argv (excluding `argv[0]` and transient restore/attach flags).
    pub args: Vec<String>,
    #[serde(default)]
    pub cwd: Option<PathBuf>,
    #[serde(default)]
    pub updated_at_secs: u64,
}

/// Summary of files updated by [`install_macos_reconnect`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacosInstallReport {
    pub hook_script_path: PathBuf,
    pub sessions_dir: PathBuf,
    pub modified_rc_files: Vec<PathBuf>,
    pub manual_snippets: Vec<String>,
    pub terminal_defaults_updated: bool,
}

#[cfg(test)]
mod tests;

mod install_macos_reconnect_in;
pub use install_macos_reconnect_in::*;
mod strip_hook_block;
pub use strip_hook_block::*;
