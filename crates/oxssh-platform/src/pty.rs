//! Cross-platform asynchronous PTY wrapper (`AsyncPty`) built on `portable-pty`
//! and single-owner Tokio actor tasks/channels (zero locks!).
//!
//! Also provides local terminal helpers (`local_window_size`, `RawModeGuard`)
//! backed by Unix `TIOCGWINSZ` ioctl and `crossterm`.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::time::Duration;

use oxssh_core::{OxError, Result, WindowSize, actor};
use portable_pty::{Child, ChildKiller, CommandBuilder, MasterPty, PtySize, native_pty_system};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot, watch};

use crate::privsep::UserIdentity;

/// Live metadata about the PTY's current foreground process group leader.
///
/// Used by opt-in server-side `ShellAssist` to verify whether the foreground
/// process is a trusted, root-owned host shell (`bash` / `zsh`) in the same
/// mount/PID namespace (allowing zero-PTY-mutation history & completion lookups),
/// or an interactive subprogram / container / nested SSH session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForegroundProcessInfo {
    pub pid: u32,
    pub exe: PathBuf,
    pub cwd: Option<PathBuf>,
    pub same_namespace: bool,
}

/// Command specification executed inside a newly spawned PTY.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PtyCommand {
    /// Launch an interactive login shell (explicit path or OS/user default).
    Shell(Option<PathBuf>),
    /// Execute a command string through the user's shell (`sh -c` on Unix,
    /// `cmd.exe /C` on Windows).
    Command(String),
    /// Execute a program directly with explicit arguments.
    Exec { program: PathBuf, args: Vec<String> },
}

enum PtyControlCmd {
    Resize {
        size: WindowSize,
        reply: oneshot::Sender<Result<()>>,
    },
    Signal {
        signal: String,
        reply: oneshot::Sender<Result<()>>,
    },
    ForegroundProcessInfo {
        reply: oneshot::Sender<Option<ForegroundProcessInfo>>,
    },
    Shutdown {
        reply: oneshot::Sender<Result<()>>,
    },
}

/// Cloneable, lock-free control handle to a running [`AsyncPty`].
///
/// Dropping the last `PtyControl` handle triggers graceful process-group
/// shutdown (`SIGHUP` -> grace period -> `SIGKILL` on Unix, process termination
/// on Windows) if the child is still running.
#[derive(Clone)]
pub struct PtyControl {
    ctrl_tx: mpsc::Sender<PtyControlCmd>,
    exit_watch_rx: watch::Receiver<Option<i32>>,
    pid: Option<u32>,
    tty_name: Option<PathBuf>,
}

/// Cross-platform asynchronous pseudo-terminal backed by Tokio tasks and
/// lock-free channels.
///
/// Dropping `AsyncPty` drops its internal control sender, automatically
/// triggering clean shutdown of the child process group if still running.
pub struct AsyncPty {
    /// Channel for sending bytes to the PTY slave's standard input.
    pub stdin_tx: mpsc::Sender<Vec<u8>>,
    /// Channel yielding bytes read from the PTY slave's output.
    pub stdout_rx: mpsc::Receiver<Vec<u8>>,
    control: PtyControl,
}

#[cfg(unix)]
mod unix_signals;

#[cfg(unix)]
mod unix_spawn;

#[cfg(unix)]
mod unix_winsize;

/// Readiness result returned by [`poll_stdin_readable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StdinPollOutcome {
    /// Bytes or EOF are ready to read from fd 0 without blocking.
    Readable,
    /// fd 0 is invalid or closed/revoked.
    Hangup,
}

/// RAII guard that enables terminal raw mode on creation and restores normal
/// mode on [`Drop`].
pub struct RawModeGuard {
    active: bool,
}

#[cfg(all(test, unix))]
mod tests;

impl From<&str> for PtyCommand {
    fn from(cmd: &str) -> Self {
        Self::Command(cmd.to_owned())
    }
}

impl From<String> for PtyCommand {
    fn from(cmd: String) -> Self {
        Self::Command(cmd)
    }
}

impl From<Option<&str>> for PtyCommand {
    fn from(cmd: Option<&str>) -> Self {
        match cmd {
            Some(c) if !c.is_empty() => Self::Command(c.to_owned()),
            _ => Self::Shell(None),
        }
    }
}

impl From<Option<String>> for PtyCommand {
    fn from(cmd: Option<String>) -> Self {
        match cmd {
            Some(c) if !c.is_empty() => Self::Command(c),
            _ => Self::Shell(None),
        }
    }
}

mod process;
mod pty_control;
#[cfg(target_os = "linux")]
pub mod session_helper;
pub use process::*;
mod control;
pub use control::*;

impl RawModeGuard {
    /// Switch the local terminal into raw mode for interactive SSH sessions.
    pub fn enter() -> Result<Self> {
        crossterm::terminal::enable_raw_mode()?;
        Ok(Self { active: true })
    }
}

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = crossterm::terminal::disable_raw_mode();
            self.active = false;
        }
    }
}
