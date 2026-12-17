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

impl PtyControl {
    /// Resize the PTY and notify the child process (`SIGWINCH` on Unix).
    pub async fn resize(&self, size: WindowSize) -> Result<()> {
        actor::ask(&self.ctrl_tx, |reply| PtyControlCmd::Resize { size, reply }).await?
    }

    /// Deliver an SSH signal name (e.g. `"INT"`, `"TERM"`, `"HUP"`, `"KILL"`,
    /// or `"SIGTERM"`) to the child process group.
    pub async fn send_signal(&self, signal: &str) -> Result<()> {
        let signal = signal.to_owned();
        actor::ask(&self.ctrl_tx, |reply| PtyControlCmd::Signal {
            signal,
            reply,
        })
        .await?
    }

    /// Return a `oneshot::Receiver<i32>` that resolves with the child process's
    /// exit code once it terminates.
    pub fn wait_exit(&self) -> oneshot::Receiver<i32> {
        let (tx, rx) = oneshot::channel();
        if let Some(code) = *self.exit_watch_rx.borrow() {
            let _ = tx.send(code);
            return rx;
        }
        let mut watch_rx = self.exit_watch_rx.clone();
        tokio::spawn(async move {
            if let Some(code) = *watch_rx.borrow_and_update() {
                let _ = tx.send(code);
                return;
            }
            while watch_rx.changed().await.is_ok() {
                if let Some(code) = *watch_rx.borrow_and_update() {
                    let _ = tx.send(code);
                    return;
                }
            }
            let _ = tx.send(-1);
        });
        rx
    }

    /// Inspect the PTY's current foreground process group leader (executable path,
    /// current working directory, and namespace equality with this daemon).
    pub async fn foreground_process_info(&self) -> Option<ForegroundProcessInfo> {
        actor::ask(&self.ctrl_tx, |reply| PtyControlCmd::ForegroundProcessInfo {
            reply,
        })
        .await
        .ok()
        .flatten()
    }

    /// Gracefully shut down the PTY child process (`SIGHUP` -> grace period ->
    /// `SIGKILL` on Unix; process termination on Windows).
    pub async fn shutdown(&self) -> Result<()> {
        actor::ask(&self.ctrl_tx, |reply| PtyControlCmd::Shutdown { reply }).await?
    }

    /// Return the child process ID if known.
    pub fn pid(&self) -> Option<u32> {
        self.pid
    }

    /// Return the slave TTY device path on Unix (e.g. `/dev/pts/N`).
    pub fn tty_name(&self) -> Option<&Path> {
        self.tty_name.as_deref()
    }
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

impl AsyncPty {
    /// Resize the PTY window dimensions.
    pub async fn resize(&self, size: WindowSize) -> Result<()> {
        self.control.resize(size).await
    }

    /// Send a named signal (RFC 4254 name such as `"INT"`, `"TERM"`, `"HUP"`,
    /// `"KILL"`, or with optional `"SIG"` prefix) to the child process group.
    pub async fn send_signal(&self, signal: &str) -> Result<()> {
        self.control.send_signal(signal).await
    }

    /// Obtain a `oneshot::Receiver<i32>` yielding the child's exit code.
    pub fn wait_exit(&self) -> oneshot::Receiver<i32> {
        self.control.wait_exit()
    }

    /// Explicitly shut down the child process group (`SIGHUP` -> `SIGKILL` on
    /// Unix; termination on Windows).
    pub async fn shutdown(&self) -> Result<()> {
        self.control.shutdown().await
    }

    /// Return the child process ID if available.
    pub fn pid(&self) -> Option<u32> {
        self.control.pid()
    }

    /// Return the Unix TTY slave path if available.
    pub fn tty_name(&self) -> Option<&Path> {
        self.control.tty_name()
    }

    /// Return a cloneable control handle for issuing resizes/signals from
    /// another task.
    pub fn control(&self) -> PtyControl {
        self.control.clone()
    }

    /// Split into `(stdin_tx, stdout_rx, control)` for independent task
    /// ownership without locks.
    pub fn into_parts(self) -> (mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>, PtyControl) {
        (self.stdin_tx, self.stdout_rx, self.control)
    }
}

fn to_pty_size(size: WindowSize) -> PtySize {
    PtySize {
        rows: size.rows.min(u16::MAX as u32) as u16,
        cols: size.cols.min(u16::MAX as u32) as u16,
        pixel_width: size.pixel_width.min(u16::MAX as u32) as u16,
        pixel_height: size.pixel_height.min(u16::MAX as u32) as u16,
    }
}

/// Spawn a child shell or command attached to a new cross-platform PTY.
///
/// Must be called from inside a Tokio runtime context.
///
/// When `user_drop` is `Some(identity)` on Unix, the child process:
/// - Acquires the PTY slave as its controlling terminal (`setsid` + `TIOCSCTTY`),
/// - Closes all extra inherited file descriptors (`close_extra_fds_pre_exec`),
/// - Permanently drops privileges via `setgroups` -> `setgid` -> `setuid`
///   before `exec`.
pub fn spawn_pty(
    shell_or_cmd: impl Into<PtyCommand>,
    env_vars: &[(String, String)],
    cwd: Option<&Path>,
    initial_size: WindowSize,
    user_drop: Option<UserIdentity>,
) -> Result<AsyncPty> {
    let command = shell_or_cmd.into();
    let pty_size = to_pty_size(initial_size);
    let pty_system = native_pty_system();
    let pair = pty_system
        .openpty(pty_size)
        .map_err(|err| OxError::Io(std::io::Error::other(format!("openpty failed: {err}"))))?;

    #[cfg(unix)]
    let tty_name = pair.master.tty_name();
    #[cfg(not(unix))]
    let tty_name: Option<PathBuf> = None;

    let mut child: Box<dyn Child + Send + Sync> = {
        #[cfg(unix)]
        {
            if let Some(identity) = user_drop {
                let slave_path = tty_name.as_deref().ok_or_else(|| {
                    OxError::Io(std::io::Error::other(
                        "failed to determine PTY slave device path for privilege drop",
                    ))
                })?;
                let spawned =
                    unix_spawn::spawn_with_user_drop(&command, env_vars, cwd, slave_path, &identity)?;
                drop(pair.slave);
                Box::new(spawned)
            } else {
                // When running as root without a user drop (e.g., root shell), still assign
                // `tty` group + `0620` mode so OS `wall`/`shutdown` broadcasts reach the PTY.
                if let Some(slave_path) = tty_name.as_deref()
                    && crate::privsep::current_euid() == 0
                {
                    let _ = unix_spawn::configure_pty_slave_permissions(slave_path, 0, 0);
                }
                let builder = build_portable_command(&command, env_vars, cwd, None);
                let spawned = pair.slave.spawn_command(builder).map_err(|err| {
                    OxError::Io(std::io::Error::other(format!(
                        "PTY spawn_command failed: {err}"
                    )))
                })?;
                drop(pair.slave);
                spawned
            }
        }
        #[cfg(not(unix))]
        {
            let builder = build_portable_command(&command, env_vars, cwd, user_drop.as_ref());
            let spawned = pair.slave.spawn_command(builder).map_err(|err| {
                OxError::Io(std::io::Error::other(format!(
                    "PTY spawn_command failed: {err}"
                )))
            })?;
            drop(pair.slave);
            spawned
        }
    };

    let pid = child.process_id();
    let killer = child.clone_killer();
    let master = pair.master;

    let mut reader = master.try_clone_reader().map_err(|err| {
        OxError::Io(std::io::Error::other(format!(
            "PTY try_clone_reader failed: {err}"
        )))
    })?;
    let mut writer = master.take_writer().map_err(|err| {
        OxError::Io(std::io::Error::other(format!(
            "PTY take_writer failed: {err}"
        )))
    })?;

    let (stdin_tx, mut stdin_rx) = mpsc::channel::<Vec<u8>>(128);
    let (stdout_tx, stdout_rx) = mpsc::channel::<Vec<u8>>(128);
    let (ctrl_tx, ctrl_rx) = mpsc::channel::<PtyControlCmd>(32);
    let (exit_watch_tx, exit_watch_rx) = watch::channel::<Option<i32>>(None);

    // Task 1: Blocking PTY reader -> `stdout_rx`.
    tokio::task::spawn_blocking(move || {
        let mut buf = vec![0u8; 8192];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if stdout_tx.blocking_send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    });

    // Task 2: Blocking PTY writer <- `stdin_rx`.
    tokio::task::spawn_blocking(move || {
        while let Some(data) = stdin_rx.blocking_recv() {
            if writer.write_all(&data).is_err() {
                break;
            }
            if writer.flush().is_err() {
                break;
            }
        }
    });

    // Task 3: Blocking child exit waiter -> `exit_watch_tx`.
    tokio::task::spawn_blocking(move || {
        let code = match child.wait() {
            Ok(status) => status.exit_code() as i32,
            Err(_) => -1,
        };
        let _ = exit_watch_tx.send(Some(code));
    });

    // Task 4: Single-owner PTY control actor (owns `master` & `killer`, zero locks).
    let actor_exit_watch = exit_watch_rx.clone();
    tokio::spawn(run_pty_control_actor(
        master,
        killer,
        pid,
        ctrl_rx,
        actor_exit_watch,
    ));

    Ok(AsyncPty {
        stdin_tx,
        stdout_rx,
        control: PtyControl {
            ctrl_tx,
            exit_watch_rx,
            pid,
            tty_name,
        },
    })
}

fn build_portable_command(
    command: &PtyCommand,
    env_vars: &[(String, String)],
    cwd: Option<&Path>,
    user: Option<&UserIdentity>,
) -> CommandBuilder {
    let mut builder = match command {
        PtyCommand::Shell(Some(shell_path)) => CommandBuilder::new(shell_path),
        PtyCommand::Shell(None) => {
            if let Some(id) = user {
                CommandBuilder::new(&id.shell)
            } else {
                CommandBuilder::new_default_prog()
            }
        }
        PtyCommand::Command(cmdline) => {
            #[cfg(unix)]
            {
                let shell = user
                    .map(|id| id.shell.as_path())
                    .filter(|p| p.exists())
                    .unwrap_or_else(|| Path::new("/bin/sh"));
                let mut cb = CommandBuilder::new(shell);
                cb.args(["-c", cmdline.as_str()]);
                cb
            }
            #[cfg(windows)]
            {
                let shell = std::env::var_os("ComSpec")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("cmd.exe"));
                let mut cb = CommandBuilder::new(shell);
                cb.args(["/C", cmdline.as_str()]);
                cb
            }
        }
        PtyCommand::Exec { program, args } => {
            let mut cb = CommandBuilder::new(program);
            cb.args(args);
            cb
        }
    };

    if let Some(dir) = cwd {
        builder.cwd(dir);
    } else if let Some(id) = user
        && id.home_dir.is_dir()
    {
        builder.cwd(&id.home_dir);
    }

    for (k, v) in env_vars {
        builder.env(k, v);
    }

    builder
}

async fn run_pty_control_actor(
    mut master: Box<dyn MasterPty + Send>,
    mut killer: Box<dyn ChildKiller + Send + Sync>,
    pid: Option<u32>,
    mut ctrl_rx: mpsc::Receiver<PtyControlCmd>,
    mut exit_watch_rx: watch::Receiver<Option<i32>>,
) {
    let mut shut_down = false;

    while let Some(cmd) = ctrl_rx.recv().await {
        match cmd {
            PtyControlCmd::Resize { size, reply } => {
                let res = master
                    .resize(to_pty_size(size))
                    .map_err(|err| OxError::Io(std::io::Error::other(format!("PTY resize failed: {err}"))));
                let _ = reply.send(res);
            }
            PtyControlCmd::Signal { signal, reply } => {
                let res = send_signal_to_pty(&*master, &mut *killer, pid, &signal);
                let _ = reply.send(res);
            }
            PtyControlCmd::ForegroundProcessInfo { reply } => {
                let info = inspect_pty_foreground_process(&*master, pid);
                let _ = reply.send(info);
            }
            PtyControlCmd::Shutdown { reply } => {
                let res =
                    shutdown_pty_child(&mut *master, &mut *killer, pid, &mut exit_watch_rx).await;
                shut_down = true;
                let _ = reply.send(res);
                break;
            }
        }
    }

    // Channel closed (all `AsyncPty` / `PtyControl` handles dropped): clean up
    // child process group if it has not already exited.
    if !shut_down && exit_watch_rx.borrow().is_none() {
        let _ = shutdown_pty_child(&mut *master, &mut *killer, pid, &mut exit_watch_rx).await;
    }
}

fn inspect_pty_foreground_process(
    master: &dyn MasterPty,
    fallback_pid: Option<u32>,
) -> Option<ForegroundProcessInfo> {
    #[cfg(target_os = "linux")]
    {
        let fg_pid = master
            .process_group_leader()
            .filter(|&p| p > 0)
            .map(|p| p as u32)
            .or(fallback_pid)?;
        let proc_dir = PathBuf::from(format!("/proc/{fg_pid}"));
        let exe = std::fs::read_link(proc_dir.join("exe")).ok()?;
        let cwd = std::fs::read_link(proc_dir.join("cwd")).ok();
        let same_mnt = match (
            std::fs::read_link("/proc/self/ns/mnt"),
            std::fs::read_link(proc_dir.join("ns/mnt")),
        ) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        };
        let same_pid = match (
            std::fs::read_link("/proc/self/ns/pid"),
            std::fs::read_link(proc_dir.join("ns/pid")),
        ) {
            (Ok(a), Ok(b)) => a == b,
            _ => false,
        };
        Some(ForegroundProcessInfo {
            pid: fg_pid,
            exe,
            cwd,
            same_namespace: same_mnt && same_pid,
        })
    }

    #[cfg(target_os = "macos")]
    {
        let fg_pid = master
            .process_group_leader()
            .filter(|&p| p > 0)
            .map(|p| p as u32)
            .or(fallback_pid)?;
        // SAFETY: `proc_pidpath` writes a NUL-terminated path into `buf` up to `buf.len()`.
        #[allow(unsafe_code)]
        let exe = {
            let mut buf = [0u8; 4096];
            let len = unsafe {
                libc::proc_pidpath(
                    fg_pid as libc::c_int,
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    buf.len() as u32,
                )
            };
            if len <= 0 {
                return None;
            }
            let s = std::str::from_utf8(&buf[..len as usize]).ok()?;
            PathBuf::from(s)
        };
        Some(ForegroundProcessInfo {
            pid: fg_pid,
            exe,
            cwd: None,
            same_namespace: true,
        })
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = (master, fallback_pid);
        None
    }
}

async fn shutdown_pty_child(
    master: &mut (dyn MasterPty + Send),
    killer: &mut (dyn ChildKiller + Send + Sync),
    pid: Option<u32>,
    exit_watch_rx: &mut watch::Receiver<Option<i32>>,
) -> Result<()> {
    if exit_watch_rx.borrow().is_some() {
        return Ok(());
    }

    #[cfg(unix)]
    {
        // Step 1: Send SIGHUP to foreground process group and child session group.
        unix_signals::signal_process_groups(master, pid, libc::SIGHUP);

        // Give the shell / process group a short grace window to exit cleanly.
        let exited = tokio::time::timeout(Duration::from_millis(250), async {
            if exit_watch_rx.borrow_and_update().is_some() {
                return true;
            }
            while exit_watch_rx.changed().await.is_ok() {
                if exit_watch_rx.borrow_and_update().is_some() {
                    return true;
                }
            }
            true
        })
        .await
        .unwrap_or(false);

        if !exited && exit_watch_rx.borrow().is_none() {
            // Step 2: Escalate to SIGKILL on the process groups.
            unix_signals::signal_process_groups(master, pid, libc::SIGKILL);
            let _ = killer.kill();
        }
        Ok(())
    }

    #[cfg(windows)]
    {
        let _ = (master, pid);
        if let Err(err) = killer.kill()
            && exit_watch_rx.borrow().is_none()
        {
            return Err(OxError::Io(err));
        }
        Ok(())
    }
}

fn send_signal_to_pty(
    master: &dyn MasterPty,
    killer: &mut dyn ChildKiller,
    pid: Option<u32>,
    signal_name: &str,
) -> Result<()> {
    #[cfg(unix)]
    {
        let _ = killer;
        let signo = unix_signals::parse_signal_name(signal_name)?;
        unix_signals::send_signal(master, pid, signo)
    }
    #[cfg(windows)]
    {
        let _ = (master, pid);
        let normalized = signal_name
            .trim()
            .to_ascii_uppercase();
        let normalized = normalized.strip_prefix("SIG").unwrap_or(&normalized);
        match normalized {
            "HUP" | "INT" | "QUIT" | "ABRT" | "TERM" | "KILL" => {
                killer.kill().map_err(OxError::Io)
            }
            _ => Err(OxError::Unsupported(format!(
                "POSIX signal '{signal_name}' is not supported on Windows"
            ))),
        }
    }
}

#[cfg(unix)]
mod unix_signals {
    use std::io;

    use oxssh_core::{OxError, Result};
    use portable_pty::MasterPty;

    pub(super) fn parse_signal_name(name: &str) -> Result<libc::c_int> {
        let upper = name.trim().to_ascii_uppercase();
        let bare = upper.strip_prefix("SIG").unwrap_or(&upper);
        let signo = match bare {
            "HUP" => libc::SIGHUP,
            "INT" => libc::SIGINT,
            "QUIT" => libc::SIGQUIT,
            "ILL" => libc::SIGILL,
            "ABRT" => libc::SIGABRT,
            "FPE" => libc::SIGFPE,
            "KILL" => libc::SIGKILL,
            "SEGV" => libc::SIGSEGV,
            "PIPE" => libc::SIGPIPE,
            "ALRM" => libc::SIGALRM,
            "TERM" => libc::SIGTERM,
            "USR1" => libc::SIGUSR1,
            "USR2" => libc::SIGUSR2,
            "CONT" => libc::SIGCONT,
            "STOP" => libc::SIGSTOP,
            "TSTP" => libc::SIGTSTP,
            "WINCH" => libc::SIGWINCH,
            _ => {
                return Err(OxError::Protocol(format!(
                    "unknown SSH signal name: {name}"
                )));
            }
        };
        Ok(signo)
    }

    // kill(0, ...) and kill(-1, ...) have special, broad delivery semantics.
    fn child_pid(pid: u32) -> Option<libc::pid_t> {
        libc::pid_t::try_from(pid).ok().filter(|&p| p > 1)
    }

    #[test]
    fn rejects_special_and_unrepresentable_signal_targets() {
        for pid in [0, 1, u32::MAX] {
            assert_eq!(child_pid(pid), None);
        }
        assert_eq!(child_pid(42), Some(42));
    }

    #[allow(unsafe_code)]
    pub(super) fn send_signal(
        master: &dyn MasterPty,
        pid: Option<u32>,
        signo: libc::c_int,
    ) -> Result<()> {
        let target_pgid = master
            .process_group_leader()
            .filter(|&p| p > 1)
            .or_else(|| pid.and_then(child_pid))
            .ok_or_else(|| OxError::Io(io::Error::other("PTY child has no known PID/PGID")))?;

        // Signal the foreground process group first (`-pgid`).
        // SAFETY: `kill(-pgid, signo)` sends a POSIX signal to the process group.
        let rc = unsafe { libc::kill(-target_pgid, signo) };
        if rc == 0 {
            return Ok(());
        }

        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ESRCH)
            && let Some(child_pid) = pid.and_then(child_pid)
        {
            // Fallback to signaling the child PID directly if it hasn't formed
            // a foreground group yet.
            // SAFETY: `kill(child_pid, signo)` signals the child process.
            if unsafe { libc::kill(child_pid, signo) } == 0 {
                return Ok(());
            }
            let fallback_err = io::Error::last_os_error();
            if fallback_err.raw_os_error() == Some(libc::ESRCH) {
                return Ok(());
            }
            return Err(OxError::Io(fallback_err));
        }

        if err.raw_os_error() == Some(libc::ESRCH) {
            return Ok(());
        }
        Err(OxError::Io(err))
    }

    #[allow(unsafe_code)]
    pub(super) fn signal_process_groups(
        master: &dyn MasterPty,
        pid: Option<u32>,
        signo: libc::c_int,
    ) {
        if let Some(fg_pgid) = master.process_group_leader()
            && fg_pgid > 1
        {
            // SAFETY: Best-effort signal delivery to the PTY foreground process group.
            unsafe {
                libc::kill(-fg_pgid, signo);
            }
        }
        if let Some(p) = pid.and_then(child_pid) {
            // SAFETY: Signal only the child's session group and the child.
            unsafe {
                libc::kill(-p, signo);
                libc::kill(p, signo);
            }
        }
    }
}

#[cfg(unix)]
mod unix_spawn {
    use std::fs::OpenOptions;
    use std::io;
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::process::CommandExt;
    use std::path::Path;
    use std::process::{Child, Command, Stdio};

    use oxssh_core::{OxError, Result};

    use crate::privsep::{self, UserIdentity};

    use super::PtyCommand;

    /// Compute OpenSSH-compatible `(gid, mode)` for a Unix PTY slave device:
    /// when the `"tty"` group exists, use `(tty_gid, 0o620)` so OS `wall` and
    /// `shutdown` broadcasts can write directly to active PTYs; otherwise fall
    /// back to `(user_gid, 0o600)`.
    pub(super) fn pty_slave_gid_and_mode(user_gid: u32, tty_gid: Option<u32>) -> (u32, u32) {
        match tty_gid {
            Some(gid) => (gid, 0o620),
            None => (user_gid, 0o600),
        }
    }

    pub(super) fn configure_pty_slave_permissions(
        slave_path: &Path,
        owner_uid: u32,
        fallback_gid: u32,
    ) -> Result<()> {
        let (target_gid, target_mode) =
            pty_slave_gid_and_mode(fallback_gid, privsep::lookup_group_gid("tty"));
        privsep::chown_path(slave_path, owner_uid, target_gid)?;
        privsep::set_mode(slave_path, target_mode)?;
        Ok(())
    }

    fn configure_environment(
        cmd: &mut Command,
        identity: &UserIdentity,
        default_shell: &Path,
        env_vars: &[(String, String)],
    ) {
        if identity.uid != privsep::current_euid() || identity.uid != privsep::current_uid() {
            cmd.env_clear().env("PATH", "/usr/bin:/bin");
        }
        cmd.env("USER", &identity.username);
        cmd.env("LOGNAME", &identity.username);
        cmd.env("HOME", &identity.home_dir);
        cmd.env("SHELL", default_shell);
        for (k, v) in env_vars {
            cmd.env(k, v);
        }
    }

    #[test]
    fn cross_uid_environment_starts_clean_and_applies_explicit_values() {
        let mut identity = UserIdentity::current().unwrap();
        identity.uid = privsep::current_euid().wrapping_add(1);
        let mut cmd = Command::new("/bin/sh");
        cmd.env("DAEMON_SECRET", "private");
        configure_environment(
            &mut cmd,
            &identity,
            Path::new("/bin/sh"),
            &[("SESSION_VAR".into(), "explicit".into())],
        );
        let output = cmd
            .args(["-c", r#"printf '%s' "$DAEMON_SECRET|$PATH|$SESSION_VAR""#])
            .output()
            .unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, b"|/usr/bin:/bin|explicit");
    }

    #[allow(unsafe_code)]
    pub(super) fn spawn_with_user_drop(
        command: &PtyCommand,
        env_vars: &[(String, String)],
        cwd: Option<&Path>,
        slave_path: &Path,
        identity: &UserIdentity,
    ) -> Result<Child> {
        // When running as root, assign ownership of the PTY slave to the target
        // user and group `tty` with mode `0620` (matching OpenSSH `pty_setowner`)
        // so OS `wall`/`shutdown` broadcasts can write directly to active PTYs.
        if privsep::current_euid() == 0 {
            configure_pty_slave_permissions(slave_path, identity.uid, identity.gid)?;
        }

        let slave_file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOCTTY)
            .open(slave_path)?;
        let stdin_file = slave_file.try_clone()?;
        let stdout_file = slave_file.try_clone()?;
        let stderr_file = slave_file;

        let default_shell = if identity.shell.exists() {
            identity.shell.as_path()
        } else {
            Path::new("/bin/sh")
        };

        let mut cmd = match command {
            PtyCommand::Shell(opt_shell) => {
                let shell = opt_shell.as_deref().unwrap_or(default_shell);
                let mut c = Command::new(shell);
                let basename = shell
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("sh");
                c.arg0(format!("-{basename}"));
                c
            }
            PtyCommand::Command(cmdline) => {
                let mut c = Command::new(default_shell);
                c.args(["-c", cmdline.as_str()]);
                c
            }
            PtyCommand::Exec { program, args } => {
                let mut c = Command::new(program);
                c.args(args);
                c
            }
        };

        if let Some(dir) = cwd {
            cmd.current_dir(dir);
        } else if identity.home_dir.is_dir() {
            cmd.current_dir(&identity.home_dir);
        }

        configure_environment(&mut cmd, identity, default_shell, env_vars);

        cmd.stdin(Stdio::from(stdin_file))
            .stdout(Stdio::from(stdout_file))
            .stderr(Stdio::from(stderr_file));

        let target_uid = identity.uid;
        let target_gid = identity.gid;
        let groups = identity.drop_groups();

        // SAFETY: Closure executes in the forked child before `exec` and uses
        // exclusively async-signal-safe syscalls with zero heap allocations.
        unsafe {
            cmd.pre_exec(move || {
                for signo in [
                    libc::SIGCHLD,
                    libc::SIGHUP,
                    libc::SIGINT,
                    libc::SIGQUIT,
                    libc::SIGTERM,
                    libc::SIGALRM,
                    libc::SIGPIPE,
                ] {
                    libc::signal(signo, libc::SIG_DFL);
                }

                let empty_set: libc::sigset_t = std::mem::zeroed();
                libc::sigprocmask(libc::SIG_SETMASK, &empty_set, std::ptr::null_mut());

                if libc::setsid() == -1 {
                    return Err(io::Error::last_os_error());
                }

                #[allow(clippy::cast_lossless)]
                if libc::ioctl(0, libc::TIOCSCTTY as _, 0) == -1 {
                    return Err(io::Error::last_os_error());
                }

                privsep::close_extra_fds_pre_exec(&[0, 1, 2]);
                privsep::drop_privileges_pre_exec(target_uid, target_gid, &groups)?;
                Ok(())
            });
        }

        let child = cmd.spawn().map_err(OxError::Io)?;
        Ok(child)
    }
}

/// Query the local controlling terminal's window dimensions (including pixel
/// dimensions on Unix via `TIOCGWINSZ`, falling back to `crossterm`).
pub fn local_window_size() -> Result<WindowSize> {
    #[cfg(unix)]
    {
        if let Some(ws) = unix_winsize::query_local_winsize() {
            return Ok(ws);
        }
    }

    let (cols, rows) = crossterm::terminal::size()?;
    Ok(WindowSize {
        cols: u32::from(cols),
        rows: u32::from(rows),
        pixel_width: 0,
        pixel_height: 0,
    })
}

#[cfg(unix)]
mod unix_winsize {
    use oxssh_core::WindowSize;

    #[allow(unsafe_code)]
    pub(super) fn query_local_winsize() -> Option<WindowSize> {
        for fd in [libc::STDOUT_FILENO, libc::STDIN_FILENO, libc::STDERR_FILENO] {
            // SAFETY: `libc::winsize` is a C POD struct valid when zeroed.
            let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
            #[allow(clippy::cast_lossless)]
            // SAFETY: `TIOCGWINSZ` writes a `libc::winsize` struct to `&mut ws`.
            let rc = unsafe { libc::ioctl(fd, libc::TIOCGWINSZ as _, &mut ws) };
            if rc == 0 && ws.ws_col > 0 && ws.ws_row > 0 {
                return Some(WindowSize {
                    cols: u32::from(ws.ws_col),
                    rows: u32::from(ws.ws_row),
                    pixel_width: u32::from(ws.ws_xpixel),
                    pixel_height: u32::from(ws.ws_ypixel),
                });
            }
        }
        None
    }

    #[allow(unsafe_code)]
    pub(super) fn poll_stdin_readable(
        timeout: std::time::Duration,
    ) -> std::io::Result<Option<super::StdinPollOutcome>> {
        // If fd 0 is our controlling terminal and another process group holds
        // the foreground (e.g. under `timeout`, `make`, or a background job),
        // calling `read(0)` would deliver `SIGTTIN` and stop the process. Wait
        // passively until we are foregrounded or the caller shuts down.
        // SAFETY: `isatty`, `tcgetpgrp`, and `getpgrp` are thread-safe libc queries.
        let is_tty = unsafe { libc::isatty(libc::STDIN_FILENO) } == 1;
        if is_tty {
            // SAFETY: `tcgetpgrp` and `getpgrp` take no pointers and return pid_t.
            let fg_pgid = unsafe { libc::tcgetpgrp(libc::STDIN_FILENO) };
            let my_pgid = unsafe { libc::getpgrp() };
            if fg_pgid > 0 && fg_pgid != my_pgid {
                std::thread::sleep(timeout.min(std::time::Duration::from_millis(50)));
                return Ok(None);
            }
        }

        let mut pfd = libc::pollfd {
            fd: libc::STDIN_FILENO,
            events: libc::POLLIN,
            revents: 0,
        };
        let timeout_ms = i32::try_from(timeout.as_millis()).unwrap_or(i32::MAX);
        // SAFETY: `pfd` is a valid single-element `pollfd` struct for the duration of the call.
        let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                return Ok(None);
            }
            return Err(err);
        }
        if rc == 0 {
            return Ok(None);
        }
        if (pfd.revents & libc::POLLNVAL) != 0 {
            return Ok(Some(super::StdinPollOutcome::Hangup));
        }
        if (pfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
            // Re-check foreground ownership before handing off to `read(0)` on a TTY.
            if is_tty {
                // SAFETY: `tcgetpgrp` and `getpgrp` are read-only process queries.
                let fg_pgid = unsafe { libc::tcgetpgrp(libc::STDIN_FILENO) };
                let my_pgid = unsafe { libc::getpgrp() };
                if fg_pgid > 0 && fg_pgid != my_pgid {
                    std::thread::sleep(timeout.min(std::time::Duration::from_millis(50)));
                    return Ok(None);
                }
            }
            return Ok(Some(super::StdinPollOutcome::Readable));
        }
        Ok(None)
    }
}

/// Readiness result returned by [`poll_stdin_readable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StdinPollOutcome {
    /// Bytes or EOF are ready to read from fd 0 without blocking.
    Readable,
    /// fd 0 is invalid or closed/revoked.
    Hangup,
}

/// Wait up to `timeout` for standard input to become readable without issuing
/// a blocking `read(0)` while idle or backgrounded on a controlling TTY.
///
/// Returns `Ok(None)` when the timeout elapses with no input ready, allowing
/// caller threads to observe shutdown cleanly and avoiding `SIGTTIN` stops
/// when invoked under `timeout(1)` or non-interactive background pipelines.
pub fn poll_stdin_readable(timeout: std::time::Duration) -> std::io::Result<Option<StdinPollOutcome>> {
    #[cfg(unix)]
    {
        unix_winsize::poll_stdin_readable(timeout)
    }
    #[cfg(not(unix))]
    {
        let _ = timeout;
        Ok(Some(StdinPollOutcome::Readable))
    }
}

/// RAII guard that enables terminal raw mode on creation and restores normal
/// mode on [`Drop`].
pub struct RawModeGuard {
    active: bool,
}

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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::{Duration, timeout};

    #[cfg(unix)]
    #[tokio::test]
    async fn pty_echo_command_and_exit_code() {
        let mut pty = spawn_pty(
            PtyCommand::Exec {
                program: PathBuf::from("/bin/sh"),
                args: vec!["-c".to_owned(), "echo hello-oxssh".to_owned()],
            },
            &[],
            None,
            WindowSize::default(),
            None,
        )
        .expect("spawn_pty");

        let exit_rx = pty.wait_exit();
        let mut output = Vec::new();
        while let Ok(Some(chunk)) = timeout(Duration::from_secs(5), pty.stdout_rx.recv()).await {
            output.extend_from_slice(&chunk);
        }

        let code = timeout(Duration::from_secs(5), exit_rx)
            .await
            .expect("exit timeout")
            .expect("exit oneshot");

        let text = String::from_utf8_lossy(&output);
        assert!(
            text.contains("hello-oxssh"),
            "expected PTY output to contain 'hello-oxssh', got: {text:?}"
        );
        assert_eq!(code, 0);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn pty_cat_roundtrip_resize_and_shutdown() {
        let mut pty = spawn_pty(
            PtyCommand::Exec {
                program: PathBuf::from("/bin/sh"),
                args: vec!["-c".to_owned(), "cat".to_owned()],
            },
            &[],
            None,
            WindowSize {
                cols: 80,
                rows: 24,
                pixel_width: 0,
                pixel_height: 0,
            },
            None,
        )
        .expect("spawn_pty cat");

        pty.resize(WindowSize {
            cols: 120,
            rows: 40,
            pixel_width: 960,
            pixel_height: 640,
        })
        .await
        .expect("resize");

        pty.stdin_tx
            .send(b"ping-from-pty\n".to_vec())
            .await
            .expect("send stdin");

        let mut captured = Vec::new();
        let found = timeout(Duration::from_secs(5), async {
            while let Some(chunk) = pty.stdout_rx.recv().await {
                captured.extend_from_slice(&chunk);
                if String::from_utf8_lossy(&captured).contains("ping-from-pty") {
                    return true;
                }
            }
            false
        })
        .await
        .expect("cat output timeout");

        assert!(
            found,
            "expected 'ping-from-pty' in output, got: {:?}",
            String::from_utf8_lossy(&captured)
        );

        let exit_rx = pty.wait_exit();
        pty.shutdown().await.expect("shutdown");
        let _code = timeout(Duration::from_secs(5), exit_rx)
            .await
            .expect("shutdown exit timeout")
            .expect("exit oneshot");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn pty_spawn_with_user_drop_to_self() {
        let me = UserIdentity::current().expect("current user");
        let mut pty = spawn_pty(
            PtyCommand::Command("echo dropped-ok".to_owned()),
            &[("OXSSH_TEST_ENV".to_owned(), "42".to_owned())],
            None,
            WindowSize::default(),
            Some(me),
        )
        .expect("spawn_pty with self user_drop");

        let exit_rx = pty.wait_exit();
        let mut output = Vec::new();
        while let Ok(Some(chunk)) = timeout(Duration::from_secs(5), pty.stdout_rx.recv()).await {
            output.extend_from_slice(&chunk);
        }
        let code = timeout(Duration::from_secs(5), exit_rx)
            .await
            .expect("exit timeout")
            .expect("exit oneshot");
        assert!(
            String::from_utf8_lossy(&output).contains("dropped-ok"),
            "unexpected output: {:?}",
            String::from_utf8_lossy(&output)
        );
        assert_eq!(code, 0);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn pty_nonzero_exit_code_and_signal_termination() {
        let pty = spawn_pty(
            PtyCommand::Exec {
                program: PathBuf::from("/bin/sh"),
                args: vec!["-c".to_owned(), "exit 42".to_owned()],
            },
            &[],
            None,
            WindowSize::default(),
            None,
        )
        .expect("spawn exit 42");
        let code = timeout(Duration::from_secs(5), pty.wait_exit())
            .await
            .expect("exit timeout")
            .expect("exit oneshot");
        assert_eq!(code, 42);

        // Verify send_signal("TERM") terminates a long-running child promptly.
        let pty_sleep = spawn_pty(
            PtyCommand::Exec {
                program: PathBuf::from("/bin/sh"),
                args: vec!["-c".to_owned(), "sleep 30".to_owned()],
            },
            &[],
            None,
            WindowSize::default(),
            None,
        )
        .expect("spawn sleep");
        let exit_rx = pty_sleep.wait_exit();
        tokio::time::sleep(Duration::from_millis(50)).await;
        pty_sleep.send_signal("TERM").await.expect("send TERM");
        let term_code = timeout(Duration::from_secs(5), exit_rx)
            .await
            .expect("TERM exit timeout")
            .expect("exit oneshot");
        assert_ne!(term_code, 0);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn pty_user_drop_closes_extra_inherited_fds() {
        use std::os::unix::io::AsRawFd;

        // Open a regular file in the parent (default std::fs::File sets CLOEXEC,
        // so duplicate it with `dup` which clears CLOEXEC to ensure
        // `close_extra_fds_pre_exec` actively closes non-CLOEXEC FDs!).
        let devnull = std::fs::File::open("/dev/null").expect("open /dev/null");
        #[allow(unsafe_code)]
        // SAFETY: `dup` duplicates a valid open file descriptor.
        let leaked_fd = unsafe { libc::dup(devnull.as_raw_fd()) };
        assert!(leaked_fd > 2);

        let me = UserIdentity::current().expect("current user");
        let fd_path = if cfg!(target_os = "linux") {
            format!("/proc/self/fd/{leaked_fd}")
        } else {
            format!("/dev/fd/{leaked_fd}")
        };
        let cmd = format!("test ! -e {fd_path} && echo FD_CLOSED");
        let mut pty = spawn_pty(
            PtyCommand::Command(cmd),
            &[],
            None,
            WindowSize::default(),
            Some(me),
        )
        .expect("spawn_pty");

        #[allow(unsafe_code)]
        // SAFETY: Closing our duplicated descriptor in the parent after spawn.
        unsafe {
            libc::close(leaked_fd);
        }

        let exit_rx = pty.wait_exit();
        let mut output = Vec::new();
        while let Ok(Some(chunk)) = timeout(Duration::from_secs(5), pty.stdout_rx.recv()).await {
            output.extend_from_slice(&chunk);
        }
        let code = timeout(Duration::from_secs(5), exit_rx)
            .await
            .expect("exit timeout")
            .expect("oneshot");
        assert_eq!(code, 0);
        assert!(
            String::from_utf8_lossy(&output).contains("FD_CLOSED"),
            "child should not inherit extra parent FD {leaked_fd}, got: {:?}",
            String::from_utf8_lossy(&output)
        );
    }

    #[cfg(unix)]
    #[test]
    fn parse_ssh_signal_names() {
        assert_eq!(unix_signals::parse_signal_name("TERM").unwrap(), libc::SIGTERM);
        assert_eq!(unix_signals::parse_signal_name("SIGINT").unwrap(), libc::SIGINT);
        assert_eq!(unix_signals::parse_signal_name("hup").unwrap(), libc::SIGHUP);
        assert!(unix_signals::parse_signal_name("BOGUS").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn pty_slave_tty_group_and_mode_selection() {
        assert_eq!(unix_spawn::pty_slave_gid_and_mode(1000, Some(5)), (5, 0o620));
        assert_eq!(unix_spawn::pty_slave_gid_and_mode(1000, None), (1000, 0o600));
        // Verify getgrnam_r returns cleanly for a missing group without panicking.
        assert_eq!(
            crate::privsep::lookup_group_gid("oxssh_nonexistent_group_xyz_99999"),
            None
        );
    }
}
