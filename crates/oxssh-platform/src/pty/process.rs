use super::*;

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

pub(super) fn to_pty_size(size: WindowSize) -> PtySize {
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

    let child: Box<dyn Child + Send + Sync> = {
        #[cfg(unix)]
        {
            if let Some(identity) = user_drop {
                let slave_path = tty_name.as_deref().ok_or_else(|| {
                    OxError::Io(std::io::Error::other(
                        "failed to determine PTY slave device path for privilege drop",
                    ))
                })?;
                let spawned = unix_spawn::spawn_with_user_drop(
                    &command, env_vars, cwd, slave_path, &identity,
                )?;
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

    drive_child(pair.master, child, tty_name)
}

pub(super) fn drive_child(
    master: Box<dyn MasterPty + Send>,
    mut child: Box<dyn Child + Send + Sync>,
    tty_name: Option<PathBuf>,
) -> Result<AsyncPty> {
    let pid = child.process_id();
    let killer = child.clone_killer();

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

pub(super) fn build_portable_command(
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
