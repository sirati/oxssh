use super::*;

pub(super) async fn run_pty_control_actor(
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
                let res = master.resize(to_pty_size(size)).map_err(|err| {
                    OxError::Io(std::io::Error::other(format!("PTY resize failed: {err}")))
                });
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

pub(super) fn inspect_pty_foreground_process(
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

pub(super) async fn shutdown_pty_child(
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

pub(super) fn send_signal_to_pty(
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
        let normalized = signal_name.trim().to_ascii_uppercase();
        let normalized = normalized.strip_prefix("SIG").unwrap_or(&normalized);
        match normalized {
            "HUP" | "INT" | "QUIT" | "ABRT" | "TERM" | "KILL" => killer.kill().map_err(OxError::Io),
            _ => Err(OxError::Unsupported(format!(
                "POSIX signal '{signal_name}' is not supported on Windows"
            ))),
        }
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

/// Wait up to `timeout` for standard input to become readable without issuing
/// a blocking `read(0)` while idle or backgrounded on a controlling TTY.
///
/// Returns `Ok(None)` when the timeout elapses with no input ready, allowing
/// caller threads to observe shutdown cleanly and avoiding `SIGTTIN` stops
/// when invoked under `timeout(1)` or non-interactive background pipelines.
pub fn poll_stdin_readable(
    timeout: std::time::Duration,
) -> std::io::Result<Option<StdinPollOutcome>> {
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
