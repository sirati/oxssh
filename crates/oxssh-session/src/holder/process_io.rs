use super::*;

impl ProcessIo {
    pub(super) fn from_process(proc: SessionProcess) -> Self {
        match proc {
            SessionProcess::Pty(pty) => {
                let (stdin_tx, stdout_rx, ctrl) = pty.into_parts();
                let exit_rx = ctrl.wait_exit();
                Self {
                    stdin_tx,
                    output_rx: ProcessOutputRx::Pty(stdout_rx),
                    exit_rx,
                    control: ProcessControl::Pty(ctrl),
                }
            }
            SessionProcess::Piped(mut child) => {
                let (stdin_tx, mut stdin_rx) = mpsc::channel::<Vec<u8>>(128);
                let (output_tx, output_rx) = mpsc::channel::<(bool, Vec<u8>)>(128);
                let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<PipedCtrlCmd>(16);
                let (exit_tx, exit_rx) = oneshot::channel::<i32>();

                if let Some(mut child_stdin) = child.stdin.take() {
                    tokio::spawn(async move {
                        while let Some(data) = stdin_rx.recv().await {
                            if child_stdin.write_all(&data).await.is_err() {
                                break;
                            }
                            if child_stdin.flush().await.is_err() {
                                break;
                            }
                        }
                        let _ = child_stdin.shutdown().await;
                    });
                }

                if let Some(mut child_stdout) = child.stdout.take() {
                    let tx = output_tx.clone();
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 8192];
                        loop {
                            match child_stdout.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    if tx.send((false, buf[..n].to_vec())).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    });
                }

                if let Some(mut child_stderr) = child.stderr.take() {
                    let tx = output_tx.clone();
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 8192];
                        loop {
                            match child_stderr.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    if tx.send((true, buf[..n].to_vec())).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    });
                }
                drop(output_tx);

                // Single-owner piped child monitor & controller (zero locks).
                tokio::spawn(async move {
                    let mut exit_tx = Some(exit_tx);
                    loop {
                        tokio::select! {
                            status = child.wait() => {
                                let code = match status {
                                    Ok(s) => s.code().unwrap_or(-1),
                                    Err(_) => -1,
                                };
                                if let Some(tx) = exit_tx.take() {
                                    let _ = tx.send(code);
                                }
                                // Drain any pending shutdown/signal requests cleanly.
                                while let Some(cmd) = ctrl_rx.recv().await {
                                    match cmd {
                                        PipedCtrlCmd::Signal { reply, .. }
                                        | PipedCtrlCmd::Shutdown { reply } => {
                                            let _ = reply.send(Ok(()));
                                        }
                                    }
                                }
                                break;
                            }
                            cmd = ctrl_rx.recv() => {
                                match cmd {
                                    Some(PipedCtrlCmd::Signal { signal, reply }) => {
                                        let upper = signal.trim().to_ascii_uppercase();
                                        let bare = upper.strip_prefix("SIG").unwrap_or(&upper);
                                        let res = match bare {
                                            "KILL" | "TERM" | "INT" | "HUP" | "QUIT" | "ABRT" => {
                                                child.start_kill().map_err(OxError::Io)
                                            }
                                            _ => Err(OxError::Unsupported(format!(
                                                "signal '{signal}' is only supported on PTY sessions"
                                            ))),
                                        };
                                        let _ = reply.send(res);
                                    }
                                    Some(PipedCtrlCmd::Shutdown { reply }) => {
                                        let res = child.kill().await.map_err(OxError::Io);
                                        let code = child
                                            .wait()
                                            .await
                                            .ok()
                                            .and_then(|s| s.code())
                                            .unwrap_or(-1);
                                        if let Some(tx) = exit_tx.take() {
                                            let _ = tx.send(code);
                                        }
                                        let _ = reply.send(res);
                                        break;
                                    }
                                    None => {
                                        let _ = child.kill().await;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                });

                Self {
                    stdin_tx,
                    output_rx: ProcessOutputRx::Piped(output_rx),
                    exit_rx,
                    control: ProcessControl::Piped(ctrl_tx),
                }
            }
        }
    }
}

/// Populate Linux user session runtime defaults (`XDG_RUNTIME_DIR` and
/// `DBUS_SESSION_BUS_ADDRESS`) when unset, mirroring `pam_systemd` in OpenSSH.
///
/// On Linux:
/// - If `XDG_RUNTIME_DIR` is unset and `/run/user/{uid}` exists as a directory
///   (not a symlink) owned by `uid`, sets `XDG_RUNTIME_DIR=/run/user/{uid}`.
/// - If `DBUS_SESSION_BUS_ADDRESS` is unset and `/run/user/{uid}/bus` exists as
///   a Unix socket (not a symlink) owned by `uid`, sets
///   `DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{uid}/bus`.
///
/// No-op on non-Linux platforms. Zero `unsafe` code, zero locks.
pub fn apply_linux_user_runtime_env(env: &mut Vec<(String, String)>, uid: u32) {
    #[cfg(target_os = "linux")]
    {
        let same_user = oxssh_platform::current_euid() == uid;
        let inherited_xdg =
            same_user && std::env::var_os("XDG_RUNTIME_DIR").is_some_and(|v| !v.is_empty());
        let inherited_dbus = same_user
            && std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some_and(|v| !v.is_empty());
        apply_linux_user_runtime_env_with_base(
            env,
            uid,
            Path::new("/run/user"),
            inherited_xdg,
            inherited_dbus,
        );
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (env, uid);
    }
}
