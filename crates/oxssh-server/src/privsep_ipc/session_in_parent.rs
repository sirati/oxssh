use super::*;

pub(super) fn build_session_command(
    spec: &SpawnCommandSpec,
    pty: Option<&SpawnPtySpec>,
    env: Vec<(String, String)>,
    cwd: Option<PathBuf>,
    user_drop: Option<UserIdentity>,
) -> SessionCommand {
    if let Some(pty_spec) = pty {
        let mut final_env = env;
        if !pty_spec.term.is_empty()
            && !final_env
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("TERM"))
        {
            final_env.push(("TERM".to_owned(), pty_spec.term.clone()));
        }
        let pty_cmd = match spec {
            SpawnCommandSpec::Shell(shell) => PtyCommand::Shell(shell.clone()),
            SpawnCommandSpec::Command(cmd) => PtyCommand::Command(cmd.clone()),
            SpawnCommandSpec::Exec { program, args } => PtyCommand::Exec {
                program: program.clone(),
                args: args.clone(),
            },
        };
        SessionCommand::Pty {
            command: pty_cmd,
            size: pty_spec.size,
            env: final_env,
            cwd,
            user_drop,
        }
    } else {
        match spec {
            SpawnCommandSpec::Shell(shell) => {
                let prog = shell.clone().unwrap_or_else(|| {
                    #[cfg(unix)]
                    {
                        PathBuf::from("/bin/sh")
                    }
                    #[cfg(windows)]
                    {
                        std::env::var_os("ComSpec")
                            .map(PathBuf::from)
                            .unwrap_or_else(|| PathBuf::from("cmd.exe"))
                    }
                });
                SessionCommand::Piped {
                    program: prog,
                    args: Vec::new(),
                    env,
                    cwd,
                    user_drop,
                }
            }
            SpawnCommandSpec::Command(cmd) => SessionCommand::PipedShell {
                command: cmd.clone(),
                env,
                cwd,
                user_drop,
            },
            SpawnCommandSpec::Exec { program, args } => SessionCommand::Piped {
                program: program.clone(),
                args: args.clone(),
                env,
                cwd,
                user_drop,
            },
        }
    }
}

pub(super) async fn spawn_session_in_parent(
    cfg: &InProcessPrivsepConfig,
    req: SpawnSessionRequest,
    login: Option<&exec_grants::Login>,
) -> Result<SpawnedSessionInfo> {
    let account = crate::auth::resolve_user_account(
        &req.username,
        cfg.single_user,
        cfg.overrides.allow_virtual_users,
    )?;

    if let Some(login) = login {
        login.check_binding(cfg, &account)?;
    }
    let session_id = match req.session_id {
        Some(id) => id,
        None => generate_session_id()?,
    };
    let resume_secret = match req.resume_secret {
        Some(s) => s,
        None => generate_resume_secret()?,
    };
    let ring_capacity = if req.ring_capacity == 0 {
        DEFAULT_SESSION_RING_BYTES
    } else {
        req.ring_capacity
    };
    let cwd = req.cwd.or_else(|| {
        if account.home_dir.is_dir() {
            Some(account.home_dir.clone())
        } else {
            None
        }
    });

    let mut session_env = req.env;
    apply_linux_user_runtime_env(&mut session_env, account.uid);

    let use_ipc = req.persist || req.require_ipc;
    if use_ipc {
        oxssh_platform::create_private_dir(&cfg.sessions_dir)?;
    }

    // Subprocess `--session-holder` mode (for real `oxsshd` daemon restarts & user privilege drop).
    if cfg.use_subprocess_holders && use_ipc {
        let exe = match &cfg.holder_executable {
            Some(p) => p.clone(),
            None => std::env::current_exe().map_err(|e| {
                OxError::Io(std::io::Error::other(format!(
                    "failed to resolve oxsshd binary path for --session-holder: {e}"
                )))
            })?,
        };

        let launch_spec = SessionHolderLaunchSpec {
            session_id,
            resume_secret: resume_secret.clone(),
            name: req.name.clone(),
            username: account.username.clone(),
            command: req.command.clone(),
            pty: req.pty.clone(),
            env: session_env,
            cwd: cwd.clone(),
            idle_timeout_secs: req.idle_timeout_secs,
            ring_capacity,
            account: account.clone(),
            expected_peer_uid: Some(current_euid()),
            enable_direct_survival: req.persist,
            survival_bind_ip: req.survival_bind_ip,
            require_post_quantum: req.require_post_quantum,
        };

        return spawn_detached_holder_subprocess(&exe, &cfg.sessions_dir, launch_spec).await;
    }

    // In-process `SessionHolder` mode (still binds IPC socket in `sessions_dir` when `use_ipc == true`
    // so restarting an in-process `RunningServer` or a privsep network child attaches over IPC!).
    let user_drop = if current_euid() == 0 && account.uid != 0 {
        Some(account.to_user_identity())
    } else {
        None
    };

    let cmd = build_session_command(&req.command, req.pty.as_ref(), session_env, cwd, user_drop);
    let label = cmd.display_label();
    let sess_cfg = SessionConfig {
        owner: req.persist.then_some(account.username),
        session_id,
        resume_secret: resume_secret.clone(),
        name: req.name,
        command_label: label,
        ring_capacity,
        idle_timeout: effective_session_idle_timeout(req.idle_timeout_secs),
        ipc_dir: if use_ipc {
            Some(cfg.sessions_dir.clone())
        } else {
            None
        },
        expected_peer_uid: Some(current_euid()),
    };

    let handle = SessionHolder::spawn(sess_cfg, cmd)?;
    let ipc_path = handle.ipc_path().map(Path::to_path_buf);

    Ok(SpawnedSessionInfo {
        session_id,
        resume_secret,
        ipc_path,
        direct_endpoint: None,
        relay: None,
        local_handle: Some(handle),
    })
}

/// Spawn a detached `oxsshd --session-holder` OS child process that survives daemon restarts.
pub async fn spawn_detached_holder_subprocess(
    oxsshd_exe: &Path,
    sessions_dir: &Path,
    spec: SessionHolderLaunchSpec,
) -> Result<SpawnedSessionInfo> {
    oxssh_platform::create_private_dir(sessions_dir)?;

    let mut holder = Command::new(oxsshd_exe);
    #[cfg(unix)]
    holder
        .env_clear()
        .env("PATH", "/run/current-system/sw/bin:/usr/bin:/bin");
    let mut child = holder
        .arg("--session-holder")
        .arg("--sessions-dir")
        .arg(sessions_dir)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| {
            OxError::Io(std::io::Error::other(format!(
                "failed to spawn --session-holder '{}': {e}",
                oxsshd_exe.display()
            )))
        })?;

    let mut child_stdin = child
        .stdin
        .take()
        .ok_or_else(|| OxError::Io(std::io::Error::other("session-holder stdin missing")))?;
    let mut child_stdout = child
        .stdout
        .take()
        .ok_or_else(|| OxError::Io(std::io::Error::other("session-holder stdout missing")))?;

    let resume_secret = spec.resume_secret.clone();
    write_framed(&mut child_stdin, &spec).await?;
    drop(child_stdin);

    let ready: SessionHolderReady =
        tokio::time::timeout(SESSION_HOLDER_READY_TIMEOUT, read_framed(&mut child_stdout))
            .await
            .map_err(|_| OxError::Timeout("timed out waiting for --session-holder ready".into()))??
            .ok_or_else(|| {
                OxError::Protocol("--session-holder exited before signaling ready".into())
            })?;

    drop(child_stdout);

    if !ready.ok {
        return Err(OxError::Protocol(
            ready
                .error
                .unwrap_or_else(|| "--session-holder failed to initialize".into()),
        ));
    }

    // Reap child in background only when it eventually exits (do NOT kill on drop!).
    tokio::spawn(async move {
        let _ = child.wait().await;
    });

    Ok(SpawnedSessionInfo {
        session_id: ready.session_id,
        resume_secret,
        ipc_path: ready.ipc_path,
        direct_endpoint: ready.direct_endpoint,
        relay: None,
        local_handle: None,
    })
}
