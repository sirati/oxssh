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
    spawn_with_peer(cfg, req, login, login.map(|l| l.peer.ip()), None).await
}

impl PrivsepAuthHandle {
    pub(crate) async fn spawn_user_session(
        &self,
        req: SpawnSessionRequest,
        peer: IpAddr,
        expected: &UserAccountSummary,
    ) -> Result<SpawnedSessionInfo> {
        // Only the in-process runtime calls this. Remote IPC callers obtain
        // their peer from a checked, parent-owned login grant.
        let cfg = self
            .authority
            .as_ref()
            .ok_or_else(|| OxError::PermissionDenied("missing launch authority".into()))?;
        spawn_with_peer(cfg, req, None, Some(peer), Some(expected)).await
    }
}

async fn spawn_with_peer(
    cfg: &InProcessPrivsepConfig,
    req: SpawnSessionRequest,
    login: Option<&exec_grants::Login>,
    peer: Option<IpAddr>,
    expected: Option<&UserAccountSummary>,
) -> Result<SpawnedSessionInfo> {
    let account = crate::auth::resolve_user_account(
        &req.username,
        cfg.single_user,
        cfg.overrides.allow_virtual_users,
    )?;

    if expected.is_some_and(|expected| expected != &account) {
        return Err(OxError::PermissionDenied("session account changed".into()));
    }
    if let Some(login) = login {
        login.check_binding(cfg, &account)?;
    }
    let pam_peer = if cfg.config_rx.borrow().use_pam {
        Some(peer.ok_or_else(|| OxError::PermissionDenied("missing PAM peer".into()))?)
    } else {
        None
    };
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
            nested_sock_path: req.nested_sock_path.clone(),
            nested_sock_dir: req.nested_sock_dir.clone(),
        };

        return launch_holder(&exe, &cfg.sessions_dir, launch_spec, pam_peer).await;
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
    let pam = pam_peer.map(|ip| crate::pam_exec::Login::new(&account, ip));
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
        nested_sock_path: req.nested_sock_path,
        nested_sock_dir: req.nested_sock_dir,
        nested_peer_uid: Some(account.uid),
        nested_peer_gid: Some(account.gid),
    };

    let handle = crate::pam_exec::holder(sess_cfg, cmd, pam).await?;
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

#[derive(Deserialize)]
#[serde(untagged)]
pub(super) enum HolderInput {
    Pam(SessionHolderLaunchSpec, IpAddr),
    Plain(SessionHolderLaunchSpec),
}

impl HolderInput {
    pub(super) fn split(self) -> (SessionHolderLaunchSpec, Option<IpAddr>) {
        match self {
            Self::Pam(spec, peer) => (spec, Some(peer)),
            Self::Plain(spec) => (spec, None),
        }
    }
}

mod launch;
use launch::launch_holder;
pub use launch::spawn_detached_holder_subprocess;
