//! A session supervisor opens PAM before spawning the actual user process.
//! The daemon never runs session modules on its Tokio runtime. A dedicated
//! Unix socket carries the launch plan independently of PTY or piped stdio.
use std::{
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
};

use oxssh_config::EffectiveServerConfig;
use oxssh_core::{OxError, Result, WindowSize};
use oxssh_platform::{AsyncPty, PtyCommand, UserIdentity};
use oxssh_session::{
    SessionCommand, SessionConfig, SessionHolder, SessionHolderHandle, SessionProcess,
};
use serde::{Deserialize, Serialize};
#[cfg(target_os = "linux")]
use std::time::Duration;
use tokio::process::Child;

use crate::{SpawnCommandSpec, UserAccountSummary};

#[cfg(target_os = "linux")]
mod linux;

#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Login {
    account: UserAccountSummary,
    peer: IpAddr,
}

impl Login {
    pub(crate) fn for_user(
        effective: &EffectiveServerConfig,
        account: &UserAccountSummary,
        peer: Option<SocketAddr>,
    ) -> Option<Self> {
        effective.use_pam.then(|| {
            Self::new(
                account,
                peer.map(|peer| peer.ip())
                    .unwrap_or_else(|| std::net::Ipv4Addr::LOCALHOST.into()),
            )
        })
    }

    pub(crate) fn new(account: &UserAccountSummary, peer: IpAddr) -> Self {
        Self {
            account: account.clone(),
            peer,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Launch {
    login: Login,
    command: SpawnCommandSpec,
    cwd: Option<PathBuf>,
    env: Vec<(String, String)>,
    tty: Option<String>,
    #[serde(default)]
    root_sftp: bool,
}

impl Login {
    fn plan(
        &self,
        command: SpawnCommandSpec,
        env: &[(String, String)],
        cwd: Option<&Path>,
    ) -> Launch {
        Launch {
            login: self.clone(),
            command,
            env: env.to_vec(),
            cwd: cwd.map(PathBuf::from),
            tty: None,
            root_sftp: false,
        }
    }
}

pub(crate) struct Pending {
    #[cfg(target_os = "linux")]
    socket: tokio::net::UnixStream,
    plan: Launch,
}

impl Pending {
    pub(crate) async fn finish(mut self) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            tokio::time::timeout(Duration::from_secs(8), async {
                crate::write_framed(&mut self.socket, &self.plan).await?;
                if self.socket.read_u8().await? != 1 {
                    return Err(OxError::PermissionDenied("PAM session rejected".into()));
                }
                // Do not execute if the daemon abandoned the request during PAM.
                self.socket.write_all(&[1]).await?;
                Ok(())
            })
            .await
            .map_err(|_| OxError::Timeout("PAM session timed out".into()))?
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = &mut self.plan;
            Err(OxError::Unsupported("PAM session requires Linux".into()))
        }
    }
}

pub(crate) fn spawn_sftp(login: Login) -> Result<(Child, Pending)> {
    let cmd = SpawnCommandSpec::Exec {
        program: std::env::current_exe()?,
        args: vec!["--sftp-worker".to_owned()],
    };
    let mut plan = login.plan(cmd, &[], Some(Path::new("/")));
    plan.root_sftp = login.account.uid == 0;
    pipe(plan)
}

fn pipe(plan: Launch) -> Result<(Child, Pending)> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt;
        use std::process::Stdio;
        let (mut cmd, socket) = linux::worker()?;
        cmd.process_group(0);
        let child = tokio::process::Command::from(cmd)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        Ok((child, Pending { socket, plan }))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = plan;
        Err(OxError::Unsupported("PAM session requires Linux".into()))
    }
}

async fn start_pipe(plan: Launch) -> Result<Child> {
    let (mut child, pending) = pipe(plan)?;
    if let Err(error) = pending.finish().await {
        let _ = child.kill().await;
        return Err(error);
    }
    Ok(child)
}

pub(crate) async fn piped(
    login: Option<&Login>,
    command: Option<&str>,
    env: &[(String, String)],
    cwd: Option<&Path>,
    user_drop: Option<&UserIdentity>,
) -> Result<Child> {
    if let Some(login) = login {
        let cmd = command
            .map(|s| SpawnCommandSpec::Command(s.into()))
            .unwrap_or(SpawnCommandSpec::Shell(None));
        start_pipe(login.plan(cmd, env, cwd)).await
    } else {
        crate::backend::spawn_piped_command(command, env, cwd, user_drop)
    }
}

pub(crate) async fn pty(
    login: Option<&Login>,
    command: PtyCommand,
    env: &[(String, String)],
    cwd: Option<&Path>,
    size: WindowSize,
    user_drop: Option<UserIdentity>,
) -> Result<AsyncPty> {
    let Some(login) = login else {
        return oxssh_platform::spawn_pty(command, env, cwd, size, user_drop);
    };
    #[cfg(target_os = "linux")]
    {
        let cmd = match command {
            PtyCommand::Shell(shell) => SpawnCommandSpec::Shell(shell),
            PtyCommand::Command(cmd) => SpawnCommandSpec::Command(cmd),
            PtyCommand::Exec { program, args } => SpawnCommandSpec::Exec { program, args },
        };
        let mut plan = login.plan(cmd, env, cwd);
        let (cmd, socket) = linux::worker()?;
        let pty = oxssh_platform::pty::session_helper::spawn_with_pty(
            cmd,
            &login.account.to_user_identity(),
            size,
        )?;
        plan.tty = Some(
            pty.tty_name()
                .and_then(Path::to_str)
                .ok_or_else(|| OxError::Config("missing PAM tty".into()))?
                .into(),
        );
        if let Err(error) = (Pending { socket, plan }).finish().await {
            let _ = pty.shutdown().await;
            return Err(error);
        }
        Ok(pty)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = login;
        Err(OxError::Unsupported("PAM session requires Linux".into()))
    }
}

pub(crate) async fn holder(
    cfg: SessionConfig,
    cmd: SessionCommand,
    login: Option<Login>,
) -> Result<SessionHolderHandle> {
    let Some(login) = login else {
        return SessionHolder::spawn(cfg, cmd);
    };
    let bound_nested = oxssh_session::bind_nested_socket(&cfg)?;
    let (proc, size) = match cmd {
        SessionCommand::Pty {
            command,
            size,
            env,
            cwd,
            user_drop,
        } => {
            let pty = pty(Some(&login), command, &env, cwd.as_deref(), size, user_drop).await?;
            (SessionProcess::Pty(pty), Some(size))
        }
        SessionCommand::Piped {
            program,
            args,
            env,
            cwd,
            ..
        } => {
            let cmd = SpawnCommandSpec::Exec { program, args };
            let child = start_pipe(login.plan(cmd, &env, cwd.as_deref())).await?;
            (SessionProcess::Piped(child), None)
        }
        SessionCommand::PipedShell {
            command, env, cwd, ..
        } => {
            let child =
                start_pipe(login.plan(SpawnCommandSpec::Command(command), &env, cwd.as_deref()))
                    .await?;
            (SessionProcess::Piped(child), None)
        }
    };
    SessionHolder::spawn_with_process_size_and_nested(cfg, proc, size, bound_nested)
}

/// Give a PAM supervisor a chance to reap and close credentials after the
/// command receives SIGTERM. Bound the grace period for unresponsive commands.
pub(crate) async fn stop(child: &mut Child, _pam: bool) {
    #[cfg(target_os = "linux")]
    if _pam
        && oxssh_platform::pty::session_helper::stop_group(child).is_ok()
        && matches!(
            tokio::time::timeout(Duration::from_secs(1), child.wait()).await,
            Ok(Ok(_))
        )
    {
        return;
    }
    let _ = child.kill().await;
}

#[doc(hidden)]
pub fn run_worker() -> Result<i32> {
    #[cfg(target_os = "linux")]
    {
        linux::run()
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(OxError::Unsupported("PAM session requires Linux".into()))
    }
}
