//! Ordinary SFTP for a root daemon serving another UID. Only the worker opens files.

use std::{io, path::PathBuf, process::Stdio, time::Duration};

use oxssh_config::{EffectiveServerConfig, ServerConfig};
use oxssh_core::{OxError, Result};
use oxssh_platform::{current_euid, current_uid};
use serde::{Deserialize, Serialize};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    process::{Child, Command},
    time::timeout,
};

use crate::{UserAccountSummary, build_internal_sftp_server, read_framed, write_framed};

const READY: u8 = 1;
const GRACE: Duration = Duration::from_secs(10);

// Keep the effective config, credentials and supplementary group list out of IPC.
#[derive(Serialize, Deserialize)]
struct Policy {
    cmd: String,
    jail: Option<PathBuf>,
    username: String,
    home_dir: PathBuf,
    uid: u32,
    gid: u32,
}

pub(crate) struct SftpWorker {
    child: Child,
    policy: Policy,
    ready: bool,
    login: Option<crate::pam_exec::Pending>,
}

impl Policy {
    fn new(cmd: &str, eff: &EffectiveServerConfig, account: &UserAccountSummary) -> Self {
        Self {
            cmd: cmd.into(),
            jail: eff.chroot_directory.clone(),
            username: account.username.clone(),
            home_dir: account.home_dir.clone(),
            uid: account.uid,
            gid: account.gid,
        }
    }
}

impl SftpWorker {
    pub(crate) fn spawn(
        cmd: &str,
        eff: &EffectiveServerConfig,
        account: &UserAccountSummary,
        login: Option<crate::pam_exec::Login>,
    ) -> Result<Self> {
        if eff.use_pam {
            if account.uid == 0
                && (!eff.login_allowed
                    || account.username != "root"
                    || eff.permit_root_login == oxssh_config::PermitRootLogin::No)
            {
                return Err(OxError::PermissionDenied("root SFTP disabled".into()));
            }
            let login =
                login.ok_or_else(|| OxError::PermissionDenied("missing SFTP PAM launch".into()))?;
            let (child, pending) = crate::pam_exec::spawn_sftp(login)?;
            return Ok(Self {
                child,
                policy: Policy::new(cmd, eff, account),
                ready: false,
                login: Some(pending),
            });
        }
        Self::spawn_with_binary(std::env::current_exe()?, cmd, eff, account)
    }

    fn spawn_with_binary(
        binary: PathBuf,
        cmd: &str,
        eff: &EffectiveServerConfig,
        account: &UserAccountSummary,
    ) -> Result<Self> {
        if !cfg!(unix) || current_euid() != 0 || account.uid == 0 {
            return Err(OxError::PermissionDenied(
                "invalid SFTP worker identity".into(),
            ));
        }
        let mut command = Command::new(binary);
        command
            .arg("--sftp-worker")
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        oxssh_platform::configure_command_user_drop(
            command.as_std_mut(),
            &account.to_user_identity(),
        );
        Ok(Self {
            child: command.spawn()?,
            ready: false,
            login: None,
            policy: Policy::new(cmd, eff, account),
        })
    }

    pub(crate) async fn prepare(&mut self) -> Result<()> {
        if self.ready {
            return Ok(());
        }
        if let Some(pending) = self.login.take() {
            pending.finish().await?;
        }
        let input = self
            .child
            .stdin
            .as_mut()
            .ok_or_else(|| io::Error::other("missing worker stdin"))?;
        let output = self
            .child
            .stdout
            .as_mut()
            .ok_or_else(|| io::Error::other("missing worker stdout"))?;
        timeout(GRACE, async {
            write_framed(input, &self.policy).await?;
            if output.read_u8().await? != READY {
                return Err(OxError::Protocol("invalid SFTP worker handshake".into()));
            }
            Ok(())
        })
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;

        self.ready = true;
        Ok(())
    }

    pub(crate) async fn serve<S: AsyncRead + AsyncWrite + Unpin>(self, stream: S) -> Result<()> {
        let (reader, writer) = tokio::io::split(stream);
        self.serve_split(reader, writer).await
    }

    pub(crate) async fn serve_split<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
        mut self,
        mut reader: R,
        mut writer: W,
    ) -> Result<()> {
        self.prepare().await?;
        let mut input = self
            .child
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("missing worker stdin"))?;
        let mut output = self
            .child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("missing worker stdout"))?;
        // Both pipes must make progress under backpressure. Dropping this future
        // drops the child with kill_on_drop, including during setup and drain.
        {
            let download = tokio::io::copy(&mut output, &mut writer);
            tokio::pin!(download);
            tokio::select! {
                result = tokio::io::copy(&mut reader, &mut input) => {
                    result?;
                    drop(input);
                    timeout(GRACE, download).await.map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
                }
                result = &mut download => {
                    result?;
                    drop(input);
                }
            }
        }
        let status = timeout(GRACE, self.child.wait())
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        if !status.success() {
            return Err(OxError::Protocol("SFTP worker failed".into()));
        }
        timeout(GRACE, writer.shutdown())
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        Ok(())
    }
}

#[cfg(unix)]
fn verify_identity(uid: u32, gid: u32) -> Result<()> {
    // A socket pair created after exec reports our own kernel credentials,
    // independent of NSS, environment variables and the supplied policy.
    let (socket, _peer) = tokio::net::UnixStream::pair()?;
    let creds = socket.peer_cred()?;
    if uid == 0
        || uid != current_uid()
        || uid != current_euid()
        || uid != creds.uid()
        || gid != creds.gid()
    {
        return Err(OxError::PermissionDenied(
            "SFTP worker identity mismatch".into(),
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn verify_identity(_: u32, _: u32) -> Result<()> {
    Err(OxError::PermissionDenied(
        "SFTP worker requires Unix".into(),
    ))
}

/// Private subprocess entry point. Never run the daemon's config or auth setup here.
#[doc(hidden)]
pub async fn run() -> Result<()> {
    if current_uid() == 0 || current_euid() == 0 {
        return Err(OxError::PermissionDenied(
            "refusing root SFTP worker".into(),
        ));
    }
    run_stdio(tokio::io::stdin(), tokio::io::stdout()).await
}

async fn run_stdio(
    mut input: impl AsyncRead + Unpin,
    output: impl AsyncWrite + Unpin,
) -> Result<()> {
    let policy: Policy = read_framed(&mut input)
        .await?
        .ok_or_else(|| OxError::Protocol("missing SFTP worker policy".into()))?;
    verify_identity(policy.uid, policy.gid)?;
    serve_policy(policy, input, output).await
}

// The standalone --sftp-worker path always refuses root. An already authorized
// root login serves SFTP inside its isolated PAM supervisor, never the daemon.
#[cfg(target_os = "linux")]
pub(crate) async fn run_authorized_root(gid: u32) -> Result<()> {
    let mut input = tokio::io::stdin();
    let policy: Policy = read_framed(&mut input)
        .await?
        .ok_or_else(|| OxError::Protocol("missing root SFTP policy".into()))?;
    if current_euid() != 0
        || current_uid() != 0
        || policy.username != "root"
        || policy.uid != 0
        || policy.gid != gid
    {
        return Err(OxError::PermissionDenied("invalid root SFTP policy".into()));
    }
    serve_policy(policy, input, tokio::io::stdout()).await
}

async fn serve_policy(
    policy: Policy,
    input: impl AsyncRead + Unpin,
    mut output: impl AsyncWrite + Unpin,
) -> Result<()> {
    let account = UserAccountSummary {
        username: policy.username,
        uid: policy.uid,
        gid: policy.gid,
        home_dir: policy.home_dir,
        shell: PathBuf::new(),
        groups: Vec::new(),
        supplementary_gids: Vec::new(),
    };
    let mut eff = ServerConfig::default().resolve_for_login(
        &account.username,
        &[],
        std::net::Ipv4Addr::LOCALHOST.into(),
    );
    eff.chroot_directory = policy.jail;
    let server = build_internal_sftp_server(&policy.cmd, &eff, &account)?;
    output.write_u8(READY).await?;
    output.flush().await?;
    server.serve_split(input, output).await
}

#[cfg(all(test, unix))]
mod tests;
