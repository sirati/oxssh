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
}

impl SftpWorker {
    pub(crate) fn spawn(
        cmd: &str,
        eff: &EffectiveServerConfig,
        account: &UserAccountSummary,
    ) -> Result<Self> {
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
            policy: Policy {
                cmd: cmd.into(),
                jail: eff.chroot_directory.clone(),
                username: account.username.clone(),
                home_dir: account.home_dir.clone(),
                uid: account.uid,
                gid: account.gid,
            },
        })
    }

    pub(crate) async fn prepare(&mut self) -> Result<()> {
        if self.ready {
            return Ok(());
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
    mut output: impl AsyncWrite + Unpin,
) -> Result<()> {
    let policy: Policy = read_framed(&mut input)
        .await?
        .ok_or_else(|| OxError::Protocol("missing SFTP worker policy".into()))?;
    verify_identity(policy.uid, policy.gid)?;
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
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[ignore = "run with scripts/check_sftp_worker.sh inside an unprivileged user namespace"]
    async fn mapped_root_worker_creates_files_as_the_selected_account() -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        // Never run this test as actual host root.
        let map = std::fs::read_to_string("/proc/self/uid_map")?;
        assert_eq!(current_euid(), 0);
        assert_ne!(map.split_whitespace().nth(1), Some("0"));
        let work = PathBuf::from(std::env::var_os("OXSSH_WORKER_FIXTURE").unwrap());
        let root = work.join("home");
        std::fs::create_dir(&root)?;
        std::os::unix::fs::chown(&root, Some(1000), Some(100))?;
        let account = UserAccountSummary {
            username: "worker-test".into(),
            uid: 1000,
            gid: 100,
            home_dir: root.clone(),
            shell: PathBuf::new(),
            groups: vec![],
            supplementary_gids: vec![100],
        };
        let mut eff = ServerConfig::default().resolve_for_login(
            &account.username,
            &[],
            std::net::Ipv4Addr::LOCALHOST.into(),
        );
        eff.chroot_directory = Some(root.clone());
        let worker =
            SftpWorker::spawn_with_binary(work.join("oxsshd"), "internal-sftp", &eff, &account)?;
        let (mut client, stream) = tokio::io::duplex(8192);
        let exchange = async {
            client.write_all(&[0, 0, 0, 5, 1, 0, 0, 0, 3]).await?;
            let n = client.read_u32().await?;
            assert!((5..65536).contains(&n));
            let mut version = vec![0; n as usize];
            client.read_exact(&mut version).await?;
            assert_eq!(&version[..5], &[2, 0, 0, 0, 3]);
            // SSH_FXP_MKDIR, request ID 1, path "ok", no extended attributes.
            client
                .write_all(&[
                    0, 0, 0, 15, 14, 0, 0, 0, 1, 0, 0, 0, 2, b'o', b'k', 0, 0, 0, 0,
                ])
                .await?;
            let n = client.read_u32().await?;
            assert!((9..65536).contains(&n));
            let mut status = vec![0; n as usize];
            client.read_exact(&mut status).await?;
            assert_eq!(&status[..9], &[101, 0, 0, 0, 1, 0, 0, 0, 0]);
            let meta = root.join("ok").metadata()?;
            assert_eq!((meta.uid(), meta.gid()), (1000, 100));
            client.shutdown().await?;
            Ok::<_, OxError>(())
        };
        timeout(GRACE, async {
            tokio::try_join!(worker.serve(stream), exchange)
        })
        .await
        .expect("worker stalled")?;
        Ok(())
    }

    #[tokio::test]
    async fn rejects_root_and_wrong_kernel_credentials() -> Result<()> {
        let (socket, _peer) = tokio::net::UnixStream::pair()?;
        let creds = socket.peer_cred()?;
        assert!(verify_identity(0, creds.gid()).is_err());
        assert!(verify_identity(creds.uid() ^ 1, creds.gid()).is_err());
        assert!(verify_identity(creds.uid(), creds.gid() ^ 1).is_err());
        if creds.uid() != 0 {
            verify_identity(creds.uid(), creds.gid())?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn policy_then_standard_sftp_on_tiny_duplex_pipe() -> Result<()> {
        if current_euid() == 0 {
            return Ok(());
        }
        let (socket, _peer) = tokio::net::UnixStream::pair()?;
        let policy = Policy {
            cmd: "internal-sftp -R".into(),
            jail: cfg!(target_os = "linux").then(std::env::temp_dir),
            username: "test".into(),
            home_dir: PathBuf::from("/"),
            uid: current_uid(),
            gid: socket.peer_cred()?.gid(),
        };
        let (mut client, server) = tokio::io::duplex(16);
        let (input, output) = tokio::io::split(server);
        let exchange = async {
            write_framed(&mut client, &policy).await?;
            assert_eq!(client.read_u8().await?, READY);
            client.write_all(&[0, 0, 0, 5, 1, 0, 0, 0, 3]).await?;
            let len = client.read_u32().await?;
            assert!((5..65536).contains(&len));
            let mut version = vec![0; len as usize];
            client.read_exact(&mut version).await?;
            assert_eq!(&version[..5], &[2, 0, 0, 0, 3]);
            // SSH_FXP_MKDIR with an empty name must be denied by -R.
            client
                .write_all(&[0, 0, 0, 13, 14, 0, 0, 0, 7, 0, 0, 0, 0, 0, 0, 0, 0])
                .await?;
            let len = client.read_u32().await?;
            assert!((9..65536).contains(&len));
            let mut status = vec![0; len as usize];
            client.read_exact(&mut status).await?;
            assert_eq!(&status[..9], &[101, 0, 0, 0, 7, 0, 0, 0, 3]);
            client.shutdown().await?;
            Ok::<_, OxError>(())
        };
        timeout(GRACE, async {
            tokio::try_join!(run_stdio(input, output), exchange)
        })
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        Ok(())
    }
}
