//! Cross-platform SSH agent connector and local agent-forwarding socket
//! listener.
//!
//! - [`connect_local_agent`]: connects to `SSH_AUTH_SOCK` on Unix or
//!   `\\.\pipe\openssh-ssh-agent` on Windows (or an explicit override path).
//! - [`AgentForwardListener`]: creates a private `0700` directory + `0600`
//!   Unix socket (or Windows named pipe), enforces peer UID
//!   matching on Unix, streams accepted connections over an `mpsc::Receiver`,
//!   and removes the socket and private directory on [`Drop`].
//!
//! Zero locks are used anywhere in this module.

use std::path::{Path, PathBuf};

use oxssh_core::{OxError, Result};
use rand::TryRngCore;
use rand::rngs::OsRng;
use tokio::sync::{mpsc, watch};

use crate::ipc::{LocalIpcListener, LocalIpcStream};

#[cfg(unix)]
use crate::privsep;

/// Default OpenSSH agent named pipe path on Windows.
pub const WINDOWS_DEFAULT_AGENT_PIPE: &str = r"\\.\pipe\openssh-ssh-agent";

/// Stream connected to a local or forwarded SSH agent.
pub type AgentStream = LocalIpcStream;

/// Connect to the local SSH agent.
///
/// - On Unix: connects to `override_path` if supplied, otherwise the
///   `SSH_AUTH_SOCK` environment variable.
/// - On Windows: connects to `override_path` if supplied, otherwise
///   `SSH_AUTH_SOCK` if set, otherwise [`WINDOWS_DEFAULT_AGENT_PIPE`].
pub async fn connect_local_agent(override_path: Option<&Path>) -> Result<AgentStream> {
    let path = resolve_local_agent_path(override_path)?;
    #[cfg(windows)]
    let stream =
        LocalIpcStream::connect_pipe(&path, path.as_os_str() == WINDOWS_DEFAULT_AGENT_PIPE).await?;
    #[cfg(unix)]
    let stream = LocalIpcStream::connect(&path).await?;
    // Forwarded sockets may be served by a privileged sshd.
    #[cfg(unix)]
    let stream = {
        let unix = stream.into_unix_stream();
        privsep::verify_peer_uid_or_root(&unix, privsep::current_euid())?;
        LocalIpcStream::from_unix_stream(unix)
    };
    Ok(stream)
}

fn resolve_local_agent_path(override_path: Option<&Path>) -> Result<PathBuf> {
    if let Some(p) = override_path {
        if p.as_os_str().is_empty() {
            return Err(OxError::Config("empty SSH agent socket path".to_owned()));
        }
        return Ok(p.to_path_buf());
    }

    #[cfg(unix)]
    {
        match std::env::var_os("SSH_AUTH_SOCK") {
            Some(val) if !val.is_empty() => Ok(PathBuf::from(val)),
            _ => Err(OxError::Config(
                "SSH_AUTH_SOCK is not set; no local SSH agent available".to_owned(),
            )),
        }
    }

    #[cfg(windows)]
    {
        if let Some(val) = std::env::var_os("SSH_AUTH_SOCK")
            && !val.is_empty()
        {
            return Ok(PathBuf::from(val));
        }
        Ok(PathBuf::from(WINDOWS_DEFAULT_AGENT_PIPE))
    }
}

/// Drop guard that stops the [`AgentForwardListener`] background accept task
/// and removes the socket and private `0700` directory on drop.
pub struct AgentForwardGuard {
    socket_path: PathBuf,
    socket_dir: Option<PathBuf>,
    #[cfg(unix)]
    socket_identity: crate::ipc::SocketIdentity,
    shutdown_tx: watch::Sender<bool>,
}

impl AgentForwardGuard {
    /// Return the agent socket / named pipe path suitable for `SSH_AUTH_SOCK`.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Return the private `0700` directory holding the Unix socket (always
    /// `None` on Windows).
    pub fn socket_dir(&self) -> Option<&Path> {
        self.socket_dir.as_deref()
    }
}

impl Drop for AgentForwardGuard {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        #[cfg(unix)]
        {
            let _ = self.socket_identity.remove(&self.socket_path);
            if let Some(dir) = &self.socket_dir {
                let _ = std::fs::remove_dir(dir);
            }
        }
    }
}

/// Local listener that accepts forwarded SSH agent connections on a fresh
/// private endpoint, verifies the peer UID matches the authenticated user UID
/// on Unix, and delivers streams over an `mpsc::Receiver`.
pub struct AgentForwardListener {
    /// Receiver yielding peer-verified incoming agent connections.
    pub rx: mpsc::Receiver<AgentStream>,
    guard: AgentForwardGuard,
}

impl AgentForwardListener {
    /// Create a forwarded agent listener in the platform default temporary
    /// directory (or Windows named pipe namespace) authorized for `expected_uid`.
    pub fn bind(expected_uid: u32) -> Result<Self> {
        Self::bind_impl(None, expected_uid)
    }

    /// Create a forwarded agent listener inside a specific `base_dir` (Unix)
    /// authorized for `expected_uid`.
    pub fn bind_in(base_dir: &Path, expected_uid: u32) -> Result<Self> {
        Self::bind_impl(Some(base_dir), expected_uid)
    }

    fn bind_impl(base_dir: Option<&Path>, expected_uid: u32) -> Result<Self> {
        let mut rnd = [0u8; 8];
        OsRng
            .try_fill_bytes(&mut rnd)
            .map_err(|err| OxError::Crypto(format!("OsRng failed: {err}")))?;
        let suffix = hex::encode(rnd);

        #[cfg(unix)]
        let (socket_dir, socket_path) = {
            let parent = match base_dir {
                Some(p) => p.to_path_buf(),
                None => {
                    let tmp = std::env::temp_dir();
                    // Keep Unix sun_path safely under the 104-byte macOS limit.
                    if tmp.as_os_str().len() > 64 {
                        PathBuf::from("/tmp")
                    } else {
                        tmp
                    }
                }
            };
            let dir = parent.join(format!("oxssh-agent-{suffix}"));
            use std::os::unix::fs::DirBuilderExt;
            if !parent.try_exists()? {
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(&parent)?;
            }
            crate::ipc::check_socket_directory(&parent)?;
            std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
            let sock = dir.join(format!("a.{}", std::process::id()));
            (Some(dir), sock)
        };

        #[cfg(windows)]
        let (socket_dir, socket_path) = {
            let _ = base_dir;
            let pipe = PathBuf::from(format!(
                r"\\.\pipe\oxssh-agent-{}-{suffix}",
                std::process::id()
            ));
            (None, pipe)
        };

        let mut listener = match LocalIpcListener::bind(&socket_path, Some(expected_uid)) {
            Ok(l) => l,
            Err(err) => {
                #[cfg(unix)]
                if let Some(dir) = &socket_dir {
                    let _ = std::fs::remove_dir(dir);
                }
                return Err(err);
            }
        };

        // When running as root on behalf of a non-root authenticated user,
        // transfer ownership of the private 0700 dir and 0600 socket so the
        // user's shell can connect to `SSH_AUTH_SOCK`.
        #[cfg(unix)]
        if privsep::current_euid() == 0 && expected_uid != 0 {
            use std::os::unix::fs::lchown;
            // Keep the directory inaccessible until socket setup is complete.
            let transfer = || -> Result<()> {
                let gid = privsep::UserIdentity::lookup_by_uid(expected_uid)?.gid;
                lchown(&socket_path, Some(expected_uid), Some(gid))?;
                if let Some(dir) = &socket_dir {
                    lchown(dir, Some(expected_uid), Some(gid))?;
                }
                Ok(())
            };
            if let Err(err) = transfer() {
                drop(listener);
                if let Some(dir) = &socket_dir {
                    let _ = std::fs::remove_dir(dir);
                }
                return Err(err);
            }
        }

        #[cfg(unix)]
        let socket_identity = listener.socket_identity;
        let (tx, rx) = mpsc::channel(64);
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok(stream) => {
                                // The guard can be dropped while a separate receiver is full.
                                tokio::select! {
                                    biased;
                                    _ = shutdown_rx.changed() => break,
                                    result = tx.send(stream) => {
                                        if result.is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                            Err(err) => {
                                tracing::debug!(
                                    path = %listener.path().display(),
                                    error = %err,
                                    "agent forward listener accept loop stopped"
                                );
                                break;
                            }
                        }
                    }
                }
            }
        });

        Ok(Self {
            rx,
            guard: AgentForwardGuard {
                socket_path,
                socket_dir,
                #[cfg(unix)]
                socket_identity,
                shutdown_tx,
            },
        })
    }

    /// Return the socket / named pipe path to export via `SSH_AUTH_SOCK`.
    pub fn socket_path(&self) -> &Path {
        self.guard.socket_path()
    }

    /// Return the private `0700` directory containing the Unix socket.
    pub fn socket_dir(&self) -> Option<&Path> {
        self.guard.socket_dir()
    }

    /// Receive the next peer-verified agent connection.
    pub async fn accept(&mut self) -> Option<AgentStream> {
        self.rx.recv().await
    }

    /// Split into `(socket_path, receiver, guard)` so the receiver can be moved
    /// into a forwarding task while `guard` keeps the endpoint alive.
    pub fn into_parts(self) -> (PathBuf, mpsc::Receiver<AgentStream>, AgentForwardGuard) {
        let path = self.guard.socket_path.clone();
        (path, self.rx, self.guard)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[cfg(unix)]
    #[tokio::test]
    async fn agent_forward_listener_peer_cred_and_drop_cleanup() {
        use std::os::unix::fs::PermissionsExt;

        let uid = privsep::current_euid();
        let mut listener = AgentForwardListener::bind(uid).expect("bind agent listener");
        let sock_path = listener.socket_path().to_path_buf();
        let sock_dir = listener
            .socket_dir()
            .expect("unix socket_dir")
            .to_path_buf();

        // Directory must be 0700 and socket must be 0600.
        let dir_mode = std::fs::metadata(&sock_dir)
            .expect("dir meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        let sock_mode = std::fs::metadata(&sock_path)
            .expect("sock meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(sock_mode, 0o600);

        // Connect using `connect_local_agent(Some(&sock_path))` and exchange bytes.
        let client_path = sock_path.clone();
        let client_task = tokio::spawn(async move {
            let mut client = connect_local_agent(Some(&client_path))
                .await
                .expect("connect_local_agent");
            client.write_all(b"\x00\x00\x00\x01\x0b").await.expect("write");
            let mut buf = [0u8; 16];
            let n = client.read(&mut buf).await.expect("read");
            buf[..n].to_vec()
        });

        let mut accepted = listener.accept().await.expect("accept agent stream");
        assert_eq!(accepted.peer_uid().expect("peer_uid"), uid);
        let mut req = [0u8; 16];
        let n = accepted.read(&mut req).await.expect("read");
        assert_eq!(&req[..n], b"\x00\x00\x00\x01\x0b");
        accepted.write_all(b"agent-ok").await.expect("write");
        accepted.shutdown().await.expect("shutdown");

        let reply = client_task.await.expect("client join");
        assert_eq!(reply, b"agent-ok");

        // Dropping the listener must clean up both the socket and its 0700 directory.
        drop(listener);
        assert!(
            !sock_path.exists(),
            "agent socket must be removed when AgentForwardListener drops"
        );
        assert!(
            !sock_dir.exists(),
            "agent private dir must be removed when AgentForwardListener drops"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cleanup_preserves_replaced_socket_and_unrelated_files() {
        let listener = AgentForwardListener::bind(privsep::current_euid()).unwrap();
        let path = listener.socket_path().to_owned();
        let dir = listener.socket_dir().unwrap().to_owned();
        let other = dir.join("other");
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, b"replacement").unwrap();
        std::fs::write(&other, b"other").unwrap();
        drop(listener);
        tokio::task::yield_now().await;
        assert_eq!(std::fs::read(&path).unwrap(), b"replacement");
        assert_eq!(std::fs::read(&other).unwrap(), b"other");
        std::fs::remove_file(path).unwrap();
        std::fs::remove_file(other).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn agent_forward_listener_rejects_wrong_uid() {
        use tokio::time::{Duration, timeout};

        let wrong_uid = privsep::current_euid().wrapping_add(1);
        let mut listener = AgentForwardListener::bind(wrong_uid).expect("bind");
        let sock_path = listener.socket_path().to_path_buf();
        let sock_dir = listener.socket_dir().expect("dir").to_path_buf();

        let connect_task = tokio::spawn(async move {
            let _ = connect_local_agent(Some(&sock_path)).await;
        });

        let res = timeout(Duration::from_millis(150), listener.accept()).await;
        assert!(
            res.is_err(),
            "agent listener must reject connections whose SO_PEERCRED UID mismatches"
        );

        let _ = connect_task.await;
        drop(listener);
        assert!(!sock_dir.exists());
    }
}
