//! Cross-platform local IPC listener and stream shared by `oxssh-session`,
//! `oxssh-mux`, and `agent`.
//!
//! - On Unix: `0600` Unix domain sockets with `SO_PEERCRED` (`peer_cred`)
//!   verification on every accepted connection.
//! - On Windows: Tokio named pipes (`reject_remote_clients(true)`).
//!
//! Zero locks are used anywhere in this module.

use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::task::{Context, Poll};

use oxssh_core::{OxError, Result};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[cfg(unix)]
use crate::privsep;

/// Cross-platform local IPC stream (Unix domain socket on Unix, named pipe on
/// Windows).
pub struct LocalIpcStream {
    inner: PlatformIpcStream,
}

#[cfg(unix)]
enum PlatformIpcStream {
    Unix(tokio::net::UnixStream),
}

#[cfg(windows)]
enum PlatformIpcStream {
    PipeServer(tokio::net::windows::named_pipe::NamedPipeServer),
    PipeClient(tokio::net::windows::named_pipe::NamedPipeClient),
}

impl LocalIpcStream {
    /// Connect to an existing local IPC endpoint (Unix socket path on Unix,
    /// named pipe path such as `\\.\pipe\...` on Windows).
    pub async fn connect(path: &Path) -> Result<Self> {
        #[cfg(unix)]
        {
            let stream = tokio::net::UnixStream::connect(path).await?;
            Ok(Self {
                inner: PlatformIpcStream::Unix(stream),
            })
        }
        #[cfg(windows)]
        {
            use tokio::net::windows::named_pipe::ClientOptions;
            use tokio::time::{Duration, sleep};

            const ERROR_PIPE_BUSY: i32 = 231;

            for attempt in 0..20 {
                match ClientOptions::new().open(path) {
                    Ok(client) => {
                        return Ok(Self {
                            inner: PlatformIpcStream::PipeClient(client),
                        });
                    }
                    Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY) && attempt < 19 => {
                        sleep(Duration::from_millis(25)).await;
                    }
                    Err(err) => return Err(OxError::Io(err)),
                }
            }
            Err(OxError::Timeout(format!(
                "named pipe busy while connecting to {}",
                path.display()
            )))
        }
    }

    /// Wrap an already-connected Tokio `UnixStream`.
    #[cfg(unix)]
    pub fn from_unix_stream(stream: tokio::net::UnixStream) -> Self {
        Self {
            inner: PlatformIpcStream::Unix(stream),
        }
    }

    /// Unwrap into the underlying `tokio::net::UnixStream` (for zero-lock
    /// `into_split()`).
    #[cfg(unix)]
    pub fn into_unix_stream(self) -> tokio::net::UnixStream {
        match self.inner {
            PlatformIpcStream::Unix(s) => s,
        }
    }

    /// Query the peer's UID via `SO_PEERCRED`.
    #[cfg(unix)]
    pub fn peer_uid(&self) -> Result<u32> {
        match &self.inner {
            PlatformIpcStream::Unix(s) => Ok(s.peer_cred()?.uid()),
        }
    }

    /// Verify that the peer UID matches `expected_uid`.
    #[cfg(unix)]
    pub fn verify_peer_uid(&self, expected_uid: u32) -> Result<()> {
        match &self.inner {
            PlatformIpcStream::Unix(s) => privsep::verify_peer_uid(s, expected_uid),
        }
    }
}

impl AsyncRead for LocalIpcStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.inner {
            #[cfg(unix)]
            PlatformIpcStream::Unix(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(windows)]
            PlatformIpcStream::PipeServer(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(windows)]
            PlatformIpcStream::PipeClient(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for LocalIpcStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.inner {
            #[cfg(unix)]
            PlatformIpcStream::Unix(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(windows)]
            PlatformIpcStream::PipeServer(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(windows)]
            PlatformIpcStream::PipeClient(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.inner {
            #[cfg(unix)]
            PlatformIpcStream::Unix(s) => Pin::new(s).poll_flush(cx),
            #[cfg(windows)]
            PlatformIpcStream::PipeServer(s) => Pin::new(s).poll_flush(cx),
            #[cfg(windows)]
            PlatformIpcStream::PipeClient(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.inner {
            #[cfg(unix)]
            PlatformIpcStream::Unix(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(windows)]
            PlatformIpcStream::PipeServer(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(windows)]
            PlatformIpcStream::PipeClient(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Cross-platform local IPC listener (`0600` Unix domain socket with peer UID
/// verification on Unix, local-only Tokio named pipe server on Windows).
pub struct LocalIpcListener {
    path: PathBuf,
    #[cfg(unix)]
    listener: tokio::net::UnixListener,
    #[cfg(unix)]
    expected_peer_uid: u32,
    #[cfg(windows)]
    next_server: tokio::net::windows::named_pipe::NamedPipeServer,
}

impl LocalIpcListener {
    /// Bind a new local IPC listener at `path`.
    ///
    /// On Unix:
    /// - Removes an existing stale socket file at `path` (refuses to clobber a
    ///   live listener or non-socket file).
    /// - Sets socket permissions to `0600`.
    /// - Verifies every accepted connection's `SO_PEERCRED` UID against
    ///   `expected_peer_uid` (defaulting to the current effective UID).
    pub fn bind(path: &Path, expected_peer_uid: Option<u32>) -> Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileTypeExt;

            if let Ok(meta) = std::fs::symlink_metadata(path) {
                if !meta.file_type().is_socket() {
                    return Err(OxError::PermissionDenied(format!(
                        "refusing to overwrite non-socket file at {}",
                        path.display()
                    )));
                }
                // Probe whether another process is actively listening.
                match std::os::unix::net::UnixStream::connect(path) {
                    Ok(_) => {
                        return Err(OxError::Io(io::Error::new(
                            io::ErrorKind::AddrInUse,
                            format!("IPC socket {} is already active", path.display()),
                        )));
                    }
                    Err(_) => {
                        let _ = std::fs::remove_file(path);
                    }
                }
            }

            let listener = tokio::net::UnixListener::bind(path)?;
            privsep::set_mode_0600(path)?;

            let uid = expected_peer_uid.unwrap_or_else(privsep::current_euid);
            Ok(Self {
                path: path.to_path_buf(),
                listener,
                expected_peer_uid: uid,
            })
        }

        #[cfg(windows)]
        {
            use tokio::net::windows::named_pipe::ServerOptions;

            let _ = expected_peer_uid;
            let server = ServerOptions::new()
                .first_pipe_instance(true)
                .reject_remote_clients(true)
                .create(path)?;

            Ok(Self {
                path: path.to_path_buf(),
                next_server: server,
            })
        }
    }

    /// Return the bound socket or named pipe path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Return the expected peer UID enforced on Unix.
    #[cfg(unix)]
    pub fn expected_peer_uid(&self) -> u32 {
        self.expected_peer_uid
    }

    /// Accept the next authorized client connection.
    ///
    /// On Unix, connections whose `SO_PEERCRED` UID does not match
    /// `expected_peer_uid` are logged and immediately dropped without exiting
    /// the accept loop.
    pub async fn accept(&mut self) -> Result<LocalIpcStream> {
        #[cfg(unix)]
        {
            loop {
                let (stream, _addr) = self.listener.accept().await?;
                match privsep::verify_peer_uid(&stream, self.expected_peer_uid) {
                    Ok(()) => {
                        return Ok(LocalIpcStream {
                            inner: PlatformIpcStream::Unix(stream),
                        });
                    }
                    Err(err) => {
                        tracing::warn!(
                            path = %self.path.display(),
                            error = %err,
                            "rejected unauthorized local IPC connection"
                        );
                        drop(stream);
                    }
                }
            }
        }

        #[cfg(windows)]
        {
            use tokio::net::windows::named_pipe::ServerOptions;

            self.next_server.connect().await?;
            let replacement = ServerOptions::new()
                .reject_remote_clients(true)
                .create(&self.path)?;
            let connected = std::mem::replace(&mut self.next_server, replacement);
            Ok(LocalIpcStream {
                inner: PlatformIpcStream::PipeServer(connected),
            })
        }
    }
}

#[cfg(unix)]
impl Drop for LocalIpcListener {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[cfg(unix)]
    #[tokio::test]
    async fn local_ipc_roundtrip_and_permissions() {
        use rand::TryRngCore;
        use rand::rngs::OsRng;
        use std::os::unix::fs::PermissionsExt;

        let mut rnd = [0u8; 8];
        OsRng.try_fill_bytes(&mut rnd).expect("OsRng");
        let dir = std::env::temp_dir().join(format!("oxssh-ipc-{}", hex::encode(rnd)));
        privsep::create_private_dir(&dir).expect("create_private_dir");
        let sock_path = dir.join("ctl.sock");

        let mut listener = LocalIpcListener::bind(&sock_path, None).expect("bind");
        let mode = std::fs::metadata(&sock_path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);

        let server_task = tokio::spawn(async move {
            let mut conn = listener.accept().await.expect("accept");
            assert_eq!(conn.peer_uid().expect("peer_uid"), privsep::current_euid());
            let mut buf = [0u8; 32];
            let n = conn.read(&mut buf).await.expect("read");
            conn.write_all(&buf[..n]).await.expect("write");
            conn.shutdown().await.expect("shutdown");
        });

        let mut client = LocalIpcStream::connect(&sock_path).await.expect("connect");
        client.write_all(b"oxssh-ipc-ping").await.expect("write");
        let mut resp = [0u8; 32];
        let n = client.read(&mut resp).await.expect("read");
        assert_eq!(&resp[..n], b"oxssh-ipc-ping");

        server_task.await.expect("server join");
        assert!(!sock_path.exists(), "socket file must be removed on Drop");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn local_ipc_rejects_mismatched_peer_uid() {
        use rand::TryRngCore;
        use rand::rngs::OsRng;
        use tokio::time::{Duration, timeout};

        let mut rnd = [0u8; 8];
        OsRng.try_fill_bytes(&mut rnd).expect("OsRng");
        let dir = std::env::temp_dir().join(format!("oxssh-ipc-rej-{}", hex::encode(rnd)));
        privsep::create_private_dir(&dir).expect("create_private_dir");
        let sock_path = dir.join("ctl.sock");

        let wrong_uid = privsep::current_euid().wrapping_add(1);
        let mut listener = LocalIpcListener::bind(&sock_path, Some(wrong_uid)).expect("bind");

        let connect_path = sock_path.clone();
        let client_task = tokio::spawn(async move {
            let _ = LocalIpcStream::connect(&connect_path).await;
        });

        // `accept` must reject the connection with mismatched UID and not yield it.
        let res = timeout(Duration::from_millis(150), listener.accept()).await;
        assert!(
            res.is_err(),
            "listener must not yield a connection whose peer UID mismatches"
        );

        let _ = client_task.await;
        drop(listener);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
