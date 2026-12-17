//! Cross-platform local IPC listener and stream shared by `oxssh-session`,
//! `oxssh-mux`, and `agent`.
//!
//! - On Unix: `0600` Unix domain sockets with peer UID
//!   verification on every accepted connection.
//! - On Windows: local named pipes with a user-only DACL and owner checks.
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

#[cfg(windows)]
mod windows;

#[cfg(any(windows, test))]
fn validate_pipe_path(path: &Path) -> Result<()> {
    let name = path.to_str().and_then(|s| s.strip_prefix(r"\\.\pipe\"));
    if !matches!(name, Some(n) if !n.is_empty() && n != "." && n != ".." && !n.contains(['/', '\\', '\0', ':']))
    {
        return Err(OxError::Config(
            "expected a local named pipe with a single name".into(),
        ));
    }
    Ok(())
}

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
        Self::connect_pipe(path, false).await
    }

    #[cfg(windows)]
    pub(crate) async fn connect_pipe(path: &Path, allow_system: bool) -> Result<Self> {
        validate_pipe_path(path)?;
        use tokio::net::windows::named_pipe::ClientOptions;
        use tokio::time::{Duration, sleep};

        const ERROR_PIPE_BUSY: i32 = 231;

        for attempt in 0..20 {
            match ClientOptions::new().open(path) {
                Ok(client) => {
                    windows::verify_owner(&client, allow_system)?;
                    return Ok(Self {
                        inner: PlatformIpcStream::PipeClient(client),
                    });
                }
                Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                    if attempt == 19 {
                        break;
                    }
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

    /// Query the peer's UID via OS credentials.
    #[cfg(unix)]
    pub fn peer_uid(&self) -> Result<u32> {
        match &self.inner {
            PlatformIpcStream::Unix(s) => privsep::peer_uid(s),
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

/// Set or clear `FD_CLOEXEC` on an open Unix file descriptor.
#[cfg(unix)]
#[allow(unsafe_code)]
pub fn set_fd_cloexec(fd: i32, cloexec: bool) -> Result<()> {
    if fd < 0 {
        return Err(OxError::Config(format!("invalid file descriptor {fd}")));
    }
    // SAFETY: `fcntl(F_GETFD)` / `fcntl(F_SETFD)` only queries and updates
    // descriptor flags on the validated non-negative fd without transferring
    // ownership or dereferencing raw pointers.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(OxError::Io(io::Error::last_os_error()));
    }
    let new_flags = if cloexec {
        flags | libc::FD_CLOEXEC
    } else {
        flags & !libc::FD_CLOEXEC
    };
    let rc = unsafe { libc::fcntl(fd, libc::F_SETFD, new_flags) };
    if rc < 0 {
        return Err(OxError::Io(io::Error::last_os_error()));
    }
    Ok(())
}

/// Duplicate a connected Unix stream supplied by the invoking application.
/// The CLI descriptor number is untrusted. Never take ownership of an FD
/// that could belong to the Tokio runtime or another Rust object.
#[cfg(unix)]
#[allow(unsafe_code)]
pub fn unix_stream_from_inherited_fd(fd: i32) -> Result<LocalIpcStream> {
    use std::os::fd::{AsRawFd, FromRawFd};

    if fd < 3 {
        return Err(OxError::Config(
            "inherited IPC socket fd must be >= 3".into(),
        ));
    }
    set_fd_cloexec(fd, true)?;
    // SAFETY: F_DUPFD_CLOEXEC creates a new, exclusively owned descriptor.
    let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
    if duplicate < 0 {
        return Err(OxError::Io(io::Error::last_os_error()));
    }
    // SAFETY: Only this duplicate is owned and closed by this function.
    let owned = unsafe { std::os::fd::OwnedFd::from_raw_fd(duplicate) };
    let fd = owned.as_raw_fd();
    // SAFETY: getpeername writes at most the supplied storage length.
    let mut addr: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of_val(&addr) as libc::socklen_t;
    if unsafe { libc::getpeername(fd, (&raw mut addr).cast(), &mut len) } != 0 {
        return Err(OxError::Io(io::Error::last_os_error()));
    }
    if i32::from(addr.ss_family) != libc::AF_UNIX {
        return Err(OxError::Config(
            "application IPC requires a Unix socket".into(),
        ));
    }
    let mut sock_type: libc::c_int = 0;
    let mut opt_len: libc::socklen_t = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `getsockopt(SO_TYPE)` writes at most `sizeof(c_int)` into `sock_type`.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&mut sock_type as *mut libc::c_int).cast::<libc::c_void>(),
            &mut opt_len,
        )
    };
    if rc != 0 {
        return Err(OxError::Io(io::Error::last_os_error()));
    }
    if sock_type != libc::SOCK_STREAM {
        return Err(OxError::Config(format!(
            "inherited socket fd {fd} is not SOCK_STREAM"
        )));
    }

    let std_stream = std::os::unix::net::UnixStream::from(owned);
    std_stream.set_nonblocking(true)?;
    let tokio_stream = tokio::net::UnixStream::from_std(std_stream)?;
    Ok(LocalIpcStream::from_unix_stream(tokio_stream))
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

#[cfg(unix)]
pub(crate) fn check_socket_directory(path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let meta = std::fs::metadata(path)?;
    if !meta.is_dir()
        || (meta.uid() != privsep::current_euid() && meta.uid() != 0)
        || (meta.mode() & 0o022 != 0 && meta.mode() & 0o1000 == 0)
    {
        return Err(OxError::PermissionDenied(format!(
            "unsafe IPC directory {}", path.display()
        )));
    }
    Ok(())
}

#[cfg(unix)]
#[derive(Clone, Copy)]
pub(crate) struct SocketIdentity(u64, u64);

#[cfg(unix)]
impl SocketIdentity {
    fn owned(meta: &std::fs::Metadata, path: &Path) -> Result<Self> {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        if !meta.file_type().is_socket() || meta.uid() != privsep::current_euid() {
            return Err(OxError::PermissionDenied(format!(
                "expected an owned Unix socket at {}",
                path.display()
            )));
        }
        Ok(Self(meta.dev(), meta.ino()))
    }

    pub(crate) fn remove(self, path: &Path) -> io::Result<()> {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let meta = std::fs::symlink_metadata(path)?;
        if !meta.file_type().is_socket() || (meta.dev(), meta.ino()) != (self.0, self.1) {
            return Err(io::Error::other("IPC socket replaced"));
        }
        std::fs::remove_file(path)
    }
}

/// Cross-platform local IPC listener (`0600` Unix domain socket with peer UID
/// verification on Unix, local-only Tokio named pipe server on Windows).
pub struct LocalIpcListener {
    path: PathBuf,
    #[cfg(unix)]
    listener: tokio::net::UnixListener,
    #[cfg(unix)]
    pub(crate) socket_identity: SocketIdentity,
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
    /// - Verifies every accepted connection's effective UID against
    ///   `expected_peer_uid` (defaulting to the current effective UID).
    pub fn bind(path: &Path, expected_peer_uid: Option<u32>) -> Result<Self> {
        #[cfg(unix)]
        {
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            check_socket_directory(parent)?;

            let existing = match std::fs::symlink_metadata(path) {
                Ok(meta) => Some(SocketIdentity::owned(&meta, path)?),
                Err(err) if err.kind() == io::ErrorKind::NotFound => None,
                Err(err) => return Err(err.into()),
            };
            if let Some(identity) = existing {
                // Probe whether another process is actively listening.
                match std::os::unix::net::UnixStream::connect(path) {
                    Ok(_) => {
                        return Err(OxError::Io(io::Error::new(
                            io::ErrorKind::AddrInUse,
                            format!("IPC socket {} is already active", path.display()),
                        )));
                    }
                    Err(err) if err.kind() == io::ErrorKind::ConnectionRefused => {
                        identity.remove(path)?;
                    }
                    Err(err) => return Err(err.into()),
                }
            }

            let listener = tokio::net::UnixListener::bind(path)?;
            let bound = Self {
                path: path.to_path_buf(),
                listener,
                socket_identity: SocketIdentity::owned(&std::fs::symlink_metadata(path)?, path)?,
                expected_peer_uid: expected_peer_uid.unwrap_or_else(privsep::current_euid),
            };
            privsep::set_mode_0600(path)?;
            Ok(bound)
        }

        #[cfg(windows)]
        {
            validate_pipe_path(path)?;
            if expected_peer_uid.is_some_and(|uid| uid != 0) {
                return Err(OxError::PermissionDenied(
                    "Windows IPC supports only the current user".into(),
                ));
            }
            let server = windows::create(path, true)?;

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
    /// On Unix, connections whose effective UID does not match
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
            self.next_server.connect().await?;
            let replacement = windows::create(&self.path, false)?;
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
        let _ = self.socket_identity.remove(&self.path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn pipe_path_requires_one_local_name() {
        assert!(validate_pipe_path(Path::new(r"\\.\pipe\oxssh-test")).is_ok());
        for path in [
            r"\\host\pipe\agent",
            r"\\?\pipe\agent",
            r"\\.\pipe\",
            r"\\.\pipe\..",
            r"\\.\pipe\a\b",
            r"\\.\pipe\a/b",
            "\\\\.\\pipe\\agent\0suffix",
            "agent",
        ] {
            assert!(validate_pipe_path(Path::new(path)).is_err(), "{path:?}");
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn pipe_instances_are_exclusive_and_accept_same_user() {
        let path = PathBuf::from(format!(
            r"\\.\pipe\oxssh-test-{:016x}",
            rand::random::<u64>()
        ));
        assert!(LocalIpcListener::bind(&path, Some(1)).is_err());
        let mut listener = LocalIpcListener::bind(&path, None).unwrap();
        for byte in [1, 2] {
            assert!(LocalIpcListener::bind(&path, None).is_err());
            let mut client = LocalIpcStream::connect(&path).await.unwrap();
            let mut server = listener.accept().await.unwrap();
            client.write_u8(byte).await.unwrap();
            assert_eq!(server.read_u8().await.unwrap(), byte);
        }
    }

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
    async fn local_ipc_recovers_stale_socket_but_preserves_replacement() {
        let dir = std::env::temp_dir().join(format!("ox-ipc-{:016x}", rand::random::<u64>()));
        privsep::create_private_dir(&dir).unwrap();
        let path = dir.join("s");
        drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
        let listener = LocalIpcListener::bind(&path, None).unwrap();
        assert!(LocalIpcListener::bind(&path, None).is_err());
        std::fs::rename(&path, dir.join("old")).unwrap();
        let replacement = std::os::unix::net::UnixListener::bind(&path).unwrap();
        drop(listener);
        assert!(std::os::unix::net::UnixStream::connect(&path).is_ok());
        drop(replacement);
        std::fs::remove_dir_all(dir).unwrap();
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

    #[cfg(unix)]
    #[tokio::test]
    async fn inherited_unix_stream_fd_roundtrip_and_validation() {
        // Reject stdio fds.
        assert!(unix_stream_from_inherited_fd(0).is_err());
        assert!(unix_stream_from_inherited_fd(2).is_err());

        use std::os::fd::AsRawFd;
        let (mut parent, original) = tokio::net::UnixStream::pair().unwrap();
        let mut child = unix_stream_from_inherited_fd(original.as_raw_fd()).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        assert!(unix_stream_from_inherited_fd(tcp.as_raw_fd()).is_err());
        assert!(tcp.peer_addr().is_ok());

        parent.write_all(b"rich-fd-ping").await.expect("write");
        let mut buf = [0u8; 32];
        let n = child.read(&mut buf).await.expect("read");
        assert_eq!(&buf[..n], b"rich-fd-ping");

        child.write_all(b"rich-fd-pong").await.expect("write back");
        let n = parent.read(&mut buf).await.expect("read back");
        assert_eq!(&buf[..n], b"rich-fd-pong");
    }
}
