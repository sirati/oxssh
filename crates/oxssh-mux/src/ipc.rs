//! Cross-platform IPC transport for `oxssh-mux`:
//! - Unix: Unix domain sockets with `0700` new directories, `0600`
//!   socket permissions, stale socket detection/cleanup, and `peer_cred` UID
//!   verification.
//! - Windows: local-only named pipes (`reject_remote_clients(true)`).
//!
//! Contains zero `unsafe` code and zero locks.

#[cfg(unix)]
use oxssh_core::OxError;
use oxssh_core::Result;
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;

#[cfg(unix)]
mod imp {
    use super::*;
    use std::fs::Permissions;
    use std::io::ErrorKind;
    use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
    use std::time::Duration;
    use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
    use tokio::net::{UnixListener, UnixStream};

    pub type IpcServerStream = UnixStream;
    pub type IpcClientStream = UnixStream;
    pub type IpcServerReadHalf = OwnedReadHalf;
    pub type IpcServerWriteHalf = OwnedWriteHalf;
    pub type IpcClientReadHalf = OwnedReadHalf;
    pub type IpcClientWriteHalf = OwnedWriteHalf;

    use oxssh_platform::{current_euid, verify_peer_uid};

    pub struct IpcListener {
        inner: UnixListener,
        path: PathBuf,
        expected_uid: u32,
        bound_inode: (u64, u64),
    }

    impl IpcListener {
        pub async fn bind(path: &Path) -> Result<Self> {
            let expected_uid = current_euid();
            ensure_secure_parent_dir(path, expected_uid)?;
            cleanup_stale_socket(path, expected_uid).await?;
            let inner = UnixListener::bind(path)?;
            let meta = std::fs::symlink_metadata(path)?;
            if !meta.file_type().is_socket() || meta.uid() != expected_uid {
                return Err(OxError::PermissionDenied(
                    "control socket changed during bind".into(),
                ));
            }
            let listener = Self {
                inner,
                path: path.to_path_buf(),
                expected_uid,
                bound_inode: (meta.dev(), meta.ino()),
            };
            std::fs::set_permissions(path, Permissions::from_mode(0o600))?;
            Ok(listener)
        }

        pub async fn accept(&mut self) -> Result<IpcServerStream> {
            loop {
                let (stream, _addr) = self.inner.accept().await?;
                match verify_peer_uid(&stream, self.expected_uid) {
                    Ok(()) => return Ok(stream),
                    Err(err) => tracing::warn!(
                        error = %err,
                        socket = %self.path.display(),
                        "rejecting control socket peer"
                    ),
                }
            }
        }
    }

    impl Drop for IpcListener {
        fn drop(&mut self) {
            if let Ok(meta) = std::fs::symlink_metadata(&self.path)
                && meta.file_type().is_socket()
                && (meta.dev(), meta.ino()) == self.bound_inode
            {
                let _ = std::fs::remove_file(&self.path);
            }
        }
    }

    pub async fn connect(path: &Path) -> Result<IpcClientStream> {
        let expected_uid = current_euid();
        let stream = UnixStream::connect(path).await?;
        verify_peer_uid(&stream, expected_uid)?;
        Ok(stream)
    }

    pub fn split_server_stream(
        stream: IpcServerStream,
    ) -> (IpcServerReadHalf, IpcServerWriteHalf) {
        stream.into_split()
    }

    pub fn split_client_stream(
        stream: IpcClientStream,
    ) -> (IpcClientReadHalf, IpcClientWriteHalf) {
        stream.into_split()
    }

    fn ensure_secure_parent_dir(socket_path: &Path, uid: u32) -> Result<()> {
        let parent = socket_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        if !parent.try_exists()? {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)?;
        }
        // ControlPath may point into an existing home or system directory.
        // Never chmod it. Even sticky directories need a trusted owner.
        let meta = std::fs::metadata(parent)?;
        if !meta.is_dir()
            || (meta.uid() != uid && meta.uid() != 0)
            || (meta.mode() & 0o022 != 0 && meta.mode() & 0o1000 == 0)
        {
            return Err(OxError::PermissionDenied(format!(
                "unsafe control socket directory {}",
                parent.display()
            )));
        }
        Ok(())
    }

    async fn cleanup_stale_socket(path: &Path, uid: u32) -> Result<()> {
        let meta = match std::fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(OxError::Io(err)),
        };

        if !meta.file_type().is_socket() {
            return Err(OxError::Io(std::io::Error::new(
                ErrorKind::AlreadyExists,
                format!(
                    "control path {} exists and is not a Unix domain socket",
                    path.display()
                ),
            )));
        }

        // Probe whether a live master is already listening on this socket.
        if meta.uid() != uid {
            return Err(OxError::PermissionDenied(
                "control socket belongs to another user".into(),
            ));
        }
        match tokio::time::timeout(Duration::from_millis(500), UnixStream::connect(path)).await {
            Ok(Ok(_live_peer)) => Err(OxError::Transport(format!(
                "control master is already active at {}",
                path.display()
            ))),
            Ok(Err(err)) if err.kind() == ErrorKind::ConnectionRefused => {
                let current = std::fs::symlink_metadata(path)?;
                if !current.file_type().is_socket()
                    || (current.dev(), current.ino()) != (meta.dev(), meta.ino())
                {
                    return Err(OxError::PermissionDenied(
                        "control socket changed during probe".into(),
                    ));
                }
                tracing::debug!(socket = %path.display(), "removing stale control socket");
                match std::fs::remove_file(path) {
                    Ok(()) => Ok(()),
                    Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
                    Err(e) => Err(OxError::Io(e)),
                }
            }
            Ok(Err(err)) => Err(OxError::Io(err)),
            Err(_elapsed) => Err(OxError::Transport(format!(
                "control socket {} is busy or unresponsive",
                path.display()
            ))),
        }
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use oxssh_platform::{LocalIpcListener, LocalIpcStream};
    use tokio::io::{ReadHalf, WriteHalf};

    pub type IpcServerStream = LocalIpcStream;
    pub type IpcClientStream = LocalIpcStream;
    pub type IpcServerReadHalf = ReadHalf<LocalIpcStream>;
    pub type IpcServerWriteHalf = WriteHalf<LocalIpcStream>;
    pub type IpcClientReadHalf = ReadHalf<LocalIpcStream>;
    pub type IpcClientWriteHalf = WriteHalf<LocalIpcStream>;

    fn to_pipe_name(path: &Path) -> String {
        let raw = path.to_string_lossy();
        if raw.starts_with(r"\\") {
            return raw.into_owned();
        }
        let sanitized: String = raw
            .chars()
            .map(|c| match c {
                '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => '_',
                other => other,
            })
            .collect();
        format!(r"\\.\pipe\oxssh-mux-{sanitized}")
    }

    pub struct IpcListener(LocalIpcListener);

    impl IpcListener {
        pub async fn bind(path: &Path) -> Result<Self> {
            LocalIpcListener::bind(Path::new(&to_pipe_name(path)), None).map(Self)
        }

        pub async fn accept(&mut self) -> Result<IpcServerStream> {
            self.0.accept().await
        }
    }

    pub async fn connect(path: &Path) -> Result<IpcClientStream> {
        LocalIpcStream::connect(Path::new(&to_pipe_name(path))).await
    }

    pub fn split_server_stream(
        stream: IpcServerStream,
    ) -> (IpcServerReadHalf, IpcServerWriteHalf) {
        tokio::io::split(stream)
    }

    pub fn split_client_stream(
        stream: IpcClientStream,
    ) -> (IpcClientReadHalf, IpcClientWriteHalf) {
        tokio::io::split(stream)
    }
}

pub use imp::*;
