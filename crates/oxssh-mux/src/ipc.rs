//! Cross-platform IPC transport for `oxssh-mux`:
//! - Unix: Unix domain sockets with `0700` parent directory enforcement, `0600`
//!   socket permissions, stale socket detection/cleanup, and `peer_cred` UID
//!   verification.
//! - Windows: local-only named pipes (`reject_remote_clients(true)`).
//!
//! Contains zero `unsafe` code and zero locks.

use oxssh_core::{OxError, Result};
use std::path::Path;
#[cfg(unix)]
use std::path::PathBuf;

#[cfg(unix)]
mod imp {
    use super::*;
    use std::fs::Permissions;
    use std::io::ErrorKind;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use std::time::Duration;
    use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
    use tokio::net::{UnixListener, UnixStream};

    pub type IpcServerStream = UnixStream;
    pub type IpcClientStream = UnixStream;
    pub type IpcServerReadHalf = OwnedReadHalf;
    pub type IpcServerWriteHalf = OwnedWriteHalf;
    pub type IpcClientReadHalf = OwnedReadHalf;
    pub type IpcClientWriteHalf = OwnedWriteHalf;

    /// Obtain the effective UID of the current process without any `unsafe` code.
    ///
    /// Uses `UnixStream::pair()` + `peer_cred()` (supported natively on Linux and
    /// modern Unixes), falling back to the owner UID of `fallback_path` when provided.
    pub fn current_effective_uid(fallback_path: Option<&Path>) -> Result<u32> {
        if let Ok((a, _b)) = UnixStream::pair()
            && let Ok(cred) = a.peer_cred()
        {
            return Ok(cred.uid());
        }
        if let Some(path) = fallback_path {
            let meta = std::fs::metadata(path)?;
            return Ok(meta.uid());
        }
        Err(OxError::PermissionDenied(
            "unable to determine current effective UID".into(),
        ))
    }

    pub struct IpcListener {
        inner: UnixListener,
        path: PathBuf,
        expected_uid: u32,
        bound_inode: Option<(u64, u64)>,
    }

    impl IpcListener {
        pub async fn bind(path: &Path) -> Result<Self> {
            ensure_secure_parent_dir(path)?;
            cleanup_stale_socket(path).await?;

            let inner = UnixListener::bind(path)?;

            // Restrict the socket inode to owner read/write only (`0600`).
            if let Err(err) = std::fs::set_permissions(path, Permissions::from_mode(0o600)) {
                let _ = std::fs::remove_file(path);
                return Err(OxError::Io(err));
            }

            let expected_uid = current_effective_uid(Some(path))?;
            let bound_inode = std::fs::symlink_metadata(path)
                .ok()
                .map(|m| (m.dev(), m.ino()));

            Ok(Self {
                inner,
                path: path.to_path_buf(),
                expected_uid,
                bound_inode,
            })
        }

        pub async fn accept(&mut self) -> Result<IpcServerStream> {
            loop {
                let (stream, _addr) = self.inner.accept().await?;
                match stream.peer_cred() {
                    Ok(cred) if cred.uid() == self.expected_uid => {
                        return Ok(stream);
                    }
                    Ok(cred) => {
                        tracing::warn!(
                            peer_uid = cred.uid(),
                            expected_uid = self.expected_uid,
                            socket = %self.path.display(),
                            "rejecting control socket peer with mismatched UID"
                        );
                        drop(stream);
                    }
                    Err(err) => {
                        tracing::warn!(
                            error = %err,
                            socket = %self.path.display(),
                            "rejecting control socket peer: failed to inspect peer credentials"
                        );
                        drop(stream);
                    }
                }
            }
        }
    }

    impl Drop for IpcListener {
        fn drop(&mut self) {
            if let Some((dev, ino)) = self.bound_inode {
                if let Ok(meta) = std::fs::symlink_metadata(&self.path)
                    && meta.dev() == dev
                    && meta.ino() == ino
                {
                    let _ = std::fs::remove_file(&self.path);
                }
            } else {
                let _ = std::fs::remove_file(&self.path);
            }
        }
    }

    pub async fn connect(path: &Path) -> Result<IpcClientStream> {
        let stream = UnixStream::connect(path).await?;
        if let Ok(expected_uid) = current_effective_uid(None) {
            let cred = stream.peer_cred().map_err(|err| {
                OxError::PermissionDenied(format!(
                    "failed to verify control master peer credentials: {err}"
                ))
            })?;
            if cred.uid() != expected_uid {
                return Err(OxError::PermissionDenied(format!(
                    "control master at {} is owned by uid {} (expected {})",
                    path.display(),
                    cred.uid(),
                    expected_uid
                )));
            }
        }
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

    fn ensure_secure_parent_dir(socket_path: &Path) -> Result<()> {
        let Some(parent) = socket_path.parent() else {
            return Ok(());
        };
        if parent.as_os_str().is_empty() {
            return Ok(());
        }

        if !parent.exists() {
            std::fs::create_dir_all(parent)?;
            std::fs::set_permissions(parent, Permissions::from_mode(0o700))?;
            return Ok(());
        }

        let meta = std::fs::metadata(parent)?;
        if !meta.is_dir() {
            return Err(OxError::Config(format!(
                "control path parent {} is not a directory",
                parent.display()
            )));
        }

        // Skip chmod on shared sticky directories (such as `/tmp`), relying on
        // the `0600` socket permissions and `peer_cred` UID check instead.
        let is_sticky = (meta.mode() & 0o1000) != 0;
        if is_sticky {
            return Ok(());
        }

        if let Ok(our_uid) = current_effective_uid(None) {
            if meta.uid() == our_uid {
                if (meta.mode() & 0o077) != 0 {
                    std::fs::set_permissions(parent, Permissions::from_mode(0o700))?;
                }
            } else if meta.uid() != 0 {
                return Err(OxError::PermissionDenied(format!(
                    "control path parent {} is owned by uid {} (expected {})",
                    parent.display(),
                    meta.uid(),
                    our_uid
                )));
            }
        }

        Ok(())
    }

    async fn cleanup_stale_socket(path: &Path) -> Result<()> {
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
        match tokio::time::timeout(Duration::from_millis(500), UnixStream::connect(path)).await {
            Ok(Ok(_live_peer)) => Err(OxError::Transport(format!(
                "control master is already active at {}",
                path.display()
            ))),
            Ok(Err(err))
                if matches!(
                    err.kind(),
                    ErrorKind::ConnectionRefused | ErrorKind::NotFound | ErrorKind::AddrNotAvailable
                ) =>
            {
                tracing::debug!(socket = %path.display(), "removing stale control socket");
                match tokio::fs::remove_file(path).await {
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
    use std::time::Duration;
    use tokio::io::{ReadHalf, WriteHalf};
    use tokio::net::windows::named_pipe::{
        ClientOptions, NamedPipeClient, NamedPipeServer, ServerOptions,
    };

    pub type IpcServerStream = NamedPipeServer;
    pub type IpcClientStream = NamedPipeClient;
    pub type IpcServerReadHalf = ReadHalf<NamedPipeServer>;
    pub type IpcServerWriteHalf = WriteHalf<NamedPipeServer>;
    pub type IpcClientReadHalf = ReadHalf<NamedPipeClient>;
    pub type IpcClientWriteHalf = WriteHalf<NamedPipeClient>;

    const ERROR_PIPE_BUSY: i32 = 231;

    fn to_pipe_name(path: &Path) -> String {
        let raw = path.to_string_lossy();
        if raw.starts_with(r"\\.\pipe\") {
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

    pub struct IpcListener {
        pipe_name: String,
        current: NamedPipeServer,
    }

    impl IpcListener {
        pub async fn bind(path: &Path) -> Result<Self> {
            let pipe_name = to_pipe_name(path);
            let current = ServerOptions::new()
                .first_pipe_instance(true)
                .reject_remote_clients(true)
                .create(&pipe_name)?;
            Ok(Self { pipe_name, current })
        }

        pub async fn accept(&mut self) -> Result<IpcServerStream> {
            self.current.connect().await?;
            let next = ServerOptions::new()
                .reject_remote_clients(true)
                .create(&self.pipe_name)?;
            let connected = std::mem::replace(&mut self.current, next);
            Ok(connected)
        }
    }

    pub async fn connect(path: &Path) -> Result<IpcClientStream> {
        let pipe_name = to_pipe_name(path);
        for _ in 0..20 {
            match ClientOptions::new().open(&pipe_name) {
                Ok(client) => return Ok(client),
                Err(err) if err.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                Err(err) => return Err(OxError::Io(err)),
            }
        }
        Err(OxError::Timeout(format!(
            "named pipe {} remained busy",
            pipe_name
        )))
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
