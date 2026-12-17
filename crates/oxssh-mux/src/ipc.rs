//! Cross-platform IPC transport for `oxssh-mux`:
//! - Unix: Unix domain sockets with `0700` new directories, `0600`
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

    // Never derive our identity from the endpoint.
    fn current_effective_uid() -> Result<u32> {
        let (stream, _peer) = UnixStream::pair()?;
        Ok(stream.peer_cred()?.uid())
    }

    pub struct IpcListener {
        inner: UnixListener,
        path: PathBuf,
        expected_uid: u32,
        bound_inode: (u64, u64),
    }

    impl IpcListener {
        pub async fn bind(path: &Path) -> Result<Self> {
            let expected_uid = current_effective_uid()?;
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
            if let Ok(meta) = std::fs::symlink_metadata(&self.path)
                && meta.file_type().is_socket()
                && (meta.dev(), meta.ino()) == self.bound_inode
            {
                let _ = std::fs::remove_file(&self.path);
            }
        }
    }

    pub async fn connect(path: &Path) -> Result<IpcClientStream> {
        let expected_uid = current_effective_uid()?;
        let stream = UnixStream::connect(path).await?;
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
