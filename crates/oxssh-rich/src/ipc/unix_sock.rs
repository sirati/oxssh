use std::fs::Permissions;
use std::io::ErrorKind;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio::net::{UnixListener, UnixStream};

use crate::error::{Result, RichError};

/// Private `0600` Unix domain socket listener with `peer_cred` UID verification and
/// RAII socket cleanup on drop.
pub struct PrivateUnixListener {
    inner: UnixListener,
    path: PathBuf,
    expected_uid: u32,
    bound_inode: Option<(u64, u64)>,
}

impl PrivateUnixListener {
    /// Path of the bound Unix domain socket.
    pub fn local_path(&self) -> &Path {
        &self.path
    }

    /// Accept the next peer connection whose effective UID matches the current user.
    pub async fn accept(&mut self) -> Result<UnixStream> {
        loop {
            let (stream, _addr) = self.inner.accept().await?;
            match stream.peer_cred() {
                Ok(cred) if cred.uid() == self.expected_uid => return Ok(stream),
                Ok(cred) => {
                    tracing::warn!(
                        peer_uid = cred.uid(),
                        expected_uid = self.expected_uid,
                        socket = %self.path.display(),
                        "rejecting rich IPC peer with mismatched UID"
                    );
                    drop(stream);
                }
                Err(err) => {
                    tracing::warn!(
                        error = %err,
                        socket = %self.path.display(),
                        "rejecting rich IPC peer: failed to inspect peer credentials"
                    );
                    drop(stream);
                }
            }
        }
    }
}

impl Drop for PrivateUnixListener {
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

/// Bind a private `0600` Unix domain socket at `path`, ensuring secure `0700` parent
/// directory permissions (outside sticky shared dirs like `/tmp`), removing stale
/// sockets, and verifying `peer_cred` UID on `accept()`.
pub async fn bind_private_unix_socket(path: impl AsRef<Path>) -> Result<PrivateUnixListener> {
    let path = path.as_ref();
    ensure_secure_parent_dir(path)?;
    cleanup_stale_socket(path).await?;

    let inner = UnixListener::bind(path)?;

    if let Err(err) = std::fs::set_permissions(path, Permissions::from_mode(0o600)) {
        let _ = std::fs::remove_file(path);
        return Err(RichError::Io(err));
    }

    let expected_uid = current_effective_uid(Some(path))?;
    let bound_inode = std::fs::symlink_metadata(path)
        .ok()
        .map(|m| (m.dev(), m.ino()));

    Ok(PrivateUnixListener {
        inner,
        path: path.to_path_buf(),
        expected_uid,
        bound_inode,
    })
}

/// Connect to a local Unix domain socket at `path` and verify the peer's UID matches
/// the current effective UID.
pub async fn connect_unix_socket(path: impl AsRef<Path>) -> Result<UnixStream> {
    let path = path.as_ref();
    let stream = UnixStream::connect(path).await?;
    if let Ok(expected_uid) = current_effective_uid(None) {
        let cred = stream.peer_cred().map_err(|err| {
            RichError::PermissionDenied(format!(
                "failed to inspect rich IPC peer credentials: {err}"
            ))
        })?;
        if cred.uid() != expected_uid {
            return Err(RichError::PermissionDenied(format!(
                "rich IPC socket at {} is owned by uid {} (expected {})",
                path.display(),
                cred.uid(),
                expected_uid
            )));
        }
    }
    Ok(stream)
}

/// Create a connected pair of anonymous local Unix sockets (suitable for inherited-fd
/// attachment and tests).
pub fn unix_socketpair() -> Result<(UnixStream, UnixStream)> {
    Ok(UnixStream::pair()?)
}

fn current_effective_uid(fallback_path: Option<&Path>) -> Result<u32> {
    if let Ok((a, _b)) = UnixStream::pair()
        && let Ok(cred) = a.peer_cred()
    {
        return Ok(cred.uid());
    }
    if let Some(path) = fallback_path {
        let meta = std::fs::metadata(path)?;
        return Ok(meta.uid());
    }
    Err(RichError::PermissionDenied(
        "unable to determine current effective UID".into(),
    ))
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
        return Err(RichError::InvalidField(format!(
            "socket parent {} is not a directory",
            parent.display()
        )));
    }

    // Skip chmod on shared sticky directories such as `/tmp`.
    if (meta.mode() & 0o1000) != 0 {
        return Ok(());
    }

    if let Ok(our_uid) = current_effective_uid(None) {
        if meta.uid() == our_uid {
            if (meta.mode() & 0o077) != 0 {
                std::fs::set_permissions(parent, Permissions::from_mode(0o700))?;
            }
        } else if meta.uid() != 0 {
            return Err(RichError::PermissionDenied(format!(
                "socket parent {} is owned by uid {} (expected {})",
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
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(RichError::Io(err)),
    };

    if !meta.file_type().is_socket() {
        return Err(RichError::InvalidField(format!(
            "path {} already exists and is not a Unix socket",
            path.display()
        )));
    }

    match tokio::time::timeout(Duration::from_millis(200), UnixStream::connect(path)).await {
        Ok(Ok(_live)) => Err(RichError::InvalidField(format!(
            "rich IPC socket {} is already bound by an active listener",
            path.display()
        ))),
        Ok(Err(err))
            if matches!(
                err.kind(),
                ErrorKind::ConnectionRefused | ErrorKind::NotFound
            ) =>
        {
            let _ = std::fs::remove_file(path);
            Ok(())
        }
        Ok(Err(err)) => Err(RichError::Io(err)),
        Err(_elapsed) => Err(RichError::InvalidField(format!(
            "rich IPC socket {} did not respond during liveness probe",
            path.display()
        ))),
    }
}
