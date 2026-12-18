use super::*;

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
