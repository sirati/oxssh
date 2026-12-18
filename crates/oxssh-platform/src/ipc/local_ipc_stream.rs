use super::*;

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
