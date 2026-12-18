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

#[cfg(unix)]
#[derive(Clone, Copy)]
pub(crate) struct SocketIdentity(u64, u64);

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

#[cfg(test)]
mod tests;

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

mod local_ipc_stream;
#[cfg(unix)]
mod unix_stream_from_inherited_fd;
#[cfg(unix)]
pub use unix_stream_from_inherited_fd::*;
mod local_ipc_stream_methods;
#[cfg(unix)]
mod socket_identity;
#[cfg(unix)]
pub(crate) use socket_identity::*;
mod local_ipc_listener;

#[cfg(unix)]
impl Drop for LocalIpcListener {
    fn drop(&mut self) {
        let _ = self.socket_identity.remove(&self.path);
    }
}
