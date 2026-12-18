//! `ControlClient` for interacting with an existing `ControlMasterActor` over
//! its IPC socket/pipe, plus OpenSSH-compatible `ControlPath` token expansion.
//!
//! Zero locks and `#![forbid(unsafe_code)]`.

use crate::ipc::{self, IpcClientReadHalf, IpcClientWriteHalf};
use crate::protocol::{
    ActiveForwardInfo, MuxClientFrame, MuxRequest, MuxResponse, MuxServerFrame, PtySpec,
    read_response, read_server_frame_opt, write_client_frame, write_request,
};
use oxssh_core::{ForwardSpec, OxError, Result, WindowSize};
use std::path::{Path, PathBuf};
use tokio::io::AsyncWriteExt;

/// Status returned by `ControlClient::check()` (`-O check`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MasterCheckInfo {
    pub master_pid: u32,
    pub active_sessions: usize,
    pub forwards: usize,
    pub supports_subsystems: bool,
}

/// Request options for opening a multiplexed session via `ControlClient::open_session()`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OpenSessionRequest {
    /// `None` requests an interactive login shell; `Some(cmd)` runs a remote command.
    pub command: Option<String>,
    /// Optional PTY allocation parameters.
    pub pty: Option<PtySpec>,
    /// Environment variables (`(key, value)`) to forward to the session.
    pub env: Vec<(String, String)>,
    /// Whether to request SSH agent forwarding for this session.
    pub forward_agent: bool,
    /// Optional SSH subsystem name (e.g. `"sftp"`).
    pub subsystem: Option<String>,
    /// Optional local Unix socket path for `OxAppTransport v1` rich sideband attachment.
    pub app_transport_sock: Option<String>,
    pub sftp_bulk: bool,
    pub sftp_bulk_auto: bool,
}

/// Client for issuing `-O` control commands and attaching multiplexed sessions
/// to a running `ControlMasterActor`.
#[derive(Debug, Clone)]
pub struct ControlClient {
    control_path: PathBuf,
}

// ---------------------------------------------------------------------------
// Multiplexed slave session stream (lock-free, splittable)
// ---------------------------------------------------------------------------

/// Bidirectional multiplexed session stream attached to a `ControlMasterActor`.
///
/// Call [`Self::split`] to obtain independent writer and reader halves for
/// concurrent full-duplex I/O without any locks.
pub struct MuxSessionStream {
    session_id: u64,
    rich_accepted: bool,
    writer: MuxSessionWriter,
    reader: MuxSessionReader,
}

/// Write half of a multiplexed slave session (`stdin`, `resize`, `signal`, `close`).
pub struct MuxSessionWriter {
    write_half: IpcClientWriteHalf,
}

/// Read half of a multiplexed slave session (`stdout`, `stderr`, `exit_status`, `eof`).
pub struct MuxSessionReader {
    read_half: IpcClientReadHalf,
}

// ---------------------------------------------------------------------------
// OpenSSH-compatible ControlPath token expansion
// ---------------------------------------------------------------------------

/// Full token set for expanding OpenSSH `ControlPath` templates.
#[derive(Debug, Clone)]
pub struct ControlPathParams<'a> {
    /// Target remote hostname (`%h`).
    pub host: &'a str,
    /// Original remote hostname as provided on the CLI (`%n`).
    pub original_host: &'a str,
    /// Target remote port (`%p`).
    pub port: u16,
    /// Remote username (`%r`).
    pub user: &'a str,
    /// Local username (`%u`).
    pub local_user: &'a str,
    /// Optional local hostname (`%l`). Defaults to `$HOSTNAME` or `"localhost"`.
    pub local_host: Option<&'a str>,
}

#[cfg(test)]
mod tests;

mod control_client;
mod mux_session_stream;
mod open_session_request;

impl MuxSessionWriter {
    pub async fn send_stdin(&mut self, data: impl Into<Vec<u8>>) -> Result<()> {
        write_client_frame(&mut self.write_half, &MuxClientFrame::Stdin(data.into())).await
    }

    pub async fn send_stdin_eof(&mut self) -> Result<()> {
        write_client_frame(&mut self.write_half, &MuxClientFrame::StdinEof).await
    }

    pub async fn resize(&mut self, size: WindowSize) -> Result<()> {
        write_client_frame(&mut self.write_half, &MuxClientFrame::Resize(size)).await
    }

    pub async fn send_signal(&mut self, signal: impl Into<String>) -> Result<()> {
        write_client_frame(&mut self.write_half, &MuxClientFrame::Signal(signal.into())).await
    }

    pub async fn close(&mut self) -> Result<()> {
        write_client_frame(&mut self.write_half, &MuxClientFrame::Close).await?;
        self.write_half.shutdown().await?;
        Ok(())
    }
}

mod sha256;
pub use sha256::*;
