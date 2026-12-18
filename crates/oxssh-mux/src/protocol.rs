//! Framed IPC control and session-streaming protocol for `oxssh-mux`.
//!
//! Control RPC messages (`MuxRequest`, `MuxResponse`) use 4-byte big-endian
//! length-prefixed JSON bounded strictly to `MAX_FRAME_BYTES`.
//!
//! Once a multiplexed session is opened (`MuxResponse::SessionOpened`), the IPC
//! connection switches to full-duplex compact binary framing (`MuxClientFrame`
//! and `MuxServerFrame`) bounded strictly to `MAX_FRAME_BYTES` so raw binary
//! stdin/stdout/stderr transfers incur zero JSON encoding overhead.

use bytes::{BufMut, BytesMut};
use oxssh_core::{ForwardSpec, MAX_FRAME_BYTES, OxError, Result, WindowSize};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// 4-byte big-endian length prefix shared by all IPC frames.
pub const FRAME_HEADER_LEN: usize = 4;

/// Unique identifier assigned by `ControlMasterActor` to an active forward.
pub type ForwardId = u64;

/// PTY allocation parameters requested when opening a multiplexed session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PtySpec {
    pub term: String,
    pub size: WindowSize,
    #[serde(default)]
    pub modes: Vec<u8>,
}

/// Metadata describing an active port or socket forward managed by the master.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveForwardInfo {
    pub id: ForwardId,
    pub spec: ForwardSpec,
    /// Actual bound address or socket path reported by the backend.
    pub bound_addr: String,
}

/// Control request sent from a `ControlClient` to `ControlMasterActor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MuxRequest {
    /// `-O check`: verify master liveness and retrieve active counts.
    Check,
    /// `-O exit`: immediately terminate master and all active sessions/forwards.
    Exit,
    /// `-O stop`: stop accepting new clients; exit cleanly once active sessions finish.
    Stop,
    /// `-O forward` or `~C -L/-R/-D`: establish a new port/socket forward.
    AddForward(ForwardSpec),
    /// `-O cancel` or `~C -KL/-KR/-KD`: cancel an active port/socket forward.
    CancelForward(ForwardSpec),
    /// `~#`: list all active forwards managed by the master.
    ListForwards,
    /// Open a multiplexed shell, exec, or subsystem session over this IPC stream.
    OpenSession {
        /// `None` requests an interactive shell; `Some(cmd)` executes a command.
        command: Option<String>,
        /// Optional PTY specification.
        pty: Option<PtySpec>,
        /// Environment variables (`(key, value)`) requested on the remote session.
        #[serde(default)]
        env: Vec<(String, String)>,
        /// Whether to enable SSH agent forwarding for this session.
        #[serde(default)]
        forward_agent: bool,
        /// Optional SSH subsystem name (e.g. `"sftp"`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        subsystem: Option<String>,
        /// Optional local Unix socket path for `OxAppTransport v1` rich sideband attachment.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        app_transport_sock: Option<String>,
        #[serde(default)]
        sftp_bulk: bool,
        #[serde(default)]
        sftp_bulk_auto: bool,
    },
}

/// Control response sent from `ControlMasterActor` to `ControlClient`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MuxResponse {
    /// Reply to `MuxRequest::Check`.
    Alive {
        master_pid: u32,
        active_sessions: usize,
        forwards: usize,
        /// Older masters ignore the subsystem field and would start a shell instead.
        #[serde(default)]
        supports_subsystems: bool,
    },
    /// Acknowledgement for `MuxRequest::Exit` or `MuxRequest::Stop`.
    Ack,
    /// Reply to `MuxRequest::AddForward`.
    ForwardAdded { id: ForwardId, bound_addr: String },
    /// Reply to `MuxRequest::CancelForward`.
    ForwardCancelled,
    /// Reply to `MuxRequest::ListForwards`.
    ForwardsList(Vec<ActiveForwardInfo>),
    /// Reply to `MuxRequest::OpenSession`: connection now switches to
    /// bidirectional `MuxClientFrame` / `MuxServerFrame` streaming.
    SessionOpened {
        session_id: u64,
        /// Whether the master accepted and attached the requested `app_transport_sock`.
        #[serde(default)]
        rich_accepted: bool,
    },
    /// Error reply for a rejected or failed control request.
    Error { message: String },
}

/// Session stream frame sent from a slave `ControlClient` to `ControlMasterActor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MuxClientFrame {
    /// Raw stdin bytes.
    Stdin(Vec<u8>),
    /// Slave finished sending stdin (remote stdin EOF, stdout may still arrive).
    StdinEof,
    /// Terminal window resize notification (SIGWINCH).
    Resize(WindowSize),
    /// Signal delivery request (e.g. `"INT"`, `"TERM"`, `"HUP"`, `"KILL"`).
    Signal(String),
    /// Explicit slave detach / close.
    Close,
}

/// Session stream frame sent from `ControlMasterActor` to a slave `ControlClient`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MuxServerFrame {
    /// Raw stdout bytes.
    Stdout(Vec<u8>),
    /// Raw stderr bytes.
    Stderr(Vec<u8>),
    /// Remote process exit status code.
    ExitStatus { code: i32 },
    /// Remote process terminated by a signal.
    ExitSignal {
        signal: String,
        core_dumped: bool,
        message: String,
    },
    /// Remote session output stream reached EOF.
    Eof,
    /// Mid-session transport or master error.
    Error { message: String },
}

// Binary tags for compact session frames.
const TAG_CLIENT_STDIN: u8 = 0x01;
const TAG_CLIENT_STDIN_EOF: u8 = 0x02;
const TAG_CLIENT_RESIZE: u8 = 0x03;
const TAG_CLIENT_SIGNAL: u8 = 0x04;
const TAG_CLIENT_CLOSE: u8 = 0x05;

const TAG_SERVER_STDOUT: u8 = 0x11;
const TAG_SERVER_STDERR: u8 = 0x12;
const TAG_SERVER_EXIT_STATUS: u8 = 0x13;
const TAG_SERVER_EXIT_SIGNAL: u8 = 0x14;
const TAG_SERVER_EOF: u8 = 0x15;
const TAG_SERVER_ERROR: u8 = 0x16;

#[derive(Serialize, Deserialize)]
struct ExitSignalPayload {
    signal: String,
    core_dumped: bool,
    message: String,
}

#[cfg(test)]
mod tests;

mod decode_client_frame;
pub use decode_client_frame::*;
mod server_frames;
pub use server_frames::*;
