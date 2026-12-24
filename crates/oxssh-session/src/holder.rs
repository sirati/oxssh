//! Persistent detached session actor (`SessionHolder`) and lock-free session
//! registry (`SessionRegistryActor` / `SessionRegistryHandle`).
//!
//! Each `SessionHolder` is a single-owner Tokio actor owning:
//! - Either a running PTY (`AsyncPty`) or a piped `tokio::process::Child`,
//! - An [`OutputRingBuffer`] for exact byte-offset replay across reconnects,
//! - Monotonic input sequence deduplication (`SessionInput { seq, payload }`),
//! - A 256-bit `ResumeSecret` (verified in constant time) and authenticated
//!   takeover (`--attach NAME`) support,
//! - An idle timeout watchdog (`DEFAULT_SESSION_TIMEOUT_SECS`),
//! - An optional cross-platform local IPC server (`LocalIpcListener` at
//!   `<runtime_dir>/sessions/<session_id>.sock` with `0700` dir, `0600` socket,
//!   and `SO_PEERCRED` verification on Unix) allowing a restarted `oxsshd` to
//!   discover and seamlessly reattach to all still-running sessions.
//!
//! Zero locks, zero `unsafe` code.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use oxssh_core::{
    DEFAULT_SESSION_RING_BYTES, DEFAULT_SESSION_TIMEOUT_SECS, MAX_FRAME_BYTES, OxError, Result,
    ResumeSecret, SessionId, WindowSize, actor, paths,
};
use oxssh_platform::{
    AsyncPty, ForegroundProcessInfo, LocalIpcListener, LocalIpcStream, PtyCommand, PtyControl,
    UserIdentity, create_private_dir, spawn_pty,
};
use oxssh_proto::wire::{decode_payload, encode_payload};
use oxssh_proto::{OxMessage, SessionSummary};
use oxssh_term::{
    FrameCoalescer, FrameDecision, MotionDiffFrame, ScreenDiffEngine, ScreenSnapshot,
};
use rand::TryRngCore;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, oneshot, watch};

use crate::ring::{OutputRingBuffer, decompress_output, maybe_compress_output};

/// Maximum bytes per individual `SessionDataChunk` during replay.
pub const MAX_SESSION_DATA_CHUNK: usize = 64 * 1024;

/// Grace window after child exit to drain any final kernel PTY/pipe buffered bytes
/// before emitting `ExitStatus` (in case a grandchild kept the FD open).
const POST_EXIT_DRAIN_GRACE: Duration = Duration::from_millis(200);

/// An already-spawned backend process handed directly to [`SessionHolder::spawn_with_process`].
pub enum SessionProcess {
    Pty(AsyncPty),
    Piped(Child),
}

/// Ephemeral direct UDP/TCP survival listener exposed by a detached `--session-holder`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectSurvivalEndpoint {
    pub direct_udp_port: u16,
    pub direct_tcp_port: u16,
    pub holder_cert_sha256: [u8; 32],
}

/// An offset-tagged chunk of session stdout/stderr output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionDataChunk {
    pub offset: u64,
    pub is_stderr: bool,
    pub payload: Vec<u8>,
}

// ---------------------------------------------------------------------------
// Internal process I/O adapter (PTY or piped tokio::process::Child)
// ---------------------------------------------------------------------------

enum ProcessOutputRx {
    Pty(mpsc::Receiver<Vec<u8>>),
    Piped(mpsc::Receiver<(bool, Vec<u8>)>),
}

enum PipedCtrlCmd {
    Signal {
        signal: String,
        reply: oneshot::Sender<Result<()>>,
    },
    Shutdown {
        reply: oneshot::Sender<Result<()>>,
    },
}

enum ProcessControl {
    Pty(PtyControl),
    Piped(mpsc::Sender<PipedCtrlCmd>),
}

struct ProcessIo {
    stdin_tx: mpsc::Sender<Vec<u8>>,
    output_rx: ProcessOutputRx,
    exit_rx: oneshot::Receiver<i32>,
    control: ProcessControl,
}

// ---------------------------------------------------------------------------
// SessionHolder Actor & Handle
// ---------------------------------------------------------------------------

mod attachment_state;
pub use attachment_state::*;

// ---------------------------------------------------------------------------
// Cross-platform Local IPC wire protocol (zero locks, zero tokio::io::split)
// ---------------------------------------------------------------------------

mod ipc_protocol;
use ipc_protocol::*;

// ---------------------------------------------------------------------------
// SessionRegistryActor & SessionRegistryHandle (lock-free actor)
// ---------------------------------------------------------------------------

mod registry_state;
pub use registry_state::*;

#[cfg(test)]
mod tests;

/// Default directory where session holder IPC sockets live:
/// `<runtime_dir>/sessions`.
pub fn default_sessions_dir() -> PathBuf {
    paths::runtime_dir().join("sessions")
}

/// Compute the cross-platform IPC endpoint path for a session inside `sessions_dir`.
///
/// - On Unix: `<sessions_dir>/<session_id>.sock`
/// - On Windows: `\\.\pipe\oxssh-session-<session_id>`
pub fn session_ipc_path(sessions_dir: &Path, session_id: SessionId) -> PathBuf {
    #[cfg(unix)]
    {
        sessions_dir.join(format!("{session_id}.sock"))
    }
    #[cfg(windows)]
    {
        let _ = sessions_dir;
        PathBuf::from(format!(r"\\.\pipe\oxssh-session-{session_id}"))
    }
}

#[cfg(windows)]
fn session_marker_path(sessions_dir: &Path, session_id: SessionId) -> PathBuf {
    sessions_dir.join(format!("{session_id}.ipc"))
}

mod session_config;
pub use session_config::*;

impl SessionInfo {
    /// Convert to the `oxssh-proto` wire [`SessionSummary`].
    pub fn to_summary(&self) -> SessionSummary {
        SessionSummary {
            session_id: self.session_id,
            name: self.name.clone(),
            attached: self.attached,
            idle_secs: self.idle_secs,
            command: self.command.clone(),
        }
    }
}

mod screen_diff_chunk;
pub use screen_diff_chunk::*;

impl ProcessControl {
    async fn resize(&self, size: WindowSize) -> Result<()> {
        match self {
            Self::Pty(ctrl) => ctrl.resize(size).await,
            Self::Piped(_) => Ok(()),
        }
    }

    async fn send_signal(&self, signal: &str) -> Result<()> {
        match self {
            Self::Pty(ctrl) => ctrl.send_signal(signal).await,
            Self::Piped(tx) => {
                let signal = signal.to_owned();
                actor::ask(tx, |reply| PipedCtrlCmd::Signal { signal, reply }).await?
            }
        }
    }

    async fn foreground_process_info(&self) -> Option<ForegroundProcessInfo> {
        match self {
            Self::Pty(ctrl) => ctrl.foreground_process_info().await,
            Self::Piped(_) => None,
        }
    }

    async fn shutdown(&self) -> Result<()> {
        match self {
            Self::Pty(ctrl) => ctrl.shutdown().await,
            Self::Piped(tx) => actor::ask(tx, |reply| PipedCtrlCmd::Shutdown { reply }).await?,
        }
    }
}

mod process_io;
pub use process_io::*;
#[cfg(target_os = "linux")]
mod apply_linux_user_runtime_env;
#[cfg(target_os = "linux")]
pub use apply_linux_user_runtime_env::*;
mod session_process;
use session_process::*;
mod cancel_safe_frame_buf;
mod ipc_connection_nested;
use ipc_connection_nested::*;
mod nested_ipc;
pub use nested_ipc::*;
mod session_attachment_from_local;
mod session_attachment_nested;
mod session_holder_cmd;
mod session_holder_handle;
mod session_holder_info;
mod session_holder_nested_cmd;
mod session_holder_push_event_matching;
mod session_holder_spawn;
use cancel_safe_frame_buf::*;
mod ipc_connection;
use ipc_connection::*;
mod ipc;
use ipc::*;
mod ipc_client_bridge;
use ipc_client_bridge::*;
mod registry_entry;
mod session_registry_actor;
mod session_registry_handle_lookup_for;
mod session_registry_handle_spawn;
