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

/// Generate a fresh cryptographically random 128-bit [`SessionId`].
pub fn generate_session_id() -> Result<SessionId> {
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|e| OxError::Crypto(format!("OsRng failed generating SessionId: {e}")))?;
    Ok(SessionId(bytes))
}

/// Generate a fresh cryptographically random 256-bit [`ResumeSecret`].
pub fn generate_resume_secret() -> Result<ResumeSecret> {
    let mut bytes = [0u8; 32];
    rand::rngs::OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|e| OxError::Crypto(format!("OsRng failed generating ResumeSecret: {e}")))?;
    Ok(ResumeSecret(bytes))
}

/// Parse a 32-character hexadecimal [`SessionId`].
pub fn parse_session_id_hex(s: &str) -> Option<SessionId> {
    if s.len() != 32 {
        return None;
    }
    let bytes = hex::decode(s).ok()?;
    let arr: [u8; 16] = bytes.try_into().ok()?;
    Some(SessionId(arr))
}


/// Process launch specification for a new [`SessionHolder`].
#[derive(Debug, Clone)]
pub enum SessionCommand {
    /// Interactive PTY session (login shell, command string, or direct exec).
    Pty {
        command: PtyCommand,
        size: WindowSize,
        env: Vec<(String, String)>,
        cwd: Option<PathBuf>,
        user_drop: Option<UserIdentity>,
    },
    /// Non-PTY piped process spawned directly with `tokio::process::Command`.
    Piped {
        program: PathBuf,
        args: Vec<String>,
        env: Vec<(String, String)>,
        cwd: Option<PathBuf>,
        user_drop: Option<UserIdentity>,
    },
    /// Non-PTY command executed through `/bin/sh -c` (Unix) or `cmd.exe /C` (Windows).
    PipedShell {
        command: String,
        env: Vec<(String, String)>,
        cwd: Option<PathBuf>,
        user_drop: Option<UserIdentity>,
    },
}

impl SessionCommand {
    /// Human-readable command label for `SessionSummary`.
    pub fn display_label(&self) -> String {
        match self {
            Self::Pty { command, .. } => match command {
                PtyCommand::Shell(Some(p)) => p.display().to_string(),
                PtyCommand::Shell(None) => "shell".to_owned(),
                PtyCommand::Command(cmd) => cmd.clone(),
                PtyCommand::Exec { program, args } => {
                    if args.is_empty() {
                        program.display().to_string()
                    } else {
                        format!("{} {}", program.display(), args.join(" "))
                    }
                }
            },
            Self::Piped { program, args, .. } => {
                if args.is_empty() {
                    program.display().to_string()
                } else {
                    format!("{} {}", program.display(), args.join(" "))
                }
            }
            Self::PipedShell { command, .. } => command.clone(),
        }
    }
}

/// An already-spawned backend process handed directly to [`SessionHolder::spawn_with_process`].
pub enum SessionProcess {
    Pty(AsyncPty),
    Piped(Child),
}

/// Configuration for spawning a persistent [`SessionHolder`].
#[derive(Debug, Clone)]
pub struct SessionConfig {
    /// Authenticated login for a persistent session, supplied by the trusted launcher.
    pub owner: Option<String>,
    pub session_id: SessionId,
    pub resume_secret: ResumeSecret,
    pub name: Option<String>,
    pub command_label: String,
    pub ring_capacity: usize,
    pub idle_timeout: Duration,
    /// When `Some(dir)`, binds a local IPC server at `<dir>/<session_id>.sock`
    /// (`0700` dir, `0600` socket, `SO_PEERCRED` verification) so the session
    /// survives daemon restarts and can be rediscovered by a new registry.
    pub ipc_dir: Option<PathBuf>,
    /// Optional peer UID enforced by `LocalIpcListener` on Unix (defaults to current EUID).
    pub expected_peer_uid: Option<u32>,
}

impl SessionConfig {
    /// Create a default configuration with fresh random `SessionId` and `ResumeSecret`.
    pub fn new(command_label: impl Into<String>) -> Result<Self> {
        Ok(Self {
            owner: None,
            session_id: generate_session_id()?,
            resume_secret: generate_resume_secret()?,
            name: None,
            command_label: command_label.into(),
            ring_capacity: DEFAULT_SESSION_RING_BYTES,
            idle_timeout: Duration::from_secs(DEFAULT_SESSION_TIMEOUT_SECS),
            ipc_dir: None,
            expected_peer_uid: None,
        })
    }

    pub fn with_name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    pub fn with_ring_capacity(mut self, capacity: usize) -> Self {
        self.ring_capacity = capacity;
        self
    }

    pub fn with_idle_timeout(mut self, timeout: Duration) -> Self {
        self.idle_timeout = timeout;
        self
    }

    pub fn with_ipc_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.ipc_dir = Some(dir.into());
        self
    }

    pub fn with_expected_peer_uid(mut self, uid: u32) -> Self {
        self.expected_peer_uid = Some(uid);
        self
    }
}

/// Authorization proof presented when attaching/reattaching to a session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AttachAuth {
    /// 256-bit resume secret authorizing reconnect/0-RTT resume.
    ResumeSecret(ResumeSecret),
    /// Authenticated user takeover (e.g. `oxssh --attach NAME` from another machine
    /// after full SSH authentication and ownership check).
    AuthenticatedTakeover,
}

/// Ephemeral direct UDP/TCP survival listener exposed by a detached `--session-holder`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectSurvivalEndpoint {
    pub direct_udp_port: u16,
    pub direct_tcp_port: u16,
    pub holder_cert_sha256: [u8; 32],
}

/// Detailed live status snapshot of a [`SessionHolder`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionInfo {
    /// Local metadata carried separately in OwnedSummary to preserve legacy Summary frames.
    #[serde(skip)]
    pub owner: Option<String>,
    pub session_id: SessionId,
    pub name: Option<String>,
    pub attached: bool,
    pub idle_secs: u64,
    pub command: String,
    pub current_offset: u64,
    pub ring_base_offset: u64,
    pub last_input_seq: Option<u64>,
    pub exited: Option<i32>,
    pub ipc_path: Option<PathBuf>,
    /// Direct survival endpoint advertised by detached `--session-holder` processes.
    #[serde(default)]
    pub direct_endpoint: Option<DirectSurvivalEndpoint>,
}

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

/// An offset-tagged chunk of session stdout/stderr output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionDataChunk {
    pub offset: u64,
    pub is_stderr: bool,
    pub payload: Vec<u8>,
}

impl SessionDataChunk {
    /// Convert into an `oxssh/1` [`OxMessage::SessionData`], optionally
    /// compressing payloads `>= min_compress_len` with zstd.
    pub fn to_ox_message(&self, enable_zstd: bool, min_compress_len: usize) -> OxMessage {
        let (compressed_zstd, payload) = if enable_zstd {
            maybe_compress_output(&self.payload, min_compress_len)
        } else {
            (false, self.payload.clone())
        };
        OxMessage::SessionData {
            offset: self.offset,
            is_stderr: self.is_stderr,
            compressed_zstd,
            payload,
        }
    }

    /// Extract and (if needed) bounded-decompress a [`SessionDataChunk`] from an
    /// [`OxMessage::SessionData`].
    pub fn from_ox_message(msg: &OxMessage, max_decompressed: usize) -> Result<Option<Self>> {
        match msg {
            OxMessage::SessionData {
                offset,
                is_stderr,
                compressed_zstd,
                payload,
            } => {
                let raw = if *compressed_zstd {
                    decompress_output(payload, max_decompressed)?
                } else {
                    payload.clone()
                };
                Ok(Some(Self {
                    offset: *offset,
                    is_stderr: *is_stderr,
                    payload: raw,
                }))
            }
            _ => Ok(None),
        }
    }
}

/// A 2D motion-compensated terminal diff frame emitted by an opt-in
/// `screen_diff` PTY session, carrying binary [`oxssh_term::MotionDiffFrame`] bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScreenDiffChunk {
    pub offset: u64,
    pub generation: u64,
    pub full_resync: bool,
    pub payload: Vec<u8>,
}

impl ScreenDiffChunk {
    /// Convert into an `oxssh/1` [`OxMessage::ScreenDiffFrame`], optionally
    /// compressing payloads `>= min_compress_len` with zstd.
    pub fn to_ox_message(&self, enable_zstd: bool, min_compress_len: usize) -> OxMessage {
        let (compressed_zstd, ansi_diff) = if enable_zstd {
            maybe_compress_output(&self.payload, min_compress_len)
        } else {
            (false, self.payload.clone())
        };
        OxMessage::ScreenDiffFrame {
            offset: self.offset,
            generation: self.generation,
            full_resync: self.full_resync,
            compressed_zstd,
            ansi_diff,
        }
    }

    /// Extract and (if needed) bounded-decompress a [`ScreenDiffChunk`] from an
    /// [`OxMessage::ScreenDiffFrame`].
    pub fn from_ox_message(msg: &OxMessage, max_decompressed: usize) -> Result<Option<Self>> {
        match msg {
            OxMessage::ScreenDiffFrame {
                offset,
                generation,
                full_resync,
                compressed_zstd,
                ansi_diff,
            } => {
                let raw = if *compressed_zstd {
                    decompress_output(ansi_diff, max_decompressed)?
                } else {
                    ansi_diff.clone()
                };
                Ok(Some(Self {
                    offset: *offset,
                    generation: *generation,
                    full_resync: *full_resync,
                    payload: raw,
                }))
            }
            _ => Ok(None),
        }
    }
}

/// Asynchronous events streamed from a [`SessionHolder`] to each attached client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionEvent {
    /// Live or replayed output bytes at an exact monotonic byte offset.
    Data(SessionDataChunk),
    /// Double-sided 2D motion-compensated screen diff frame (opt-in `screen_diff` mode only).
    ScreenDiff(ScreenDiffChunk),
    /// Raw PTY bytes tapped for server-side `ShellAssist` while probe output suppression is active.
    /// Never forwarded directly to the remote user's terminal.
    ProbePtyBytes(Vec<u8>),
    /// Child process exited cleanly with `code` (delivered strictly after output drains).
    ExitStatus(i32),
    /// Client fell behind the live event buffer and was detached so it can resync via ring replay.
    BackpressureDetached,
    /// Session was explicitly terminated or expired.
    Terminated,
}

// ---------------------------------------------------------------------------
// Internal process I/O adapter (PTY or piped tokio::process::Child)
// ---------------------------------------------------------------------------

enum ProcessOutputRx {
    Pty(mpsc::Receiver<Vec<u8>>),
    Piped(mpsc::Receiver<(bool, Vec<u8>)>),
}

impl ProcessOutputRx {
    async fn recv(&mut self) -> Option<(bool, Vec<u8>)> {
        match self {
            Self::Pty(rx) => rx.recv().await.map(|bytes| (false, bytes)),
            Self::Piped(rx) => rx.recv().await,
        }
    }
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

struct ProcessIo {
    stdin_tx: mpsc::Sender<Vec<u8>>,
    output_rx: ProcessOutputRx,
    exit_rx: oneshot::Receiver<i32>,
    control: ProcessControl,
}

impl ProcessIo {
    fn from_process(proc: SessionProcess) -> Self {
        match proc {
            SessionProcess::Pty(pty) => {
                let (stdin_tx, stdout_rx, ctrl) = pty.into_parts();
                let exit_rx = ctrl.wait_exit();
                Self {
                    stdin_tx,
                    output_rx: ProcessOutputRx::Pty(stdout_rx),
                    exit_rx,
                    control: ProcessControl::Pty(ctrl),
                }
            }
            SessionProcess::Piped(mut child) => {
                let (stdin_tx, mut stdin_rx) = mpsc::channel::<Vec<u8>>(128);
                let (output_tx, output_rx) = mpsc::channel::<(bool, Vec<u8>)>(128);
                let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<PipedCtrlCmd>(16);
                let (exit_tx, exit_rx) = oneshot::channel::<i32>();

                if let Some(mut child_stdin) = child.stdin.take() {
                    tokio::spawn(async move {
                        while let Some(data) = stdin_rx.recv().await {
                            if child_stdin.write_all(&data).await.is_err() {
                                break;
                            }
                            if child_stdin.flush().await.is_err() {
                                break;
                            }
                        }
                        let _ = child_stdin.shutdown().await;
                    });
                }

                if let Some(mut child_stdout) = child.stdout.take() {
                    let tx = output_tx.clone();
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 8192];
                        loop {
                            match child_stdout.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    if tx.send((false, buf[..n].to_vec())).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    });
                }

                if let Some(mut child_stderr) = child.stderr.take() {
                    let tx = output_tx.clone();
                    tokio::spawn(async move {
                        let mut buf = vec![0u8; 8192];
                        loop {
                            match child_stderr.read(&mut buf).await {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    if tx.send((true, buf[..n].to_vec())).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    });
                }
                drop(output_tx);

                // Single-owner piped child monitor & controller (zero locks).
                tokio::spawn(async move {
                    let mut exit_tx = Some(exit_tx);
                    loop {
                        tokio::select! {
                            status = child.wait() => {
                                let code = match status {
                                    Ok(s) => s.code().unwrap_or(-1),
                                    Err(_) => -1,
                                };
                                if let Some(tx) = exit_tx.take() {
                                    let _ = tx.send(code);
                                }
                                // Drain any pending shutdown/signal requests cleanly.
                                while let Some(cmd) = ctrl_rx.recv().await {
                                    match cmd {
                                        PipedCtrlCmd::Signal { reply, .. }
                                        | PipedCtrlCmd::Shutdown { reply } => {
                                            let _ = reply.send(Ok(()));
                                        }
                                    }
                                }
                                break;
                            }
                            cmd = ctrl_rx.recv() => {
                                match cmd {
                                    Some(PipedCtrlCmd::Signal { signal, reply }) => {
                                        let upper = signal.trim().to_ascii_uppercase();
                                        let bare = upper.strip_prefix("SIG").unwrap_or(&upper);
                                        let res = match bare {
                                            "KILL" | "TERM" | "INT" | "HUP" | "QUIT" | "ABRT" => {
                                                child.start_kill().map_err(OxError::Io)
                                            }
                                            _ => Err(OxError::Unsupported(format!(
                                                "signal '{signal}' is only supported on PTY sessions"
                                            ))),
                                        };
                                        let _ = reply.send(res);
                                    }
                                    Some(PipedCtrlCmd::Shutdown { reply }) => {
                                        let res = child.kill().await.map_err(OxError::Io);
                                        let code = child
                                            .wait()
                                            .await
                                            .ok()
                                            .and_then(|s| s.code())
                                            .unwrap_or(-1);
                                        if let Some(tx) = exit_tx.take() {
                                            let _ = tx.send(code);
                                        }
                                        let _ = reply.send(res);
                                        break;
                                    }
                                    None => {
                                        let _ = child.kill().await;
                                        break;
                                    }
                                }
                            }
                        }
                    }
                });

                Self {
                    stdin_tx,
                    output_rx: ProcessOutputRx::Piped(output_rx),
                    exit_rx,
                    control: ProcessControl::Piped(ctrl_tx),
                }
            }
        }
    }
}

/// Populate Linux user session runtime defaults (`XDG_RUNTIME_DIR` and
/// `DBUS_SESSION_BUS_ADDRESS`) when unset, mirroring `pam_systemd` in OpenSSH.
///
/// On Linux:
/// - If `XDG_RUNTIME_DIR` is unset and `/run/user/{uid}` exists as a directory
///   (not a symlink) owned by `uid`, sets `XDG_RUNTIME_DIR=/run/user/{uid}`.
/// - If `DBUS_SESSION_BUS_ADDRESS` is unset and `/run/user/{uid}/bus` exists as
///   a Unix socket (not a symlink) owned by `uid`, sets
///   `DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{uid}/bus`.
///
/// No-op on non-Linux platforms. Zero `unsafe` code, zero locks.
pub fn apply_linux_user_runtime_env(env: &mut Vec<(String, String)>, uid: u32) {
    #[cfg(target_os = "linux")]
    {
        let same_user = oxssh_platform::current_euid() == uid;
        let inherited_xdg =
            same_user && std::env::var_os("XDG_RUNTIME_DIR").is_some_and(|v| !v.is_empty());
        let inherited_dbus = same_user
            && std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some_and(|v| !v.is_empty());
        apply_linux_user_runtime_env_with_base(
            env,
            uid,
            Path::new("/run/user"),
            inherited_xdg,
            inherited_dbus,
        );
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (env, uid);
    }
}

/// Core implementation of [`apply_linux_user_runtime_env`] accepting an explicit
/// `runtime_base` directory (production passes `/run/user`).
#[cfg(target_os = "linux")]
pub fn apply_linux_user_runtime_env_with_base(
    env: &mut Vec<(String, String)>,
    uid: u32,
    runtime_base: &Path,
    inherited_xdg_set: bool,
    inherited_dbus_set: bool,
) {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    let runtime_dir = runtime_base.join(uid.to_string());
    let dir_valid = std::fs::symlink_metadata(&runtime_dir)
        .ok()
        .is_some_and(|meta| meta.file_type().is_dir() && meta.uid() == uid);
    if !dir_valid {
        return;
    }

    if !inherited_xdg_set && !env.iter().any(|(k, _)| k == "XDG_RUNTIME_DIR") {
        env.push((
            "XDG_RUNTIME_DIR".to_owned(),
            runtime_dir.to_string_lossy().into_owned(),
        ));
    }

    let bus_path = runtime_dir.join("bus");
    let bus_valid = std::fs::symlink_metadata(&bus_path)
        .ok()
        .is_some_and(|meta| meta.file_type().is_socket() && meta.uid() == uid);
    if bus_valid
        && !inherited_dbus_set
        && !env.iter().any(|(k, _)| k == "DBUS_SESSION_BUS_ADDRESS")
    {
        env.push((
            "DBUS_SESSION_BUS_ADDRESS".to_owned(),
            format!("unix:path={}", bus_path.to_string_lossy()),
        ));
    }
}

fn spawn_session_process(cmd: SessionCommand) -> Result<SessionProcess> {
    match cmd {
        SessionCommand::Pty {
            command,
            size,
            mut env,
            cwd,
            user_drop,
        } => {
            #[cfg(target_os = "linux")]
            {
                let target_uid = user_drop
                    .as_ref()
                    .map(|u| u.uid)
                    .unwrap_or_else(oxssh_platform::current_euid);
                apply_linux_user_runtime_env(&mut env, target_uid);
            }
            let pty = spawn_pty(command, &env, cwd.as_deref(), size, user_drop)?;
            Ok(SessionProcess::Pty(pty))
        }
        SessionCommand::Piped {
            program,
            args,
            mut env,
            cwd,
            user_drop,
        } => {
            #[cfg(target_os = "linux")]
            {
                let target_uid = user_drop
                    .as_ref()
                    .map(|u| u.uid)
                    .unwrap_or_else(oxssh_platform::current_euid);
                apply_linux_user_runtime_env_with_base(&mut env, target_uid, Path::new("/run/user"), false, false);
            }
            let mut c = Command::new(program);
            c.args(args)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped());
            #[cfg(unix)]
            c.env_clear().env("PATH", "/run/current-system/sw/bin:/usr/bin:/bin");
            if let Some(dir) = cwd {
                c.current_dir(dir);
            }
            for (k, v) in env {
                c.env(k, v);
            }
            if let Some(ref id) = user_drop {
                oxssh_platform::configure_command_user_drop(c.as_std_mut(), id);
            }
            Ok(SessionProcess::Piped(c.spawn()?))
        }
        SessionCommand::PipedShell {
            command,
            mut env,
            cwd,
            user_drop,
        } => {
            #[cfg(target_os = "linux")]
            {
                let target_uid = user_drop
                    .as_ref()
                    .map(|u| u.uid)
                    .unwrap_or_else(oxssh_platform::current_euid);
                apply_linux_user_runtime_env_with_base(&mut env, target_uid, Path::new("/run/user"), false, false);
            }
            #[cfg(unix)]
            let mut c = {
                let mut cmd = Command::new("/bin/sh");
                cmd.args(["-c", &command]);
                cmd
            };
            #[cfg(windows)]
            let mut c = {
                let shell = std::env::var_os("ComSpec")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("cmd.exe"));
                let mut cmd = Command::new(shell);
                cmd.args(["/C", &command]);
                cmd
            };
            c.stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped());
            #[cfg(unix)]
            c.env_clear().env("PATH", "/run/current-system/sw/bin:/usr/bin:/bin");
            if let Some(dir) = cwd {
                c.current_dir(dir);
            }
            for (k, v) in env {
                c.env(k, v);
            }
            if let Some(ref id) = user_drop {
                oxssh_platform::configure_command_user_drop(c.as_std_mut(), id);
            }
            Ok(SessionProcess::Piped(c.spawn()?))
        }
    }
}

// ---------------------------------------------------------------------------
// SessionHolder Actor & Handle
// ---------------------------------------------------------------------------

enum HolderCmd {
    GetInfo {
        reply: oneshot::Sender<SessionInfo>,
    },
    SetDirectEndpoint {
        endpoint: Option<DirectSurvivalEndpoint>,
        reply: oneshot::Sender<()>,
    },
    VerifySecret {
        resume_secret: ResumeSecret,
        reply: oneshot::Sender<bool>,
    },
    Attach {
        auth: AttachAuth,
        last_acked_offset: u64,
        reply: oneshot::Sender<Result<LocalAttachSuccess>>,
    },
    Detach {
        client_id: u64,
        reply: Option<oneshot::Sender<()>>,
    },
    Input {
        client_id: u64,
        seq: u64,
        payload: Vec<u8>,
        reply: oneshot::Sender<Result<bool>>,
    },
    RawInput {
        client_id: u64,
        payload: Vec<u8>,
        reply: oneshot::Sender<Result<()>>,
    },
    SetScreenDiff {
        client_id: u64,
        enabled: bool,
        request_full_resync: bool,
        reply: oneshot::Sender<Result<()>>,
    },
    SetProbeSuppression {
        client_id: u64,
        active: bool,
        reply: oneshot::Sender<Result<()>>,
    },
    ForegroundProcessInfo {
        reply: oneshot::Sender<Option<ForegroundProcessInfo>>,
    },
    SnapshotTerminal {
        reply: oneshot::Sender<Option<ScreenSnapshot>>,
    },
    Ack {
        client_id: u64,
        acked_offset: u64,
        reply: oneshot::Sender<Result<()>>,
    },
    Resize {
        client_id: u64,
        size: WindowSize,
        reply: oneshot::Sender<Result<()>>,
    },
    Signal {
        client_id: u64,
        signal: String,
        reply: oneshot::Sender<Result<()>>,
    },
    Terminate {
        reply: oneshot::Sender<Result<()>>,
    },
}

struct LocalAttachSuccess {
    session_id: SessionId,
    client_id: u64,
    replay_from_offset: u64,
    truncated: bool,
    last_input_seq: Option<u64>,
    replay_chunks: Vec<SessionDataChunk>,
    already_exited: Option<i32>,
    events_rx: mpsc::Receiver<SessionEvent>,
}

struct AttachedClient {
    client_id: u64,
    events_tx: mpsc::Sender<SessionEvent>,
    acked_offset: u64,
    exit_delivered: bool,
    /// Strictly `false` by default — client must opt in via `set_screen_diff(true, ..)`.
    screen_diff: bool,
    /// When `true`, suppress forwarding `Data`/`ScreenDiff` while an opt-in server-side
    /// `PtyShellProber` step is in flight, delivering raw PTY bytes via `ProbePtyBytes`.
    probe_suppressed: bool,
    /// `true` for `AttachAuth::ResumeSecret` (shares session-wide reconnect dedup watermark);
    /// `false` for independent named attachments (`AttachAuth::AuthenticatedTakeover`),
    /// which dedup per client so concurrent multi-client typing never drops keystrokes.
    uses_session_input_seq: bool,
    /// Per-client monotonic input sequence floor (used when `!uses_session_input_seq`).
    last_input_seq: Option<u64>,
}

/// Single-owner persistent detached session actor supporting concurrent multi-client attachments.
///
/// Use [`SessionHolder::spawn`] or [`SessionHolder::spawn_with_process`] to
/// start the actor and obtain a cloneable, lock-free [`SessionHolderHandle`].
pub struct SessionHolder {
    config: SessionConfig,
    ipc_path: Option<PathBuf>,
    direct_endpoint: Option<DirectSurvivalEndpoint>,
    ring: OutputRingBuffer,
    /// Non-overlapping half-open `[start, end)` byte intervals in `ring` originating from stderr.
    stderr_spans: VecDeque<(u64, u64)>,
    /// Always-on server-side virtual terminal mirror & 2D motion diff engine for PTY sessions
    /// (`None` for piped/non-PTY sessions).
    screen_engine: Option<ScreenDiffEngine>,
    /// Adaptive 4-tier PTY frame coalescer (`None` for piped/non-PTY sessions).
    frame_coalescer: Option<FrameCoalescer>,
    /// Monotonic generation counter for emitted [`ScreenDiffChunk`] frames.
    screen_diff_generation: u64,
    /// Coalescer hold deadline for opt-in `screen_diff` frames.
    pending_frame_deadline: Option<tokio::time::Instant>,
    last_input_seq: Option<u64>,
    next_client_id: u64,
    attached: HashMap<u64, AttachedClient>,
    detached_since: Option<Instant>,
    child_exit_code: Option<i32>,
    output_eof: bool,
    exit_announced: bool,
}

impl SessionHolder {
    /// Spawn a new persistent session actor running `command`.
    pub fn spawn(config: SessionConfig, command: SessionCommand) -> Result<SessionHolderHandle> {
        let initial_pty_size = match &command {
            SessionCommand::Pty { size, .. } => Some(*size),
            SessionCommand::Piped { .. } | SessionCommand::PipedShell { .. } => None,
        };
        let process = spawn_session_process(command)?;
        Self::spawn_inner(config, process, initial_pty_size)
    }

    /// Spawn a new persistent session actor owning an already-spawned [`SessionProcess`].
    pub fn spawn_with_process(
        config: SessionConfig,
        process: SessionProcess,
    ) -> Result<SessionHolderHandle> {
        let initial_pty_size = match &process {
            SessionProcess::Pty(_) => Some(WindowSize::default()),
            SessionProcess::Piped(_) => None,
        };
        Self::spawn_inner(config, process, initial_pty_size)
    }

    /// Spawn a new persistent session actor owning an already-spawned [`SessionProcess`]
    /// with an explicit initial PTY [`WindowSize`] for its terminal mirror.
    pub fn spawn_with_process_size(
        config: SessionConfig,
        process: SessionProcess,
        pty_size: Option<WindowSize>,
    ) -> Result<SessionHolderHandle> {
        let initial_pty_size = match &process {
            SessionProcess::Pty(_) => Some(pty_size.unwrap_or_default()),
            SessionProcess::Piped(_) => None,
        };
        Self::spawn_inner(config, process, initial_pty_size)
    }

    fn spawn_inner(
        config: SessionConfig,
        process: SessionProcess,
        initial_pty_size: Option<WindowSize>,
    ) -> Result<SessionHolderHandle> {
        let proc_io = ProcessIo::from_process(process);

        let (cmd_tx, cmd_rx) = mpsc::channel::<HolderCmd>(256);
        let (ipc_shutdown_tx, ipc_shutdown_rx) = watch::channel(false);

        let ipc_path = if let Some(ref ipc_dir) = config.ipc_dir {
            create_private_dir(ipc_dir)?;
            let sock_path = session_ipc_path(ipc_dir, config.session_id);
            let listener = LocalIpcListener::bind(&sock_path, config.expected_peer_uid)?;

            #[cfg(windows)]
            {
                let marker = session_marker_path(ipc_dir, config.session_id);
                std::fs::write(&marker, sock_path.to_string_lossy().as_bytes())?;
            }

            let ipc_handle = SessionHolderHandle {
                session_id: config.session_id,
                tx: cmd_tx.clone(),
                ipc_path: Some(sock_path.clone()),
            };
            #[cfg(windows)]
            let marker_dir = ipc_dir.clone();
            let sid = config.session_id;

            tokio::spawn(async move {
                run_ipc_server(listener, ipc_handle, ipc_shutdown_rx).await;
                #[cfg(windows)]
                {
                    let _ = std::fs::remove_file(session_marker_path(&marker_dir, sid));
                }
                let _ = sid;
            });

            Some(sock_path)
        } else {
            None
        };

        let (screen_engine, frame_coalescer) = match initial_pty_size {
            Some(size) => {
                let engine = ScreenDiffEngine::new(size);
                let rows = engine.mirror().rows();
                (Some(engine), Some(FrameCoalescer::new(rows)))
            }
            None => (None, None),
        };

        let session_id = config.session_id;
        let holder = Self {
            ring: OutputRingBuffer::new(config.ring_capacity),
            config,
            ipc_path: ipc_path.clone(),
            direct_endpoint: None,
            stderr_spans: VecDeque::new(),
            screen_engine,
            frame_coalescer,
            screen_diff_generation: 0,
            pending_frame_deadline: None,
            last_input_seq: None,
            next_client_id: 1,
            attached: HashMap::new(),
            detached_since: Some(Instant::now()),
            child_exit_code: None,
            output_eof: false,
            exit_announced: false,
        };

        tokio::spawn(holder.run(proc_io, cmd_rx, ipc_shutdown_tx));

        Ok(SessionHolderHandle {
            session_id,
            tx: cmd_tx,
            ipc_path,
        })
    }

    async fn run(
        mut self,
        proc_io: ProcessIo,
        mut cmd_rx: mpsc::Receiver<HolderCmd>,
        ipc_shutdown_tx: watch::Sender<bool>,
    ) {
        let ProcessIo {
            stdin_tx,
            mut output_rx,
            exit_rx,
            control,
        } = proc_io;
        let mut exit_rx = Some(exit_rx);
        let mut post_exit_deadline: Option<tokio::time::Instant> = None;

        loop {
            // Compute nearest deadline across idle watchdog, post-exit drain, and coalesced frame timer.
            let idle_deadline = self.idle_deadline().map(tokio::time::Instant::from_std);
            let sleep_deadline = [idle_deadline, post_exit_deadline, self.pending_frame_deadline]
                .into_iter()
                .flatten()
                .min();

            tokio::select! {
                cmd = cmd_rx.recv() => {
                    let Some(cmd) = cmd else {
                        // All handles (including IPC server if any) dropped.
                        break;
                    };
                    if !self.handle_cmd(cmd, &stdin_tx, &control).await {
                        break;
                    }
                }
                output = output_rx.recv(), if !self.output_eof => {
                    match output {
                        Some((is_stderr, data)) => {
                            self.on_process_output(is_stderr, data, &stdin_tx);
                        }
                        None => {
                            self.output_eof = true;
                            if self.pending_frame_deadline.take().is_some() {
                                self.flush_pending_screen_diff(Instant::now());
                            }
                            if self.child_exit_code.is_some() && !self.exit_announced {
                                post_exit_deadline = None;
                                self.announce_exit();
                            }
                        }
                    }
                }
                exit_res = async {
                    match exit_rx.as_mut() {
                        Some(rx) => rx.await,
                        None => std::future::pending().await,
                    }
                }, if exit_rx.is_some() => {
                    exit_rx = None;
                    let code = exit_res.unwrap_or(-1);
                    self.child_exit_code = Some(code);
                    if self.output_eof && !self.exit_announced {
                        if self.pending_frame_deadline.take().is_some() {
                            self.flush_pending_screen_diff(Instant::now());
                        }
                        self.announce_exit();
                    } else if !self.exit_announced {
                        post_exit_deadline = Some(tokio::time::Instant::now() + POST_EXIT_DRAIN_GRACE);
                    }
                }
                _ = async {
                    match sleep_deadline {
                        Some(deadline) => tokio::time::sleep_until(deadline).await,
                        None => std::future::pending().await,
                    }
                }, if sleep_deadline.is_some() => {
                    let now = tokio::time::Instant::now();
                    if let Some(frame_dl) = self.pending_frame_deadline
                        && (sleep_deadline == Some(frame_dl) || now >= frame_dl)
                    {
                        self.pending_frame_deadline = None;
                        self.flush_pending_screen_diff(Instant::now());
                    }
                    if let Some(pe) = post_exit_deadline && now >= pe {
                        post_exit_deadline = None;
                        if self.pending_frame_deadline.take().is_some() {
                            self.flush_pending_screen_diff(Instant::now());
                        }
                        if !self.exit_announced && self.child_exit_code.is_some() {
                            self.announce_exit();
                        }
                    }
                    if let Some(idle_dl) = idle_deadline && now >= idle_dl {
                        tracing::info!(
                            session_id = %self.config.session_id,
                            "session holder idle timeout expired; terminating"
                        );
                        break;
                    }
                }
            }
        }

        // Notify any still-attached clients, shut down the process and IPC listener.
        for (_, client) in self.attached.drain() {
            let _ = client.events_tx.try_send(SessionEvent::Terminated);
        }
        let _ = control.shutdown().await;
        let _ = ipc_shutdown_tx.send(true);
    }

    fn has_screen_diff_client(&self) -> bool {
        self.attached.values().any(|c| c.screen_diff)
    }

    fn has_raw_client(&self) -> bool {
        self.attached.values().any(|c| !c.screen_diff)
    }

    fn has_probe_suppressed_client(&self) -> bool {
        self.attached.values().any(|c| c.probe_suppressed)
    }

    fn idle_deadline(&self) -> Option<Instant> {
        if !self.attached.is_empty() || self.config.idle_timeout.is_zero() {
            return None;
        }
        self.detached_since.map(|since| since + self.config.idle_timeout)
    }

    fn info(&self) -> SessionInfo {
        let idle_secs = if !self.attached.is_empty() {
            0
        } else {
            self.detached_since
                .map_or(0, |since| since.elapsed().as_secs())
        };
        SessionInfo {
            owner: self.config.owner.clone(),
            session_id: self.config.session_id,
            name: self.config.name.clone(),
            attached: !self.attached.is_empty(),
            idle_secs,
            command: self.config.command_label.clone(),
            current_offset: self.ring.next_offset(),
            ring_base_offset: self.ring.base_offset(),
            last_input_seq: self.last_input_seq,
            exited: if self.exit_announced {
                self.child_exit_code
            } else {
                None
            },
            ipc_path: self.ipc_path.clone(),
            direct_endpoint: self.direct_endpoint,
        }
    }

    fn emit_motion_frame(&mut self, offset: u64, frame: MotionDiffFrame) {
        self.screen_diff_generation = self.screen_diff_generation.saturating_add(1);
        let chunk = ScreenDiffChunk {
            offset,
            generation: self.screen_diff_generation,
            full_resync: frame.full_resync,
            payload: frame.encode(),
        };
        self.push_event_matching(SessionEvent::ScreenDiff(chunk), |c| c.screen_diff);
    }

    fn emit_motion_frame_to_client(
        &mut self,
        client_id: u64,
        offset: u64,
        frame: MotionDiffFrame,
    ) {
        self.screen_diff_generation = self.screen_diff_generation.saturating_add(1);
        let chunk = ScreenDiffChunk {
            offset,
            generation: self.screen_diff_generation,
            full_resync: frame.full_resync,
            payload: frame.encode(),
        };
        self.push_event_matching(SessionEvent::ScreenDiff(chunk), |c| {
            c.client_id == client_id && c.screen_diff
        });
    }

    fn emit_full_resync_screen_diff(&mut self) {
        if !self.has_screen_diff_client() {
            return;
        }
        let Some(ref mut engine) = self.screen_engine else {
            return;
        };
        let frame = engine.render_full_resync_motion_frame();
        if let Some(ref mut coalescer) = self.frame_coalescer {
            coalescer.on_flush_at(Instant::now());
        }
        let offset = self.ring.next_offset();
        self.emit_motion_frame(offset, frame);
    }

    fn emit_full_resync_screen_diff_to_client(&mut self, client_id: u64) {
        if !self
            .attached
            .get(&client_id)
            .is_some_and(|c| c.screen_diff)
        {
            return;
        }
        let Some(ref mut engine) = self.screen_engine else {
            return;
        };
        let frame = engine.render_full_resync_motion_frame();
        if let Some(ref mut coalescer) = self.frame_coalescer {
            coalescer.on_flush_at(Instant::now());
        }
        let offset = self.ring.next_offset();
        self.emit_motion_frame_to_client(client_id, offset, frame);
    }

    fn flush_pending_screen_diff(&mut self, now: Instant) {
        if !self.has_screen_diff_client() {
            return;
        }
        let frame = self
            .screen_engine
            .as_mut()
            .and_then(ScreenDiffEngine::render_motion_frame);
        if let Some(ref mut coalescer) = self.frame_coalescer {
            coalescer.on_flush_at(now);
        }
        if let Some(frame) = frame {
            let offset = self.ring.next_offset();
            self.emit_motion_frame(offset, frame);
        }
    }

    fn on_process_output(
        &mut self,
        is_stderr: bool,
        data: Vec<u8>,
        stdin_tx: &mpsc::Sender<Vec<u8>>,
    ) {
        if data.is_empty() {
            return;
        }
        let probe_suppressed = !is_stderr && self.has_probe_suppressed_client();
        if probe_suppressed {
            // Keep the server virtual terminal mirror up to date while hiding transient probe
            // bytes from `OutputRingBuffer` / `stderr_spans` and from client terminals,
            // delivering raw bytes solely to probing `ShellAssistController` attachments.
            if let Some(ref mut engine) = self.screen_engine {
                engine.feed_pty_output(&data);
            }
            self.pending_frame_deadline = None;
            self.push_event_matching(SessionEvent::ProbePtyBytes(data), |c| c.probe_suppressed);
            return;
        }

        let start = self.ring.push(&data);
        let end = self.ring.next_offset();

        // Trim evicted stderr spans.
        let base = self.ring.base_offset();
        while let Some(&(s_start, s_end)) = self.stderr_spans.front() {
            if s_end <= base {
                self.stderr_spans.pop_front();
            } else if s_start < base {
                if let Some(front) = self.stderr_spans.front_mut() {
                    front.0 = base;
                }
                break;
            } else {
                break;
            }
        }
        if is_stderr {
            if let Some(back) = self.stderr_spans.back_mut()
                && back.1 == start
            {
                back.1 = end;
            } else {
                self.stderr_spans.push_back((start, end));
            }
        }

        let any_screen_diff = !is_stderr && self.has_screen_diff_client();
        let any_raw = is_stderr || self.has_raw_client();
        let auto_reply_decrqm =
            !is_stderr && (self.attached.is_empty() || !self.has_raw_client());

        if !is_stderr && self.screen_engine.is_some() {
            let now = Instant::now();
            let (decision, decrqm_reply) = match self.frame_coalescer.as_mut() {
                Some(coalescer) => {
                    let d = coalescer.on_chunk_at(now, &data);
                    let r = coalescer.take_decrqm_2026_reply();
                    (d, r)
                }
                None => (FrameDecision::EmitNow, None),
            };

            if auto_reply_decrqm && let Some(reply) = decrqm_reply {
                let _ = stdin_tx.try_send(reply.to_vec());
            }

            match decision {
                FrameDecision::FlushPrevThenHold(wait) => {
                    // Flush the completed PREVIOUS frame before feeding the new frame's chunk!
                    if any_screen_diff {
                        let prev_frame = self
                            .screen_engine
                            .as_mut()
                            .and_then(ScreenDiffEngine::render_motion_frame);
                        if let Some(frame) = prev_frame {
                            self.emit_motion_frame(start, frame);
                        }
                    }
                    if let Some(ref mut engine) = self.screen_engine {
                        engine.feed_pty_output(&data);
                    }
                    self.pending_frame_deadline = if self.has_screen_diff_client() {
                        Some(tokio::time::Instant::from_std(now) + wait)
                    } else {
                        None
                    };
                }
                FrameDecision::EmitNow => {
                    if let Some(ref mut engine) = self.screen_engine {
                        engine.feed_pty_output(&data);
                    }
                    self.pending_frame_deadline = None;
                    if any_screen_diff {
                        self.flush_pending_screen_diff(now);
                    }
                }
                FrameDecision::HoldUntil(wait) => {
                    if let Some(ref mut engine) = self.screen_engine {
                        engine.feed_pty_output(&data);
                    }
                    self.pending_frame_deadline = if self.has_screen_diff_client() {
                        Some(tokio::time::Instant::from_std(now) + wait)
                    } else {
                        None
                    };
                }
            }
        }

        if any_raw {
            // Default-OFF raw byte-exact passthrough delivered to non-screen_diff clients
            // (and stderr delivered to all attached clients).
            let chunk = SessionDataChunk {
                offset: start,
                is_stderr,
                payload: data,
            };
            self.push_event_matching(SessionEvent::Data(chunk), |c| is_stderr || !c.screen_diff);
        }
    }

    fn announce_exit(&mut self) {
        self.exit_announced = true;
        if let Some(code) = self.child_exit_code {
            let delivered_ids =
                self.push_event_matching(SessionEvent::ExitStatus(code), |_| true);
            for cid in delivered_ids {
                if let Some(client) = self.attached.get_mut(&cid) {
                    client.exit_delivered = true;
                }
            }
        }
    }

    /// Non-blocking per-client event delivery so a stalled/blackholed client can NEVER
    /// deadlock the PTY actor or disturb any other healthy attached client.
    fn push_event_matching<F>(&mut self, event: SessionEvent, mut pred: F) -> Vec<u64>
    where
        F: FnMut(&AttachedClient) -> bool,
    {
        let targets: Vec<u64> = self
            .attached
            .values()
            .filter(|c| pred(c))
            .map(|c| c.client_id)
            .collect();
        if targets.is_empty() {
            return Vec::new();
        }

        let mut delivered = Vec::with_capacity(targets.len());
        let mut drop_ids: Vec<(u64, bool)> = Vec::new();
        let last_idx = targets.len() - 1;
        let mut event_opt = Some(event);

        for (idx, cid) in targets.into_iter().enumerate() {
            let ev = if idx == last_idx {
                event_opt.take().expect("event present for final target")
            } else {
                event_opt.as_ref().expect("event present").clone()
            };
            if let Some(client) = self.attached.get(&cid) {
                match client.events_tx.try_send(ev) {
                    Ok(()) => delivered.push(cid),
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        drop_ids.push((cid, false));
                    }
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        drop_ids.push((cid, true));
                    }
                }
            }
        }

        for (cid, backpressured) in drop_ids {
            if backpressured {
                tracing::warn!(
                    session_id = %self.config.session_id,
                    client_id = cid,
                    "detaching backpressured client; output retained in ring buffer"
                );
            }
            self.attached.remove(&cid);
        }

        if self.attached.is_empty() {
            self.pending_frame_deadline = None;
            if self.detached_since.is_none() {
                self.detached_since = Some(Instant::now());
            }
        } else if !self.has_screen_diff_client() {
            self.pending_frame_deadline = None;
        }

        delivered
    }

    fn build_replay_chunks(&self, from_offset: u64) -> (u64, bool, Vec<SessionDataChunk>) {
        let (replay_start, truncated, raw) = self.ring.slice_from(from_offset);
        if raw.is_empty() {
            return (replay_start, truncated, Vec::new());
        }

        let mut chunks = Vec::new();
        if self.stderr_spans.is_empty() {
            let mut rel = 0usize;
            while rel < raw.len() {
                let end = (rel + MAX_SESSION_DATA_CHUNK).min(raw.len());
                chunks.push(SessionDataChunk {
                    offset: replay_start + rel as u64,
                    is_stderr: false,
                    payload: raw[rel..end].to_vec(),
                });
                rel = end;
            }
            return (replay_start, truncated, chunks);
        }

        let replay_end = replay_start + raw.len() as u64;
        let mut cursor = replay_start;
        let mut span_idx = 0usize;

        while cursor < replay_end {
            while span_idx < self.stderr_spans.len() && self.stderr_spans[span_idx].1 <= cursor {
                span_idx += 1;
            }
            let (seg_end, is_stderr) = if span_idx < self.stderr_spans.len() {
                let (s_start, s_end) = self.stderr_spans[span_idx];
                if cursor < s_start {
                    (s_start.min(replay_end), false)
                } else {
                    (s_end.min(replay_end), true)
                }
            } else {
                (replay_end, false)
            };

            let mut seg_cur = cursor;
            while seg_cur < seg_end {
                let step = ((seg_end - seg_cur) as usize).min(MAX_SESSION_DATA_CHUNK);
                let rel_start = (seg_cur - replay_start) as usize;
                chunks.push(SessionDataChunk {
                    offset: seg_cur,
                    is_stderr,
                    payload: raw[rel_start..rel_start + step].to_vec(),
                });
                seg_cur += step as u64;
            }
            cursor = seg_end;
        }

        (replay_start, truncated, chunks)
    }

    /// Returns `false` if the actor loop should terminate.
    async fn handle_cmd(
        &mut self,
        cmd: HolderCmd,
        stdin_tx: &mpsc::Sender<Vec<u8>>,
        control: &ProcessControl,
    ) -> bool {
        match cmd {
            HolderCmd::GetInfo { reply } => {
                let _ = reply.send(self.info());
                true
            }
            HolderCmd::SetDirectEndpoint { endpoint, reply } => {
                self.direct_endpoint = endpoint;
                let _ = reply.send(());
                true
            }
            HolderCmd::VerifySecret {
                resume_secret,
                reply,
            } => {
                let ok = resume_secret == self.config.resume_secret;
                let _ = reply.send(ok);
                true
            }
            HolderCmd::Attach {
                auth,
                last_acked_offset,
                reply,
            } => {
                let uses_session_input_seq = match auth {
                    AttachAuth::ResumeSecret(secret) => {
                        if secret != self.config.resume_secret {
                            let _ = reply.send(Err(OxError::AuthFailed(
                                "invalid session resume secret".to_owned(),
                            )));
                            return true;
                        }
                        true
                    }
                    AttachAuth::AuthenticatedTakeover => false,
                };

                // Concurrent multi-client attachment: never displace or terminate existing
                // attached clients. Reconnects, transport upgrades, and multi-terminal attaches
                // coexist seamlessly until each client closes its own stream cleanly.
                let client_id = self.next_client_id;
                self.next_client_id = self.next_client_id.saturating_add(1);

                let (replay_from_offset, truncated, replay_chunks) =
                    self.build_replay_chunks(last_acked_offset);
                let (events_tx, events_rx) = mpsc::channel::<SessionEvent>(512);
                let already_exited = if self.exit_announced {
                    self.child_exit_code
                } else {
                    None
                };

                self.attached.insert(
                    client_id,
                    AttachedClient {
                        client_id,
                        events_tx,
                        acked_offset: last_acked_offset,
                        exit_delivered: already_exited.is_some(),
                        screen_diff: false,
                        probe_suppressed: false,
                        uses_session_input_seq,
                        last_input_seq: None,
                    },
                );
                self.detached_since = None;

                let _ = reply.send(Ok(LocalAttachSuccess {
                    session_id: self.config.session_id,
                    client_id,
                    replay_from_offset,
                    truncated,
                    last_input_seq: self.last_input_seq,
                    replay_chunks,
                    already_exited,
                    events_rx,
                }));
                true
            }
            HolderCmd::Detach { client_id, reply } => {
                let mut finish_now = false;
                if let Some(client) = self.attached.remove(&client_id) {
                    if self.attached.is_empty() {
                        finish_now = self.exit_announced
                            && client.exit_delivered
                            && client.acked_offset >= self.ring.next_offset();
                        self.pending_frame_deadline = None;
                        self.detached_since = Some(Instant::now());
                    } else if !self.has_screen_diff_client() {
                        self.pending_frame_deadline = None;
                    }
                }
                if let Some(r) = reply {
                    let _ = r.send(());
                }
                !finish_now
            }
            HolderCmd::Input {
                client_id,
                seq,
                payload,
                reply,
            } => {
                let Some(client) = self.attached.get_mut(&client_id) else {
                    let _ = reply.send(Err(OxError::SessionNotFound(
                        "client is no longer attached to session".to_owned(),
                    )));
                    return true;
                };
                if client.uses_session_input_seq {
                    if let Some(last) = self.last_input_seq
                        && seq <= last
                    {
                        // Duplicate or stale retried keystroke across reconnect/upgrade: ignore!
                        let _ = reply.send(Ok(false));
                        return true;
                    }
                    client.last_input_seq = Some(seq);
                    self.last_input_seq = Some(seq);
                } else {
                    if let Some(last) = client.last_input_seq
                        && seq <= last
                    {
                        let _ = reply.send(Ok(false));
                        return true;
                    }
                    client.last_input_seq = Some(seq);
                    self.last_input_seq =
                        Some(self.last_input_seq.map_or(seq, |prev| prev.max(seq)));
                }
                if payload.is_empty() {
                    let _ = reply.send(Ok(true));
                    return true;
                }
                // Interactive input (especially Ctrl+C) immediately breaks flood throttling.
                if let Some(ref mut coalescer) = self.frame_coalescer {
                    let should_flush = coalescer.on_user_input(&payload);
                    if should_flush && self.has_screen_diff_client() {
                        self.pending_frame_deadline = None;
                        self.flush_pending_screen_diff(Instant::now());
                    }
                }
                let res = stdin_tx
                    .send(payload)
                    .await
                    .map(|()| true)
                    .map_err(|_| OxError::Io(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "session process stdin closed",
                    )));
                let _ = reply.send(res);
                true
            }
            HolderCmd::RawInput {
                client_id,
                payload,
                reply,
            } => {
                if !self.attached.contains_key(&client_id) {
                    let _ = reply.send(Err(OxError::SessionNotFound(
                        "client is no longer attached to session".to_owned(),
                    )));
                    return true;
                }
                if payload.is_empty() {
                    let _ = reply.send(Ok(()));
                    return true;
                }
                let res = stdin_tx
                    .send(payload)
                    .await
                    .map_err(|_| OxError::Io(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "session process stdin closed",
                    )));
                let _ = reply.send(res);
                true
            }
            HolderCmd::SetScreenDiff {
                client_id,
                enabled,
                request_full_resync,
                reply,
            } => {
                if !self.attached.contains_key(&client_id) {
                    let _ = reply.send(Err(OxError::SessionNotFound(
                        "client is no longer attached to session".to_owned(),
                    )));
                    return true;
                }
                if enabled && self.screen_engine.is_none() {
                    let _ = reply.send(Err(OxError::Unsupported(
                        "screen_diff is only supported on PTY sessions".to_owned(),
                    )));
                    return true;
                }
                if enabled {
                    let other_screen_diff = self
                        .attached
                        .values()
                        .any(|c| c.client_id != client_id && c.screen_diff);
                    if other_screen_diff {
                        // Sync already-attached screen_diff clients to the current mirror snapshot
                        // BEFORE advancing the baseline with `client_id`'s full resync!
                        self.pending_frame_deadline = None;
                        self.flush_pending_screen_diff(Instant::now());
                    }
                    if let Some(client) = self.attached.get_mut(&client_id) {
                        client.screen_diff = true;
                    }
                    self.pending_frame_deadline = None;
                    if request_full_resync {
                        self.emit_full_resync_screen_diff_to_client(client_id);
                    } else if !other_screen_diff {
                        self.flush_pending_screen_diff(Instant::now());
                    }
                } else {
                    if let Some(client) = self.attached.get_mut(&client_id) {
                        client.screen_diff = false;
                    }
                    if !self.has_screen_diff_client() {
                        self.pending_frame_deadline = None;
                    }
                }
                let _ = reply.send(Ok(()));
                true
            }
            HolderCmd::SetProbeSuppression {
                client_id,
                active,
                reply,
            } => {
                if !self.attached.contains_key(&client_id) {
                    let _ = reply.send(Err(OxError::SessionNotFound(
                        "client is no longer attached to session".to_owned(),
                    )));
                    return true;
                }
                let was_any_suppressed = self.has_probe_suppressed_client();
                if !was_any_suppressed
                    && active
                    && self.has_screen_diff_client()
                    && self.pending_frame_deadline.take().is_some()
                {
                    self.flush_pending_screen_diff(Instant::now());
                }
                if let Some(client) = self.attached.get_mut(&client_id) {
                    client.probe_suppressed = active;
                }
                let now_any_suppressed = self.has_probe_suppressed_client();
                if was_any_suppressed && !now_any_suppressed && self.has_screen_diff_client() {
                    self.pending_frame_deadline = None;
                    self.flush_pending_screen_diff(Instant::now());
                }
                let _ = reply.send(Ok(()));
                true
            }
            HolderCmd::ForegroundProcessInfo { reply } => {
                let info = control.foreground_process_info().await;
                let _ = reply.send(info);
                true
            }
            HolderCmd::SnapshotTerminal { reply } => {
                let snap = self
                    .screen_engine
                    .as_ref()
                    .map(|engine| engine.mirror().snapshot());
                let _ = reply.send(snap);
                true
            }
            HolderCmd::Ack {
                client_id,
                acked_offset,
                reply,
            } => {
                if let Some(client) = self.attached.get_mut(&client_id) {
                    if acked_offset > client.acked_offset {
                        client.acked_offset = acked_offset.min(self.ring.next_offset());
                    }
                    let _ = reply.send(Ok(()));
                } else {
                    let _ = reply.send(Err(OxError::SessionNotFound(
                        "client is no longer attached to session".to_owned(),
                    )));
                }
                true
            }
            HolderCmd::Resize {
                client_id,
                size,
                reply,
            } => {
                if !self.attached.contains_key(&client_id) {
                    let _ = reply.send(Err(OxError::SessionNotFound(
                        "client is no longer attached to session".to_owned(),
                    )));
                    return true;
                }
                let res = control.resize(size).await;
                if res.is_ok()
                    && let Some(ref mut engine) = self.screen_engine
                {
                    engine.resize(size);
                    let rows = engine.mirror().rows();
                    if let Some(ref mut coalescer) = self.frame_coalescer {
                        coalescer.on_resize(rows);
                    }
                    self.pending_frame_deadline = None;
                    if self.has_screen_diff_client() {
                        self.emit_full_resync_screen_diff();
                    }
                }
                let _ = reply.send(res);
                true
            }
            HolderCmd::Signal {
                client_id,
                signal,
                reply,
            } => {
                if !self.attached.contains_key(&client_id) {
                    let _ = reply.send(Err(OxError::SessionNotFound(
                        "client is no longer attached to session".to_owned(),
                    )));
                    return true;
                }
                let res = control.send_signal(&signal).await;
                let _ = reply.send(res);
                true
            }
            HolderCmd::Terminate { reply } => {
                let res = control.shutdown().await;
                let _ = reply.send(res);
                false
            }
        }
    }
}

/// Cloneable, lock-free handle to an in-process [`SessionHolder`] actor.
#[derive(Clone)]
pub struct SessionHolderHandle {
    session_id: SessionId,
    tx: mpsc::Sender<HolderCmd>,
    ipc_path: Option<PathBuf>,
}

impl SessionHolderHandle {
    pub fn session_id(&self) -> SessionId {
        self.session_id
    }

    pub fn ipc_path(&self) -> Option<&Path> {
        self.ipc_path.as_deref()
    }

    pub async fn info(&self) -> Result<SessionInfo> {
        actor::ask(&self.tx, |reply| HolderCmd::GetInfo { reply }).await
    }

    pub async fn set_direct_endpoint(
        &self,
        endpoint: Option<DirectSurvivalEndpoint>,
    ) -> Result<()> {
        actor::ask(&self.tx, |reply| HolderCmd::SetDirectEndpoint {
            endpoint,
            reply,
        })
        .await
    }

    /// Constant-time check of `resume_secret` without detaching any currently attached client.
    pub async fn verify_resume_secret(&self, resume_secret: ResumeSecret) -> Result<bool> {
        actor::ask(&self.tx, |reply| HolderCmd::VerifySecret {
            resume_secret,
            reply,
        })
        .await
    }

    pub async fn attach(
        &self,
        auth: AttachAuth,
        last_acked_offset: u64,
    ) -> Result<SessionAttachment> {
        let ok = actor::ask(&self.tx, |reply| HolderCmd::Attach {
            auth,
            last_acked_offset,
            reply,
        })
        .await??;

        Ok(SessionAttachment::from_local(ok, self.tx.clone()))
    }

    pub async fn resume(
        &self,
        resume_secret: ResumeSecret,
        last_acked_offset: u64,
    ) -> Result<SessionAttachment> {
        self.attach(AttachAuth::ResumeSecret(resume_secret), last_acked_offset)
            .await
    }

    pub async fn terminate(&self) -> Result<()> {
        actor::ask(&self.tx, |reply| HolderCmd::Terminate { reply }).await?
    }

    /// Capture a live immutable [`ScreenSnapshot`] of this session's server-side
    /// terminal mirror (`None` for non-PTY piped sessions).
    pub async fn snapshot_terminal(&self) -> Result<Option<ScreenSnapshot>> {
        actor::ask(&self.tx, |reply| HolderCmd::SnapshotTerminal { reply }).await
    }
}

// ---------------------------------------------------------------------------
// Unified SessionAttachment (works identically for local AND IPC sessions!)
// ---------------------------------------------------------------------------

enum AttachmentBackend {
    Local {
        client_id: u64,
        tx: mpsc::Sender<HolderCmd>,
    },
    Ipc {
        cmd_tx: mpsc::Sender<IpcAttachmentCmd>,
    },
}

/// Active client attachment to a [`SessionHolder`] (either in-process or over
/// local IPC after a daemon restart).
///
/// Dropping a `SessionAttachment` automatically notifies the holder to detach
/// without blocking and arms the holder's idle watchdog.
pub struct SessionAttachment {
    session_id: SessionId,
    replay_from_offset: u64,
    truncated: bool,
    last_input_seq: Option<u64>,
    replay_queue: VecDeque<SessionDataChunk>,
    pending_already_exited: Option<i32>,
    already_exited: Option<i32>,
    events_rx: mpsc::Receiver<SessionEvent>,
    backend: AttachmentBackend,
    detached: bool,
}

impl SessionAttachment {
    fn from_local(ok: LocalAttachSuccess, tx: mpsc::Sender<HolderCmd>) -> Self {
        Self {
            session_id: ok.session_id,
            replay_from_offset: ok.replay_from_offset,
            truncated: ok.truncated,
            last_input_seq: ok.last_input_seq,
            replay_queue: VecDeque::from(ok.replay_chunks),
            pending_already_exited: ok.already_exited,
            already_exited: ok.already_exited,
            events_rx: ok.events_rx,
            backend: AttachmentBackend::Local {
                client_id: ok.client_id,
                tx,
            },
            detached: false,
        }
    }

    pub fn session_id(&self) -> SessionId {
        self.session_id
    }

    pub fn replay_from_offset(&self) -> u64 {
        self.replay_from_offset
    }

    pub fn truncated(&self) -> bool {
        self.truncated
    }

    pub fn last_input_seq(&self) -> Option<u64> {
        self.last_input_seq
    }

    pub fn already_exited(&self) -> Option<i32> {
        self.already_exited
    }

    /// Take all initial replay chunks at once (if the caller prefers sending
    /// replay explicitly before entering a live event loop).
    pub fn take_replay_chunks(&mut self) -> Vec<SessionDataChunk> {
        self.replay_queue.drain(..).collect()
    }

    /// Receive the next live event (after replay chunks have been drained via
    /// [`SessionAttachment::take_replay_chunks`]).
    pub async fn recv_live_event(&mut self) -> Option<SessionEvent> {
        self.events_rx.recv().await
    }

    /// Unified event stream: yields every replayed [`SessionDataChunk`] in exact
    /// offset order, then `ExitStatus` if the process had already exited while
    /// detached, and then live [`SessionEvent`]s seamlessly with zero gap or overlap.
    pub async fn next_event(&mut self) -> Option<SessionEvent> {
        if let Some(chunk) = self.replay_queue.pop_front() {
            return Some(SessionEvent::Data(chunk));
        }
        if let Some(code) = self.pending_already_exited.take() {
            return Some(SessionEvent::ExitStatus(code));
        }
        self.events_rx.recv().await
    }

    /// Send sequence-numbered client input (`SessionInput { seq, payload }`).
    ///
    /// Returns `Ok(true)` if the input was accepted and written to the session,
    /// or `Ok(false)` if `seq` was already processed earlier (duplicate retried
    /// keystroke cleanly ignored).
    pub async fn send_input(&self, seq: u64, payload: Vec<u8>) -> Result<bool> {
        match &self.backend {
            AttachmentBackend::Local { client_id, tx } => {
                actor::ask(tx, |reply| HolderCmd::Input {
                    client_id: *client_id,
                    seq,
                    payload,
                    reply,
                })
                .await?
            }
            AttachmentBackend::Ipc { cmd_tx } => {
                actor::ask(cmd_tx, |reply| IpcAttachmentCmd::Input {
                    seq,
                    payload,
                    reply,
                })
                .await?
            }
        }
    }

    /// Write raw bytes directly to the session PTY/stdin without advancing or
    /// colliding with the client's monotonic `SessionInput` sequence counter
    /// (used by server-side opt-in shell probers).
    pub async fn send_raw_pty_input(&self, payload: Vec<u8>) -> Result<()> {
        match &self.backend {
            AttachmentBackend::Local { client_id, tx } => {
                actor::ask(tx, |reply| HolderCmd::RawInput {
                    client_id: *client_id,
                    payload,
                    reply,
                })
                .await?
            }
            AttachmentBackend::Ipc { cmd_tx } => {
                actor::ask(cmd_tx, |reply| IpcAttachmentCmd::RawInput {
                    payload,
                    reply,
                })
                .await?
            }
        }
    }

    /// Enable or disable double-sided 2D motion-compensated screen diffs
    /// (`SessionEvent::ScreenDiff`) for this attachment.
    ///
    /// Defaults strictly to `false` (raw byte-exact passthrough). When
    /// `enabled == true` and `request_full_resync == true`, immediately queues a
    /// self-contained `full_resync` [`oxssh_term::MotionDiffFrame`] reflecting the
    /// live server-side terminal mirror.
    pub async fn set_screen_diff(&self, enabled: bool, request_full_resync: bool) -> Result<()> {
        match &self.backend {
            AttachmentBackend::Local { client_id, tx } => {
                actor::ask(tx, |reply| HolderCmd::SetScreenDiff {
                    client_id: *client_id,
                    enabled,
                    request_full_resync,
                    reply,
                })
                .await?
            }
            AttachmentBackend::Ipc { cmd_tx } => {
                actor::ask(cmd_tx, |reply| IpcAttachmentCmd::SetScreenDiff {
                    enabled,
                    request_full_resync,
                    reply,
                })
                .await?
            }
        }
    }

    /// Enable or disable transient PTY output suppression while an opt-in server-side
    /// `PtyShellProber` step is executing.
    pub async fn set_probe_suppression(&self, active: bool) -> Result<()> {
        match &self.backend {
            AttachmentBackend::Local { client_id, tx } => {
                actor::ask(tx, |reply| HolderCmd::SetProbeSuppression {
                    client_id: *client_id,
                    active,
                    reply,
                })
                .await?
            }
            AttachmentBackend::Ipc { cmd_tx } => {
                actor::ask(cmd_tx, |reply| IpcAttachmentCmd::SetProbeSuppression {
                    active,
                    reply,
                })
                .await?
            }
        }
    }

    /// Inspect live metadata about the PTY's foreground process group leader.
    pub async fn foreground_process_info(&self) -> Result<Option<ForegroundProcessInfo>> {
        match &self.backend {
            AttachmentBackend::Local { tx, .. } => {
                actor::ask(tx, |reply| HolderCmd::ForegroundProcessInfo { reply }).await
            }
            AttachmentBackend::Ipc { cmd_tx } => {
                actor::ask(cmd_tx, |reply| IpcAttachmentCmd::ForegroundProcessInfo {
                    reply,
                })
                .await?
            }
        }
    }

    /// Inspect a live immutable [`ScreenSnapshot`] of the session's server-side
    /// terminal mirror (`None` for non-PTY piped sessions).
    pub async fn snapshot_terminal(&self) -> Result<Option<ScreenSnapshot>> {
        match &self.backend {
            AttachmentBackend::Local { tx, .. } => {
                actor::ask(tx, |reply| HolderCmd::SnapshotTerminal { reply }).await
            }
            AttachmentBackend::Ipc { cmd_tx } => {
                actor::ask(cmd_tx, |reply| IpcAttachmentCmd::SnapshotTerminal { reply }).await?
            }
        }
    }

    /// Acknowledge all session output bytes strictly before `acked_offset`.
    pub async fn send_ack(&self, acked_offset: u64) -> Result<()> {
        match &self.backend {
            AttachmentBackend::Local { client_id, tx } => {
                actor::ask(tx, |reply| HolderCmd::Ack {
                    client_id: *client_id,
                    acked_offset,
                    reply,
                })
                .await?
            }
            AttachmentBackend::Ipc { cmd_tx } => {
                actor::ask(cmd_tx, |reply| IpcAttachmentCmd::Ack {
                    acked_offset,
                    reply,
                })
                .await?
            }
        }
    }

    /// Resize the session's PTY (`WindowChange`).
    pub async fn resize(&self, size: WindowSize) -> Result<()> {
        match &self.backend {
            AttachmentBackend::Local { client_id, tx } => {
                actor::ask(tx, |reply| HolderCmd::Resize {
                    client_id: *client_id,
                    size,
                    reply,
                })
                .await?
            }
            AttachmentBackend::Ipc { cmd_tx } => {
                actor::ask(cmd_tx, |reply| IpcAttachmentCmd::Resize { size, reply }).await?
            }
        }
    }

    /// Send a named signal (`SignalRequest`, e.g. `"INT"`, `"TERM"`, `"HUP"`).
    pub async fn send_signal(&self, signal: &str) -> Result<()> {
        let signal = signal.to_owned();
        match &self.backend {
            AttachmentBackend::Local { client_id, tx } => {
                actor::ask(tx, |reply| HolderCmd::Signal {
                    client_id: *client_id,
                    signal,
                    reply,
                })
                .await?
            }
            AttachmentBackend::Ipc { cmd_tx } => {
                actor::ask(cmd_tx, |reply| IpcAttachmentCmd::Signal { signal, reply }).await?
            }
        }
    }

    /// Cleanly detach from the session while leaving the session running.
    pub async fn detach(mut self) -> Result<()> {
        self.detached = true;
        match &self.backend {
            AttachmentBackend::Local { client_id, tx } => {
                let (reply_tx, reply_rx) = oneshot::channel();
                let _ = tx
                    .send(HolderCmd::Detach {
                        client_id: *client_id,
                        reply: Some(reply_tx),
                    })
                    .await;
                let _ = reply_rx.await;
                Ok(())
            }
            AttachmentBackend::Ipc { cmd_tx } => {
                let _ = actor::ask(cmd_tx, |reply| IpcAttachmentCmd::Detach { reply }).await;
                Ok(())
            }
        }
    }

    /// Explicitly terminate the underlying session and its child process.
    pub async fn terminate(mut self) -> Result<()> {
        self.detached = true;
        match &self.backend {
            AttachmentBackend::Local { tx, .. } => {
                actor::ask(tx, |reply| HolderCmd::Terminate { reply }).await?
            }
            AttachmentBackend::Ipc { cmd_tx } => {
                actor::ask(cmd_tx, |reply| IpcAttachmentCmd::Terminate { reply }).await?
            }
        }
    }
}

impl Drop for SessionAttachment {
    fn drop(&mut self) {
        if self.detached {
            return;
        }
        match &self.backend {
            AttachmentBackend::Local { client_id, tx } => {
                let _ = tx.try_send(HolderCmd::Detach {
                    client_id: *client_id,
                    reply: None,
                });
            }
            AttachmentBackend::Ipc { cmd_tx } => {
                let _ = cmd_tx.try_send(IpcAttachmentCmd::DropDetach);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Cross-platform Local IPC wire protocol (zero locks, zero tokio::io::split)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
enum IpcClientMsg {
    QuerySummary,
    QuerySnapshot,
    VerifySecret {
        resume_secret: ResumeSecret,
    },
    Attach {
        auth: AttachAuth,
        last_acked_offset: u64,
    },
    Input {
        request_id: u64,
        seq: u64,
        payload: Vec<u8>,
    },
    RawInput {
        request_id: u64,
        payload: Vec<u8>,
    },
    SetScreenDiff {
        request_id: u64,
        enabled: bool,
        request_full_resync: bool,
    },
    SetProbeSuppression {
        request_id: u64,
        active: bool,
    },
    ForegroundProcessInfo {
        request_id: u64,
    },
    SnapshotTerminal {
        request_id: u64,
    },
    Ack {
        request_id: u64,
        acked_offset: u64,
    },
    Resize {
        request_id: u64,
        size: WindowSize,
    },
    Signal {
        request_id: u64,
        signal: String,
    },
    Detach {
        request_id: u64,
    },
    Terminate {
        request_id: u64,
    },
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
enum IpcErrorKind {
    AuthFailed,
    SessionNotFound,
    PermissionDenied,
    Unsupported,
    Io,
    Protocol,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum IpcReplyPayload {
    Ok,
    InputAccepted(bool),
    Snapshot(Option<ScreenSnapshot>),
    ForegroundProcess(Option<ForegroundProcessInfo>),
    Err { kind: IpcErrorKind, message: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum IpcServerMsg {
    Summary(SessionInfo),
    Snapshot(Option<ScreenSnapshot>),
    SecretVerified(bool),
    AttachedHeader {
        session_id: SessionId,
        replay_from_offset: u64,
        truncated: bool,
        last_input_seq: Option<u64>,
        replay_chunk_count: u32,
        already_exited: Option<i32>,
    },
    ReplayChunk(SessionDataChunk),
    Event(SessionEvent),
    Reply {
        request_id: u64,
        result: IpcReplyPayload,
    },
    Error {
        kind: IpcErrorKind,
        message: String,
    },
    OwnedSummary(SessionInfo, String),
}

fn ox_error_to_ipc(err: OxError) -> (IpcErrorKind, String) {
    let msg = err.to_string();
    let kind = match err {
        OxError::AuthFailed(_) => IpcErrorKind::AuthFailed,
        OxError::SessionNotFound(_) => IpcErrorKind::SessionNotFound,
        OxError::PermissionDenied(_) => IpcErrorKind::PermissionDenied,
        OxError::Unsupported(_) => IpcErrorKind::Unsupported,
        OxError::Io(_) => IpcErrorKind::Io,
        _ => IpcErrorKind::Protocol,
    };
    (kind, msg)
}

fn ipc_to_ox_error(kind: IpcErrorKind, message: String) -> OxError {
    match kind {
        IpcErrorKind::AuthFailed => OxError::AuthFailed(message),
        IpcErrorKind::SessionNotFound => OxError::SessionNotFound(message),
        IpcErrorKind::PermissionDenied => OxError::PermissionDenied(message),
        IpcErrorKind::Unsupported => OxError::Unsupported(message),
        IpcErrorKind::Io => OxError::Io(std::io::Error::other(message)),
        IpcErrorKind::Protocol => OxError::Protocol(message),
    }
}

/// Cancel-safe length-prefixed frame buffer allowing full bidirectional
/// `tokio::select!` on a single `LocalIpcStream` without `tokio::io::split`
/// (zero locks, cross-platform Unix + Windows).
struct CancelSafeFrameBuf {
    buf: BytesMut,
}

impl CancelSafeFrameBuf {
    fn new() -> Self {
        Self {
            buf: BytesMut::with_capacity(4096),
        }
    }

    fn try_decode<T: DeserializeOwned>(&mut self) -> Result<Option<T>> {
        if self.buf.len() < 4 {
            return Ok(None);
        }
        let len = u32::from_be_bytes([self.buf[0], self.buf[1], self.buf[2], self.buf[3]]) as usize;
        if len == 0 || len > MAX_FRAME_BYTES {
            return Err(OxError::FrameTooLarge {
                actual: len,
                max: MAX_FRAME_BYTES,
            });
        }
        if self.buf.len() < 4 + len {
            return Ok(None);
        }
        let _hdr = self.buf.split_to(4);
        let payload = self.buf.split_to(len);
        let msg = decode_payload(&payload)?;
        Ok(Some(msg))
    }

    async fn read_next<T: DeserializeOwned>(
        &mut self,
        stream: &mut LocalIpcStream,
    ) -> Result<Option<T>> {
        loop {
            if let Some(msg) = self.try_decode::<T>()? {
                return Ok(Some(msg));
            }
            let n = stream.read_buf(&mut self.buf).await?;
            if n == 0 {
                return Ok(None);
            }
        }
    }
}

async fn write_ipc_msg<T: Serialize>(stream: &mut LocalIpcStream, msg: &T) -> Result<()> {
    let payload = encode_payload(msg)?;
    if payload.len() > MAX_FRAME_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: payload.len(),
            max: MAX_FRAME_BYTES,
        });
    }
    let mut frame = Vec::with_capacity(4 + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(&payload);
    stream.write_all(&frame).await?;
    stream.flush().await?;
    Ok(())
}

async fn run_ipc_server(
    mut listener: LocalIpcListener,
    handle: SessionHolderHandle,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        tokio::select! {
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
            accept_res = listener.accept() => {
                match accept_res {
                    Ok(stream) => {
                        let h = handle.clone();
                        let s_rx = shutdown_rx.clone();
                        tokio::spawn(async move {
                            if let Err(err) = handle_ipc_connection(stream, h, s_rx).await {
                                tracing::debug!(error = %err, "session IPC connection ended");
                            }
                        });
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "session IPC accept error");
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                }
            }
        }
    }
}

async fn handle_ipc_connection(
    mut stream: LocalIpcStream,
    handle: SessionHolderHandle,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let mut reader = CancelSafeFrameBuf::new();

    // Unattached phase: serve QuerySummary / Terminate or transition into Attach.
    let mut attachment = loop {
        let Some(msg) = reader.read_next::<IpcClientMsg>(&mut stream).await? else {
            return Ok(());
        };
        match msg {
            IpcClientMsg::QuerySummary => match handle.info().await {
                Ok(mut info) => {
                    let summary = match info.owner.take() {
                        Some(owner) => IpcServerMsg::OwnedSummary(info, owner),
                        None => IpcServerMsg::Summary(info),
                    };
                    write_ipc_msg(&mut stream, &summary).await?;
                }
                Err(err) => {
                    let (kind, message) = ox_error_to_ipc(err);
                    write_ipc_msg(&mut stream, &IpcServerMsg::Error { kind, message }).await?;
                    return Ok(());
                }
            },
            IpcClientMsg::QuerySnapshot => match handle.snapshot_terminal().await {
                Ok(snap) => write_ipc_msg(&mut stream, &IpcServerMsg::Snapshot(snap)).await?,
                Err(err) => {
                    let (kind, message) = ox_error_to_ipc(err);
                    write_ipc_msg(&mut stream, &IpcServerMsg::Error { kind, message }).await?;
                    return Ok(());
                }
            },
            IpcClientMsg::VerifySecret { resume_secret } => {
                match handle.verify_resume_secret(resume_secret).await {
                    Ok(valid) => {
                        write_ipc_msg(&mut stream, &IpcServerMsg::SecretVerified(valid)).await?;
                    }
                    Err(err) => {
                        let (kind, message) = ox_error_to_ipc(err);
                        write_ipc_msg(&mut stream, &IpcServerMsg::Error { kind, message }).await?;
                        return Ok(());
                    }
                }
            }
            IpcClientMsg::Terminate { request_id } => {
                let result = match handle.terminate().await {
                    Ok(()) => IpcReplyPayload::Ok,
                    Err(err) => {
                        let (kind, message) = ox_error_to_ipc(err);
                        IpcReplyPayload::Err { kind, message }
                    }
                };
                let _ = write_ipc_msg(
                    &mut stream,
                    &IpcServerMsg::Reply { request_id, result },
                )
                .await;
                return Ok(());
            }
            IpcClientMsg::Attach {
                auth,
                last_acked_offset,
            } => match handle.attach(auth, last_acked_offset).await {
                Ok(att) => break att,
                Err(err) => {
                    let (kind, message) = ox_error_to_ipc(err);
                    write_ipc_msg(&mut stream, &IpcServerMsg::Error { kind, message }).await?;
                    return Ok(());
                }
            },
            _ => {
                write_ipc_msg(
                    &mut stream,
                    &IpcServerMsg::Error {
                        kind: IpcErrorKind::Protocol,
                        message: "unexpected IPC command before Attach".to_owned(),
                    },
                )
                .await?;
                return Ok(());
            }
        }
    };

    // Send AttachedHeader + individual ReplayChunk frames (bounded under MAX_FRAME_BYTES).
    let replay_chunks = attachment.take_replay_chunks();
    write_ipc_msg(
        &mut stream,
        &IpcServerMsg::AttachedHeader {
            session_id: attachment.session_id(),
            replay_from_offset: attachment.replay_from_offset(),
            truncated: attachment.truncated(),
            last_input_seq: attachment.last_input_seq(),
            replay_chunk_count: replay_chunks.len() as u32,
            already_exited: attachment.already_exited(),
        },
    )
    .await?;

    for chunk in replay_chunks {
        write_ipc_msg(&mut stream, &IpcServerMsg::ReplayChunk(chunk)).await?;
    }

    // Attached phase: bidirectional cancel-safe pump (zero locks, zero stream split).
    loop {
        while let Some(msg) = reader.try_decode::<IpcClientMsg>()? {
            match msg {
                IpcClientMsg::Input {
                    request_id,
                    seq,
                    payload,
                } => {
                    let result = match attachment.send_input(seq, payload).await {
                        Ok(accepted) => IpcReplyPayload::InputAccepted(accepted),
                        Err(err) => {
                            let (kind, message) = ox_error_to_ipc(err);
                            IpcReplyPayload::Err { kind, message }
                        }
                    };
                    write_ipc_msg(&mut stream, &IpcServerMsg::Reply { request_id, result }).await?;
                }
                IpcClientMsg::RawInput {
                    request_id,
                    payload,
                } => {
                    let result = match attachment.send_raw_pty_input(payload).await {
                        Ok(()) => IpcReplyPayload::Ok,
                        Err(err) => {
                            let (kind, message) = ox_error_to_ipc(err);
                            IpcReplyPayload::Err { kind, message }
                        }
                    };
                    write_ipc_msg(&mut stream, &IpcServerMsg::Reply { request_id, result }).await?;
                }
                IpcClientMsg::SetScreenDiff {
                    request_id,
                    enabled,
                    request_full_resync,
                } => {
                    let result = match attachment
                        .set_screen_diff(enabled, request_full_resync)
                        .await
                    {
                        Ok(()) => IpcReplyPayload::Ok,
                        Err(err) => {
                            let (kind, message) = ox_error_to_ipc(err);
                            IpcReplyPayload::Err { kind, message }
                        }
                    };
                    write_ipc_msg(&mut stream, &IpcServerMsg::Reply { request_id, result }).await?;
                }
                IpcClientMsg::SetProbeSuppression { request_id, active } => {
                    let result = match attachment.set_probe_suppression(active).await {
                        Ok(()) => IpcReplyPayload::Ok,
                        Err(err) => {
                            let (kind, message) = ox_error_to_ipc(err);
                            IpcReplyPayload::Err { kind, message }
                        }
                    };
                    write_ipc_msg(&mut stream, &IpcServerMsg::Reply { request_id, result }).await?;
                }
                IpcClientMsg::ForegroundProcessInfo { request_id } => {
                    let result = match attachment.foreground_process_info().await {
                        Ok(info) => IpcReplyPayload::ForegroundProcess(info),
                        Err(err) => {
                            let (kind, message) = ox_error_to_ipc(err);
                            IpcReplyPayload::Err { kind, message }
                        }
                    };
                    write_ipc_msg(&mut stream, &IpcServerMsg::Reply { request_id, result }).await?;
                }
                IpcClientMsg::SnapshotTerminal { request_id } => {
                    let result = match attachment.snapshot_terminal().await {
                        Ok(snap) => IpcReplyPayload::Snapshot(snap),
                        Err(err) => {
                            let (kind, message) = ox_error_to_ipc(err);
                            IpcReplyPayload::Err { kind, message }
                        }
                    };
                    write_ipc_msg(&mut stream, &IpcServerMsg::Reply { request_id, result }).await?;
                }
                IpcClientMsg::Ack {
                    request_id,
                    acked_offset,
                } => {
                    let result = match attachment.send_ack(acked_offset).await {
                        Ok(()) => IpcReplyPayload::Ok,
                        Err(err) => {
                            let (kind, message) = ox_error_to_ipc(err);
                            IpcReplyPayload::Err { kind, message }
                        }
                    };
                    write_ipc_msg(&mut stream, &IpcServerMsg::Reply { request_id, result }).await?;
                }
                IpcClientMsg::Resize { request_id, size } => {
                    let result = match attachment.resize(size).await {
                        Ok(()) => IpcReplyPayload::Ok,
                        Err(err) => {
                            let (kind, message) = ox_error_to_ipc(err);
                            IpcReplyPayload::Err { kind, message }
                        }
                    };
                    write_ipc_msg(&mut stream, &IpcServerMsg::Reply { request_id, result }).await?;
                }
                IpcClientMsg::Signal { request_id, signal } => {
                    let result = match attachment.send_signal(&signal).await {
                        Ok(()) => IpcReplyPayload::Ok,
                        Err(err) => {
                            let (kind, message) = ox_error_to_ipc(err);
                            IpcReplyPayload::Err { kind, message }
                        }
                    };
                    write_ipc_msg(&mut stream, &IpcServerMsg::Reply { request_id, result }).await?;
                }
                IpcClientMsg::Detach { request_id } => {
                    let _ = attachment.detach().await;
                    let _ = write_ipc_msg(
                        &mut stream,
                        &IpcServerMsg::Reply {
                            request_id,
                            result: IpcReplyPayload::Ok,
                        },
                    )
                    .await;
                    return Ok(());
                }
                IpcClientMsg::Terminate { request_id } => {
                    let result = match attachment.terminate().await {
                        Ok(()) => IpcReplyPayload::Ok,
                        Err(err) => {
                            let (kind, message) = ox_error_to_ipc(err);
                            IpcReplyPayload::Err { kind, message }
                        }
                    };
                    let _ = write_ipc_msg(
                        &mut stream,
                        &IpcServerMsg::Reply { request_id, result },
                    )
                    .await;
                    return Ok(());
                }
                IpcClientMsg::QuerySummary => {
                    if let Ok(info) = handle.info().await {
                        write_ipc_msg(&mut stream, &IpcServerMsg::Summary(info)).await?;
                    }
                }
                IpcClientMsg::QuerySnapshot => {
                    if let Ok(snap) = handle.snapshot_terminal().await {
                        write_ipc_msg(&mut stream, &IpcServerMsg::Snapshot(snap)).await?;
                    }
                }
                IpcClientMsg::VerifySecret { resume_secret } => {
                    if let Ok(valid) = handle.verify_resume_secret(resume_secret).await {
                        write_ipc_msg(&mut stream, &IpcServerMsg::SecretVerified(valid)).await?;
                    }
                }
                IpcClientMsg::Attach { .. } => {
                    write_ipc_msg(
                        &mut stream,
                        &IpcServerMsg::Error {
                            kind: IpcErrorKind::Protocol,
                            message: "already attached on this IPC connection".to_owned(),
                        },
                    )
                    .await?;
                }
            }
        }

        tokio::select! {
            read_res = stream.read_buf(&mut reader.buf) => {
                let n = read_res?;
                if n == 0 {
                    // Client disconnected; dropping `attachment` detaches cleanly.
                    break;
                }
            }
            ev = attachment.recv_live_event() => {
                match ev {
                    Some(event) => {
                        write_ipc_msg(&mut stream, &IpcServerMsg::Event(event)).await?;
                    }
                    None => {
                        break;
                    }
                }
            }
            _ = shutdown_rx.changed() => {
                if *shutdown_rx.borrow() {
                    break;
                }
            }
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// IPC Client Bridge (connects a new oxsshd / SessionRegistry to surviving holder)
// ---------------------------------------------------------------------------

enum IpcAttachmentCmd {
    Input {
        seq: u64,
        payload: Vec<u8>,
        reply: oneshot::Sender<Result<bool>>,
    },
    RawInput {
        payload: Vec<u8>,
        reply: oneshot::Sender<Result<()>>,
    },
    SetScreenDiff {
        enabled: bool,
        request_full_resync: bool,
        reply: oneshot::Sender<Result<()>>,
    },
    SetProbeSuppression {
        active: bool,
        reply: oneshot::Sender<Result<()>>,
    },
    ForegroundProcessInfo {
        reply: oneshot::Sender<Result<Option<ForegroundProcessInfo>>>,
    },
    SnapshotTerminal {
        reply: oneshot::Sender<Result<Option<ScreenSnapshot>>>,
    },
    Ack {
        acked_offset: u64,
        reply: oneshot::Sender<Result<()>>,
    },
    Resize {
        size: WindowSize,
        reply: oneshot::Sender<Result<()>>,
    },
    Signal {
        signal: String,
        reply: oneshot::Sender<Result<()>>,
    },
    Detach {
        reply: oneshot::Sender<Result<()>>,
    },
    Terminate {
        reply: oneshot::Sender<Result<()>>,
    },
    DropDetach,
}

enum PendingIpcReply {
    Unit(oneshot::Sender<Result<()>>),
    Bool(oneshot::Sender<Result<bool>>),
    Snapshot(oneshot::Sender<Result<Option<ScreenSnapshot>>>),
    ForegroundProcess(oneshot::Sender<Result<Option<ForegroundProcessInfo>>>),
}

// Authenticate each connection before sending secrets or commands. The
// listener at a discovered path may have changed since the summary probe.
async fn connect_holder(sock_path: &Path) -> Result<LocalIpcStream> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        let meta = std::fs::symlink_metadata(sock_path)?;
        if !meta.file_type().is_socket() || meta.uid() != oxssh_platform::current_euid() {
            return Err(OxError::PermissionDenied("untrusted session socket".into()));
        }
    }
    let stream = LocalIpcStream::connect(sock_path).await?;
    #[cfg(unix)]
    stream.verify_peer_uid(oxssh_platform::current_euid())?;
    Ok(stream)
}

async fn query_ipc_summary(sock_path: &Path) -> Result<SessionInfo> {
    let mut stream = connect_holder(sock_path).await?;
    write_ipc_msg(&mut stream, &IpcClientMsg::QuerySummary).await?;
    let mut reader = CancelSafeFrameBuf::new();
    match reader.read_next::<IpcServerMsg>(&mut stream).await? {
        Some(IpcServerMsg::Summary(info)) => Ok(info),
        Some(IpcServerMsg::OwnedSummary(mut info, owner)) => {
            info.owner = Some(owner);
            Ok(info)
        }
        Some(IpcServerMsg::Error { kind, message }) => Err(ipc_to_ox_error(kind, message)),
        _ => Err(OxError::Protocol(
            "unexpected IPC response to QuerySummary".to_owned(),
        )),
    }
}

async fn verify_secret_via_ipc(sock_path: &Path, resume_secret: ResumeSecret) -> Result<bool> {
    let mut stream = connect_holder(sock_path).await?;
    write_ipc_msg(&mut stream, &IpcClientMsg::VerifySecret { resume_secret }).await?;
    let mut reader = CancelSafeFrameBuf::new();
    match reader.read_next::<IpcServerMsg>(&mut stream).await? {
        Some(IpcServerMsg::SecretVerified(valid)) => Ok(valid),
        Some(IpcServerMsg::Error { kind, message }) => Err(ipc_to_ox_error(kind, message)),
        _ => Err(OxError::Protocol(
            "unexpected IPC response to VerifySecret".to_owned(),
        )),
    }
}

async fn query_ipc_snapshot(sock_path: &Path) -> Result<Option<ScreenSnapshot>> {
    let mut stream = connect_holder(sock_path).await?;
    write_ipc_msg(&mut stream, &IpcClientMsg::QuerySnapshot).await?;
    let mut reader = CancelSafeFrameBuf::new();
    match reader.read_next::<IpcServerMsg>(&mut stream).await? {
        Some(IpcServerMsg::Snapshot(snap)) => Ok(snap),
        Some(IpcServerMsg::Error { kind, message }) => Err(ipc_to_ox_error(kind, message)),
        _ => Err(OxError::Protocol(
            "unexpected IPC response to QuerySnapshot".to_owned(),
        )),
    }
}

async fn terminate_via_ipc(sock_path: &Path) -> Result<()> {
    let mut stream = connect_holder(sock_path).await?;
    write_ipc_msg(&mut stream, &IpcClientMsg::Terminate { request_id: 1 }).await?;
    let mut reader = CancelSafeFrameBuf::new();
    match reader.read_next::<IpcServerMsg>(&mut stream).await? {
        Some(IpcServerMsg::Reply {
            result: IpcReplyPayload::Ok,
            ..
        })
        | None => Ok(()),
        Some(IpcServerMsg::Reply {
            result: IpcReplyPayload::Err { kind, message },
            ..
        })
        | Some(IpcServerMsg::Error { kind, message }) => Err(ipc_to_ox_error(kind, message)),
        _ => Err(OxError::Protocol(
            "unexpected IPC response to Terminate".to_owned(),
        )),
    }
}

async fn attach_via_ipc(
    sock_path: &Path,
    auth: AttachAuth,
    last_acked_offset: u64,
) -> Result<SessionAttachment> {
    let mut stream = connect_holder(sock_path).await?;
    write_ipc_msg(
        &mut stream,
        &IpcClientMsg::Attach {
            auth,
            last_acked_offset,
        },
    )
    .await?;

    let mut reader = CancelSafeFrameBuf::new();
    let (session_id, replay_from_offset, truncated, last_input_seq, replay_count, already_exited) =
        match reader.read_next::<IpcServerMsg>(&mut stream).await? {
            Some(IpcServerMsg::AttachedHeader {
                session_id,
                replay_from_offset,
                truncated,
                last_input_seq,
                replay_chunk_count,
                already_exited,
            }) => (
                session_id,
                replay_from_offset,
                truncated,
                last_input_seq,
                replay_chunk_count as usize,
                already_exited,
            ),
            Some(IpcServerMsg::Error { kind, message }) => {
                return Err(ipc_to_ox_error(kind, message));
            }
            _ => {
                return Err(OxError::Protocol(
                    "unexpected IPC response to Attach".to_owned(),
                ));
            }
        };

    let mut replay_chunks = VecDeque::with_capacity(replay_count.min(1024));
    for _ in 0..replay_count {
        match reader.read_next::<IpcServerMsg>(&mut stream).await? {
            Some(IpcServerMsg::ReplayChunk(chunk)) => replay_chunks.push_back(chunk),
            Some(IpcServerMsg::Error { kind, message }) => {
                return Err(ipc_to_ox_error(kind, message));
            }
            _ => {
                return Err(OxError::Protocol(
                    "unexpected IPC frame during replay".to_owned(),
                ));
            }
        }
    }

    let (cmd_tx, cmd_rx) = mpsc::channel::<IpcAttachmentCmd>(128);
    let (events_tx, events_rx) = mpsc::channel::<SessionEvent>(512);

    tokio::spawn(run_ipc_client_bridge(stream, reader, cmd_rx, events_tx));

    Ok(SessionAttachment {
        session_id,
        replay_from_offset,
        truncated,
        last_input_seq,
        replay_queue: replay_chunks,
        pending_already_exited: already_exited,
        already_exited,
        events_rx,
        backend: AttachmentBackend::Ipc { cmd_tx },
        detached: false,
    })
}

async fn run_ipc_client_bridge(
    mut stream: LocalIpcStream,
    mut reader: CancelSafeFrameBuf,
    mut cmd_rx: mpsc::Receiver<IpcAttachmentCmd>,
    events_tx: mpsc::Sender<SessionEvent>,
) {
    let mut next_req_id: u64 = 1;
    let mut pending: HashMap<u64, PendingIpcReply> = HashMap::new();

    loop {
        let mut decode_err = false;
        while let Ok(Some(msg)) = reader.try_decode::<IpcServerMsg>() {
            match msg {
                IpcServerMsg::Event(ev) => {
                    if events_tx.send(ev).await.is_err() {
                        return;
                    }
                }
                IpcServerMsg::Reply { request_id, result } => {
                    if let Some(waiter) = pending.remove(&request_id) {
                        match (waiter, result) {
                            (PendingIpcReply::Unit(tx), IpcReplyPayload::Ok) => {
                                let _ = tx.send(Ok(()));
                            }
                            (PendingIpcReply::Bool(tx), IpcReplyPayload::InputAccepted(acc)) => {
                                let _ = tx.send(Ok(acc));
                            }
                            (PendingIpcReply::Snapshot(tx), IpcReplyPayload::Snapshot(snap)) => {
                                let _ = tx.send(Ok(snap));
                            }
                            (
                                PendingIpcReply::ForegroundProcess(tx),
                                IpcReplyPayload::ForegroundProcess(info),
                            ) => {
                                let _ = tx.send(Ok(info));
                            }
                            (
                                PendingIpcReply::Unit(tx),
                                IpcReplyPayload::Err { kind, message },
                            ) => {
                                let _ = tx.send(Err(ipc_to_ox_error(kind, message)));
                            }
                            (
                                PendingIpcReply::Bool(tx),
                                IpcReplyPayload::Err { kind, message },
                            ) => {
                                let _ = tx.send(Err(ipc_to_ox_error(kind, message)));
                            }
                            (
                                PendingIpcReply::Snapshot(tx),
                                IpcReplyPayload::Err { kind, message },
                            ) => {
                                let _ = tx.send(Err(ipc_to_ox_error(kind, message)));
                            }
                            (
                                PendingIpcReply::ForegroundProcess(tx),
                                IpcReplyPayload::Err { kind, message },
                            ) => {
                                let _ = tx.send(Err(ipc_to_ox_error(kind, message)));
                            }
                            (PendingIpcReply::Unit(tx), _) => {
                                let _ = tx.send(Err(OxError::Protocol(
                                    "mismatched IPC reply type".to_owned(),
                                )));
                            }
                            (PendingIpcReply::Bool(tx), _) => {
                                let _ = tx.send(Err(OxError::Protocol(
                                    "mismatched IPC reply type".to_owned(),
                                )));
                            }
                            (PendingIpcReply::Snapshot(tx), _) => {
                                let _ = tx.send(Err(OxError::Protocol(
                                    "mismatched IPC reply type".to_owned(),
                                )));
                            }
                            (PendingIpcReply::ForegroundProcess(tx), _) => {
                                let _ = tx.send(Err(OxError::Protocol(
                                    "mismatched IPC reply type".to_owned(),
                                )));
                            }
                        }
                    }
                }
                IpcServerMsg::Error { .. }
                | IpcServerMsg::Summary(_)
                | IpcServerMsg::OwnedSummary(..)
                | IpcServerMsg::Snapshot(_)
                | IpcServerMsg::SecretVerified(_)
                | IpcServerMsg::AttachedHeader { .. }
                | IpcServerMsg::ReplayChunk(_) => {
                    decode_err = true;
                    break;
                }
            }
        }
        if decode_err {
            break;
        }

        tokio::select! {
            read_res = stream.read_buf(&mut reader.buf) => {
                match read_res {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            cmd = cmd_rx.recv() => {
                let Some(cmd) = cmd else {
                    break;
                };
                match cmd {
                    IpcAttachmentCmd::DropDetach => {
                        let _ = write_ipc_msg(&mut stream, &IpcClientMsg::Detach { request_id: 0 }).await;
                        break;
                    }
                    IpcAttachmentCmd::Input { seq, payload, reply } => {
                        let id = next_req_id;
                        next_req_id = next_req_id.wrapping_add(1);
                        pending.insert(id, PendingIpcReply::Bool(reply));
                        if write_ipc_msg(&mut stream, &IpcClientMsg::Input { request_id: id, seq, payload }).await.is_err() {
                            break;
                        }
                    }
                    IpcAttachmentCmd::RawInput { payload, reply } => {
                        let id = next_req_id;
                        next_req_id = next_req_id.wrapping_add(1);
                        pending.insert(id, PendingIpcReply::Unit(reply));
                        if write_ipc_msg(&mut stream, &IpcClientMsg::RawInput { request_id: id, payload }).await.is_err() {
                            break;
                        }
                    }
                    IpcAttachmentCmd::SetScreenDiff {
                        enabled,
                        request_full_resync,
                        reply,
                    } => {
                        let id = next_req_id;
                        next_req_id = next_req_id.wrapping_add(1);
                        pending.insert(id, PendingIpcReply::Unit(reply));
                        if write_ipc_msg(
                            &mut stream,
                            &IpcClientMsg::SetScreenDiff {
                                request_id: id,
                                enabled,
                                request_full_resync,
                            },
                        )
                        .await
                        .is_err()
                        {
                            break;
                        }
                    }
                    IpcAttachmentCmd::SetProbeSuppression { active, reply } => {
                        let id = next_req_id;
                        next_req_id = next_req_id.wrapping_add(1);
                        pending.insert(id, PendingIpcReply::Unit(reply));
                        if write_ipc_msg(
                            &mut stream,
                            &IpcClientMsg::SetProbeSuppression {
                                request_id: id,
                                active,
                            },
                        )
                        .await
                        .is_err()
                        {
                            break;
                        }
                    }
                    IpcAttachmentCmd::ForegroundProcessInfo { reply } => {
                        let id = next_req_id;
                        next_req_id = next_req_id.wrapping_add(1);
                        pending.insert(id, PendingIpcReply::ForegroundProcess(reply));
                        if write_ipc_msg(
                            &mut stream,
                            &IpcClientMsg::ForegroundProcessInfo { request_id: id },
                        )
                        .await
                        .is_err()
                        {
                            break;
                        }
                    }
                    IpcAttachmentCmd::SnapshotTerminal { reply } => {
                        let id = next_req_id;
                        next_req_id = next_req_id.wrapping_add(1);
                        pending.insert(id, PendingIpcReply::Snapshot(reply));
                        if write_ipc_msg(&mut stream, &IpcClientMsg::SnapshotTerminal { request_id: id }).await.is_err() {
                            break;
                        }
                    }
                    IpcAttachmentCmd::Ack { acked_offset, reply } => {
                        let id = next_req_id;
                        next_req_id = next_req_id.wrapping_add(1);
                        pending.insert(id, PendingIpcReply::Unit(reply));
                        if write_ipc_msg(&mut stream, &IpcClientMsg::Ack { request_id: id, acked_offset }).await.is_err() {
                            break;
                        }
                    }
                    IpcAttachmentCmd::Resize { size, reply } => {
                        let id = next_req_id;
                        next_req_id = next_req_id.wrapping_add(1);
                        pending.insert(id, PendingIpcReply::Unit(reply));
                        if write_ipc_msg(&mut stream, &IpcClientMsg::Resize { request_id: id, size }).await.is_err() {
                            break;
                        }
                    }
                    IpcAttachmentCmd::Signal { signal, reply } => {
                        let id = next_req_id;
                        next_req_id = next_req_id.wrapping_add(1);
                        pending.insert(id, PendingIpcReply::Unit(reply));
                        if write_ipc_msg(&mut stream, &IpcClientMsg::Signal { request_id: id, signal }).await.is_err() {
                            break;
                        }
                    }
                    IpcAttachmentCmd::Detach { reply } => {
                        let id = next_req_id;
                        next_req_id = next_req_id.wrapping_add(1);
                        pending.insert(id, PendingIpcReply::Unit(reply));
                        let _ = write_ipc_msg(&mut stream, &IpcClientMsg::Detach { request_id: id }).await;
                    }
                    IpcAttachmentCmd::Terminate { reply } => {
                        let id = next_req_id;
                        next_req_id = next_req_id.wrapping_add(1);
                        pending.insert(id, PendingIpcReply::Unit(reply));
                        let _ = write_ipc_msg(&mut stream, &IpcClientMsg::Terminate { request_id: id }).await;
                    }
                }
            }
        }
    }

    // Complete any in-flight callers cleanly if the IPC link closed.
    for (_, waiter) in pending {
        let err = OxError::ActorClosed("session IPC connection closed".to_owned());
        match waiter {
            PendingIpcReply::Unit(tx) => {
                let _ = tx.send(Err(err));
            }
            PendingIpcReply::Bool(tx) => {
                let _ = tx.send(Err(err));
            }
            PendingIpcReply::Snapshot(tx) => {
                let _ = tx.send(Err(err));
            }
            PendingIpcReply::ForegroundProcess(tx) => {
                let _ = tx.send(Err(err));
            }
        }
    }
}

// ---------------------------------------------------------------------------
// SessionRegistryActor & SessionRegistryHandle (lock-free actor)
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum RegistryEntry {
    Local {
        handle: SessionHolderHandle,
        owner: Option<String>,
        name: Option<String>,
    },
    RemoteIpc {
        session_id: SessionId,
        socket_path: PathBuf,
        owner: Option<String>,
        name: Option<String>,
    },
}

impl RegistryEntry {
    fn owner(&self) -> Option<&str> {
        match self {
            Self::Local { owner, .. } | Self::RemoteIpc { owner, .. } => owner.as_deref(),
        }
    }

    fn permits(&self, required_owner: Option<&str>) -> bool {
        required_owner.is_none_or(|user| !user.is_empty() && self.owner() == Some(user))
    }

    fn session_id(&self) -> SessionId {
        match self {
            Self::Local { handle, .. } => handle.session_id(),
            Self::RemoteIpc { session_id, .. } => *session_id,
        }
    }

    fn name(&self) -> Option<&str> {
        match self {
            Self::Local { name, .. } | Self::RemoteIpc { name, .. } => name.as_deref(),
        }
    }

    async fn info(&self) -> Result<SessionInfo> {
        match self {
            Self::Local { handle, .. } => handle.info().await,
            Self::RemoteIpc { socket_path, .. } => {
                let info = query_ipc_summary(socket_path).await?;
                if info.session_id != self.session_id() || info.owner.as_deref() != self.owner() {
                    return Err(OxError::PermissionDenied("session identity changed".into()));
                }
                Ok(info)
            }
        }
    }

    async fn verify_resume_secret(&self, resume_secret: ResumeSecret) -> Result<bool> {
        match self {
            Self::Local { handle, .. } => handle.verify_resume_secret(resume_secret).await,
            Self::RemoteIpc { socket_path, .. } => {
                verify_secret_via_ipc(socket_path, resume_secret).await
            }
        }
    }

    async fn attach(&self, auth: AttachAuth, last_acked_offset: u64) -> Result<SessionAttachment> {
        match self {
            Self::Local { handle, .. } => handle.attach(auth, last_acked_offset).await,
            Self::RemoteIpc { socket_path, .. } => {
                attach_via_ipc(socket_path, auth, last_acked_offset).await
            }
        }
    }

    async fn terminate(&self) -> Result<()> {
        match self {
            Self::Local { handle, .. } => handle.terminate().await,
            Self::RemoteIpc { socket_path, .. } => terminate_via_ipc(socket_path).await,
        }
    }

    async fn snapshot_terminal(&self) -> Result<Option<ScreenSnapshot>> {
        match self {
            Self::Local { handle, .. } => handle.snapshot_terminal().await,
            Self::RemoteIpc { socket_path, .. } => query_ipc_snapshot(socket_path).await,
        }
    }
}

enum RegistryCmd {
    Register {
        entry: RegistryEntry,
        reply: oneshot::Sender<()>,
    },
    RegisterMany {
        entries: Vec<RegistryEntry>,
        reply: oneshot::Sender<usize>,
    },
    Lookup {
        session_id: SessionId,
        reply: oneshot::Sender<Option<RegistryEntry>>,
    },
    LookupByName {
        name: String,
        reply: oneshot::Sender<Option<RegistryEntry>>,
    },
    Snapshot {
        reply: oneshot::Sender<Vec<RegistryEntry>>,
    },
    Remove {
        session_id: SessionId,
        required_owner: Option<String>,
        reply: oneshot::Sender<Option<RegistryEntry>>,
    },
    Prune {
        session_ids: Vec<SessionId>,
    },
    Count {
        reply: oneshot::Sender<usize>,
    },
}

/// Single-owner lock-free registry actor managing live in-process sessions AND
/// surviving external session-holder IPC endpoints discovered after a daemon restart.
pub struct SessionRegistryActor {
    sessions: HashMap<SessionId, RegistryEntry>,
}

impl SessionRegistryActor {
    /// Spawn a new [`SessionRegistryActor`] task and return its cloneable
    /// lock-free [`SessionRegistryHandle`].
    pub fn spawn() -> SessionRegistryHandle {
        let (tx, mut rx) = mpsc::channel::<RegistryCmd>(256);
        let mut actor_state = Self {
            sessions: HashMap::new(),
        };

        tokio::spawn(async move {
            while let Some(cmd) = rx.recv().await {
                match cmd {
                    RegistryCmd::Register { entry, reply } => {
                        actor_state.sessions.insert(entry.session_id(), entry);
                        let _ = reply.send(());
                    }
                    RegistryCmd::RegisterMany { entries, reply } => {
                        let mut added = 0usize;
                        for entry in entries {
                            let id = entry.session_id();
                            if let std::collections::hash_map::Entry::Vacant(slot) =
                                actor_state.sessions.entry(id)
                            {
                                slot.insert(entry);
                                added += 1;
                            }
                        }
                        let _ = reply.send(added);
                    }
                    RegistryCmd::Lookup { session_id, reply } => {
                        let _ = reply.send(actor_state.sessions.get(&session_id).cloned());
                    }
                    RegistryCmd::LookupByName { name, reply } => {
                        let found = actor_state
                            .sessions
                            .values()
                            .find(|e| e.name() == Some(name.as_str()))
                            .cloned();
                        let _ = reply.send(found);
                    }
                    RegistryCmd::Snapshot { reply } => {
                        let _ = reply.send(actor_state.sessions.values().cloned().collect());
                    }
                    RegistryCmd::Remove { session_id, required_owner, reply } => {
                        let entry = match actor_state.sessions.entry(session_id) {
                            std::collections::hash_map::Entry::Occupied(slot)
                                if slot.get().permits(required_owner.as_deref()) => Some(slot.remove()),
                            _ => None,
                        };
                        let _ = reply.send(entry);
                    }
                    RegistryCmd::Prune { session_ids } => {
                        for id in session_ids {
                            actor_state.sessions.remove(&id);
                        }
                    }
                    RegistryCmd::Count { reply } => {
                        let _ = reply.send(actor_state.sessions.len());
                    }
                }
            }
        });

        SessionRegistryHandle { tx }
    }
}

/// Cloneable, zero-lock handle to [`SessionRegistryActor`].
#[derive(Clone)]
pub struct SessionRegistryHandle {
    tx: mpsc::Sender<RegistryCmd>,
}

impl SessionRegistryHandle {
    /// Convenience alias for [`SessionRegistryActor::spawn`].
    pub fn spawn() -> Self {
        SessionRegistryActor::spawn()
    }

    /// Spawn a new persistent [`SessionHolder`] and register it in this registry.
    pub async fn create_session(
        &self,
        config: SessionConfig,
        command: SessionCommand,
    ) -> Result<(SessionInfo, SessionHolderHandle)> {
        let name = config.name.clone();
        let handle = SessionHolder::spawn(config, command)?;
        let info = handle.info().await?;
        actor::ask(&self.tx, |reply| RegistryCmd::Register {
            entry: RegistryEntry::Local {
                owner: info.owner.clone(),
                handle: handle.clone(),
                name,
            },
            reply,
        })
        .await?;
        Ok((info, handle))
    }

    /// Register an already-spawned local [`SessionHolderHandle`].
    pub async fn register_local(&self, handle: SessionHolderHandle) -> Result<SessionInfo> {
        let info = handle.info().await?;
        actor::ask(&self.tx, |reply| RegistryCmd::Register {
            entry: RegistryEntry::Local {
                owner: info.owner.clone(),
                handle,
                name: info.name.clone(),
            },
            reply,
        })
        .await?;
        Ok(info)
    }

    /// Scan `dir` (typically `<runtime_dir>/sessions`) for surviving external
    /// session-holder IPC sockets after an `oxsshd` restart, verify each socket
    /// is alive via `QuerySummary`, prune stale dead sockets, and register all
    /// live sessions for seamless client reattachment.
    pub async fn discover_surviving_sessions(&self, dir: &Path) -> Result<Vec<SessionInfo>> {
        if !dir.exists() {
            return Ok(Vec::new());
        }

        let mut candidates: Vec<(SessionId, PathBuf, PathBuf)> = Vec::new();
        let read_dir = std::fs::read_dir(dir)?;
        for entry in read_dir.flatten() {
            let entry_path = entry.path();
            let Some(file_name) = entry_path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };

            #[cfg(unix)]
            {
                if let Some(stem) = file_name.strip_suffix(".sock")
                    && let Some(sid) = parse_session_id_hex(stem)
                {
                    candidates.push((sid, entry_path.clone(), entry_path));
                }
            }
            #[cfg(windows)]
            {
                if let Some(stem) = file_name.strip_suffix(".ipc")
                    && let Some(sid) = parse_session_id_hex(stem)
                    && entry.file_type().is_ok_and(|kind| kind.is_file())
                {
                    // Never let marker contents redirect credentials to a different pipe.
                    let pipe_path = session_ipc_path(dir, sid);
                    candidates.push((sid, pipe_path, entry_path));
                }
            }
        }

        let mut discovered_infos = Vec::new();
        let mut to_register = Vec::new();

        for (parsed_sid, sock_path, cleanup_path) in candidates {
            let probe =
                tokio::time::timeout(Duration::from_secs(2), query_ipc_summary(&sock_path)).await;
            match probe {
                Ok(Ok(info)) if info.session_id == parsed_sid => {
                    to_register.push(RegistryEntry::RemoteIpc {
                        owner: info.owner.clone(),
                        session_id: parsed_sid,
                        socket_path: sock_path,
                        name: info.name.clone(),
                    });
                    discovered_infos.push(info);
                }
                Ok(Ok(info)) => {
                    tracing::warn!(
                        expected = %parsed_sid,
                        actual = %info.session_id,
                        "ignoring session IPC socket with mismatched SessionId"
                    );
                }
                Ok(Err(OxError::Io(ref err)))
                    if matches!(
                        err.kind(),
                        std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::NotFound
                    ) =>
                {
                    // Stale socket file from a crashed holder process; clean it up.
                    let _ = std::fs::remove_file(&cleanup_path);
                }
                Ok(Err(err)) => {
                    tracing::debug!(
                        path = %sock_path.display(),
                        error = %err,
                        "skipping unreachable session IPC socket during discovery"
                    );
                }
                Err(_) => {
                    tracing::warn!(
                        path = %sock_path.display(),
                        "timed out probing session IPC socket during discovery"
                    );
                }
            }
        }

        if !to_register.is_empty() {
            let _ = actor::ask(&self.tx, |reply| RegistryCmd::RegisterMany {
                entries: to_register,
                reply,
            })
            .await?;
        }

        Ok(discovered_infos)
    }

    /// List live summaries of all active local and discovered IPC sessions,
    /// pruning any entries whose holder has exited.
    pub async fn list_sessions(&self) -> Result<Vec<SessionSummary>> {
        self.list_sessions_for(None).await
    }

    /// Restrict listing to an authenticated login in multi-user mode.
    pub async fn list_sessions_for(
        &self,
        required_owner: Option<&str>,
    ) -> Result<Vec<SessionSummary>> {
        let entries = actor::ask(&self.tx, |reply| RegistryCmd::Snapshot { reply }).await?;
        let mut summaries = Vec::with_capacity(entries.len());
        let mut dead = Vec::new();

        for entry in entries {
            if !entry.permits(required_owner) {
                continue;
            }
            match entry.info().await {
                Ok(info) => summaries.push(info.to_summary()),
                Err(_) => dead.push(entry.session_id()),
            }
        }

        if !dead.is_empty() {
            let _ = self.tx.send(RegistryCmd::Prune { session_ids: dead }).await;
        }
        Ok(summaries)
    }

    /// Fetch live detailed [`SessionInfo`] for `session_id`.
    pub async fn get_info(&self, session_id: SessionId) -> Result<SessionInfo> {
        let entry = actor::ask(&self.tx, |reply| RegistryCmd::Lookup {
            session_id,
            reply,
        })
        .await?
        .ok_or_else(|| OxError::SessionNotFound(session_id.to_string()))?;

        match entry.info().await {
            Ok(info) => Ok(info),
            Err(err) => {
                let _ = self
                    .tx
                    .send(RegistryCmd::Prune {
                        session_ids: vec![session_id],
                    })
                    .await;
                Err(err)
            }
        }
    }

    /// Look up a live session by human-assigned name (`--attach NAME`).
    pub async fn find_by_name(&self, name: &str) -> Result<Option<SessionInfo>> {
        let entry = actor::ask(&self.tx, |reply| RegistryCmd::LookupByName {
            name: name.to_owned(),
            reply,
        })
        .await?;
        let Some(entry) = entry else {
            return Ok(None);
        };
        match entry.info().await {
            Ok(info) => Ok(Some(info)),
            Err(_) => {
                let _ = self
                    .tx
                    .send(RegistryCmd::Prune {
                        session_ids: vec![entry.session_id()],
                    })
                    .await;
                Ok(None)
            }
        }
    }

    /// Verify a 256-bit `resume_secret` for `session_id` without displacing any active attachment.
    pub async fn verify_resume_secret(
        &self,
        session_id: SessionId,
        resume_secret: ResumeSecret,
    ) -> Result<bool> {
        self.verify_resume_secret_for(session_id, resume_secret, None).await
    }

    /// Check ownership before forwarding a resume secret to the holder.
    pub async fn verify_resume_secret_for(
        &self,
        session_id: SessionId,
        resume_secret: ResumeSecret,
        required_owner: Option<&str>,
    ) -> Result<bool> {
        let entry = self.lookup_for(session_id, required_owner).await?;
        entry.verify_resume_secret(resume_secret).await
    }

    /// Resume a session using its 256-bit `resume_secret` and `last_acked_offset`.
    pub async fn resume(
        &self,
        session_id: SessionId,
        resume_secret: ResumeSecret,
        last_acked_offset: u64,
    ) -> Result<SessionAttachment> {
        self.attach(
            session_id,
            AttachAuth::ResumeSecret(resume_secret),
            last_acked_offset,
        )
        .await
    }

    /// Attach or take over a session by `session_id`.
    pub async fn attach(
        &self,
        session_id: SessionId,
        auth: AttachAuth,
        last_acked_offset: u64,
    ) -> Result<SessionAttachment> {
        let entry = self.lookup_for(session_id, None).await?;
        entry.attach(auth, last_acked_offset).await
    }

    async fn lookup_for(
        &self,
        session_id: SessionId,
        required_owner: Option<&str>,
    ) -> Result<RegistryEntry> {
        let entry = actor::ask(&self.tx, |reply| RegistryCmd::Lookup {
            session_id,
            reply,
        })
        .await?
        .ok_or_else(|| OxError::SessionNotFound(session_id.to_string()))?;

        if !entry.permits(required_owner) {
            return Err(OxError::PermissionDenied("session owner mismatch".into()));
        }
        Ok(entry)
    }

    /// Resume only the entry whose ownership was checked, including after rediscovery.
    pub async fn resume_for(
        &self,
        session_id: SessionId,
        resume_secret: ResumeSecret,
        last_acked_offset: u64,
        required_owner: Option<&str>,
    ) -> Result<SessionAttachment> {
        let entry = self.lookup_for(session_id, required_owner).await?;
        let auth = AttachAuth::ResumeSecret(resume_secret);
        entry.attach(auth, last_acked_offset).await
    }

    /// Take over a named session (`--attach NAME`) after authenticated ownership verification.
    pub async fn attach_by_name(
        &self,
        name: &str,
        last_acked_offset: u64,
    ) -> Result<SessionAttachment> {
        let entry = actor::ask(&self.tx, |reply| RegistryCmd::LookupByName {
            name: name.to_owned(),
            reply,
        })
        .await?
        .ok_or_else(|| OxError::SessionNotFound(format!("session named '{name}' not found")))?;

        entry
            .attach(AttachAuth::AuthenticatedTakeover, last_acked_offset)
            .await
    }

    /// Terminate and unregister a session (both local and IPC-backed).
    pub async fn terminate(&self, session_id: SessionId) -> Result<()> {
        self.terminate_for(session_id, None).await
    }

    /// Check ownership and remove the entry in one registry operation.
    pub async fn terminate_for(
        &self,
        session_id: SessionId,
        required_owner: Option<&str>,
    ) -> Result<()> {
        let entry = actor::ask(&self.tx, |reply| RegistryCmd::Remove {
            required_owner: required_owner.map(str::to_owned),
            session_id,
            reply,
        })
        .await?
        .ok_or_else(|| OxError::SessionNotFound(session_id.to_string()))?;

        entry.terminate().await
    }

    /// Inspect the live server-side [`ScreenSnapshot`] of a registered session
    /// (`None` for non-PTY piped sessions).
    pub async fn snapshot_terminal(
        &self,
        session_id: SessionId,
    ) -> Result<Option<ScreenSnapshot>> {
        let entry = actor::ask(&self.tx, |reply| RegistryCmd::Lookup {
            session_id,
            reply,
        })
        .await?
        .ok_or_else(|| OxError::SessionNotFound(session_id.to_string()))?;

        entry.snapshot_terminal().await
    }

    /// Number of currently registered sessions in the actor map.
    pub async fn session_count(&self) -> Result<usize> {
        actor::ask(&self.tx, |reply| RegistryCmd::Count { reply }).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::timeout;

    #[cfg(unix)]
    #[tokio::test]
    async fn piped_processes_receive_only_session_environment() {
        let env = vec![("SESSION_VALUE".to_owned(), "selected".to_owned())];
        let script = r#"printf '%s' "${CARGO_MANIFEST_DIR-unset}:$SESSION_VALUE""#.to_owned();
        for cmd in [
            SessionCommand::Piped {
                program: "/bin/sh".into(),
                args: vec!["-c".into(), script.clone()],
                env: env.clone(),
                cwd: None,
                user_drop: None,
            },
            SessionCommand::PipedShell { command: script, env, cwd: None, user_drop: None },
        ] {
            let SessionProcess::Piped(child) = spawn_session_process(cmd).unwrap() else {
                panic!("expected piped child");
            };
            let output = child.wait_with_output().await.unwrap();
            assert!(output.status.success());
            assert_eq!(output.stdout, b"unset:selected");
        }
    }

    async fn read_until_contains(
        att: &mut SessionAttachment,
        needle: &str,
        acc: &mut Vec<u8>,
        last_end_offset: &mut u64,
    ) {
        let deadline = Duration::from_secs(5);
        timeout(deadline, async {
            while !String::from_utf8_lossy(acc).contains(needle) {
                match att.next_event().await {
                    Some(SessionEvent::Data(chunk)) => {
                        assert_eq!(
                            chunk.offset, *last_end_offset,
                            "session output offsets must be contiguous without gaps or duplicates"
                        );
                        *last_end_offset = chunk.offset + chunk.payload.len() as u64;
                        acc.extend_from_slice(&chunk.payload);
                    }
                    Some(other) => {
                        panic!(
                            "unexpected event {other:?} before seeing '{needle}'; collected so far: {:?}",
                            String::from_utf8_lossy(acc)
                        );
                    }
                    None => {
                        panic!(
                            "event stream ended before seeing '{needle}'; collected so far: {:?}",
                            String::from_utf8_lossy(acc)
                        );
                    }
                }
            }
        })
        .await
        .expect("timed out waiting for expected session output");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn session_holder_lifecycle_replay_and_input_seq_dedup() {
        let cfg = SessionConfig::new("sh")
            .expect("cfg")
            .with_name("dev-shell")
            .with_ring_capacity(64 * 1024)
            .with_idle_timeout(Duration::from_secs(30));
        let sid = cfg.session_id;
        let secret = cfg.resume_secret.clone();

        let holder = SessionHolder::spawn(
            cfg,
            SessionCommand::Piped {
                program: PathBuf::from("/bin/sh"),
                args: Vec::new(),
                env: Vec::new(),
                cwd: None,
                user_drop: None,
            },
        )
        .expect("spawn sh");

        // Wrong resume secret must be rejected.
        let wrong_secret = generate_resume_secret().expect("wrong secret");
        assert!(matches!(
            holder.resume(wrong_secret, 0).await,
            Err(OxError::AuthFailed(_))
        ));

        // 1. Attach client #1 and run initial command.
        let mut att1 = holder.resume(secret.clone(), 0).await.expect("attach 1");
        assert_eq!(att1.session_id(), sid);
        assert!(!att1.truncated());

        assert!(
            att1.send_input(1, b"echo BEFORE_DETACH\n".to_vec())
                .await
                .expect("send seq 1")
        );
        // Duplicate seq 1 immediately ignored!
        assert!(
            !att1
                .send_input(1, b"echo SHOULD_NOT_REPEAT\n".to_vec())
                .await
                .expect("dup seq 1")
        );

        let mut seen1 = Vec::new();
        let mut offset = 0u64;
        read_until_contains(&mut att1, "BEFORE_DETACH\n", &mut seen1, &mut offset).await;
        att1.send_ack(offset).await.expect("ack");

        // Queue a delayed command that will emit output WHILE client is disconnected!
        assert!(
            att1.send_input(2, b"sleep 0.15; echo WHILE_OFFLINE_12345\n".to_vec())
                .await
                .expect("send seq 2")
        );

        // 2. Disconnect client #1.
        let last_acked = offset;
        att1.detach().await.expect("detach 1");
        assert!(!holder.info().await.expect("info").attached);

        // Wait until shell emits output into the ring buffer while detached.
        timeout(Duration::from_secs(3), async {
            loop {
                let info = holder.info().await.expect("info");
                if info.current_offset > last_acked {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("shell should emit output while disconnected");

        // 3. Reconnect with `last_acked_offset` -> exact missed bytes replayed!
        let mut att2 = holder
            .resume(secret.clone(), last_acked)
            .await
            .expect("reattach 2");
        assert_eq!(att2.replay_from_offset(), last_acked);
        assert!(!att2.truncated());
        assert_eq!(att2.last_input_seq(), Some(2));

        let mut seen2 = Vec::new();
        let mut offset2 = last_acked;
        read_until_contains(&mut att2, "WHILE_OFFLINE_12345\n", &mut seen2, &mut offset2).await;
        assert_eq!(String::from_utf8_lossy(&seen2), "WHILE_OFFLINE_12345\n");

        // Retried seq 2 across reconnect MUST be ignored (no duplicate execution)!
        assert!(
            !att2
                .send_input(2, b"echo DUPLICATE_AFTER_RECONNECT\n".to_vec())
                .await
                .expect("retried seq 2")
        );

        // New seq 3 executes and exits with code 42.
        assert!(
            att2.send_input(3, b"echo FINAL_OK; exit 42\n".to_vec())
                .await
                .expect("seq 3")
        );
        read_until_contains(&mut att2, "FINAL_OK\n", &mut seen2, &mut offset2).await;
        assert!(
            !String::from_utf8_lossy(&seen2).contains("DUPLICATE_AFTER_RECONNECT"),
            "duplicate input seq must never be executed"
        );
        assert!(
            !String::from_utf8_lossy(&seen2).contains("SHOULD_NOT_REPEAT"),
            "duplicate seq 1 must never be executed"
        );

        // Expect clean ExitStatus(42).
        let exit_code = timeout(Duration::from_secs(3), async {
            loop {
                match att2.next_event().await {
                    Some(SessionEvent::ExitStatus(code)) => return code,
                    Some(SessionEvent::Data(_)) => continue,
                    other => panic!("expected ExitStatus(42), got {other:?}"),
                }
            }
        })
        .await
        .expect("wait exit status");
        assert_eq!(exit_code, 42);

        let _ = att2.terminate().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn session_holder_pty_resize_and_takeover() {
        let cfg = SessionConfig::new("sh")
            .expect("cfg")
            .with_name("work-pty")
            .with_idle_timeout(Duration::from_secs(30));

        let registry = SessionRegistryHandle::spawn();
        let (info, _handle) = registry
            .create_session(
                cfg,
                SessionCommand::Pty {
                    command: PtyCommand::Shell(Some(PathBuf::from("/bin/sh"))),
                    size: WindowSize {
                        cols: 80,
                        rows: 24,
                        pixel_width: 0,
                        pixel_height: 0,
                    },
                    env: vec![
                        ("TERM".to_owned(), "xterm-256color".to_owned()),
                        ("HISTFILE".to_owned(), "/dev/null".to_owned()),
                        ("HISTFILESIZE".to_owned(), "0".to_owned()),
                        ("SAVEHIST".to_owned(), "0".to_owned()),
                    ],
                    cwd: None,
                    user_drop: None,
                },
            )
            .await
            .expect("create pty session");

        let mut att1 = registry
            .attach_by_name("work-pty", 0)
            .await
            .expect("attach by name 1");
        att1.resize(WindowSize {
            cols: 120,
            rows: 40,
            pixel_width: 0,
            pixel_height: 0,
        })
        .await
        .expect("resize pty");

        // Second machine attaches `--attach work-pty`: BOTH clients stay concurrently attached
        // and receive live output without displacing or disconnecting the first client!
        let mut att2 = registry
            .attach_by_name("work-pty", 0)
            .await
            .expect("concurrent attach by name");

        assert!(
            att2.send_input(1, b"echo MULTI_CLIENT_FROM_2\n".to_vec())
                .await
                .expect("input from client 2")
        );

        async fn wait_marker(att: &mut SessionAttachment, marker: &str) -> bool {
            let mut acc = Vec::new();
            while let Some(ev) = att.next_event().await {
                if let SessionEvent::Data(chunk) = ev {
                    acc.extend_from_slice(&chunk.payload);
                    if String::from_utf8_lossy(&acc).contains(marker) {
                        return true;
                    }
                }
            }
            false
        }

        let (got1, got2) = timeout(Duration::from_secs(3), async {
            tokio::join!(
                wait_marker(&mut att1, "MULTI_CLIENT_FROM_2"),
                wait_marker(&mut att2, "MULTI_CLIENT_FROM_2"),
            )
        })
        .await
        .expect("both concurrent clients must receive output from client 2");
        assert!(got1, "first client must stay attached and receive live output");
        assert!(got2, "second client must receive live output");

        // First client can STILL type concurrently (even with seq=1!) and both observe the output.
        assert!(
            att1.send_input(1, b"echo MULTI_CLIENT_FROM_1\n".to_vec())
                .await
                .expect("input from client 1")
        );

        let (got1b, got2b) = timeout(Duration::from_secs(3), async {
            tokio::join!(
                wait_marker(&mut att1, "MULTI_CLIENT_FROM_1"),
                wait_marker(&mut att2, "MULTI_CLIENT_FROM_1"),
            )
        })
        .await
        .expect("both concurrent clients must receive output from client 1");
        assert!(got1b, "first client must receive its own live output");
        assert!(got2b, "second client must receive client 1's live output");

        // Mixed mode: enable screen_diff on att2 while att1 remains raw; both keep working cleanly!
        att2.set_screen_diff(true, true)
            .await
            .expect("enable screen_diff on att2");
        assert!(
            att1.send_input(2, b"echo MIXED_MODE_OK\n".to_vec())
                .await
                .expect("input in mixed mode")
        );
        let saw_raw_on_att1 = timeout(Duration::from_secs(3), wait_marker(&mut att1, "MIXED_MODE_OK"))
            .await
            .expect("att1 raw timeout");
        assert!(saw_raw_on_att1, "raw client must still receive raw Data bytes");
        let saw_diff_on_att2 = timeout(Duration::from_secs(3), async {
            while let Some(ev) = att2.next_event().await {
                if matches!(ev, SessionEvent::ScreenDiff(_)) {
                    return true;
                }
            }
            false
        })
        .await
        .expect("att2 diff timeout");
        assert!(saw_diff_on_att2, "screen_diff client must receive ScreenDiff frames");

        // Detaching att1 must NOT disturb att2 or mark the session detached.
        att1.detach().await.expect("detach att1");
        let info_mid = registry
            .list_sessions()
            .await
            .expect("list sessions")
            .into_iter()
            .find(|s| s.session_id == info.session_id)
            .expect("session still listed");
        assert!(info_mid.attached, "session must remain attached while att2 is connected");

        registry
            .terminate(info.session_id)
            .await
            .expect("terminate");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn holder_client_rejects_symlink_before_sending_secret() {
        let dir = std::env::temp_dir().join(format!("oxssh-{}", generate_session_id().unwrap()));
        create_private_dir(&dir).unwrap();
        let socket = dir.join("holder.sock");
        let alias = dir.join("alias.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        std::os::unix::fs::symlink(&socket, &alias).unwrap();
        assert!(matches!(
            timeout(
                Duration::from_secs(2),
                verify_secret_via_ipc(&alias, generate_resume_secret().unwrap()),
            )
            .await
            .expect("client must reject the alias before waiting for a response"),
            Err(OxError::PermissionDenied(_))
        ));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn session_holder_ipc_survives_simulated_registry_restart() {
        use std::os::unix::fs::PermissionsExt;

        let mut rnd = [0u8; 6];
        rand::rngs::OsRng.try_fill_bytes(&mut rnd).expect("OsRng");
        let sessions_dir =
            std::env::temp_dir().join(format!("oxssh-sess-{}", hex::encode(rnd)));

        let mut cfg = SessionConfig::new("sh")
            .expect("cfg")
            .with_name("survive-restart")
            .with_ipc_dir(&sessions_dir)
            .with_idle_timeout(Duration::from_secs(30));
        cfg.owner = Some("alice".into());
        let sid = cfg.session_id;
        let secret = cfg.resume_secret.clone();

        // Daemon #1 spawns session holder with IPC socket.
        let last_acked = {
            let registry1 = SessionRegistryHandle::spawn();
            let (info, _local_handle) = registry1
                .create_session(
                    cfg,
                    SessionCommand::Piped {
                        program: PathBuf::from("/bin/sh"),
                        args: Vec::new(),
                        env: Vec::new(),
                        cwd: None,
                        user_drop: None,
                    },
                )
                .await
                .expect("create session");

            let sock_path = info.ipc_path.as_ref().expect("ipc_path");
            assert!(sock_path.exists());
            let dir_mode = std::fs::metadata(&sessions_dir)
                .expect("dir meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(dir_mode, 0o700, "sessions dir must be 0700");
            let sock_mode = std::fs::metadata(sock_path)
                .expect("sock meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(sock_mode, 0o600, "session socket must be 0600");

            let mut att1 = registry1
                .resume(sid, secret.clone(), 0)
                .await
                .expect("attach 1");
            assert!(
                att1.send_input(1, b"echo BEFORE_RESTART\n".to_vec())
                    .await
                    .expect("send 1")
            );

            let mut acc = Vec::new();
            let mut offset = 0u64;
            read_until_contains(&mut att1, "BEFORE_RESTART\n", &mut acc, &mut offset).await;
            att1.send_ack(offset).await.expect("ack");

            // Schedule output that will arrive while daemon #1 is gone.
            assert!(
                att1.send_input(2, b"sleep 0.12; echo SURVIVED_OXSSHD_RESTART\n".to_vec())
                    .await
                    .expect("send 2")
            );
            att1.detach().await.expect("detach 1");
            // Drop registry1 and _local_handle -> simulates oxsshd restarting!
            offset
        };

        // Wait for delayed command to emit output while NO registry exists.
        tokio::time::sleep(Duration::from_millis(250)).await;

        // Daemon #2 starts up with a completely fresh SessionRegistry and discovers
        // the surviving session holder via its IPC socket!
        let registry2 = SessionRegistryHandle::spawn();
        let discovered = registry2
            .discover_surviving_sessions(&sessions_dir)
            .await
            .expect("discover");
        assert_eq!(discovered.len(), 1);
        assert_eq!(discovered[0].session_id, sid);
        assert_eq!(discovered[0].name.as_deref(), Some("survive-restart"));
        assert!(!discovered[0].attached);

        assert_eq!(discovered[0].owner.as_deref(), Some("alice"));
        let bob = Some("bob");
        assert!(registry2.list_sessions_for(bob).await.unwrap().is_empty());
        assert!(registry2.terminate_for(sid, bob).await.is_err());
        assert!(matches!(
            registry2.verify_resume_secret_for(sid, secret.clone(), bob).await,
            Err(OxError::PermissionDenied(_))
        ));
        assert!(matches!(
            registry2.resume_for(sid, secret.clone(), last_acked, bob).await,
            Err(OxError::PermissionDenied(_))
        ));
        let alice = Some("alice");
        let listed = registry2.list_sessions_for(alice).await.expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].session_id, sid);

        // Wrong secret rejected even over IPC!
        let bad_secret = generate_resume_secret().expect("bad");
        assert!(matches!(
            registry2.resume(sid, bad_secret, last_acked).await,
            Err(OxError::AuthFailed(_))
        ));

        // Reattach via new registry over IPC and verify exact missed bytes replayed!
        let mut att2 = registry2
            .resume_for(sid, secret, last_acked, alice)
            .await
            .expect("resume over IPC");
        assert_eq!(att2.replay_from_offset(), last_acked);
        assert!(!att2.truncated());
        assert_eq!(att2.last_input_seq(), Some(2));

        let mut seen2 = Vec::new();
        let mut offset2 = last_acked;
        read_until_contains(
            &mut att2,
            "SURVIVED_OXSSHD_RESTART\n",
            &mut seen2,
            &mut offset2,
        )
        .await;
        assert_eq!(
            String::from_utf8_lossy(&seen2),
            "SURVIVED_OXSSHD_RESTART\n"
        );

        // Duplicate seq 2 over IPC is still deduplicated!
        assert!(
            !att2
                .send_input(2, b"echo DUP_OVER_IPC\n".to_vec())
                .await
                .expect("dup over ipc")
        );

        // Live command over IPC works seamlessly!
        assert!(
            att2.send_input(3, b"echo LIVE_POST_RESTART\n".to_vec())
                .await
                .expect("live cmd")
        );
        read_until_contains(&mut att2, "LIVE_POST_RESTART\n", &mut seen2, &mut offset2).await;
        assert!(!String::from_utf8_lossy(&seen2).contains("DUP_OVER_IPC"));

        // Terminate over IPC and confirm socket is cleaned up.
        registry2.terminate_for(sid, alice).await.expect("terminate via ipc");
        let sock_path = session_ipc_path(&sessions_dir, sid);
        timeout(Duration::from_secs(2), async {
            while sock_path.exists() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("socket file must be removed once holder exits");

        let _ = std::fs::remove_dir_all(&sessions_dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn session_holder_exits_while_disconnected_and_replays_output_plus_exit_code() {
        let cfg = SessionConfig::new("short-job")
            .expect("cfg")
            .with_ring_capacity(1024)
            .with_idle_timeout(Duration::from_secs(30));
        let secret = cfg.resume_secret.clone();

        let holder = SessionHolder::spawn(
            cfg,
            SessionCommand::PipedShell {
                command: "sleep 0.1; echo STDOUT_LINE; echo STDERR_LINE >&2; exit 7".to_owned(),
                env: Vec::new(),
                cwd: None,
                user_drop: None,
            },
        )
        .expect("spawn job");

        // Wait while NO client is attached until the process finishes.
        timeout(Duration::from_secs(3), async {
            loop {
                let info = holder.info().await.expect("info");
                if info.exited == Some(7) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("job should complete while detached");

        // Reconnect after exit -> receives both stdout/stderr chunks with preserved
        // `is_stderr` flags AND ExitStatus(7).
        let mut att = holder.resume(secret, 0).await.expect("attach after exit");
        assert_eq!(att.already_exited(), Some(7));

        let mut stdout_bytes = Vec::new();
        let mut stderr_bytes = Vec::new();
        let mut exit_code = None;
        let mut final_offset = 0u64;

        timeout(Duration::from_secs(2), async {
            while let Some(ev) = att.next_event().await {
                match ev {
                    SessionEvent::Data(chunk) => {
                        assert_eq!(chunk.offset, final_offset);
                        final_offset = chunk.offset + chunk.payload.len() as u64;
                        if chunk.is_stderr {
                            stderr_bytes.extend_from_slice(&chunk.payload);
                        } else {
                            stdout_bytes.extend_from_slice(&chunk.payload);
                        }
                    }
                    SessionEvent::ExitStatus(code) => {
                        exit_code = Some(code);
                        break;
                    }
                    other => panic!("unexpected event {other:?}"),
                }
            }
        })
        .await
        .expect("drain replayed exit");

        assert_eq!(String::from_utf8_lossy(&stdout_bytes), "STDOUT_LINE\n");
        assert_eq!(String::from_utf8_lossy(&stderr_bytes), "STDERR_LINE\n");
        assert_eq!(exit_code, Some(7));

        // Acking final offset + detaching cleanly shuts down the finished holder!
        att.send_ack(final_offset).await.expect("ack final");
        att.detach().await.expect("detach final");
        timeout(Duration::from_secs(2), async {
            loop {
                if holder.info().await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("finished holder must exit once final output is acked and detached");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn session_holder_ring_truncation_idle_timeout_and_signal() {
        let mut rnd = [0u8; 6];
        rand::rngs::OsRng.try_fill_bytes(&mut rnd).expect("OsRng");
        let sessions_dir =
            std::env::temp_dir().join(format!("oxssh-idle-{}", hex::encode(rnd)));

        // Test 1: Ring truncation when offline output exceeds ring_capacity.
        let cfg = SessionConfig::new("trunc-test")
            .expect("cfg")
            .with_ring_capacity(16)
            .with_idle_timeout(Duration::from_millis(150))
            .with_ipc_dir(&sessions_dir);
        let sid = cfg.session_id;
        let secret = cfg.resume_secret.clone();

        let holder = SessionHolder::spawn(
            cfg,
            SessionCommand::PipedShell {
                command: "printf '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ'; sleep 10".to_owned(),
                env: Vec::new(),
                cwd: None,
                user_drop: None,
            },
        )
        .expect("spawn trunc");

        timeout(Duration::from_secs(2), async {
            loop {
                if holder.info().await.expect("info").current_offset >= 36 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("output should reach ring");

        let mut att = holder.resume(secret, 0).await.expect("attach trunc");
        assert!(att.truncated());
        assert_eq!(att.replay_from_offset(), 20);
        let Some(SessionEvent::Data(chunk)) = att.next_event().await else {
            panic!("expected replayed data chunk");
        };
        assert_eq!(chunk.offset, 20);
        assert_eq!(chunk.payload, b"KLMNOPQRSTUVWXYZ");

        // Verify SessionDataChunk zstd OxMessage roundtrip.
        let big = SessionDataChunk {
            offset: 20,
            is_stderr: false,
            payload: b"repeated-terminal-output ".repeat(40),
        };
        let ox_msg = big.to_ox_message(true, 64);
        assert!(matches!(
            ox_msg,
            OxMessage::SessionData {
                compressed_zstd: true,
                ..
            }
        ));
        let decoded = SessionDataChunk::from_ox_message(&ox_msg, 64 * 1024)
            .expect("decode")
            .expect("some");
        assert_eq!(decoded, big);

        // Detach and let idle_timeout expire -> holder shuts down and removes socket!
        att.detach().await.expect("detach");
        let sock_path = session_ipc_path(&sessions_dir, sid);
        timeout(Duration::from_secs(2), async {
            while sock_path.exists() || holder.info().await.is_ok() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("holder and socket must clean up on idle timeout");

        // Verify `idle_timeout == Duration::ZERO` means NEVER expire while detached!
        let inf_cfg = SessionConfig::new("infinite-persist")
            .expect("cfg inf")
            .with_idle_timeout(Duration::ZERO);
        let inf_secret = inf_cfg.resume_secret.clone();
        let inf_holder = SessionHolder::spawn(
            inf_cfg,
            SessionCommand::PipedShell {
                command: "sleep 30".to_owned(),
                env: Vec::new(),
                cwd: None,
                user_drop: None,
            },
        )
        .expect("create infinite session");
        let att_inf = inf_holder
            .resume(inf_secret.clone(), 0)
            .await
            .expect("attach inf");
        att_inf.detach().await.expect("detach inf");
        tokio::time::sleep(Duration::from_millis(200)).await;
        let att_inf2 = inf_holder
            .resume(inf_secret, 0)
            .await
            .expect("zero idle_timeout session must never expire while detached");
        att_inf2.terminate().await.expect("terminate inf");

        // Test 2: PTY signal delivery (`TERM`) cleanly terminates running child.
        let sig_cfg = SessionConfig::new("sig-test")
            .expect("cfg")
            .with_idle_timeout(Duration::from_secs(10));
        let sig_secret = sig_cfg.resume_secret.clone();
        let sig_holder = SessionHolder::spawn(
            sig_cfg,
            SessionCommand::Pty {
                command: PtyCommand::Command("sleep 30".to_owned()),
                size: WindowSize::default(),
                env: Vec::new(),
                cwd: None,
                user_drop: None,
            },
        )
        .expect("spawn pty sleep");

        let mut sig_att = sig_holder.resume(sig_secret, 0).await.expect("attach sig");
        tokio::time::sleep(Duration::from_millis(50)).await;
        sig_att.send_signal("TERM").await.expect("send TERM");
        let got_exit = timeout(Duration::from_secs(3), async {
            loop {
                match sig_att.next_event().await {
                    Some(SessionEvent::ExitStatus(_)) => return true,
                    Some(SessionEvent::Data(_)) => continue,
                    _ => return false,
                }
            }
        })
        .await
        .expect("child must exit after SIGTERM");
        assert!(got_exit);
        let _ = sig_att.terminate().await;

        let _ = std::fs::remove_dir_all(&sessions_dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn pty_default_off_emits_raw_data_while_mirror_snapshot_stays_live() {
        let cfg = SessionConfig::new("pty-default-off")
            .expect("cfg")
            .with_idle_timeout(Duration::from_secs(30));
        let secret = cfg.resume_secret.clone();

        let holder = SessionHolder::spawn(
            cfg,
            SessionCommand::Pty {
                command: PtyCommand::Command(
                    "printf '\\033[2J\\033[HRAW_DEFAULT_OFF_OK\\r\\n'; sleep 10".to_owned(),
                ),
                size: WindowSize {
                    cols: 80,
                    rows: 24,
                    pixel_width: 0,
                    pixel_height: 0,
                },
                env: vec![("TERM".to_owned(), "xterm-256color".to_owned())],
                cwd: None,
                user_drop: None,
            },
        )
        .expect("spawn pty");

        let mut att = holder.resume(secret, 0).await.expect("attach default");

        // Without calling `set_screen_diff(true, ..)`, ONLY raw `SessionEvent::Data` is emitted.
        let mut raw_acc = Vec::new();
        timeout(Duration::from_secs(3), async {
            while !String::from_utf8_lossy(&raw_acc).contains("RAW_DEFAULT_OFF_OK") {
                match att.next_event().await {
                    Some(SessionEvent::Data(chunk)) => {
                        raw_acc.extend_from_slice(&chunk.payload);
                    }
                    Some(SessionEvent::ScreenDiff(_)) => {
                        panic!("screen_diff must be strictly OFF by default!");
                    }
                    other => panic!("unexpected event {other:?}"),
                }
            }
        })
        .await
        .expect("raw PTY output must arrive unchanged");

        // Even while screen_diff is OFF on the wire, server-side TerminalMirror stays live!
        let snap = att
            .snapshot_terminal()
            .await
            .expect("snapshot_terminal")
            .expect("PTY session must have TerminalMirror");
        assert_eq!(snap.cols, 80);
        assert_eq!(snap.rows, 24);
        assert_eq!(snap.row_text(0), "RAW_DEFAULT_OFF_OK");

        // Also verify piped sessions have NO terminal mirror and reject `set_screen_diff(true, ..)`.
        let pipe_cfg = SessionConfig::new("pipe-no-mirror")
            .expect("pipe cfg")
            .with_idle_timeout(Duration::from_secs(10));
        let pipe_secret = pipe_cfg.resume_secret.clone();
        let pipe_holder = SessionHolder::spawn(
            pipe_cfg,
            SessionCommand::PipedShell {
                command: "sleep 10".to_owned(),
                env: Vec::new(),
                cwd: None,
                user_drop: None,
            },
        )
        .expect("spawn piped");
        let pipe_att = pipe_holder
            .resume(pipe_secret, 0)
            .await
            .expect("attach piped");
        assert!(
            pipe_att
                .snapshot_terminal()
                .await
                .expect("snapshot piped")
                .is_none()
        );
        assert!(matches!(
            pipe_att.set_screen_diff(true, true).await,
            Err(OxError::Unsupported(_))
        ));

        let _ = pipe_att.terminate().await;
        let _ = att.terminate().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn pty_opt_in_screen_diff_converges_handles_decrqm_and_survives_ipc_reconnect() {
        use oxssh_term::ClientScreenDecoder;

        let mut rnd = [0u8; 6];
        rand::rngs::OsRng.try_fill_bytes(&mut rnd).expect("OsRng");
        let sessions_dir =
            std::env::temp_dir().join(format!("oxssh-sdiff-{}", hex::encode(rnd)));

        let init_size = WindowSize {
            cols: 80,
            rows: 24,
            pixel_width: 0,
            pixel_height: 0,
        };

        let cfg = SessionConfig::new("screen-diff-pty")
            .expect("cfg")
            .with_name("sdiff-session")
            .with_ipc_dir(&sessions_dir)
            .with_idle_timeout(Duration::from_secs(30));
        let sid = cfg.session_id;
        let secret = cfg.resume_secret.clone();

        // Spawn a PTY running `/bin/sh` behind a persistent IPC-enabled SessionHolder.
        let (last_acked_offset, first_snapshot) = {
            let registry1 = SessionRegistryHandle::spawn();
            let (_info, _local) = registry1
                .create_session(
                    cfg,
                    SessionCommand::Pty {
                        command: PtyCommand::Shell(Some(PathBuf::from("/bin/sh"))),
                        size: init_size,
                        env: vec![
                            ("TERM".to_owned(), "xterm-256color".to_owned()),
                            ("PS1".to_owned(), "".to_owned()),
                            ("HISTFILE".to_owned(), "/dev/null".to_owned()),
                            ("HISTFILESIZE".to_owned(), "0".to_owned()),
                            ("SAVEHIST".to_owned(), "0".to_owned()),
                        ],
                        cwd: None,
                        user_drop: None,
                    },
                )
                .await
                .expect("create pty session");

            let mut att1 = registry1
                .resume(sid, secret.clone(), 0)
                .await
                .expect("attach 1");

            // Opt into double-sided 2D motion-compensated screen diffs!
            let _ = att1.take_replay_chunks();
            att1.set_screen_diff(true, true)
                .await
                .expect("enable screen_diff");

            let mut decoder1 = ClientScreenDecoder::new(init_size);
            let mut saw_full_resync = false;
            let mut last_generation = 0u64;
            let mut last_offset = 0u64;

            // Verify raw PTY input bypasses client `seq` counter (so client seq 1 still succeeds!).
            att1.send_raw_pty_input(b"stty -echo\n".to_vec())
                .await
                .expect("send_raw_pty_input");

            // Run a synchronized-output (`?2026h`..`?2026l`) + DECRQM (`?2026$p`) check!
            let cmd = concat!(
                "stty raw -echo; ",
                "printf '\\033[?2026$p'; ",
                "r=$(dd bs=1 count=11 2>/dev/null | tr '\\033' 'E'); ",
                "stty sane -echo; ",
                "printf '\\033[?2026h\\033[2J\\033[H\\033[1;32mHEADER_LINE\\033[0m\\r\\nDECRQM=%s\\r\\nPHASE=1\\r\\n\\033[?2026l' \"$r\"\n"
            );
            assert!(
                att1.send_input(1, cmd.as_bytes().to_vec())
                    .await
                    .expect("seq 1 must not collide with send_raw_pty_input")
            );

            // Receive ScreenDiff frames until client decoder sees PHASE=1 and DECRQM reply.
            timeout(Duration::from_secs(5), async {
                loop {
                    match att1.next_event().await {
                        Some(SessionEvent::ScreenDiff(chunk)) => {
                            assert!(chunk.generation > last_generation);
                            last_generation = chunk.generation;
                            last_offset = chunk.offset;
                            if chunk.full_resync {
                                saw_full_resync = true;
                            }

                            // Verify OxMessage::ScreenDiffFrame zstd roundtrip!
                            let ox = chunk.to_ox_message(true, 16);
                            let roundtrip = ScreenDiffChunk::from_ox_message(&ox, 1024 * 1024)
                                .expect("decode ox")
                                .expect("is ScreenDiffFrame");
                            assert_eq!(roundtrip, chunk);

                            let _local_ansi = decoder1
                                .decode_bytes(&chunk.payload)
                                .expect("decode MotionDiffFrame");

                            let snap = decoder1.snapshot();
                            let has_phase1 = (0..snap.rows).any(|r| snap.row_text(r) == "PHASE=1");
                            if has_phase1 {
                                break;
                            }
                        }
                        Some(SessionEvent::Data(_)) => {
                            panic!("must not emit raw SessionEvent::Data while screen_diff == true");
                        }
                        other => panic!("unexpected event {other:?}"),
                    }
                }
            })
            .await
            .expect("client decoder must receive Phase 1 + DECRQM reply");

            assert!(saw_full_resync, "initial set_screen_diff(true, true) must send full_resync");

            // Drain any trailing coalesced frame briefly before checking exact convergence.
            while let Ok(Some(SessionEvent::ScreenDiff(chunk))) =
                timeout(Duration::from_millis(60), att1.next_event()).await
            {
                last_offset = chunk.offset;
                let _ = decoder1
                    .decode_bytes(&chunk.payload)
                    .expect("decode trailing");
            }

            let server_snap1 = att1
                .snapshot_terminal()
                .await
                .expect("snapshot 1")
                .expect("PTY mirror present");
            assert_eq!(
                decoder1.snapshot(),
                &server_snap1,
                "client ScreenSnapshot must match server TerminalMirror 100% identically!"
            );
            assert_eq!(server_snap1.row_text(0), "HEADER_LINE");
            assert_eq!(
                server_snap1.row_text(1),
                "DECRQM=E[?2026;2$y",
                "SessionHolder must auto-reply DECRQM ?2026$p with \\x1b[?2026;2$y"
            );

            // Queue a resize + offline repaint that happens while disconnected across registry restart.
            let resized = WindowSize {
                cols: 90,
                rows: 28,
                pixel_width: 0,
                pixel_height: 0,
            };
            att1.resize(resized).await.expect("resize while screen_diff active");
            let resize_frame = timeout(Duration::from_secs(2), async {
                loop {
                    if let Some(SessionEvent::ScreenDiff(c)) = att1.next_event().await {
                        return c;
                    }
                }
            })
            .await
            .expect("resize must trigger resync frame");
            assert!(resize_frame.full_resync);
            let _ = decoder1
                .decode_bytes(&resize_frame.payload)
                .expect("decode resize resync");
            assert_eq!(decoder1.snapshot().cols, 90);
            assert_eq!(decoder1.snapshot().rows, 28);

            assert!(
                att1.send_input(
                    2,
                    b"sleep 0.12; printf '\\033[2J\\033[HOFFLINE_REPAINT_OK\\r\\nAFTER_IPC_RESTART\\r\\n'\n"
                        .to_vec()
                )
                .await
                .expect("seq 2")
            );
            att1.detach().await.expect("detach 1");
            // Drop registry1 -> simulates oxsshd restarting while detached holder lives on!
            (last_offset, server_snap1)
        };
        let _ = first_snapshot;

        // Wait for offline repaint to finish while NO registry exists.
        tokio::time::sleep(Duration::from_millis(300)).await;

        // Brand-new SessionRegistry discovers surviving holder over IPC!
        let registry2 = SessionRegistryHandle::spawn();
        let discovered = registry2
            .discover_surviving_sessions(&sessions_dir)
            .await
            .expect("discover surviving pty");
        assert_eq!(discovered.len(), 1);
        assert_eq!(discovered[0].session_id, sid);

        // A legacy or unowned holder cannot be claimed even with the correct secret.
        assert_eq!(discovered[0].owner, None);
        let user = Some("alice");
        assert!(registry2.list_sessions_for(user).await.unwrap().is_empty());
        assert!(registry2.terminate_for(sid, user).await.is_err());
        assert!(matches!(
            registry2.verify_resume_secret_for(sid, secret.clone(), user).await,
            Err(OxError::PermissionDenied(_))
        ));
        assert!(matches!(
            registry2.resume_for(sid, secret.clone(), 0, user).await,
            Err(OxError::PermissionDenied(_))
        ));

        // Live snapshot works over IPC even before attaching!
        let pre_attach_snap = registry2
            .snapshot_terminal(sid)
            .await
            .expect("registry snapshot over ipc")
            .expect("some snapshot");
        assert_eq!(pre_attach_snap.cols, 90);
        assert_eq!(pre_attach_snap.rows, 28);
        assert_eq!(pre_attach_snap.row_text(0), "OFFLINE_REPAINT_OK");
        assert_eq!(pre_attach_snap.row_text(1), "AFTER_IPC_RESTART");

        // Reattach over IPC, skip raw ring replay, opt into screen_diff with crisp full resync!
        let mut att2 = registry2
            .resume(sid, secret, last_acked_offset)
            .await
            .expect("resume over ipc");
        let _ = att2.take_replay_chunks();
        att2.set_screen_diff(true, true)
            .await
            .expect("set_screen_diff over ipc");

        let mut decoder2 = ClientScreenDecoder::new(WindowSize {
            cols: 90,
            rows: 28,
            pixel_width: 0,
            pixel_height: 0,
        });

        let resync_chunk = timeout(Duration::from_secs(3), async {
            match att2.next_event().await {
                Some(SessionEvent::ScreenDiff(chunk)) => chunk,
                other => panic!("expected ScreenDiff full_resync over IPC, got {other:?}"),
            }
        })
        .await
        .expect("receive IPC full_resync frame");

        assert!(resync_chunk.full_resync);
        let _ = decoder2
            .decode_bytes(&resync_chunk.payload)
            .expect("decode IPC full_resync");

        let server_snap2 = att2
            .snapshot_terminal()
            .await
            .expect("att2 snapshot over ipc")
            .expect("some snapshot");
        assert_eq!(
            decoder2.snapshot(),
            &server_snap2,
            "IPC reattached ClientScreenDecoder must match server TerminalMirror 100% identically!"
        );
        assert_eq!(decoder2.snapshot().row_text(0), "OFFLINE_REPAINT_OK");
        assert_eq!(decoder2.snapshot().row_text(1), "AFTER_IPC_RESTART");

        // Send live incremental update over IPC and verify convergence!
        assert!(
            att2.send_input(3, b"printf 'LIVE_DELTA_IPC\\r\\n'\n".to_vec())
                .await
                .expect("seq 3 over ipc")
        );
        timeout(Duration::from_secs(3), async {
            loop {
                if let Some(SessionEvent::ScreenDiff(chunk)) = att2.next_event().await {
                    let _ = decoder2
                        .decode_bytes(&chunk.payload)
                        .expect("decode IPC incremental");
                    if (0..decoder2.snapshot().rows)
                        .any(|r| decoder2.snapshot().row_text(r) == "LIVE_DELTA_IPC")
                    {
                        break;
                    }
                }
            }
        })
        .await
        .expect("receive incremental delta over IPC");

        while let Ok(Some(SessionEvent::ScreenDiff(chunk))) =
            timeout(Duration::from_millis(60), att2.next_event()).await
        {
            let _ = decoder2
                .decode_bytes(&chunk.payload)
                .expect("decode trailing ipc");
        }
        let server_snap3 = att2
            .snapshot_terminal()
            .await
            .expect("att2 final snapshot")
            .expect("some snapshot");
        assert_eq!(decoder2.snapshot(), &server_snap3);

        registry2.terminate(sid).await.expect("terminate ipc");
        let _ = std::fs::remove_dir_all(&sessions_dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn screen_diff_flush_timer_emits_held_chunked_prompt_without_user_input() {
        use oxssh_platform::PtyCommand;
        use oxssh_term::ClientScreenDecoder;

        let init_size = WindowSize {
            cols: 120,
            rows: 24,
            pixel_width: 0,
            pixel_height: 0,
        };
        let cfg = SessionConfig::new("flush-timer-prompt")
            .expect("cfg")
            .with_idle_timeout(Duration::from_secs(30));
        let sid = cfg.session_id;
        let secret = cfg.resume_secret.clone();

        let registry = SessionRegistryHandle::spawn();
        let (_info, _local) = registry
            .create_session(
                cfg,
                SessionCommand::Pty {
                    command: PtyCommand::Shell(Some(PathBuf::from("/bin/sh"))),
                    size: init_size,
                    env: vec![
                        ("TERM".to_owned(), "xterm-256color".to_owned()),
                        ("PS1".to_owned(), "".to_owned()),
                        ("HISTFILE".to_owned(), "/dev/null".to_owned()),
                        ("HISTFILESIZE".to_owned(), "0".to_owned()),
                        ("SAVEHIST".to_owned(), "0".to_owned()),
                    ],
                    cwd: None,
                    user_drop: None,
                },
            )
            .await
            .expect("create pty session");

        let mut att = registry
            .resume(sid, secret, 0)
            .await
            .expect("attach");
        let _ = att.take_replay_chunks();
        att.set_screen_diff(true, true)
            .await
            .expect("enable screen_diff");

        let mut decoder = ClientScreenDecoder::new(init_size);
        att.send_raw_pty_input(b"stty -echo\n".to_vec())
            .await
            .expect("stty -echo");

        // Emit the exact `Done. ...` line followed by a prompt whose OSC title + SGR
        // is split across writes (triggering `FrameDecision::HoldUntil` in FrameCoalescer)
        // with NO subsequent writes or user input!
        let script = concat!(
            "printf 'Done. The new configuration is /nix/store/7x8ssqk1gi9ws1469x8xx3lkb27dgclc-nixos-system-papa-nixos-desktop2026-26.11.20261111.d4f25a3\\r\\n'; ",
            "printf '\\033[?2004h\\033]0;sirati@papa-nixos-desktop2026: '; ",
            "printf '~/sirati-nixos\\007@\\033[32;1mpapa-nixos-desktop2026\\033[0m:'; ",
            "printf '\\033[34;1m~\\033[0m\\033[34;1m/\\033[0m\\033[33;1msirati-nixos/\\033[0m \\033[31m\\xe2\\x97\\x8f10\\033[0m\\033[34m\\xe2\\x9c\\x9a24\\033[0m\\033[36m\\xe2\\x80\\xa62\\033[0m\\033[34;1m\\xe2\\x9a\\x911\\033[0m$ '\n"
        );
        assert!(
            att.send_input(1, script.as_bytes().to_vec())
                .await
                .expect("send script")
        );

        let expected = "@papa-nixos-desktop2026:~/sirati-nixos/ ●10✚24…2⚑1$";
        timeout(Duration::from_secs(3), async {
            loop {
                match att.next_event().await {
                    Some(SessionEvent::ScreenDiff(chunk)) => {
                        let _ = decoder
                            .decode_bytes(&chunk.payload)
                            .expect("decode screen diff");
                        let snap = decoder.snapshot();
                        if (0..snap.rows).any(|r| snap.row_text(r) == expected) {
                            break;
                        }
                    }
                    Some(SessionEvent::Data(_)) => {
                        panic!("unexpected raw Data while screen_diff is active");
                    }
                    other => panic!("unexpected event {other:?}"),
                }
            }
        })
        .await
        .expect("SessionHolder flush timer must deliver complete held prompt without pressing Enter");

        registry.terminate(sid).await.expect("terminate");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_user_runtime_env_sets_xdg_and_dbus_when_owned_and_respects_overrides() {
        use std::os::unix::net::UnixListener;

        let base = std::env::temp_dir().join(format!(
            "oxssh-runtime-env-test-{}",
            generate_session_id().expect("sid")
        ));
        std::fs::create_dir_all(&base).expect("create temp base");
        let uid = oxssh_platform::current_euid();
        let user_dir = base.join(uid.to_string());
        std::fs::create_dir(&user_dir).expect("create user runtime dir");

        // 1. Directory exists without bus socket -> sets ONLY XDG_RUNTIME_DIR.
        let mut env = Vec::new();
        apply_linux_user_runtime_env_with_base(&mut env, uid, &base, false, false);
        assert_eq!(
            env,
            vec![(
                "XDG_RUNTIME_DIR".to_owned(),
                user_dir.to_string_lossy().into_owned()
            )]
        );

        // 2. Regular file named `bus` (not a socket) must NOT set DBUS_SESSION_BUS_ADDRESS.
        let bus_path = user_dir.join("bus");
        std::fs::write(&bus_path, b"not-a-socket").expect("write regular file");
        let mut env_reg = Vec::new();
        apply_linux_user_runtime_env_with_base(&mut env_reg, uid, &base, false, false);
        assert!(!env_reg.iter().any(|(k, _)| k == "DBUS_SESSION_BUS_ADDRESS"));
        std::fs::remove_file(&bus_path).expect("remove fake bus");

        // 3. Real Unix socket owned by `uid` -> sets BOTH XDG_RUNTIME_DIR and DBUS_SESSION_BUS_ADDRESS.
        let listener = UnixListener::bind(&bus_path).expect("bind unix bus socket");
        let mut env_both = Vec::new();
        apply_linux_user_runtime_env_with_base(&mut env_both, uid, &base, false, false);
        assert_eq!(
            env_both,
            vec![
                (
                    "XDG_RUNTIME_DIR".to_owned(),
                    user_dir.to_string_lossy().into_owned()
                ),
                (
                    "DBUS_SESSION_BUS_ADDRESS".to_owned(),
                    format!("unix:path={}", bus_path.to_string_lossy())
                ),
            ]
        );

        // 4. Existing explicit env entries or inherited same-user env are NEVER overwritten.
        let mut env_override = vec![
            ("XDG_RUNTIME_DIR".to_owned(), "/custom/xdg".to_owned()),
            (
                "DBUS_SESSION_BUS_ADDRESS".to_owned(),
                "unix:path=/custom/bus".to_owned(),
            ),
        ];
        apply_linux_user_runtime_env_with_base(&mut env_override, uid, &base, false, false);
        assert_eq!(env_override.len(), 2);
        assert_eq!(env_override[0].1, "/custom/xdg");
        assert_eq!(env_override[1].1, "unix:path=/custom/bus");

        let mut env_inherited = Vec::new();
        apply_linux_user_runtime_env_with_base(&mut env_inherited, uid, &base, true, true);
        assert!(env_inherited.is_empty());

        // 5. Wrong UID (directory owned by `uid`, querying `uid + 1`) -> sets NOTHING.
        let other_uid = uid.wrapping_add(1);
        let other_dir = base.join(other_uid.to_string());
        std::fs::create_dir(&other_dir).expect("create other dir owned by current uid");
        let other_bus = UnixListener::bind(other_dir.join("bus")).expect("bind other bus");
        let mut env_wrong_uid = Vec::new();
        apply_linux_user_runtime_env_with_base(&mut env_wrong_uid, other_uid, &base, false, false);
        assert!(
            env_wrong_uid.is_empty(),
            "must reject runtime dir not owned by target uid"
        );

        // 6. Symlink directory -> rejected by symlink_metadata!
        let sym_uid = uid.wrapping_add(2);
        std::os::unix::fs::symlink(&user_dir, base.join(sym_uid.to_string()))
            .expect("create symlink");
        let mut env_sym = Vec::new();
        apply_linux_user_runtime_env_with_base(&mut env_sym, sym_uid, &base, false, false);
        assert!(env_sym.is_empty(), "must reject symlink runtime dir");

        drop(other_bus);
        drop(listener);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn probe_suppressed_output_is_isolated_from_ring_buffer_and_client_stream() {
        let init_size = WindowSize {
            cols: 80,
            rows: 24,
            pixel_width: 0,
            pixel_height: 0,
        };
        let cfg = SessionConfig::new("probe-isolation")
            .expect("cfg")
            .with_idle_timeout(Duration::from_secs(30));
        let secret = cfg.resume_secret.clone();

        let holder = SessionHolder::spawn(
            cfg,
            SessionCommand::Pty {
                // Drive a real PTY without an interactive shell emitting
                // asynchronous bracketed-paste toggles between test markers.
                command: PtyCommand::Exec {
                    program: "/bin/sh".into(),
                    args: vec![
                        "-c".into(),
                        r#"stty -echo || exit 1
                           while IFS= read -r line; do printf '%b' "$line"; done"#.into(),
                    ],
                },
                size: init_size,
                env: vec![("TERM".to_owned(), "xterm-256color".to_owned())],
                cwd: None,
                user_drop: None,
            },
        )
        .expect("spawn pty");

        let mut att1 = holder.resume(secret.clone(), 0).await.expect("attach 1");
        let _ = att1.take_replay_chunks();

        att1.send_raw_pty_input(b"VISIBLE_BEFORE\\n\n".to_vec())
            .await
            .expect("visible before");
        let mut before_acc = Vec::new();
        timeout(Duration::from_secs(3), async {
            while !String::from_utf8_lossy(&before_acc).contains("VISIBLE_BEFORE\r\n") {
                match att1.next_event().await {
                    Some(SessionEvent::Data(chunk)) => before_acc.extend_from_slice(&chunk.payload),
                    other => panic!("unexpected event before probe: {other:?}"),
                }
            }
        })
        .await
        .expect("receive VISIBLE_BEFORE");

        // Drain any tiny trailing chunk before snapshotting ring offset.
        while let Ok(Some(SessionEvent::Data(chunk))) =
            timeout(Duration::from_millis(40), att1.next_event()).await
        {
            before_acc.extend_from_slice(&chunk.payload);
        }

        let offset_before = holder.info().await.expect("info before").current_offset;
        assert!(offset_before > 0);

        // Enter probe suppression: output must ONLY arrive via `ProbePtyBytes`, never touch
        // `OutputRingBuffer`, and never emit `Data` or `ScreenDiff`.
        att1.set_probe_suppression(true)
            .await
            .expect("enable probe suppression");
        att1.send_raw_pty_input(b"PROBE_SECRET_MARKER_9911\n".to_vec())
            .await
            .expect("send probe output");

        let mut probe_acc = Vec::new();
        timeout(Duration::from_secs(3), async {
            while !String::from_utf8_lossy(&probe_acc).contains("PROBE_SECRET_MARKER_9911") {
                match att1.next_event().await {
                    Some(SessionEvent::ProbePtyBytes(bytes)) => probe_acc.extend_from_slice(&bytes),
                    Some(SessionEvent::Data(chunk)) => {
                        panic!("probe_suppressed leaked raw Data: {chunk:?}");
                    }
                    Some(SessionEvent::ScreenDiff(chunk)) => {
                        panic!("probe_suppressed leaked ScreenDiff: {chunk:?}");
                    }
                    other => panic!("unexpected event during probe suppression: {other:?}"),
                }
            }
        })
        .await
        .expect("receive ProbePtyBytes");

        let offset_during = holder.info().await.expect("info during").current_offset;
        assert_eq!(
            offset_during, offset_before,
            "OutputRingBuffer current_offset must not advance while probe_suppressed == true"
        );

        // Server-side virtual terminal mirror must still be updated with probe bytes.
        let snap_during = att1
            .snapshot_terminal()
            .await
            .expect("snapshot during")
            .expect("PTY mirror present");
        assert!(
            (0..snap_during.rows)
                .any(|r| snap_during.row_text(r).contains("PROBE_SECRET_MARKER_9911")),
            "server screen mirror should reflect probe output while suppressed"
        );

        // Exit probe suppression and emit a second visible marker.
        att1.set_probe_suppression(false)
            .await
            .expect("disable probe suppression");
        att1.send_raw_pty_input(b"\\nVISIBLE_AFTER\\n\n".to_vec())
            .await
            .expect("visible after");

        let mut after_acc = Vec::new();
        timeout(Duration::from_secs(3), async {
            while !String::from_utf8_lossy(&after_acc).contains("VISIBLE_AFTER\r\n") {
                match att1.next_event().await {
                    Some(SessionEvent::Data(chunk)) => after_acc.extend_from_slice(&chunk.payload),
                    other => panic!("unexpected event after probe: {other:?}"),
                }
            }
        })
        .await
        .expect("receive VISIBLE_AFTER");

        // Reconnect from offset 0 and verify replay chunks NEVER contain suppressed probe bytes!
        att1.detach().await.expect("detach 1");
        let mut att2 = holder.resume(secret, 0).await.expect("resume from 0");
        let replay: Vec<u8> = att2
            .take_replay_chunks()
            .into_iter()
            .flat_map(|c| c.payload)
            .collect();
        let replay_text = String::from_utf8_lossy(&replay);
        assert!(
            replay_text.contains("VISIBLE_BEFORE"),
            "replay missing VISIBLE_BEFORE: {replay_text:?}"
        );
        assert!(
            replay_text.contains("VISIBLE_AFTER"),
            "replay missing VISIBLE_AFTER: {replay_text:?}"
        );
        assert!(
            !replay_text.contains("PROBE_SECRET_MARKER_9911"),
            "replay leaked suppressed probe bytes: {replay_text:?}"
        );

        // Also verify `screen_diff == true` probe suppression: no ScreenDiff/Data emitted during
        // probe, ring offset stays frozen, and probe finish never forces `full_resync`.
        att2.set_screen_diff(true, true)
            .await
            .expect("enable screen_diff");
        let _initial_resync = timeout(Duration::from_secs(2), async {
            loop {
                if let Some(SessionEvent::ScreenDiff(chunk)) = att2.next_event().await {
                    return chunk;
                }
            }
        })
        .await
        .expect("initial screen_diff resync");

        let offset_sdiff = holder.info().await.expect("info sdiff").current_offset;
        att2.set_probe_suppression(true)
            .await
            .expect("enable probe suppression in screen_diff");
        att2.send_raw_pty_input(
            b"PROBE_SDIFF_SECRET_7722\\r\\033[2K\n".to_vec(),
        )
        .await
        .expect("send sdiff probe");

        let mut sdiff_probe_acc = Vec::new();
        timeout(Duration::from_secs(3), async {
            while !String::from_utf8_lossy(&sdiff_probe_acc).contains("\x1b[2K") {
                match att2.next_event().await {
                    Some(SessionEvent::ProbePtyBytes(bytes)) => {
                        sdiff_probe_acc.extend_from_slice(&bytes);
                    }
                    Some(SessionEvent::Data(chunk)) => {
                        panic!("screen_diff probe leaked Data: {chunk:?}");
                    }
                    Some(SessionEvent::ScreenDiff(chunk)) => {
                        panic!("screen_diff probe leaked ScreenDiff: {chunk:?}");
                    }
                    other => panic!("unexpected event in screen_diff probe: {other:?}"),
                }
            }
        })
        .await
        .expect("receive screen_diff ProbePtyBytes");

        assert!(
            String::from_utf8_lossy(&sdiff_probe_acc).contains("PROBE_SDIFF_SECRET_7722"),
            "ProbePtyBytes missing sdiff marker"
        );
        assert_eq!(
            holder.info().await.expect("info sdiff after").current_offset,
            offset_sdiff,
            "ring offset must stay frozen during screen_diff probe suppression"
        );

        att2.set_probe_suppression(false)
            .await
            .expect("disable probe suppression in screen_diff");
        if let Ok(Some(SessionEvent::ScreenDiff(chunk))) =
            timeout(Duration::from_millis(120), att2.next_event()).await
        {
            assert!(
                !chunk.full_resync,
                "disabling probe suppression must never trigger emit_full_resync_screen_diff"
            );
        }

        att2.terminate().await.expect("terminate");
    }
}
