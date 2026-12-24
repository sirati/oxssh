use super::*;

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
    /// Optional per-session `0600` local IPC socket path for nested inner `oxssh`
    /// coordination (`OXSSH_NESTED_SOCK`). Cleaned up automatically on holder exit.
    pub nested_sock_path: Option<PathBuf>,
    /// Optional private `0700` parent directory created specifically for `nested_sock_path`.
    pub nested_sock_dir: Option<PathBuf>,
    /// Authenticated session user UID allowed to connect to `nested_sock_path`.
    pub nested_peer_uid: Option<u32>,
    /// Authenticated session user GID for `lchown` when daemon runs as root.
    pub nested_peer_gid: Option<u32>,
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
            nested_sock_path: None,
            nested_sock_dir: None,
            nested_peer_uid: None,
            nested_peer_gid: None,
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

    pub fn with_nested_sock(
        mut self,
        dir: Option<PathBuf>,
        path: impl Into<PathBuf>,
        peer_uid: Option<u32>,
        peer_gid: Option<u32>,
    ) -> Self {
        self.nested_sock_dir = dir;
        self.nested_sock_path = Some(path.into());
        self.nested_peer_uid = peer_uid;
        self.nested_peer_gid = peer_gid;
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
