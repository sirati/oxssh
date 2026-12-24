use super::*;

impl From<WireAuthorizedPermissions> for AuthorizedPermissions {
    fn from(w: WireAuthorizedPermissions) -> Self {
        Self {
            force_command: w.force_command,
            allow_pty: w.allow_pty,
            allow_port_forwarding: w.allow_port_forwarding,
            allow_agent_forwarding: w.allow_agent_forwarding,
            allow_x11_forwarding: w.allow_x11_forwarding,
            allow_user_rc: w.allow_user_rc,
            permit_open: w
                .permit_open
                .map(|v| v.into_iter().map(PermitTarget::from).collect()),
            permit_listen: w
                .permit_listen
                .map(|v| v.into_iter().map(PermitTarget::from).collect()),
            environment: w.environment,
            no_touch_required: w.no_touch_required,
            verify_required: w.verify_required,
            cert_key_id: w.cert_key_id,
            cert_serial: w.cert_serial,
        }
    }
}

/// Authentication method evaluated inside the privileged parent.
#[derive(Clone, Serialize, Deserialize)]
pub enum PrivsepAuthMethod {
    PublicKeyProbe {
        public_key_openssh: String,
        certificate_openssh: Option<String>,
    },
    PublicKey {
        public_key_openssh: String,
        certificate_openssh: Option<String>,
        signature_blob: Vec<u8>,
        exporter_secret: [u8; 32],
    },
    ZeroRttFresh {
        public_key_openssh: String,
        signature_blob: Vec<u8>,
        handshake_id: HandshakeId,
        attempt_idx: u8,
        timestamp_ms: u64,
        client_nonce: [u8; 16],
        auth_secret: [u8; 32],
    },
    Password {
        password: String,
    },
    KeyboardInteractive {
        responses: Vec<String>,
    },
    /// Private child connection identifier, never received from the remote peer.
    InteractiveExchange {
        id: ResumeSecret,
        responses: Vec<String>,
    },
}

/// Result of `PrivsepRequest::VerifyAuth`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyAuthOutcome {
    /// Opaque capability issued only on the parent IPC boundary.
    #[serde(default)]
    pub(crate) exec_grant: Option<ResumeSecret>,
    pub accepted: bool,
    pub probe_ok: bool,
    pub message: String,
    pub permissions: Option<WireAuthorizedPermissions>,
    pub effective: Option<Box<EffectiveServerConfig>>,
    pub challenge: Option<PrivsepAuthChallenge>,
}

/// Command requested for privileged session spawning.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SpawnCommandSpec {
    /// Interactive login shell (`None` = user's login shell).
    Shell(Option<PathBuf>),
    /// Shell command executed via `sh -c` / `cmd /C`.
    Command(String),
    /// Direct binary execution without shell interpolation.
    Exec { program: PathBuf, args: Vec<String> },
}

/// Request sent to the privileged parent to spawn a user session (as a detached `--session-holder`
/// subprocess or in-process `SessionHolder`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpawnSessionRequest {
    /// Required for requests from the separate network process.
    #[serde(default)]
    pub exec_grant: Option<ResumeSecret>,
    pub username: String,
    pub name: Option<String>,
    pub command: SpawnCommandSpec,
    pub pty: Option<SpawnPtySpec>,
    pub env: Vec<(String, String)>,
    pub cwd: Option<PathBuf>,
    pub persist: bool,
    /// Force binding a local IPC socket in `sessions_dir` even when `persist == false`
    /// (automatically set by `PrivsepParentServer` so an unprivileged network child can
    /// always attach to parent-spawned sessions across process boundaries).
    #[serde(default)]
    pub require_ipc: bool,
    pub session_id: Option<SessionId>,
    pub resume_secret: Option<ResumeSecret>,
    pub idle_timeout_secs: u64,
    pub ring_capacity: usize,
    /// Optional bind IP family hint for the detached `--session-holder`'s direct survival listener.
    #[serde(default)]
    pub survival_bind_ip: Option<IpAddr>,
    /// Enforce post-quantum-only TLS 1.3 on the direct survival listener when `true`.
    #[serde(default)]
    pub require_post_quantum: bool,
    /// Optional per-session `0600` local Unix socket path exported as `OXSSH_NESTED_SOCK`.
    #[serde(default)]
    pub nested_sock_path: Option<PathBuf>,
    /// Optional private `0700` parent directory created for `nested_sock_path`.
    #[serde(default)]
    pub nested_sock_dir: Option<PathBuf>,
}

/// Result returned when a session has been spawned and is ready to attach.
#[derive(Clone, Serialize, Deserialize)]
pub struct SpawnedSessionInfo {
    pub session_id: SessionId,
    pub resume_secret: ResumeSecret,
    pub ipc_path: Option<PathBuf>,
    #[serde(default)]
    pub direct_endpoint: Option<DirectSurvivalEndpoint>,
    #[serde(skip)]
    pub local_handle: Option<SessionHolderHandle>,
    #[serde(default)]
    pub(crate) relay: Option<ResumeSecret>,
}

impl std::fmt::Debug for SpawnedSessionInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpawnedSessionInfo")
            .field("session_id", &self.session_id)
            .field("ipc_path", &self.ipc_path)
            .field("has_local_handle", &self.local_handle.is_some())
            .finish()
    }
}

/// Minimal privileged IPC request vocabulary from unprivileged network child -> privileged parent.
#[derive(Clone, Serialize, Deserialize)]
pub enum PrivsepRequest {
    GetHostPublicInfo,
    SignHostTranscript {
        domain: String,
        bytes: Vec<u8>,
    },
    UnsealZeroRtt {
        envelope: ZeroRttEnvelope,
    },
    VerifyAuth {
        username: String,
        peer_addr: SocketAddr,
        method: PrivsepAuthMethod,
    },
    ResolveAuthorizedKeys {
        username: String,
        peer_ip: IpAddr,
    },
    GetEffectivePolicy {
        username: String,
        peer_ip: IpAddr,
    },
    SpawnSession(SpawnSessionRequest),
    ReserveExec(ResumeSecret),
    ReleaseExecGrant(ResumeSecret),
    ExecIo(ResumeSecret, broker::Input),
    /// Recheck current account status after a session resume proof.
    CheckResumeAccount {
        username: String,
        peer_ip: IpAddr,
    },
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub enum PrivsepErrorKind {
    AuthFailed,
    PermissionDenied,
    Config,
    Crypto,
    Protocol,
    Timeout,
    Unsupported,
    Io,
}

/// The limited exec child can authenticate a fresh login or request a
/// full handshake. Its IPC response cannot carry a resume credential.
#[derive(Clone, Serialize, Deserialize)]
pub struct EarlyLogin {
    pub handshake_id: HandshakeId,
    pub attempt_idx: u8,
    pub timestamp_ms: u64,
    pub client_nonce: [u8; 16],
    pub username: String,
    pub fresh_proof: Option<(String, Vec<u8>)>,
}
