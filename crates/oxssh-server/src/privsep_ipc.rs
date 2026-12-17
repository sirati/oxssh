//! Two-process Unix privilege separation protocol, lock-free `PrivsepAuthHandle`
//! actor (shared identically by privsep IPC and in-process modes), parent-signed
//! TLS certificate builder, and detached `--session-holder` subprocess runner.
//!
//! Security boundary:
//! - The privileged parent holds host private keys, derived 0-RTT X25519 secrets,
//!   `/etc/shadow` / password verifier, user lookup, `StrictModes`, `AuthorizedKeysCommand`,
//!   and user session spawning (`drop_privileges` + `close_extra_fds` + `setsid()`).
//! - The unprivileged network parser child drops to `privsep_user` (`_oxssh` / `sshd` /
//!   `nobody`) BEFORE binding/processing untrusted packets, and requests ONLY:
//!   `GetHostPublicInfo`, `SignHostTranscript`, `UnsealZeroRtt`, `VerifyAuth`,
//!   `ResolveAuthorizedKeys`, `GetEffectivePolicy`, and `SpawnSession` over framed IPC.
//! - In `--single-user`, `--no-privsep`, Windows, or embedded test mode, the exact same
//!   `PrivsepAuthHandle` runs in-process without forking.
//!
//! Zero locks (`Mutex`/`RwLock`), zero `unsafe` code, zero `tokio::io::split`.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use oxssh_config::{EffectiveServerConfig, ServerConfig};
use oxssh_core::{
    DEFAULT_SESSION_RING_BYTES, HandshakeId, MAX_FRAME_BYTES, OxError, Result, ResumeSecret,
    SessionId, WindowSize, actor::ask,
};
use oxssh_crypto::{
    AuthorizedKeysVerifier, AuthorizedPermissions, HostKeyPair, OXSSH_HOST_KEY_EXT_OID,
    PermitTarget, ServerTlsOptions, TLS_CERT_BINDING_DOMAIN, dummy_ed25519_public_key,
    dummy_tls_binding_signature, dummy_zero_rtt_fresh_signature, parse_openssh_pubkey,
    pq_crypto_provider, pq_only_crypto_provider, verify_tls_binding, verify_zero_rtt_fresh,
};
use oxssh_platform::{
    PtyCommand, UserIdentity, close_extra_fds, current_euid, detach_daemon_session,
    drop_privileges,
};
use oxssh_proto::{ZeroRttEnvelope, ZeroRttPlaintext, open_zero_rtt};
use oxssh_session::{
    DirectSurvivalEndpoint, SessionCommand, SessionConfig, SessionHolder, SessionHolderHandle,
    apply_linux_user_runtime_env, generate_resume_secret, generate_session_id,
};
use oxssh_transport::{GENERIC_AUTH_FAILED_MSG, GENERIC_ZERO_RTT_REJECTED_MSG, OxKbdStep};
use rcgen::{
    CertificateParams, CustomExtension, DistinguishedName, DnType, ExtendedKeyUsagePurpose,
    KeyPair, KeyUsagePurpose, PKCS_ED25519, PublicKeyData,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use ssh_encoding::Encode;
use ssh_key::HashAlg;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::{mpsc, oneshot, watch};
use zeroize::Zeroizing;

use crate::auth::{
    AuthorizedKeysBundle, ServerAuthOverrides, UserAccountSummary,
    enforce_root_forced_command_policy, resolve_authorized_keys_bundle,
    resolve_authorized_keys_verifier, resolve_effective_policy, verify_password,
};

const HOST_BINDING_MAGIC: &[u8; 6] = b"OXSSH1";
const SESSION_HOLDER_READY_TIMEOUT: Duration = Duration::from_secs(10);

// ============================================================================
// Wire-serializable Privsep IPC Types
// ============================================================================

/// Framed envelope carrying a request or response across the privsep IPC channel.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivsepFrame<T> {
    pub request_id: u64,
    pub payload: T,
}

/// Serializable mirror of [`oxssh_crypto::PermitTarget`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WirePermitTarget {
    pub host: Option<String>,
    pub port: Option<u16>,
}

impl From<&PermitTarget> for WirePermitTarget {
    fn from(p: &PermitTarget) -> Self {
        Self {
            host: p.host.clone(),
            port: p.port,
        }
    }
}

impl From<WirePermitTarget> for PermitTarget {
    fn from(w: WirePermitTarget) -> Self {
        Self {
            host: w.host,
            port: w.port,
        }
    }
}

/// Serializable mirror of [`oxssh_crypto::AuthorizedPermissions`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireAuthorizedPermissions {
    pub force_command: Option<String>,
    pub allow_pty: bool,
    pub allow_port_forwarding: bool,
    pub allow_agent_forwarding: bool,
    pub allow_x11_forwarding: bool,
    pub allow_user_rc: bool,
    pub permit_open: Option<Vec<WirePermitTarget>>,
    pub permit_listen: Option<Vec<WirePermitTarget>>,
    pub environment: Vec<(String, String)>,
    pub no_touch_required: bool,
    pub verify_required: bool,
    pub cert_key_id: Option<String>,
    pub cert_serial: Option<u64>,
}

impl From<&AuthorizedPermissions> for WireAuthorizedPermissions {
    fn from(p: &AuthorizedPermissions) -> Self {
        Self {
            force_command: p.force_command.clone(),
            allow_pty: p.allow_pty,
            allow_port_forwarding: p.allow_port_forwarding,
            allow_agent_forwarding: p.allow_agent_forwarding,
            allow_x11_forwarding: p.allow_x11_forwarding,
            allow_user_rc: p.allow_user_rc,
            permit_open: p
                .permit_open
                .as_ref()
                .map(|v| v.iter().map(WirePermitTarget::from).collect()),
            permit_listen: p
                .permit_listen
                .as_ref()
                .map(|v| v.iter().map(WirePermitTarget::from).collect()),
            environment: p.environment.clone(),
            no_touch_required: p.no_touch_required,
            verify_required: p.verify_required,
            cert_key_id: p.cert_key_id.clone(),
            cert_serial: p.cert_serial,
        }
    }
}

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

/// Public host key identity returned by the privileged parent (never includes private material).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostPublicInfo {
    pub host_public_key_openssh: String,
    pub host_fingerprint_sha256: String,
    pub x25519_public_bytes: [u8; 32],
}

/// Parent-produced host key signature over an arbitrary domain-separated transcript.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedHostTranscript {
    pub signature_blob: Vec<u8>,
    pub host_public_key_openssh: String,
    pub host_fingerprint_sha256: String,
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
    },
    Password {
        password: String,
    },
    KeyboardInteractive {
        responses: Vec<String>,
    },
}

/// Keyboard-interactive challenge returned when further prompts are required.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivsepAuthChallenge {
    pub name: String,
    pub instruction: String,
    pub prompts: Vec<(String, bool)>,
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

/// Effective server policy paired with resolved OS user account metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EffectivePolicyBundle {
    pub effective: EffectiveServerConfig,
    pub account: UserAccountSummary,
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

/// PTY parameters for a spawned session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpawnPtySpec {
    pub term: String,
    pub size: WindowSize,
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

impl From<ZeroRttPlaintext> for EarlyLogin {
    fn from(pt: ZeroRttPlaintext) -> Self {
        let fresh_proof = match pt.intent {
            oxssh_proto::ZeroRttIntent::FreshConnect { public_key_openssh, signature_blob, .. } =>
                Some((public_key_openssh, signature_blob)),
            oxssh_proto::ZeroRttIntent::ResumeSession { .. } => None,
        };
        Self {
            handshake_id: pt.handshake_id,
            attempt_idx: pt.attempt_idx,
            timestamp_ms: pt.timestamp_ms,
            client_nonce: pt.client_nonce,
            username: pt.username,
            fresh_proof,
        }
    }
}

/// Privileged parent IPC response vocabulary.
#[derive(Clone, Serialize, Deserialize)]
pub enum PrivsepResponse {
    HostPublicInfo(HostPublicInfo),
    SignedHostTranscript(SignedHostTranscript),
    UnsealedZeroRtt(EarlyLogin),
    AuthVerified(VerifyAuthOutcome),
    AuthorizedKeys {
        bundle: AuthorizedKeysBundle,
        effective: Box<EffectiveServerConfig>,
    },
    EffectivePolicy(Box<EffectivePolicyBundle>),
    SessionSpawned(SpawnedSessionInfo),
    ExecReserved(SessionId, ResumeSecret),
    ExecGrantReleased,
    ExecIo(broker::Output),
    Error {
        kind: PrivsepErrorKind,
        message: String,
    },
}

// These types carry password responses, exporter material, key options
// and client-provided command lines. Never dump a payload on an IPC error.
macro_rules! private_debug {
    ($($name:ty),+) => {
        $(impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!(stringify!($name), "([REDACTED])"))
            }
        })+
    };
}
private_debug!(PrivsepAuthMethod, PrivsepRequest, PrivsepResponse);

fn ox_err_to_privsep(err: &OxError) -> (PrivsepErrorKind, String) {
    let kind = match err {
        OxError::AuthFailed(_) => PrivsepErrorKind::AuthFailed,
        OxError::PermissionDenied(_) => PrivsepErrorKind::PermissionDenied,
        OxError::Config(_) => PrivsepErrorKind::Config,
        OxError::Crypto(_) => PrivsepErrorKind::Crypto,
        OxError::Timeout(_) => PrivsepErrorKind::Timeout,
        OxError::Unsupported(_) => PrivsepErrorKind::Unsupported,
        OxError::Io(_) => PrivsepErrorKind::Io,
        _ => PrivsepErrorKind::Protocol,
    };
    (kind, err.to_string())
}

fn privsep_err_to_ox(kind: PrivsepErrorKind, message: String) -> OxError {
    match kind {
        PrivsepErrorKind::AuthFailed => OxError::AuthFailed(message),
        PrivsepErrorKind::PermissionDenied => OxError::PermissionDenied(message),
        PrivsepErrorKind::Config => OxError::Config(message),
        PrivsepErrorKind::Crypto => OxError::Crypto(message),
        PrivsepErrorKind::Timeout => OxError::Timeout(message),
        PrivsepErrorKind::Unsupported => OxError::Unsupported(message),
        PrivsepErrorKind::Io => OxError::Io(std::io::Error::other(message)),
        PrivsepErrorKind::Protocol => OxError::Protocol(message),
    }
}

// ============================================================================
// Bounded Length-Prefixed JSON Framing (Zero Locks)
// ============================================================================

/// Write one bounded length-prefixed JSON frame to `writer`.
pub async fn write_framed<W, T>(writer: &mut W, value: &T) -> Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let payload = Zeroizing::new(serde_json::to_vec(value)
        .map_err(|e| OxError::Protocol(format!("privsep IPC encode failed: {e}")))?);
    if payload.is_empty() || payload.len() > MAX_FRAME_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: payload.len(),
            max: MAX_FRAME_BYTES,
        });
    }
    let mut frame = Zeroizing::new(Vec::with_capacity(4 + payload.len()));
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(&payload);
    writer.write_all(&frame).await?;
    writer.flush().await?;
    Ok(())
}

/// Read one bounded length-prefixed JSON frame from `reader`, returning `Ok(None)` on clean EOF.
pub async fn read_framed<R, T>(reader: &mut R) -> Result<Option<T>>
where
    R: AsyncRead + Unpin,
    T: DeserializeOwned,
{
    let mut hdr = [0u8; 4];
    if reader.read(&mut hdr[..1]).await? == 0 {
        return Ok(None);
    }
    reader.read_exact(&mut hdr[1..]).await?;
    let len = u32::from_be_bytes(hdr) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(OxError::FrameTooLarge {
            actual: len,
            max: MAX_FRAME_BYTES,
        });
    }
    let mut buf = Zeroizing::new(vec![0u8; len]);
    reader.read_exact(&mut buf).await?;
    let val = serde_json::from_slice(&buf)
        .map_err(|e| OxError::Protocol(format!("privsep IPC decode failed: {e}")))?;
    Ok(Some(val))
}

// ============================================================================
// Unified Lock-Free PrivsepAuthHandle (In-Process OR IPC-Client)
// ============================================================================

/// Configuration for the privileged in-process `PrivsepAuthHandle` backend.
#[derive(Clone)]
pub struct InProcessPrivsepConfig {
    pub host_key: Arc<HostKeyPair>,
    pub config_rx: watch::Receiver<Arc<ServerConfig>>,
    pub sessions_dir: PathBuf,
    pub single_user: bool,
    pub strict_modes: bool,
    pub use_subprocess_holders: bool,
    pub holder_executable: Option<PathBuf>,
    pub overrides: ServerAuthOverrides,
}

enum PrivsepActorCmd {
    Request {
        req: Box<PrivsepRequest>,
        reply: oneshot::Sender<Result<PrivsepResponse>>,
    },
    ResolveVerifierDirect {
        username: String,
        peer_ip: IpAddr,
        reply: oneshot::Sender<Result<(Arc<AuthorizedKeysVerifier>, EffectiveServerConfig)>>,
    },
}

/// Cloneable, zero-lock handle to the privilege-separated authentication, signing, and
/// session-spawning authority.
///
/// Runs identically whether backed by an in-process actor (`--single-user` / `--no-privsep` /
/// Windows) or an IPC multiplexer talking to the privileged parent (`--privsep-net-child`).
#[derive(Clone)]
pub struct PrivsepAuthHandle {
    authority: Option<Arc<InProcessPrivsepConfig>>,
    tx: mpsc::Sender<PrivsepActorCmd>,
}

impl std::fmt::Debug for PrivsepAuthHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrivsepAuthHandle").finish_non_exhaustive()
    }
}

impl PrivsepAuthHandle {
    /// Spawn an in-process single-owner privilege authority actor (zero locks).
    pub fn in_process(cfg: InProcessPrivsepConfig) -> Self {
        let authority = Some(Arc::new(cfg.clone()));
        let (tx, mut rx) = mpsc::channel::<PrivsepActorCmd>(256);
        tokio::spawn(async move {
            while let Some(cmd) = rx.recv().await {
                let cfg_clone = cfg.clone();
                match cmd {
                    PrivsepActorCmd::Request { req, reply } => {
                        tokio::spawn(async move {
                            let res = execute_privileged_request(&cfg_clone, *req).await;
                            let _ = reply.send(res);
                        });
                    }
                    PrivsepActorCmd::ResolveVerifierDirect {
                        username,
                        peer_ip,
                        reply,
                    } => {
                        tokio::spawn(async move {
                            let server_cfg = cfg_clone.config_rx.borrow().clone();
                            let res = resolve_authorized_keys_verifier(
                                &server_cfg,
                                &cfg_clone.overrides,
                                &username,
                                peer_ip,
                                cfg_clone.single_user,
                                cfg_clone.strict_modes,
                            )
                            .await;
                            let _ = reply.send(res);
                        });
                    }
                }
            }
        });
        Self { tx, authority }
    }

    /// Spawn a multiplexed IPC client actor over separate `reader` and `writer` halves
    /// (e.g. stdin/stdout pipes or `UnixStream::into_split()`). Zero locks!
    pub fn over_ipc<R, W>(mut reader: R, mut writer: W) -> Self
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let (cmd_tx, mut cmd_rx) = mpsc::channel::<PrivsepActorCmd>(256);
        let (wire_out_tx, mut wire_out_rx) = mpsc::channel::<PrivsepFrame<PrivsepRequest>>(256);
        let (wire_in_tx, mut wire_in_rx) = mpsc::channel::<PrivsepFrame<PrivsepResponse>>(256);

        // Writer task (single owner of `writer`).
        tokio::spawn(async move {
            while let Some(frame) = wire_out_rx.recv().await {
                if write_framed(&mut writer, &frame).await.is_err() {
                    break;
                }
            }
        });

        // Reader task (single owner of `reader`).
        tokio::spawn(async move {
            while let Ok(Some(frame)) = read_framed::<_, PrivsepFrame<PrivsepResponse>>(&mut reader).await {
                if wire_in_tx.send(frame).await.is_err() {
                    break;
                }
            }
        });

        // Single-owner request/response correlation actor (owns `pending: HashMap`, zero locks).
        tokio::spawn(async move {
            let mut next_id: u64 = 1;
            let mut pending: HashMap<u64, PendingIpcWaiter> = HashMap::new();

            loop {
                tokio::select! {
                    biased;
                    maybe_resp = wire_in_rx.recv() => {
                        let Some(frame) = maybe_resp else {
                            break;
                        };
                        if let Some(waiter) = pending.remove(&frame.request_id) {
                            let res = match frame.payload {
                                PrivsepResponse::Error { kind, message } => {
                                    Err(privsep_err_to_ox(kind, message))
                                }
                                ok => Ok(ok),
                            };
                            if let Some(grant) = waiter.complete(res) {
                                // A cancelled login has no connection guard to release its grant.
                                // ID zero is reserved for cleanup and has no pending waiter.
                                if wire_out_tx.send(PrivsepFrame {
                                    request_id: 0,
                                    payload: PrivsepRequest::ReleaseExecGrant(grant),
                                }).await.is_err() { break; }
                            }
                        }
                    }
                    maybe_cmd = cmd_rx.recv(), if pending.len() < 256 => {
                        let Some(cmd) = maybe_cmd else {
                            break;
                        };
                        let id = next_id;
                        next_id = next_id.wrapping_add(1).max(1);
                        let (req, waiter) = match cmd {
                            PrivsepActorCmd::Request { req, reply } => {
                                (*req, PendingIpcWaiter::Raw(reply))
                            }
                            PrivsepActorCmd::ResolveVerifierDirect { username, peer_ip, reply } => (
                                PrivsepRequest::ResolveAuthorizedKeys { username, peer_ip },
                                PendingIpcWaiter::Verifier(reply),
                            ),
                        };
                        pending.insert(id, waiter);
                        if wire_out_tx
                            .send(PrivsepFrame {
                                request_id: id,
                                payload: req,
                            })
                            .await
                            .is_err()
                        {
                            if let Some(w) = pending.remove(&id) {
                                let _ = w.complete(Err(OxError::ActorClosed(
                                    "privsep IPC writer closed".into(),
                                )));
                            }
                            break;
                        }
                    }
                }
            }

            for (_, waiter) in pending {
                let _ = waiter.complete(Err(OxError::ActorClosed(
                    "privsep IPC channel closed".into(),
                )));
            }
        });

        Self { tx: cmd_tx, authority: None }
    }

    async fn send_request(&self, req: PrivsepRequest) -> Result<PrivsepResponse> {
        ask(&self.tx, |reply| PrivsepActorCmd::Request {
            req: Box::new(req),
            reply,
        })
        .await?
    }

    /// Fetch the host public key, SHA-256 fingerprint, and static X25519 public bytes.
    pub async fn host_public_info(&self) -> Result<HostPublicInfo> {
        match self.send_request(PrivsepRequest::GetHostPublicInfo).await? {
            PrivsepResponse::HostPublicInfo(info) => Ok(info),
            other => Err(OxError::Protocol(format!(
                "unexpected privsep response to GetHostPublicInfo: {other:?}"
            ))),
        }
    }

    /// Ask the privileged parent to sign `bytes` under `domain` using the SSH host private key.
    pub async fn sign_host_transcript(
        &self,
        domain: impl Into<String>,
        bytes: Vec<u8>,
    ) -> Result<SignedHostTranscript> {
        match self
            .send_request(PrivsepRequest::SignHostTranscript {
                domain: domain.into(),
                bytes,
            })
            .await?
        {
            PrivsepResponse::SignedHostTranscript(signed) => Ok(signed),
            other => Err(OxError::Protocol(format!(
                "unexpected privsep response to SignHostTranscript: {other:?}"
            ))),
        }
    }

    /// Ask the privileged parent to unseal a 0-RTT envelope using its derived static X25519 secret.
    pub async fn unseal_zero_rtt(&self, envelope: ZeroRttEnvelope) -> Result<EarlyLogin> {
        match self
            .send_request(PrivsepRequest::UnsealZeroRtt { envelope })
            .await?
        {
            PrivsepResponse::UnsealedZeroRtt(pt) => Ok(pt),
            other => Err(OxError::Protocol(format!(
                "unexpected privsep response to UnsealZeroRtt: {other:?}"
            ))),
        }
    }

    /// Ask the privileged parent to verify authentication (enforcing `StrictModes`,
    /// `AllowUsers`/`DenyUsers`/`AllowGroups`/`DenyGroups`, `PermitRootLogin`,
    /// `authorized_keys` + certs + KRL, `AuthorizedKeysCommand`, password, kbd-interactive).
    pub async fn verify_auth(
        &self,
        username: impl Into<String>,
        peer_addr: SocketAddr,
        method: PrivsepAuthMethod,
    ) -> Result<VerifyAuthOutcome> {
        match self
            .send_request(PrivsepRequest::VerifyAuth {
                username: username.into(),
                peer_addr,
                method,
            })
            .await?
        {
            PrivsepResponse::AuthVerified(out) => Ok(out),
            other => Err(OxError::Protocol(format!(
                "unexpected privsep response to VerifyAuth: {other:?}"
            ))),
        }
    }

    /// Resolve an [`AuthorizedKeysVerifier`] and [`EffectiveServerConfig`] for `(username, peer_ip)`.
    pub async fn resolve_authorized_keys(
        &self,
        username: impl Into<String>,
        peer_ip: IpAddr,
    ) -> Result<(Arc<AuthorizedKeysVerifier>, EffectiveServerConfig)> {
        ask(&self.tx, |reply| PrivsepActorCmd::ResolveVerifierDirect {
            username: username.into(),
            peer_ip,
            reply,
        })
        .await?
    }

    /// Resolve effective server config and OS user account metadata for `(username, peer_ip)`.
    pub async fn get_effective_policy(
        &self,
        username: impl Into<String>,
        peer_ip: IpAddr,
    ) -> Result<EffectivePolicyBundle> {
        match self
            .send_request(PrivsepRequest::GetEffectivePolicy {
                username: username.into(),
                peer_ip,
            })
            .await?
        {
            PrivsepResponse::EffectivePolicy(bundle) => Ok(*bundle),
            other => Err(OxError::Protocol(format!(
                "unexpected privsep response to GetEffectivePolicy: {other:?}"
            ))),
        }
    }

    /// Ask the privileged parent to spawn a user session (dropping to user UID/GID and launching
    /// `--session-holder` in subprocess mode or `SessionHolder` in-process).
    pub async fn spawn_session(&self, req: SpawnSessionRequest) -> Result<SpawnedSessionInfo> {
        match self.send_request(PrivsepRequest::SpawnSession(req)).await? {
            PrivsepResponse::SessionSpawned(info) => Ok(info),
            other => Err(OxError::Protocol(format!(
                "unexpected privsep response to SpawnSession: {other:?}"
            ))),
        }
    }
    pub(crate) async fn reserve_exec(&self, token: &ResumeSecret) -> Result<(SessionId, ResumeSecret)> {
        match self.send_request(PrivsepRequest::ReserveExec(token.clone())).await? {
            PrivsepResponse::ExecReserved(id, secret) => Ok((id, secret)),
            _ => Err(OxError::Protocol("invalid parent exec reservation".into())),
        }
    }

    pub(crate) async fn release_exec_grant(&self, token: ResumeSecret) {
        let _ = self.send_request(PrivsepRequest::ReleaseExecGrant(token)).await;
    }

}

enum PendingIpcWaiter {
    Raw(oneshot::Sender<Result<PrivsepResponse>>),
    Verifier(oneshot::Sender<Result<(Arc<AuthorizedKeysVerifier>, EffectiveServerConfig)>>),
}

impl PendingIpcWaiter {
    fn complete(self, res: Result<PrivsepResponse>) -> Option<ResumeSecret> {
        match self {
            Self::Raw(tx) => match tx.send(res) {
                Err(Ok(PrivsepResponse::AuthVerified(out))) => out.exec_grant,
                _ => None,
            },
            Self::Verifier(tx) => {
                let mapped = res.and_then(|resp| match resp {
                    PrivsepResponse::AuthorizedKeys { bundle, effective } => {
                        let verifier = bundle.into_verifier()?;
                        Ok((Arc::new(verifier), *effective))
                    }
                    other => Err(OxError::Protocol(format!(
                        "unexpected privsep response to ResolveAuthorizedKeys: {other:?}"
                    ))),
                });
                let _ = tx.send(mapped);
                None
            }
        }
    }
}

// ============================================================================
// Privileged Parent Server Loop (Dispatches Child IPC Requests)
// ============================================================================

/// Privileged parent IPC server driving requests from the unprivileged network child.
pub struct PrivsepParentServer;

mod exec_grants;
pub mod broker;

impl PrivsepParentServer {
    /// Serve framed [`PrivsepRequest`] messages from `reader` and write responses to `writer`
    /// until the child closes the IPC pipe. Zero locks!
    pub async fn serve<R, W>(
        mut reader: R,
        mut writer: W,
        authority: PrivsepAuthHandle,
    ) -> Result<()>
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let (out_tx, mut out_rx) = mpsc::channel::<PrivsepFrame<PrivsepResponse>>(256);

        let writer_task = tokio::spawn(async move {
            while let Some(frame) = out_rx.recv().await {
                if write_framed(&mut writer, &frame).await.is_err() {
                    break;
                }
            }
        });

        let grants = exec_grants::registry();
        let broker = broker::Broker::new();
        let capacity = Arc::new(tokio::sync::Semaphore::new(64));
        while let Some(frame) =
            read_framed::<_, PrivsepFrame<PrivsepRequest>>(&mut reader).await?
        {
            let permit = capacity.clone().acquire_owned().await
                .map_err(|_| OxError::Protocol("privsep server stopped".into()))?;
            let grants = grants.clone();
            let broker = broker.clone();
            let auth = authority.clone();
            let tx = out_tx.clone();
            let request_id = frame.request_id;
            tokio::spawn(async move {
                let _permit = permit;
                let resp = match broker.dispatch(&auth, &grants, frame.payload).await {
                    Ok(ok) => ok,
                    Err(err) => {
                        let (kind, message) = ox_err_to_privsep(&err);
                        PrivsepResponse::Error { kind, message }
                    }
                };
                let _ = tx
                    .send(PrivsepFrame {
                        request_id,
                        payload: resp,
                    })
                    .await;
            });
        }

        drop(out_tx);
        let _ = writer_task.await;
        Ok(())
    }
}

// ============================================================================
// Core Privileged Request Execution (Runs Strictly Inside Parent / In-Process)
// ============================================================================

async fn execute_privileged_request(
    cfg: &InProcessPrivsepConfig,
    req: PrivsepRequest,
) -> Result<PrivsepResponse> {
    let server_cfg = cfg.config_rx.borrow().clone();

    match req {
        PrivsepRequest::GetHostPublicInfo => Ok(PrivsepResponse::HostPublicInfo(HostPublicInfo {
            host_public_key_openssh: cfg.host_key.openssh_public_key()?,
            host_fingerprint_sha256: cfg.host_key.fingerprint_sha256().to_owned(),
            x25519_public_bytes: cfg.host_key.x25519_public_bytes(),
        })),
        PrivsepRequest::SignHostTranscript { domain, bytes } => {
            let sshsig = cfg
                .host_key
                .private_key()
                .sign(&domain, HashAlg::Sha512, &bytes)
                .map_err(|e| OxError::Crypto(format!("host key transcript sign failed: {e}")))?;
            let signature_blob = sshsig
                .encode_vec()
                .map_err(|e| OxError::Crypto(format!("failed encoding host SSHSIG: {e}")))?;
            Ok(PrivsepResponse::SignedHostTranscript(SignedHostTranscript {
                signature_blob,
                host_public_key_openssh: cfg.host_key.openssh_public_key()?,
                host_fingerprint_sha256: cfg.host_key.fingerprint_sha256().to_owned(),
            }))
        }
        PrivsepRequest::UnsealZeroRtt { envelope } => {
            let pt = open_zero_rtt(&envelope, cfg.host_key.x25519_secret_bytes())?;
            Ok(PrivsepResponse::UnsealedZeroRtt(pt.into()))
        }
        PrivsepRequest::VerifyAuth {
            username,
            peer_addr,
            method,
        } => {
            let outcome = verify_auth_in_parent(cfg, &server_cfg, &username, peer_addr, method).await?;
            Ok(PrivsepResponse::AuthVerified(outcome))
        }
        PrivsepRequest::ResolveAuthorizedKeys { username, peer_ip } => {
            let (bundle, eff) = resolve_authorized_keys_bundle(
                &server_cfg,
                &cfg.overrides,
                &username,
                peer_ip,
                cfg.single_user,
                cfg.strict_modes,
            )
            .await?;
            Ok(PrivsepResponse::AuthorizedKeys {
                bundle,
                effective: Box::new(eff),
            })
        }
        PrivsepRequest::GetEffectivePolicy { username, peer_ip } => {
            let (effective, account) = resolve_effective_policy(
                &server_cfg,
                &username,
                peer_ip,
                cfg.single_user,
                cfg.overrides.allow_virtual_users,
            )?;
            Ok(PrivsepResponse::EffectivePolicy(Box::new(
                EffectivePolicyBundle { effective, account },
            )))
        }
        PrivsepRequest::ExecIo(..) | PrivsepRequest::ReserveExec(_) | PrivsepRequest::ReleaseExecGrant(_) => Err(OxError::Protocol("invalid grant context".into())),
        PrivsepRequest::SpawnSession(spawn_req) => {
            let spawned = spawn_session_in_parent(cfg, spawn_req, None).await?;
            Ok(PrivsepResponse::SessionSpawned(spawned))
        }
    }
}

async fn verify_auth_in_parent(
    cfg: &InProcessPrivsepConfig,
    server_cfg: &ServerConfig,
    username: &str,
    peer_addr: SocketAddr,
    method: PrivsepAuthMethod,
) -> Result<VerifyAuthOutcome> {
    let peer_ip = peer_addr.ip();

    match method {
        PrivsepAuthMethod::PublicKeyProbe {
            public_key_openssh,
            certificate_openssh,
        } => {
            let verifier_res = resolve_authorized_keys_verifier(
                server_cfg,
                &cfg.overrides,
                username,
                peer_ip,
                cfg.single_user,
                cfg.strict_modes,
            )
            .await;
            let presented_str = certificate_openssh.as_deref().unwrap_or(&public_key_openssh);
            let parsed_res = parse_openssh_pubkey(presented_str);
            let (ok, eff_opt) = match (&verifier_res, &parsed_res) {
                (Ok((verifier, eff)), Ok(presented)) => {
                    let policy_ok = eff.login_allowed & eff.pubkey_authentication;
                    let authz_ok = verifier
                        .authorize(username, presented, peer_ip)
                        .and_then(|perms| {
                            enforce_root_forced_command_policy(username, eff, &perms)?;
                            Ok(perms)
                        })
                        .is_ok();
                    (policy_ok & authz_ok, Some(Box::new(eff.clone())))
                }
                (Ok((_, eff)), Err(e)) => {
                    tracing::debug!(user = %username, %peer_ip, error = %e, "privsep pubkey probe parse failed");
                    (false, Some(Box::new(eff.clone())))
                }
                (Err(e), _) => {
                    tracing::debug!(user = %username, %peer_ip, error = %e, "privsep pubkey probe resolver failed");
                    (false, None)
                }
            };
            Ok(VerifyAuthOutcome {
                exec_grant: None,
                accepted: false,
                probe_ok: ok,
                message: if ok {
                    "public key probe accepted".into()
                } else {
                    GENERIC_AUTH_FAILED_MSG.into()
                },
                permissions: None,
                effective: eff_opt,
                challenge: None,
            })
        }
        PrivsepAuthMethod::PublicKey {
            public_key_openssh,
            certificate_openssh,
            signature_blob,
            exporter_secret,
        } => {
            // Always resolve verifier, parse presented key, check authorization & root policy,
            // AND execute `verify_tls_binding` (using fixed dummy Ed25519 key + dummy transcript
            // if key parsing fails) without early returns.
            let verifier_res = resolve_authorized_keys_verifier(
                server_cfg,
                &cfg.overrides,
                username,
                peer_ip,
                cfg.single_user,
                cfg.strict_modes,
            )
            .await;
            let presented_str = certificate_openssh.as_deref().unwrap_or(&public_key_openssh);
            let parsed_res = parse_openssh_pubkey(presented_str);

            let (policy_ok, authz_res, eff_opt) = match (&verifier_res, &parsed_res) {
                (Ok((verifier, eff)), Ok(presented)) => {
                    let pol = eff.login_allowed & eff.pubkey_authentication;
                    let res = verifier.authorize(username, presented, peer_ip).and_then(|perms| {
                        enforce_root_forced_command_policy(username, eff, &perms)?;
                        Ok(perms)
                    });
                    (pol, res, Some(Box::new(eff.clone())))
                }
                (Ok((_, eff)), Err(e)) => (
                    eff.login_allowed & eff.pubkey_authentication,
                    Err(OxError::AuthFailed(e.to_string())),
                    Some(Box::new(eff.clone())),
                ),
                (Err(e), _) => (false, Err(OxError::AuthFailed(e.to_string())), None),
            };

            let sig_res = match &parsed_res {
                Ok(presented) => verify_tls_binding(
                    presented,
                    &exporter_secret,
                    cfg.host_key.fingerprint_sha256(),
                    username,
                    &signature_blob,
                ),
                Err(_) => {
                    let dummy_pk = dummy_ed25519_public_key();
                    let dummy_sig = dummy_tls_binding_signature();
                    let _ = std::hint::black_box(verify_tls_binding(
                        &dummy_pk,
                        &[0u8; 32],
                        "SHA256:dummy",
                        "dummy",
                        &dummy_sig,
                    ));
                    Err(OxError::AuthFailed("invalid public key".into()))
                }
            };

            let key_ok = parsed_res.is_ok();
            let authz_ok = authz_res.is_ok();
            let sig_ok = sig_res.is_ok();
            let all_ok = policy_ok & key_ok & authz_ok & sig_ok;

            if all_ok {
                let Ok(perms) = authz_res else {
                    unreachable!("all_ok implies authz_res is Ok");
                };
                Ok(VerifyAuthOutcome {
                    exec_grant: None,
                    accepted: true,
                    probe_ok: false,
                    message: "public key authenticated".into(),
                    permissions: Some(WireAuthorizedPermissions::from(&perms)),
                    effective: eff_opt,
                    challenge: None,
                })
            } else {
                tracing::debug!(
                    user = %username,
                    %peer_ip,
                    policy_ok,
                    parse_err = ?parsed_res.err(),
                    authz_err = ?authz_res.err(),
                    sig_err = ?sig_res.err(),
                    "privsep public key auth rejected"
                );
                Ok(VerifyAuthOutcome {
                    exec_grant: None,
                    accepted: false,
                    probe_ok: false,
                    message: GENERIC_AUTH_FAILED_MSG.into(),
                    permissions: None,
                    effective: eff_opt,
                    challenge: None,
                })
            }
        }
        PrivsepAuthMethod::ZeroRttFresh {
            public_key_openssh,
            signature_blob,
            handshake_id,
            attempt_idx,
            timestamp_ms,
            client_nonce,
        } => {
            // Always resolve verifier, parse presented key, check authorization & root policy,
            // AND execute `verify_zero_rtt_fresh` (using fixed dummy Ed25519 key + dummy
            // transcript if key parsing fails) without early returns.
            let verifier_res = resolve_authorized_keys_verifier(
                server_cfg,
                &cfg.overrides,
                username,
                peer_ip,
                cfg.single_user,
                cfg.strict_modes,
            )
            .await;
            let parsed_res = parse_openssh_pubkey(&public_key_openssh);

            let (policy_ok, authz_res, eff_opt) = match (&verifier_res, &parsed_res) {
                (Ok((verifier, eff)), Ok(presented)) => {
                    let pol = eff.login_allowed & eff.pubkey_authentication;
                    let res = verifier.authorize(username, presented, peer_ip).and_then(|perms| {
                        enforce_root_forced_command_policy(username, eff, &perms)?;
                        Ok(perms)
                    });
                    (pol, res, Some(Box::new(eff.clone())))
                }
                (Ok((_, eff)), Err(e)) => (
                    eff.login_allowed & eff.pubkey_authentication,
                    Err(OxError::AuthFailed(e.to_string())),
                    Some(Box::new(eff.clone())),
                ),
                (Err(e), _) => (false, Err(OxError::AuthFailed(e.to_string())), None),
            };

            let sig_res = match &parsed_res {
                Ok(presented) => verify_zero_rtt_fresh(
                    presented,
                    handshake_id,
                    attempt_idx,
                    timestamp_ms,
                    &client_nonce,
                    &cfg.host_key.x25519_public_bytes(),
                    username,
                    &signature_blob,
                ),
                Err(_) => {
                    let dummy_pk = dummy_ed25519_public_key();
                    let dummy_sig = dummy_zero_rtt_fresh_signature();
                    let _ = std::hint::black_box(verify_zero_rtt_fresh(
                        &dummy_pk,
                        HandshakeId([0u8; 16]),
                        0,
                        0,
                        &[0u8; 16],
                        &[0u8; 32],
                        "dummy",
                        &dummy_sig,
                    ));
                    Err(OxError::AuthFailed("invalid public key".into()))
                }
            };

            let key_ok = parsed_res.is_ok();
            let authz_ok = authz_res.is_ok();
            let sig_ok = sig_res.is_ok();
            let all_ok = policy_ok & key_ok & authz_ok & sig_ok;

            if all_ok {
                let Ok(perms) = authz_res else {
                    unreachable!("all_ok implies authz_res is Ok");
                };
                Ok(VerifyAuthOutcome {
                    exec_grant: None,
                    accepted: true,
                    probe_ok: false,
                    message: "0-RTT fresh connect authenticated".into(),
                    permissions: Some(WireAuthorizedPermissions::from(&perms)),
                    effective: eff_opt,
                    challenge: None,
                })
            } else {
                tracing::debug!(
                    user = %username,
                    %peer_ip,
                    policy_ok,
                    parse_err = ?parsed_res.err(),
                    authz_err = ?authz_res.err(),
                    sig_err = ?sig_res.err(),
                    "privsep 0-RTT fresh auth rejected"
                );
                Ok(VerifyAuthOutcome {
                    exec_grant: None,
                    accepted: false,
                    probe_ok: false,
                    message: GENERIC_ZERO_RTT_REJECTED_MSG.into(),
                    permissions: None,
                    effective: eff_opt,
                    challenge: None,
                })
            }
        }
        PrivsepAuthMethod::Password { password } => {
            match verify_password(
                server_cfg,
                &cfg.overrides,
                username,
                Zeroizing::new(password),
                peer_ip,
                cfg.single_user,
            )
            .await?
            {
                Some((perms, eff)) => Ok(VerifyAuthOutcome {
                    exec_grant: None,
                    accepted: true,
                    probe_ok: false,
                    message: "password authenticated".into(),
                    permissions: Some(WireAuthorizedPermissions::from(&perms)),
                    effective: Some(Box::new(eff)),
                    challenge: None,
                }),
                None => Ok(VerifyAuthOutcome {
                    exec_grant: None,
                    accepted: false,
                    probe_ok: false,
                    message: GENERIC_AUTH_FAILED_MSG.into(),
                    permissions: None,
                    effective: None,
                    challenge: None,
                }),
            }
        }
        PrivsepAuthMethod::KeyboardInteractive { responses } => {
            let Ok((eff, _)) = resolve_effective_policy(
                server_cfg,
                username,
                peer_ip,
                cfg.single_user,
                cfg.overrides.allow_virtual_users,
            ) else {
                tracing::debug!(user = %username, %peer_ip, "privsep keyboard-interactive user lookup failed");
                return Ok(VerifyAuthOutcome {
                    exec_grant: None,
                    accepted: false,
                    probe_ok: false,
                    message: GENERIC_AUTH_FAILED_MSG.into(),
                    permissions: None,
                    effective: None,
                    challenge: None,
                });
            };
            if !eff.login_allowed || !eff.kbd_interactive_authentication {
                tracing::debug!(user = %username, %peer_ip, "privsep keyboard-interactive disabled by policy");
                return Ok(VerifyAuthOutcome {
                    exec_grant: None,
                    accepted: false,
                    probe_ok: false,
                    message: GENERIC_AUTH_FAILED_MSG.into(),
                    permissions: None,
                    effective: Some(Box::new(eff)),
                    challenge: None,
                });
            }
            if let Some(ref kbd) = cfg.overrides.kbd_interactive_verifier {
                match kbd(username.to_owned(), peer_ip, responses).await? {
                    OxKbdStep::Accept(perms) => Ok(VerifyAuthOutcome {
                        exec_grant: None,
                        accepted: true,
                        probe_ok: false,
                        message: "keyboard-interactive authenticated".into(),
                        permissions: Some(WireAuthorizedPermissions::from(&perms)),
                        effective: Some(Box::new(eff)),
                        challenge: None,
                    }),
                    OxKbdStep::Challenge {
                        name,
                        instruction,
                        prompts,
                    } => Ok(VerifyAuthOutcome {
                        exec_grant: None,
                        accepted: false,
                        probe_ok: false,
                        message: "challenge issued".into(),
                        permissions: None,
                        effective: Some(Box::new(eff)),
                        challenge: Some(PrivsepAuthChallenge {
                            name,
                            instruction,
                            prompts,
                        }),
                    }),
                    OxKbdStep::Reject => Ok(VerifyAuthOutcome {
                        exec_grant: None,
                        accepted: false,
                        probe_ok: false,
                        message: GENERIC_AUTH_FAILED_MSG.into(),
                        permissions: None,
                        effective: Some(Box::new(eff)),
                        challenge: None,
                    }),
                }
            } else {
                tracing::debug!(user = %username, %peer_ip, "no keyboard-interactive backend configured");
                Ok(VerifyAuthOutcome {
                    exec_grant: None,
                    accepted: false,
                    probe_ok: false,
                    message: GENERIC_AUTH_FAILED_MSG.into(),
                    permissions: None,
                    effective: Some(Box::new(eff)),
                    challenge: None,
                })
            }
        }
    }
}

// ============================================================================
// Detached `--session-holder` Subprocess Protocol & Spawner
// ============================================================================

/// Launch specification written over stdin to `oxsshd --session-holder`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionHolderLaunchSpec {
    pub session_id: SessionId,
    pub resume_secret: ResumeSecret,
    pub name: Option<String>,
    pub username: String,
    pub command: SpawnCommandSpec,
    pub pty: Option<SpawnPtySpec>,
    pub env: Vec<(String, String)>,
    pub cwd: Option<PathBuf>,
    pub idle_timeout_secs: u64,
    pub ring_capacity: usize,
    pub account: UserAccountSummary,
    pub expected_peer_uid: Option<u32>,
    #[serde(default)]
    pub enable_direct_survival: bool,
    #[serde(default)]
    pub survival_bind_ip: Option<IpAddr>,
    #[serde(default)]
    pub require_post_quantum: bool,
}

/// Ready acknowledgment written back on stdout by `oxsshd --session-holder`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionHolderReady {
    pub ok: bool,
    pub session_id: SessionId,
    pub ipc_path: Option<PathBuf>,
    #[serde(default)]
    pub direct_endpoint: Option<DirectSurvivalEndpoint>,
    pub error: Option<String>,
}

fn build_session_command(
    spec: &SpawnCommandSpec,
    pty: Option<&SpawnPtySpec>,
    env: Vec<(String, String)>,
    cwd: Option<PathBuf>,
    user_drop: Option<UserIdentity>,
) -> SessionCommand {
    if let Some(pty_spec) = pty {
        let mut final_env = env;
        if !pty_spec.term.is_empty()
            && !final_env.iter().any(|(k, _)| k.eq_ignore_ascii_case("TERM"))
        {
            final_env.push(("TERM".to_owned(), pty_spec.term.clone()));
        }
        let pty_cmd = match spec {
            SpawnCommandSpec::Shell(shell) => PtyCommand::Shell(shell.clone()),
            SpawnCommandSpec::Command(cmd) => PtyCommand::Command(cmd.clone()),
            SpawnCommandSpec::Exec { program, args } => PtyCommand::Exec {
                program: program.clone(),
                args: args.clone(),
            },
        };
        SessionCommand::Pty {
            command: pty_cmd,
            size: pty_spec.size,
            env: final_env,
            cwd,
            user_drop,
        }
    } else {
        match spec {
            SpawnCommandSpec::Shell(shell) => {
                let prog = shell.clone().unwrap_or_else(|| {
                    #[cfg(unix)]
                    {
                        PathBuf::from("/bin/sh")
                    }
                    #[cfg(windows)]
                    {
                        std::env::var_os("ComSpec")
                            .map(PathBuf::from)
                            .unwrap_or_else(|| PathBuf::from("cmd.exe"))
                    }
                });
                SessionCommand::Piped {
                    program: prog,
                    args: Vec::new(),
                    env,
                    cwd,
                    user_drop,
                }
            }
            SpawnCommandSpec::Command(cmd) => SessionCommand::PipedShell {
                command: cmd.clone(),
                env,
                cwd,
                user_drop,
            },
            SpawnCommandSpec::Exec { program, args } => SessionCommand::Piped {
                program: program.clone(),
                args: args.clone(),
                env,
                cwd,
                user_drop,
            },
        }
    }
}

async fn spawn_session_in_parent(
    cfg: &InProcessPrivsepConfig,
    req: SpawnSessionRequest,
    login: Option<&exec_grants::Login>,
) -> Result<SpawnedSessionInfo> {
    let account = crate::auth::resolve_user_account(
        &req.username,
        cfg.single_user,
        cfg.overrides.allow_virtual_users,
    )?;

    if let Some(login) = login {
        login.check_binding(cfg, &account)?;
    }
    let session_id = match req.session_id {
        Some(id) => id,
        None => generate_session_id()?,
    };
    let resume_secret = match req.resume_secret {
        Some(s) => s,
        None => generate_resume_secret()?,
    };
    let ring_capacity = if req.ring_capacity == 0 {
        DEFAULT_SESSION_RING_BYTES
    } else {
        req.ring_capacity
    };
    let cwd = req.cwd.or_else(|| {
        if account.home_dir.is_dir() {
            Some(account.home_dir.clone())
        } else {
            None
        }
    });

    let mut session_env = req.env;
    apply_linux_user_runtime_env(&mut session_env, account.uid);

    let use_ipc = req.persist || req.require_ipc;
    if use_ipc {
        oxssh_platform::create_private_dir(&cfg.sessions_dir)?;
    }

    // Subprocess `--session-holder` mode (for real `oxsshd` daemon restarts & user privilege drop).
    if cfg.use_subprocess_holders && use_ipc {
        let exe = match &cfg.holder_executable {
            Some(p) => p.clone(),
            None => std::env::current_exe().map_err(|e| {
                OxError::Io(std::io::Error::other(format!(
                    "failed to resolve oxsshd binary path for --session-holder: {e}"
                )))
            })?,
        };

        let launch_spec = SessionHolderLaunchSpec {
            session_id,
            resume_secret: resume_secret.clone(),
            name: req.name.clone(),
            username: account.username.clone(),
            command: req.command.clone(),
            pty: req.pty.clone(),
            env: session_env,
            cwd: cwd.clone(),
            idle_timeout_secs: req.idle_timeout_secs,
            ring_capacity,
            account: account.clone(),
            expected_peer_uid: Some(current_euid()),
            enable_direct_survival: req.persist,
            survival_bind_ip: req.survival_bind_ip,
            require_post_quantum: req.require_post_quantum,
        };

        return spawn_detached_holder_subprocess(&exe, &cfg.sessions_dir, launch_spec).await;
    }

    // In-process `SessionHolder` mode (still binds IPC socket in `sessions_dir` when `use_ipc == true`
    // so restarting an in-process `RunningServer` or a privsep network child attaches over IPC!).
    let user_drop = if current_euid() == 0 && account.uid != 0 {
        Some(account.to_user_identity())
    } else {
        None
    };

    let cmd = build_session_command(&req.command, req.pty.as_ref(), session_env, cwd, user_drop);
    let label = cmd.display_label();
    let sess_cfg = SessionConfig {
        owner: req.persist.then_some(account.username),
        session_id,
        resume_secret: resume_secret.clone(),
        name: req.name,
        command_label: label,
        ring_capacity,
        idle_timeout: effective_session_idle_timeout(req.idle_timeout_secs),
        ipc_dir: if use_ipc {
            Some(cfg.sessions_dir.clone())
        } else {
            None
        },
        expected_peer_uid: Some(current_euid()),
    };

    let handle = SessionHolder::spawn(sess_cfg, cmd)?;
    let ipc_path = handle.ipc_path().map(Path::to_path_buf);

    Ok(SpawnedSessionInfo {
        session_id,
        resume_secret,
        ipc_path,
        direct_endpoint: None,
        relay: None,
        local_handle: Some(handle),
    })
}

/// Spawn a detached `oxsshd --session-holder` OS child process that survives daemon restarts.
pub async fn spawn_detached_holder_subprocess(
    oxsshd_exe: &Path,
    sessions_dir: &Path,
    spec: SessionHolderLaunchSpec,
) -> Result<SpawnedSessionInfo> {
    oxssh_platform::create_private_dir(sessions_dir)?;

    let mut holder = Command::new(oxsshd_exe);
    #[cfg(unix)]
    holder.env_clear().env("PATH", "/run/current-system/sw/bin:/usr/bin:/bin");
    let mut child = holder
        .arg("--session-holder")
        .arg("--sessions-dir")
        .arg(sessions_dir)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| {
            OxError::Io(std::io::Error::other(format!(
                "failed to spawn --session-holder '{}': {e}",
                oxsshd_exe.display()
            )))
        })?;

    let mut child_stdin = child
        .stdin
        .take()
        .ok_or_else(|| OxError::Io(std::io::Error::other("session-holder stdin missing")))?;
    let mut child_stdout = child
        .stdout
        .take()
        .ok_or_else(|| OxError::Io(std::io::Error::other("session-holder stdout missing")))?;

    let resume_secret = spec.resume_secret.clone();
    write_framed(&mut child_stdin, &spec).await?;
    drop(child_stdin);

    let ready: SessionHolderReady = tokio::time::timeout(
        SESSION_HOLDER_READY_TIMEOUT,
        read_framed(&mut child_stdout),
    )
    .await
    .map_err(|_| OxError::Timeout("timed out waiting for --session-holder ready".into()))??
    .ok_or_else(|| OxError::Protocol("--session-holder exited before signaling ready".into()))?;

    drop(child_stdout);

    if !ready.ok {
        return Err(OxError::Protocol(
            ready
                .error
                .unwrap_or_else(|| "--session-holder failed to initialize".into()),
        ));
    }

    // Reap child in background only when it eventually exits (do NOT kill on drop!).
    tokio::spawn(async move {
        let _ = child.wait().await;
    });

    Ok(SpawnedSessionInfo {
        session_id: ready.session_id,
        resume_secret,
        ipc_path: ready.ipc_path,
        direct_endpoint: ready.direct_endpoint,
        relay: None,
        local_handle: None,
    })
}

/// Entry point for `oxsshd --session-holder --sessions-dir <DIR>`.
///
/// Detaches into its own OS session (`setsid()`), drops privileges to the authenticated
/// user when started as root, binds `<sessions_dir>/<session_id>.sock`, signals readiness
/// on stdout, and stays alive until the session terminates or idles out.
pub async fn run_session_holder_subprocess(sessions_dir: &Path) -> Result<()> {
    let mut stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();

    let Some(spec): Option<SessionHolderLaunchSpec> = read_framed(&mut stdin).await? else {
        return Err(OxError::Protocol(
            "missing SessionHolderLaunchSpec on --session-holder stdin".into(),
        ));
    };

    // Detach into a new session so SIGTERM/SIGHUP to oxsshd never kills this session holder!
    // Note: inherited extra FDs are closed in `main.rs` via `close_child_extra_fds()` BEFORE
    // constructing the Tokio runtime so we never close Tokio's own epoll/kqueue reactor FDs.
    let _ = detach_daemon_session();

    // Keep the IPC holder under the daemon UID. Only the command adopts
    // the account selected by the parent, including supplementary groups.
    if spec.username != spec.account.username || spec.expected_peer_uid != Some(current_euid()) {
        return Err(OxError::PermissionDenied("holder identity mismatch".into()));
    }
    let user_drop = if spec.account.uid == current_euid() {
        None
    } else {
        if current_euid() != 0 || UserIdentity::lookup(&spec.username)? != spec.account.to_user_identity() {
            return Err(OxError::PermissionDenied("holder account changed".into()));
        }
        Some(spec.account.to_user_identity())
    };

    let direct_resume_secret = spec.resume_secret.clone();
    let direct_username = spec.username.clone();
    let direct_cwd = spec.cwd.clone();
    let enable_direct_survival = spec.enable_direct_survival;
    let survival_bind_ip = spec.survival_bind_ip;
    let require_post_quantum = spec.require_post_quantum;

    let mut spec_env = spec.env;
    let target_uid = user_drop
        .as_ref()
        .map(|id| id.uid)
        .unwrap_or_else(current_euid);
    apply_linux_user_runtime_env(&mut spec_env, target_uid);

    let cmd = build_session_command(
        &spec.command,
        spec.pty.as_ref(),
        spec_env,
        spec.cwd,
        user_drop,
    );
    let label = cmd.display_label();
    let session_cfg = SessionConfig {
        owner: spec.enable_direct_survival.then_some(spec.username),
        session_id: spec.session_id,
        resume_secret: spec.resume_secret,
        name: spec.name,
        command_label: label,
        ring_capacity: spec.ring_capacity.max(64 * 1024),
        idle_timeout: effective_session_idle_timeout(spec.idle_timeout_secs),
        ipc_dir: Some(sessions_dir.to_path_buf()),
        expected_peer_uid: spec.expected_peer_uid,
    };

    let handle = match SessionHolder::spawn(session_cfg, cmd) {
        Ok(h) => h,
        Err(err) => {
            let _ = write_framed(
                &mut stdout,
                &SessionHolderReady {
                    ok: false,
                    session_id: spec.session_id,
                    ipc_path: None,
                    direct_endpoint: None,
                    error: Some(err.to_string()),
                },
            )
            .await;
            return Err(err);
        }
    };

    let (survival_server, direct_endpoint) = if enable_direct_survival {
        match crate::holder_direct::DirectSurvivalServer::start(
            crate::holder_direct::DirectSurvivalConfig {
                session_id: spec.session_id,
                resume_secret: direct_resume_secret,
                username: direct_username,
                bind_ip: survival_bind_ip,
                require_post_quantum,
                default_cwd: direct_cwd,
                handle: handle.clone(),
            },
        )
        .await
        {
            Ok(srv) => {
                let ep = srv.endpoint_info();
                let _ = handle.set_direct_endpoint(Some(ep)).await;
                (Some(srv), Some(ep))
            }
            Err(err) => {
                tracing::warn!(
                    session_id = %spec.session_id,
                    error = %err,
                    "failed starting direct survival listener on --session-holder; continuing with IPC only"
                );
                (None, None)
            }
        }
    } else {
        (None, None)
    };

    let ipc_path = handle.ipc_path().map(Path::to_path_buf);
    write_framed(
        &mut stdout,
        &SessionHolderReady {
            ok: true,
            session_id: spec.session_id,
            ipc_path,
            direct_endpoint,
            error: None,
        },
    )
    .await?;

    // Wait until the SessionHolder actor shuts down (process exited + drained, terminated, or idle timeout).
    while handle.info().await.is_ok() {
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    if let Some(srv) = survival_server {
        // Brief grace window so any directly connected client receives final ExitStatus cleanly.
        tokio::time::sleep(Duration::from_millis(150)).await;
        srv.shutdown().await;
    }

    Ok(())
}

// ============================================================================
// Privilege Drop Helper for `--privsep-net-child`
// ============================================================================

/// Close all inherited file descriptors above stdio (`0`, `1`, `2`).
///
/// MUST ONLY be called in standalone child subprocesses (`--privsep-net-child`,
/// `--session-holder`) BEFORE creating the Tokio runtime so Tokio's internal
/// reactor/signal file descriptors are never closed.
pub fn close_child_extra_fds() {
    close_extra_fds(&[0, 1, 2]);
}

/// Drop the unprivileged network parser child to `privsep_user` (falling back to `"sshd"`
/// then `"nobody"`) BEFORE binding/parsing packets.
///
/// Safe to invoke both in standalone `--privsep-net-child` processes and in-process tests
/// (no-op when already running unprivileged).
pub fn drop_to_privsep_user(privsep_user: &str) -> Result<()> {
    if current_euid() != 0 {
        return Ok(());
    }
    let identity = UserIdentity::lookup(privsep_user)
        .or_else(|_| UserIdentity::lookup("sshd"))
        .or_else(|_| UserIdentity::lookup("nobody"))
        .map_err(|e| {
            OxError::PermissionDenied(format!(
                "unable to locate privsep user '{privsep_user}' (or fallback 'sshd'/'nobody'): {e}"
            ))
        })?;
    if identity.uid == 0 {
        return Err(OxError::PermissionDenied("privsep requires a non-root account".into()));
    }
    drop_privileges(&identity)
}

// ============================================================================
// Host-Key-Bound TLS 1.3 Certificate Signed by Privileged Parent via IPC
// (Unprivileged Network Child NEVER holds the SSH host private key!)
// ============================================================================

/// Generate an ephemeral Ed25519 TLS certificate in the unprivileged child whose SPKI hash
/// is signed by the privileged parent via `PrivsepRequest::SignHostTranscript`.
///
/// The resulting certificate passes [`oxssh_crypto::extract_and_verify_host_key_binding`]
/// and `OxsshServerCertVerifier` (`known_hosts`) identically to an in-process cert while
/// keeping the SSH host private key strictly isolated in the privileged parent process.
pub async fn build_privsep_host_bound_tls_cert(
    privsep: &PrivsepAuthHandle,
    server_names: &[String],
) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>)> {
    let tls_key = KeyPair::generate_for(&PKCS_ED25519)
        .map_err(|e| OxError::Crypto(format!("failed generating ephemeral TLS keypair: {e}")))?;
    let spki_der = tls_key.subject_public_key_info();
    let spki_hash = Sha256::digest(&spki_der);

    let signed = privsep
        .sign_host_transcript(TLS_CERT_BINDING_DOMAIN, spki_hash.to_vec())
        .await?;

    let payload = encode_host_binding_payload(
        &signed.host_public_key_openssh,
        &signed.host_fingerprint_sha256,
        &signed.signature_blob,
    )?;
    let der_octet_string = encode_der_octet_string(&payload);

    let sans = if server_names.is_empty() {
        vec!["localhost".to_owned()]
    } else {
        server_names.to_vec()
    };

    let mut params = CertificateParams::new(sans)
        .map_err(|e| OxError::Crypto(format!("invalid TLS SANs: {e}")))?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, format!("oxssh:{}", signed.host_fingerprint_sha256));
    params.distinguished_name = dn;
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.custom_extensions = vec![CustomExtension::from_oid_content(
        OXSSH_HOST_KEY_EXT_OID,
        der_octet_string,
    )];

    let cert = params
        .self_signed(&tls_key)
        .map_err(|e| OxError::Crypto(format!("failed self-signing ephemeral TLS cert: {e}")))?;
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(tls_key.serialize_der()));
    Ok((cert.der().clone(), key_der))
}

/// Build a post-quantum TLS 1.3 [`rustls::ServerConfig`] inside the unprivileged network child
/// using [`build_privsep_host_bound_tls_cert`] (zero SSH host private key exposure).
///
/// Enforces post-quantum-only hybrid key exchange (`pq_only_crypto_provider`) when
/// `require_post_quantum` is `true`.
pub async fn build_privsep_server_tls_config(
    privsep: &PrivsepAuthHandle,
    options: &ServerTlsOptions,
    require_post_quantum: bool,
) -> Result<rustls::ServerConfig> {
    let (cert_der, key_der) =
        build_privsep_host_bound_tls_cert(privsep, &options.server_names).await?;
    let provider = if require_post_quantum {
        pq_only_crypto_provider()
    } else {
        pq_crypto_provider()
    };

    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| OxError::Crypto(format!("TLS 1.3 server config failed: {e}")))?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .map_err(|e| OxError::Crypto(format!("installing privsep TLS cert failed: {e}")))?;

    config.alpn_protocols = options.alpn_protocols.clone();
    config.max_early_data_size = if options.enable_zero_rtt {
        u32::MAX
    } else {
        0
    };
    Ok(config)
}

fn encode_host_binding_payload(
    host_key_openssh: &str,
    host_key_fp: &str,
    binding_sig: &[u8],
) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(
        HOST_BINDING_MAGIC.len() + 12 + host_key_openssh.len() + host_key_fp.len() + binding_sig.len(),
    );
    buf.extend_from_slice(HOST_BINDING_MAGIC);
    for field in [host_key_openssh.as_bytes(), host_key_fp.as_bytes(), binding_sig] {
        let len = u32::try_from(field.len())
            .map_err(|_| OxError::Crypto("host binding field exceeds u32::MAX".into()))?;
        buf.extend_from_slice(&len.to_be_bytes());
        buf.extend_from_slice(field);
    }
    Ok(buf)
}

fn encode_der_octet_string(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 6);
    out.push(0x04);
    let len = payload.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let be = (len as u64).to_be_bytes();
        let first_nz = be.iter().position(|&b| b != 0).unwrap_or(be.len() - 1);
        let slice = &be[first_nz..];
        out.push(0x80 | (slice.len() as u8));
        out.extend_from_slice(slice);
    }
    out.extend_from_slice(payload);
    out
}

/// Convert configured `session_timeout_secs` into a [`SessionHolder`] idle timeout.
///
/// `0` explicitly disables detached session expiry (`Duration::ZERO` = infinite).
/// Non-zero finite values are clamped to at least 10 seconds so brief network blips
/// never kill a detached session prematurely.
fn effective_session_idle_timeout(secs: u64) -> Duration {
    if secs == 0 {
        Duration::ZERO
    } else {
        Duration::from_secs(secs.max(10))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxssh_crypto::extract_and_verify_host_key_binding;
    use ssh_key::getrandom::SysRng;
    use ssh_key::rand_core::UnwrapErr;
    use ssh_key::{Algorithm, PrivateKey};

    #[cfg(unix)]
    #[tokio::test]
    async fn privsep_ipc_sign_verify_auth_and_tls_binding_without_host_key_in_child() {
        let host_key = Arc::new(HostKeyPair::generate_ed25519("privsep-test-host").unwrap());
        let mut rng = UnwrapErr(SysRng);
        let user_key = PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap();
        let verifier = AuthorizedKeysVerifier::parse(&format!(
            "restrict,command=\"read input\" {}",
            user_key.public_key().to_openssh().unwrap()
        ));

        let dir = std::env::temp_dir().join(format!("oxp-{}", generate_session_id().unwrap()));
        oxssh_platform::create_private_dir(&dir).unwrap();
        let revoked = dir.join("revoked");
        std::fs::write(&revoked, "").unwrap();
        let cfg = ServerConfig {
            revoked_keys: Some(revoked.clone()),
            allow_users: vec!["alice".into()],
            ..Default::default()
        };
        let (cfg_tx, cfg_rx) = watch::channel(Arc::new(cfg));

        let parent_auth = PrivsepAuthHandle::in_process(InProcessPrivsepConfig {
            host_key: Arc::clone(&host_key),
            config_rx: cfg_rx,
            sessions_dir: dir.clone(),
            single_user: false,
            strict_modes: false,
            use_subprocess_holders: false,
            holder_executable: None,
            overrides: ServerAuthOverrides {
                static_authorized_keys: Some(Arc::new(verifier)),
                allow_virtual_users: true,
                ..ServerAuthOverrides::default()
            },
        });

        // Connect parent and child over a real Unix socketpair (zero locks: `into_split()`).
        let (parent_sock, child_sock) = tokio::net::UnixStream::pair().expect("socketpair");
        let (p_read, p_write) = parent_sock.into_split();
        let (c_read, c_write) = child_sock.into_split();

        let parent_task = tokio::spawn(async move {
            PrivsepParentServer::serve(p_read, p_write, parent_auth)
                .await
                .unwrap();
        });

        let child_client = PrivsepAuthHandle::over_ipc(c_read, c_write);

        // 1. Child builds a host-key-bound TLS cert using ONLY IPC `SignHostTranscript`!
        let (cert_der, _key_der) =
            build_privsep_host_bound_tls_cert(&child_client, &["localhost".into()])
                .await
                .expect("build privsep TLS cert");
        let extracted = extract_and_verify_host_key_binding(cert_der.as_ref())
            .expect("client verifier must accept parent-signed TLS cert");
        assert_eq!(extracted.fingerprint_sha256, host_key.fingerprint_sha256());

        let resume = ZeroRttPlaintext {
            handshake_id: HandshakeId([3; 16]),
            attempt_idx: 0,
            timestamp_ms: oxssh_transport::now_unix_ms(),
            client_nonce: [7; 16],
            username: "alice".into(),
            intent: oxssh_proto::ZeroRttIntent::ResumeSession {
                session_id: generate_session_id().unwrap(),
                resume_secret: generate_resume_secret().unwrap(),
                last_acked_offset: 42,
            },
        };
        let envelope = oxssh_proto::seal_zero_rtt(&resume, &host_key.x25519_public_bytes()).unwrap();
        let fallback = child_client.unseal_zero_rtt(envelope).await.unwrap();
        assert_eq!(fallback.handshake_id, resume.handshake_id);
        assert!(fallback.fresh_proof.is_none());

        // 2. Child verifies user auth via parent IPC (`AllowUsers` enforced!).
        let exporter = [0x55u8; 32];
        let sig = oxssh_crypto::sign_tls_binding(
            &user_key,
            &exporter,
            host_key.fingerprint_sha256(),
            "alice",
        )
        .unwrap();
        let peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();

        assert!(child_client.sign_host_transcript("invalid".to_owned(), vec![0;32]).await.is_err());
        let probe = child_client.verify_auth("alice", peer, PrivsepAuthMethod::PublicKeyProbe {
            public_key_openssh: user_key.public_key().to_openssh().unwrap(),
            certificate_openssh: None,
        }).await.unwrap();
        assert!(probe.probe_ok && !probe.accepted && probe.exec_grant.is_none());
        let ok = child_client
            .verify_auth(
                "alice",
                peer,
                PrivsepAuthMethod::PublicKey {
                    public_key_openssh: user_key.public_key().to_openssh().unwrap(),
                    certificate_openssh: None,
                    signature_blob: sig.clone(),
                    exporter_secret: exporter,
                },
            )
            .await
            .unwrap();
        assert!(ok.accepted, "alice must be authenticated");

        let ticket = ok.exec_grant.expect("verified login must issue an IPC capability");
        let mut request = SpawnSessionRequest {
            username: "alice".into(), name: None, exec_grant: None,
            command: SpawnCommandSpec::Command("true".into()), pty: None,
            env: vec![], cwd: None, persist: false, require_ipc: false,
            session_id: None, resume_secret: None, idle_timeout_secs: 0,
            ring_capacity: 0, survival_bind_ip: None, require_post_quantum: false,
        };
        assert!(child_client.spawn_session(request.clone()).await.is_err());
        request.exec_grant = Some(ticket.clone());
        let reserve = || child_client.reserve_exec(&ticket);
        let (sid, secret) = reserve().await.unwrap();
        request.session_id = Some(sid);
        request.resume_secret = Some(secret);
        request.username = "bob".into();
        assert!(child_client.spawn_session(request.clone()).await.is_err());
        request.username = "alice".into();
        // A reservation is consumed even when policy checks reject the request.
        assert!(child_client.spawn_session(request.clone()).await.is_err());
        let (sid, secret) = reserve().await.unwrap();
        request.session_id = Some(sid);
        request.resume_secret = Some(secret);
        request.env.push(("UNAUTHORIZED".into(), "test".into()));
        assert!(child_client.spawn_session(request.clone()).await.is_err());
        request.env.clear();
        let (sid, secret) = reserve().await.unwrap();
        request.session_id = Some(sid);
        request.resume_secret = Some(secret);
        // A live grant can start the forced command. Revocation without
        // a config reload must prevent the next execution on this connection.
        let info = child_client.spawn_session(request.clone()).await.unwrap();
        let key = info.relay.unwrap();
        child_client.send_request(PrivsepRequest::ExecIo(key, broker::Input::Terminate))
            .await.unwrap();
        std::fs::write(&revoked, user_key.public_key().to_openssh().unwrap()).unwrap();
        let (sid, secret) = reserve().await.unwrap();
        request.session_id = Some(sid);
        request.resume_secret = Some(secret);
        assert!(child_client.spawn_session(request.clone()).await.is_err());
        std::fs::write(&revoked, "").unwrap();
        let (sid, secret) = reserve().await.unwrap();
        request.session_id = Some(sid);
        request.resume_secret = Some(secret);
        // A reload invalidates even grants with an unchanged policy value.
        let replacement = Arc::new((**cfg_tx.borrow()).clone());
        cfg_tx.send_replace(replacement);
        assert!(child_client.spawn_session(request.clone()).await.is_err());
        child_client.release_exec_grant(ticket).await;
        assert!(child_client.spawn_session(request).await.is_err());
        let perms = ok.permissions.expect("verified key permissions");
        assert_eq!(perms.force_command.as_deref(), Some("read input"));
        assert!(!perms.allow_port_forwarding);
        // A raw-key bundle cannot represent these options. Fail closed instead
        // of silently exporting an unrestricted verifier to the child.
        assert!(child_client.resolve_authorized_keys("alice", peer.ip()).await.is_err());

        // Bob is NOT in AllowUsers -> rejected by parent!
        let denied = child_client
            .verify_auth(
                "bob",
                peer,
                PrivsepAuthMethod::PublicKey {
                    public_key_openssh: user_key.public_key().to_openssh().unwrap(),
                    certificate_openssh: None,
                    signature_blob: sig,
                    exporter_secret: exporter,
                },
            )
            .await
            .unwrap();
        assert!(!denied.accepted, "bob must be denied by AllowUsers");

        drop(child_client);
        parent_task.await.unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn cancelled_login_returns_unclaimed_capability_for_release() {
        let (tx, rx) = oneshot::channel();
        drop(rx);
        let token = generate_resume_secret().unwrap();
        let reply = PrivsepResponse::AuthVerified(VerifyAuthOutcome {
            accepted: true, probe_ok: false, message: "ok".into(),
            permissions: None, effective: None, challenge: None, exec_grant: Some(token.clone()),
        });
        assert_eq!(PendingIpcWaiter::Raw(tx).complete(Ok(reply)), Some(token));
    }

    #[test]
    fn zero_session_timeout_stays_infinite_and_finite_clamps_to_minimum() {
        assert_eq!(effective_session_idle_timeout(0), Duration::ZERO);
        assert_eq!(effective_session_idle_timeout(3), Duration::from_secs(10));
        assert_eq!(effective_session_idle_timeout(3600), Duration::from_secs(3600));
    }
}
