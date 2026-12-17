//! Lock-free, actor-backed SSHv2 server built on `russh 0.66`.
//!
//! Features:
//! - Post-quantum hybrid KEX first (`mlkem768x25519-sha256`, `sntrup761x25519-sha512@openssh.com`)
//! - Accepts both a [`TcpListener`] (`serve_listener` + `impl russh::server::Server`) and any
//!   already-peeked / prefixed `AsyncRead + AsyncWrite` stream (`serve_stream` /
//!   `serve_prefixed_stream` — enabling `oxsshd`'s dual TCP listener to peek 4 bytes and route
//!   `"SSH-"` to [`Ssh2Server`] vs `"QMUX"` to `MuxServerBridge`)
//! - Client public key and OpenSSH user certificate authentication via
//!   [`oxssh_crypto::authorized_keys::AuthorizedKeysVerifier`] (enforcing `RevokedKeys`, CA
//!   trust, validity windows, principals, critical options, and `authorized_keys` restrictions)
//!   plus optional password & keyboard-interactive callbacks
//! - Zero locks: all session, forwarding, PTY, exec, shell, subsystem (`"sftp"`), agent, and X11
//!   events flow through a typed `mpsc::Sender<Ssh2ServerEvent>` + `oneshot` replies to the
//!   single-owner backend actor

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use oxssh_config::{EffectiveServerConfig, PermitRootLogin, ServerConfig};
use oxssh_core::{OxError, Result, WindowSize};
use oxssh_crypto::authorized_keys::{AuthorizedKeysVerifier, AuthorizedPermissions};
use oxssh_crypto::keys::{HostKeyPair, validate_certificate_keys, validate_private_key, validate_public_key};
use russh::server::{
    self, Auth, ChannelOpenHandle, Handle as RusshServerHandle, PublicKeyOffer, RunningSession,
    Server as RusshServerTrait, VerifiedPublicKey,
};
use russh::{
    Channel, ChannelId, ChannelOpenFailure, Disconnect, MethodKind, MethodSet, Preferred, Pty, Sig,
    SshId,
};
use ssh_key::public::KeyData;
use ssh_key::{Algorithm, Certificate, PrivateKey, PublicKey};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot, watch};
use tracing::{debug, warn};
use zeroize::Zeroizing;

use crate::kex::{preferred_algorithms, validate_ssh2_sig_algorithm};
use crate::stream::{PrefixedStream, map_russh_error};

/// Default SSH server identification string sent during protocol version exchange.
pub const DEFAULT_SERVER_ID: &str = concat!("SSH-2.0-OxSSH_", env!("CARGO_PKG_VERSION"));

/// Additional rejection headroom granted to `russh`'s internal `max_auth_attempts` counter so
/// unsigned `PublicKeyOffer` probes (e.g. multi-key agents like 1Password with 15+ keys) and the
/// initial `"none"` method-discovery probe are never counted against the connection's
/// `max_auth_attempts` budget. Actual failed authentication attempts (`auth_publickey`,
/// `auth_openssh_certificate`, `auth_password`, `auth_keyboard_interactive`) are strictly enforced
/// by [`Ssh2ServerHandler`] against [`Ssh2ServerConfig::max_auth_attempts`] (and any per-user
/// `EffectiveServerConfig::max_auth_tries`).
const RUSSH_UNSIGNED_OFFER_SLACK: usize = 256;

/// Construct a deterministic Ed25519 host certificate used solely to detect whether an
/// [`AuthorizedKeysVerifier`] has global `TrustedUserCAKeys` configured.
fn build_ca_probe_certificate() -> Option<Certificate> {
    use ssh_key::certificate::{Builder, CertType};
    use ssh_key::private::{Ed25519Keypair, KeypairData};

    let subject_sk = PrivateKey::new(
        KeypairData::Ed25519(Ed25519Keypair::from_seed(&[0x5au8; 32])),
        "",
    )
    .ok()?;
    let ca_sk = PrivateKey::new(
        KeypairData::Ed25519(Ed25519Keypair::from_seed(&[0xa5u8; 32])),
        "",
    )
    .ok()?;
    let mut builder = Builder::new(
        [0u8; 32],
        subject_sk.public_key().key_data().clone(),
        0,
        u64::MAX,
    )
    .ok()?;
    builder.serial(1).ok()?;
    builder.cert_type(CertType::Host).ok()?;
    builder.key_id("oxssh-ca-probe").ok()?;
    builder.valid_principal("oxssh-ca-probe").ok()?;
    builder.sign(&ca_sk).ok()
}

/// Returns `true` if `verifier` (or `eff`) has any trusted user CA keys configured
/// (`cert-authority` lines in `authorized_keys` or global `TrustedUserCAKeys`).
fn verifier_has_user_cas(
    verifier: &AuthorizedKeysVerifier,
    eff: Option<&EffectiveServerConfig>,
    probe_cert: Option<&Certificate>,
) -> bool {
    if verifier.entries().iter().any(|e| e.options.cert_authority) {
        return true;
    }
    if eff.and_then(|e| e.trusted_user_ca_keys.as_ref()).is_some() {
        return true;
    }
    let Some(cert) = probe_cert else {
        return true;
    };
    // `AuthorizedKeysVerifier::authorize_certificate_at` only enters `validate_user_certificate`
    // (whose first check rejects `CertType::Host`) when `trusted_user_cas` is non-empty.
    matches!(
        verifier.authorize_certificate_at("", cert, IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        Err(OxError::AuthFailed(msg)) if msg.contains("got host certificate")
    )
}

/// Globally unique monotonically increasing server connection identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ConnectionId(pub u64);

impl fmt::Display for ConnectionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "conn-{}", self.0)
    }
}

/// Callback resolving Unix group names for a username so `Match Group`, `AllowGroups`,
/// and `DenyGroups` directives are enforced during SSHv2 policy evaluation.
pub type UserGroupsResolver = Arc<dyn Fn(&str) -> Vec<String> + Send + Sync>;

fn lookup_unix_user_groups(username: &str) -> Vec<String> {
    #[cfg(unix)]
    {
        let identity = oxssh_platform::UserIdentity::lookup(username).ok();
        let gids: Vec<u32> = identity
            .as_ref()
            .map(|id| {
                let mut v = id.supplementary_gids.clone();
                if !v.contains(&id.gid) {
                    v.push(id.gid);
                }
                v
            })
            .unwrap_or_default();

        let mut names = Vec::new();
        if let Ok(content) = std::fs::read_to_string("/etc/group") {
            for line in content.lines() {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                let mut parts = trimmed.split(':');
                let Some(group_name) = parts.next() else {
                    continue;
                };
                let _passwd = parts.next();
                let gid = parts.next().and_then(|s| s.parse::<u32>().ok());
                let members = parts.next().unwrap_or("");
                let matched_gid = gid.is_some_and(|g| gids.contains(&g));
                let matched_member = members
                    .split(',')
                    .any(|m| !m.is_empty() && m.trim() == username);
                if (matched_gid || matched_member) && !names.iter().any(|n| n == group_name) {
                    names.push(group_name.to_owned());
                }
            }
        }
        names
    }
    #[cfg(not(unix))]
    {
        let _ = username;
        Vec::new()
    }
}

/// Dynamic per-user `authorized_keys` resolver callback (e.g. loading `~user/.ssh/authorized_keys`
/// or invoking `AuthorizedKeysCommand`).
pub type AuthorizedKeysResolver = Arc<
    dyn Fn(String, IpAddr) -> Pin<Box<dyn Future<Output = Result<Arc<AuthorizedKeysVerifier>>> + Send>>
        + Send
        + Sync,
>;

/// Async password verification callback.
///
/// Receives `(username, password, peer_ip)` and returns `Ok(Some(permissions))` if the password
/// is valid, or `Ok(None)` to reject authentication.
pub type PasswordVerifier = Arc<
    dyn Fn(
            String,
            Zeroizing<String>,
            IpAddr,
        ) -> Pin<Box<dyn Future<Output = Result<Option<AuthorizedPermissions>>> + Send>>
        + Send
        + Sync,
>;

/// Single challenge-response step returned by a [`KbdInteractiveVerifier`].
#[derive(Debug)]
pub enum KbdInteractiveStep {
    /// Authentication succeeded with the granted permissions.
    Accept(AuthorizedPermissions),
    /// Authentication failed.
    Reject,
    /// Send a prompt batch to the client and await its responses.
    Prompt {
        name: String,
        instructions: String,
        prompts: Vec<(String, bool)>,
    },
}

/// Async keyboard-interactive authentication verifier callback.
///
/// Receives `(username, submethods, peer_ip, optional_responses)` (`None` on initial request,
/// `Some(responses)` on client response) and returns the next [`KbdInteractiveStep`].
pub type KbdInteractiveVerifier = Arc<
    dyn Fn(
            String,
            String,
            IpAddr,
            Option<Vec<String>>,
        ) -> Pin<Box<dyn Future<Output = Result<KbdInteractiveStep>> + Send>>
        + Send
        + Sync,
>;

/// Default unrestricted [`AuthorizedPermissions`] (used for password/none logins when no
/// `authorized_keys` restrictions apply).
pub fn default_authorized_permissions() -> AuthorizedPermissions {
    AuthorizedPermissions {
        force_command: None,
        allow_pty: true,
        allow_port_forwarding: true,
        allow_agent_forwarding: true,
        allow_x11_forwarding: true,
        allow_user_rc: true,
        permit_open: None,
        permit_listen: None,
        environment: Vec::new(),
        no_touch_required: false,
        verify_required: false,
        cert_key_id: None,
        cert_serial: None,
    }
}

/// Source of public key / OpenSSH user certificate authorization for [`Ssh2Server`].
#[derive(Clone)]
pub enum PubkeyAuthSource {
    /// Public key authentication disabled.
    Disabled,
    /// Static in-memory [`AuthorizedKeysVerifier`] shared across connections.
    Static {
        verifier: Arc<AuthorizedKeysVerifier>,
        /// Set `true` when `TrustedUserCAKeys` or `cert-authority` entries may be present so
        /// `auth_publickey_offered` defers certificate authorization to `auth_openssh_certificate`.
        may_have_cas: bool,
    },
    /// Dynamic per-user resolver invoked on login.
    Dynamic {
        resolver: AuthorizedKeysResolver,
        may_have_cas: bool,
    },
}

impl fmt::Debug for PubkeyAuthSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Disabled => f.write_str("PubkeyAuthSource::Disabled"),
            Self::Static { may_have_cas, .. } => f
                .debug_struct("PubkeyAuthSource::Static")
                .field("may_have_cas", may_have_cas)
                .finish(),
            Self::Dynamic { may_have_cas, .. } => f
                .debug_struct("PubkeyAuthSource::Dynamic")
                .field("may_have_cas", may_have_cas)
                .finish(),
        }
    }
}

/// Authentication configuration for [`Ssh2Server`].
#[derive(Clone)]
pub struct Ssh2ServerAuth {
    pub pubkey: PubkeyAuthSource,
    pub password: Option<PasswordVerifier>,
    pub kbd_interactive: Option<KbdInteractiveVerifier>,
    pub allow_none: bool,
}

impl fmt::Debug for Ssh2ServerAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ssh2ServerAuth")
            .field("pubkey", &self.pubkey)
            .field("has_password_verifier", &self.password.is_some())
            .field("has_kbd_interactive", &self.kbd_interactive.is_some())
            .field("allow_none", &self.allow_none)
            .finish()
    }
}

impl Default for Ssh2ServerAuth {
    fn default() -> Self {
        Self {
            pubkey: PubkeyAuthSource::Disabled,
            password: None,
            kbd_interactive: None,
            allow_none: false,
        }
    }
}

impl Ssh2ServerAuth {
    /// Configure public key & OpenSSH user certificate authentication backed by a static
    /// [`AuthorizedKeysVerifier`].
    pub fn authorized_keys(verifier: AuthorizedKeysVerifier) -> Self {
        let probe = build_ca_probe_certificate();
        let may_have_cas = verifier_has_user_cas(&verifier, None, probe.as_ref());
        Self {
            pubkey: PubkeyAuthSource::Static {
                verifier: Arc::new(verifier),
                may_have_cas,
            },
            password: None,
            kbd_interactive: None,
            allow_none: false,
        }
    }

    /// Configure public key authentication with an explicit hint about whether CAs exist.
    pub fn authorized_keys_with_ca_hint(
        verifier: AuthorizedKeysVerifier,
        may_have_cas: bool,
    ) -> Self {
        let has_inline_ca = verifier
            .entries()
            .iter()
            .any(|e| e.options.cert_authority);
        Self {
            pubkey: PubkeyAuthSource::Static {
                verifier: Arc::new(verifier),
                may_have_cas: may_have_cas || has_inline_ca,
            },
            password: None,
            kbd_interactive: None,
            allow_none: false,
        }
    }

    /// Configure dynamic per-user `authorized_keys` resolution.
    pub fn dynamic_authorized_keys(
        resolver: AuthorizedKeysResolver,
        may_have_cas: bool,
    ) -> Self {
        Self {
            pubkey: PubkeyAuthSource::Dynamic {
                resolver,
                may_have_cas,
            },
            password: None,
            kbd_interactive: None,
            allow_none: false,
        }
    }

    /// Attach a password authentication callback.
    pub fn with_password_verifier(mut self, verifier: PasswordVerifier) -> Self {
        self.password = Some(verifier);
        self
    }

    /// Attach a keyboard-interactive authentication callback.
    pub fn with_kbd_interactive_verifier(mut self, verifier: KbdInteractiveVerifier) -> Self {
        self.kbd_interactive = Some(verifier);
        self
    }

    /// Enable or disable `"none"` authentication (disabled by default).
    pub fn with_allow_none(mut self, allow: bool) -> Self {
        self.allow_none = allow;
        self
    }

    fn advertised_methods(&self) -> MethodSet {
        let mut methods = MethodSet::empty();
        if !matches!(self.pubkey, PubkeyAuthSource::Disabled) {
            methods.push(MethodKind::PublicKey);
        }
        if self.password.is_some() {
            methods.push(MethodKind::Password);
        }
        if self.kbd_interactive.is_some() {
            methods.push(MethodKind::KeyboardInteractive);
        }
        if self.allow_none {
            methods.push(MethodKind::None);
        }
        methods
    }
}

/// Optional callback checking `/run/nologin` / `/etc/nologin` for a connecting username.
/// Returns `Some(message)` to display and reject non-root login, or `None` to allow.
pub type Ssh2NologinCheck = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

/// Configuration for [`Ssh2Server`].
#[derive(Clone)]
pub struct Ssh2ServerConfig {
    /// Server host private keys (at least one required).
    pub host_keys: Vec<PrivateKey>,
    /// Optional OpenSSH host certificates corresponding to keys in `host_keys`.
    pub host_certificates: Vec<Certificate>,
    /// SSH server identification string (must begin with `"SSH-2.0-"`).
    pub server_id: String,
    /// Optional custom `russh::Preferred` algorithms (defaults to PQ-first).
    pub preferred: Option<Preferred>,
    /// If `true`, only offer post-quantum hybrid KEX algorithms.
    pub require_post_quantum: bool,
    /// Optional authentication banner presented to connecting clients.
    pub banner: Option<String>,
    /// Constant-time delay for rejected authentication attempts.
    pub auth_rejection_time: Duration,
    /// Rejection delay for the initial `"none"` auth method probe (default `0ms`).
    pub auth_rejection_time_initial: Option<Duration>,
    /// Maximum failed authentication attempts before disconnect.
    pub max_auth_attempts: usize,
    /// Optional inactivity timeout.
    pub inactivity_timeout: Option<Duration>,
    /// Optional server-to-client keepalive interval.
    pub keepalive_interval: Option<Duration>,
    /// Max missed keepalives before disconnect.
    pub keepalive_max: usize,
    /// Enable `TCP_NODELAY` on accepted sockets (default: `true`).
    pub nodelay: bool,
    /// Initial channel window size in bytes.
    pub window_size: u32,
    /// Maximum single channel packet size in bytes.
    pub maximum_packet_size: u32,
    /// Per-channel message buffer depth.
    pub channel_buffer_size: usize,
    /// Internal russh event buffer size.
    pub event_buffer_size: usize,
    /// Bounded backend event channel capacity (`mpsc::Sender<Ssh2ServerEvent>`).
    pub backend_queue_depth: usize,
    /// Authentication backend configuration.
    pub auth: Ssh2ServerAuth,
    /// Optional `oxssh_config::ServerConfig` policy evaluated per login.
    pub server_policy: Option<Arc<ServerConfig>>,
    /// Optional `/run/nologin` check returning a denial message for non-root users.
    pub nologin_check: Option<Ssh2NologinCheck>,
    /// Optional resolver returning Unix group names for a username (defaults to OS lookup).
    pub user_groups_resolver: Option<UserGroupsResolver>,
}

impl fmt::Debug for Ssh2ServerConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ssh2ServerConfig")
            .field("host_key_count", &self.host_keys.len())
            .field("host_cert_count", &self.host_certificates.len())
            .field("server_id", &self.server_id)
            .field("require_post_quantum", &self.require_post_quantum)
            .field("max_auth_attempts", &self.max_auth_attempts)
            .field("nodelay", &self.nodelay)
            .field("auth", &self.auth)
            .finish_non_exhaustive()
    }
}

impl Ssh2ServerConfig {
    /// Construct a server configuration from one or more host private keys and an auth backend.
    pub fn new(host_keys: Vec<PrivateKey>, auth: Ssh2ServerAuth) -> Self {
        Self {
            host_keys,
            host_certificates: Vec::new(),
            server_id: DEFAULT_SERVER_ID.to_owned(),
            preferred: None,
            require_post_quantum: false,
            banner: None,
            auth_rejection_time: Duration::from_millis(200),
            auth_rejection_time_initial: Some(Duration::ZERO),
            max_auth_attempts: 6,
            inactivity_timeout: Some(Duration::from_secs(600)),
            keepalive_interval: None,
            keepalive_max: 3,
            nodelay: true,
            window_size: 2 * 1024 * 1024,
            maximum_packet_size: 32 * 1024,
            channel_buffer_size: 256,
            event_buffer_size: 256,
            backend_queue_depth: 512,
            auth,
            server_policy: None,
            nologin_check: None,
            user_groups_resolver: None,
        }
    }

    /// Construct from an [`oxssh_crypto::keys::HostKeyPair`] (automatically attaching its host
    /// certificate if present).
    pub fn from_host_key_pair(host_pair: &HostKeyPair, auth: Ssh2ServerAuth) -> Self {
        let mut cfg = Self::new(vec![host_pair.private_key().clone()], auth);
        if let Some(cert) = host_pair.host_certificate() {
            cfg.host_certificates.push(cert.clone());
        }
        cfg
    }

    /// Add an additional host key pair (and optional host certificate).
    pub fn with_host_key_pair(mut self, host_pair: &HostKeyPair) -> Self {
        self.host_keys.push(host_pair.private_key().clone());
        if let Some(cert) = host_pair.host_certificate() {
            self.host_certificates.push(cert.clone());
        }
        self
    }

    /// Attach a `ServerConfig` policy for login/forwarding enforcement.
    pub fn with_server_policy(mut self, policy: Arc<ServerConfig>) -> Self {
        self.require_post_quantum = self.require_post_quantum || policy.require_post_quantum;
        self.max_auth_attempts = policy.max_auth_tries;
        self.server_policy = Some(policy);
        self
    }

    fn build_russh_config(&self) -> Result<Arc<server::Config>> {
        if self.host_keys.is_empty() {
            return Err(OxError::Config(
                "Ssh2ServerConfig requires at least one host private key".into(),
            ));
        }
        for key in &self.host_keys {
            validate_private_key(key)?;
        }
        for cert in &self.host_certificates {
            validate_certificate_keys(cert)?;
        }

        let mut preferred = self
            .preferred
            .clone()
            .unwrap_or_else(|| preferred_algorithms(self.require_post_quantum, false));

        if self.require_post_quantum {
            crate::kex::require_pq_kex(&mut preferred)?;
        }

        let russh_max_auth_attempts = if self.max_auth_attempts == 0 {
            0
        } else {
            self.max_auth_attempts
                .saturating_add(RUSSH_UNSIGNED_OFFER_SLACK)
        };

        Ok(Arc::new(server::Config {
            server_id: SshId::Standard(Cow::Owned(self.server_id.clone())),
            methods: self.auth.advertised_methods(),
            // Constant-time `auth_rejection_time` and `max_auth_attempts` are enforced by
            // `Ssh2ServerHandler` ONLY on actual failed auth attempts (never on unsigned
            // `PublicKeyOffer` probes or the initial `"none"` probe), matching OpenSSH `sshd`
            // and allowing multi-key agents (e.g. 1Password with 15+ keys) to probe smoothly.
            auth_rejection_time: Duration::ZERO,
            auth_rejection_time_initial: Some(Duration::ZERO),
            keys: self.host_keys.clone(),
            certificates: self.host_certificates.clone(),
            window_size: self.window_size,
            maximum_packet_size: self.maximum_packet_size,
            channel_buffer_size: self.channel_buffer_size,
            event_buffer_size: self.event_buffer_size,
            preferred,
            max_auth_attempts: russh_max_auth_attempts,
            inactivity_timeout: self.inactivity_timeout,
            keepalive_interval: self.keepalive_interval,
            keepalive_max: self.keepalive_max,
            nodelay: self.nodelay,
            ..server::Config::default()
        }))
    }
}

/// Reply sent by the backend actor in response to `ShellRequest`, `ExecRequest`,
/// or `SubsystemRequest`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionRequestReply {
    /// Accept the request; the backend took ownership of the `Channel<russh::server::Msg>`
    /// (e.g. for `russh_sftp::server::run(channel.into_stream(), ...)` or direct stream I/O).
    /// Suppresses duplicate `ChannelData`/`ChannelExtendedData` events for this channel.
    AcceptStream,
    /// Accept the request; stdin/EOF/close will be delivered via `Ssh2ServerEvent::Channel*`
    /// events and responses written via `session_handle`.
    AcceptEvents,
    /// Reject the request (sends `SSH_MSG_CHANNEL_FAILURE`).
    Reject,
}

/// Reply sent by the backend actor in response to `TcpipForward` (`-R`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpipForwardReply {
    /// Listening succeeded on `bound_port` (returned to client when requested port was `0`).
    Accepted { bound_port: u16 },
    /// Reject the `tcpip-forward` request.
    Rejected,
}

/// Wrapper over `russh::server::ChannelOpenHandle` allowing the backend actor (or a
/// spawned dial task) to asynchronously accept or reject an inbound channel open
/// without blocking the SSH session event loop.
///
/// Dropping without calling [`accept`](Self::accept) or [`reject`](Self::reject)
/// automatically sends `AdministrativelyProhibited`.
pub struct ChannelOpenAcceptor {
    inner: ChannelOpenHandle,
}

impl fmt::Debug for ChannelOpenAcceptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ChannelOpenAcceptor")
    }
}

impl ChannelOpenAcceptor {
    fn new(inner: ChannelOpenHandle) -> Self {
        Self { inner }
    }

    /// Confirm channel opening (`SSH_MSG_CHANNEL_OPEN_CONFIRMATION`).
    pub async fn accept(self) {
        self.inner.accept().await;
    }

    /// Reject channel opening (`SSH_MSG_CHANNEL_OPEN_FAILURE`).
    pub async fn reject(self, reason: ChannelOpenFailure) {
        self.inner.reject(reason).await;
    }
}

/// Typed lock-free events emitted by [`Ssh2Server`] to its backend actor task.
pub enum Ssh2ServerEvent {
    /// A client successfully authenticated.
    Authenticated {
        conn_id: ConnectionId,
        user: String,
        peer_addr: Option<SocketAddr>,
        remote_sshid: String,
        permissions: AuthorizedPermissions,
        effective_policy: Option<Box<EffectiveServerConfig>>,
        session_handle: RusshServerHandle,
    },
    /// Client requested to open a `"session"` channel.
    SessionOpened {
        conn_id: ConnectionId,
        channel_id: ChannelId,
        session_handle: RusshServerHandle,
        reply: oneshot::Sender<std::result::Result<(), ChannelOpenFailure>>,
    },
    /// Client requested a PTY (`pty-req`).
    PtyRequest {
        conn_id: ConnectionId,
        channel_id: ChannelId,
        term: String,
        window: WindowSize,
        modes: Vec<(Pty, u32)>,
        reply: oneshot::Sender<bool>,
    },
    /// Client resized its PTY window (`window-change`).
    WindowChangeRequest {
        conn_id: ConnectionId,
        channel_id: ChannelId,
        window: WindowSize,
        reply: oneshot::Sender<bool>,
    },
    /// Client requested setting an environment variable (`env`).
    EnvRequest {
        conn_id: ConnectionId,
        channel_id: ChannelId,
        name: String,
        value: String,
        reply: oneshot::Sender<bool>,
    },
    /// Client requested OpenSSH agent forwarding (`auth-agent-req@openssh.com`).
    AgentRequest {
        conn_id: ConnectionId,
        channel_id: ChannelId,
        session_handle: RusshServerHandle,
        reply: oneshot::Sender<bool>,
    },
    /// Client requested X11 forwarding (`x11-req`).
    X11Request {
        conn_id: ConnectionId,
        channel_id: ChannelId,
        single_connection: bool,
        auth_protocol: String,
        auth_cookie: String,
        screen_number: u32,
        reply: oneshot::Sender<bool>,
    },
    /// Client requested an interactive shell (`shell`).
    ShellRequest {
        conn_id: ConnectionId,
        channel_id: ChannelId,
        session_handle: RusshServerHandle,
        channel: Option<Channel<server::Msg>>,
        reply: oneshot::Sender<SessionRequestReply>,
    },
    /// Client requested executing a command (`exec`).
    ExecRequest {
        conn_id: ConnectionId,
        channel_id: ChannelId,
        command: Bytes,
        session_handle: RusshServerHandle,
        channel: Option<Channel<server::Msg>>,
        reply: oneshot::Sender<SessionRequestReply>,
    },
    /// Client requested starting a subsystem (`subsystem`, e.g. `"sftp"`).
    SubsystemRequest {
        conn_id: ConnectionId,
        channel_id: ChannelId,
        name: String,
        session_handle: RusshServerHandle,
        channel: Option<Channel<server::Msg>>,
        reply: oneshot::Sender<SessionRequestReply>,
    },
    /// Client sent a POSIX signal (`signal`).
    Signal {
        conn_id: ConnectionId,
        channel_id: ChannelId,
        signal: Sig,
    },
    /// Stdin data received on an event-mode session channel.
    ChannelData {
        conn_id: ConnectionId,
        channel_id: ChannelId,
        data: Bytes,
    },
    /// Extended data received on an event-mode session channel.
    ChannelExtendedData {
        conn_id: ConnectionId,
        channel_id: ChannelId,
        ext: u32,
        data: Bytes,
    },
    /// Client sent EOF on an event-mode session channel.
    ChannelEof {
        conn_id: ConnectionId,
        channel_id: ChannelId,
    },
    /// Client closed a channel.
    ChannelClose {
        conn_id: ConnectionId,
        channel_id: ChannelId,
    },
    /// Client requested local TCP forwarding (`direct-tcpip`, `-L`/`-D`/`-W`/ProxyJump/`udpmux`).
    DirectTcpipOpen {
        conn_id: ConnectionId,
        channel_id: ChannelId,
        host_to_connect: String,
        port_to_connect: u16,
        originator_address: String,
        originator_port: u16,
        channel: Channel<server::Msg>,
        acceptor: ChannelOpenAcceptor,
    },
    /// Client requested local Unix socket forwarding (`direct-streamlocal@openssh.com`).
    DirectStreamLocalOpen {
        conn_id: ConnectionId,
        channel_id: ChannelId,
        socket_path: String,
        channel: Channel<server::Msg>,
        acceptor: ChannelOpenAcceptor,
    },
    /// Client requested remote TCP port forwarding (`tcpip-forward`, `-R`).
    TcpipForward {
        conn_id: ConnectionId,
        address: String,
        port: u16,
        session_handle: RusshServerHandle,
        reply: oneshot::Sender<TcpipForwardReply>,
    },
    /// Client cancelled remote TCP port forwarding (`cancel-tcpip-forward`).
    CancelTcpipForward {
        conn_id: ConnectionId,
        address: String,
        port: u16,
        reply: oneshot::Sender<bool>,
    },
    /// Client requested remote Unix domain socket forwarding (`streamlocal-forward@openssh.com`).
    StreamLocalForward {
        conn_id: ConnectionId,
        socket_path: String,
        session_handle: RusshServerHandle,
        reply: oneshot::Sender<bool>,
    },
    /// Client cancelled remote Unix socket forwarding (`cancel-streamlocal-forward@openssh.com`).
    CancelStreamLocalForward {
        conn_id: ConnectionId,
        socket_path: String,
        reply: oneshot::Sender<bool>,
    },
    /// Client connection ended (always emitted on handler drop for resource cleanup).
    Disconnected {
        conn_id: ConnectionId,
        peer_addr: Option<SocketAddr>,
        user: Option<String>,
    },
}

/// Handle to the backend actor receiver side paired with [`Ssh2Server`].
pub struct Ssh2ServerBackend {
    rx: mpsc::Receiver<Ssh2ServerEvent>,
}

impl Ssh2ServerBackend {
    pub async fn next_event(&mut self) -> Option<Ssh2ServerEvent> {
        self.rx.recv().await
    }

    pub fn into_receiver(self) -> mpsc::Receiver<Ssh2ServerEvent> {
        self.rx
    }
}

/// Active running SSHv2 server session returned by [`Ssh2Server::serve_stream`].
///
/// Awaiting this future completes when the client disconnects.
pub struct Ssh2ServerSession {
    conn_id: ConnectionId,
    inner: RunningSession<Ssh2ServerHandler>,
}

impl Ssh2ServerSession {
    pub fn conn_id(&self) -> ConnectionId {
        self.conn_id
    }

    /// Return a cloneable `russh::server::Handle` for pushing channel data or opening
    /// server-initiated channels (`forwarded-tcpip`, `auth-agent@openssh.com`, `x11`).
    pub fn handle(&self) -> RusshServerHandle {
        self.inner.handle()
    }
}

impl Future for Ssh2ServerSession {
    type Output = Result<()>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match Pin::new(&mut self.inner).poll(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(map_russh_error(e))),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// Lock-free SSHv2 server capable of serving both a [`TcpListener`] and individual
/// pre-peeked / prefixed async streams (e.g. after `"SSH-"` vs `"QMUX"` TCP demuxing).
#[derive(Clone)]
pub struct Ssh2Server {
    russh_config: Arc<server::Config>,
    auth: Arc<Ssh2ServerAuth>,
    policy: Option<Arc<ServerConfig>>,
    user_groups_resolver: Option<UserGroupsResolver>,
    banner: Option<Arc<String>>,
    nologin_check: Option<Ssh2NologinCheck>,
    max_auth_attempts: usize,
    auth_rejection_time: Duration,
    auth_rejection_time_initial: Option<Duration>,
    ca_probe_cert: Option<Arc<Certificate>>,
    event_tx: mpsc::Sender<Ssh2ServerEvent>,
    next_conn_id: Arc<AtomicU64>,
}

impl fmt::Debug for Ssh2Server {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ssh2Server")
            .field("auth", &self.auth)
            .field("has_policy", &self.policy.is_some())
            .field("max_auth_attempts", &self.max_auth_attempts)
            .finish()
    }
}

impl Ssh2Server {
    /// Construct a new [`Ssh2Server`] and its paired lock-free [`Ssh2ServerBackend`] receiver.
    pub fn new(config: Ssh2ServerConfig) -> Result<(Self, Ssh2ServerBackend)> {
        let (event_tx, rx) = mpsc::channel(config.backend_queue_depth.max(16));
        let server = Self::with_event_sender(config, event_tx)?;
        Ok((server, Ssh2ServerBackend { rx }))
    }

    /// Construct an [`Ssh2Server`] sending events into a caller-provided `mpsc::Sender`.
    pub fn with_event_sender(
        config: Ssh2ServerConfig,
        event_tx: mpsc::Sender<Ssh2ServerEvent>,
    ) -> Result<Self> {
        let russh_config = config.build_russh_config()?;
        Ok(Self {
            russh_config,
            auth: Arc::new(config.auth),
            policy: config.server_policy,
            user_groups_resolver: config.user_groups_resolver,
            banner: config.banner.map(Arc::new),
            nologin_check: config.nologin_check,
            max_auth_attempts: config.max_auth_attempts,
            auth_rejection_time: config.auth_rejection_time,
            auth_rejection_time_initial: config.auth_rejection_time_initial,
            ca_probe_cert: build_ca_probe_certificate().map(Arc::new),
            event_tx,
            next_conn_id: Arc::new(AtomicU64::new(1)),
        })
    }

    /// Underlying `russh::server::Config` (useful when invoking `russh::server::Server` traits).
    pub fn russh_config(&self) -> Arc<server::Config> {
        Arc::clone(&self.russh_config)
    }

    fn make_handler(&self, peer_addr: Option<SocketAddr>) -> Ssh2ServerHandler {
        let conn_id = ConnectionId(self.next_conn_id.fetch_add(1, Ordering::Relaxed));
        Ssh2ServerHandler {
            conn_id,
            peer_addr,
            auth: Arc::clone(&self.auth),
            policy: self.policy.clone(),
            user_groups_resolver: self.user_groups_resolver.clone(),
            banner: self.banner.clone(),
            nologin_check: self.nologin_check.clone(),
            max_auth_attempts: self.max_auth_attempts,
            auth_rejection_time: self.auth_rejection_time,
            auth_rejection_time_initial: self.auth_rejection_time_initial,
            failed_auth_attempts: 0,
            ca_probe_cert: self.ca_probe_cert.clone(),
            event_tx: self.event_tx.clone(),
            authenticated_user: None,
            permissions: None,
            effective_policy: None,
            pending_session_channels: HashMap::new(),
            stream_owned_channels: HashSet::new(),
        }
    }

    /// Serve a single SSHv2 client over any `AsyncRead + AsyncWrite + Unpin + Send + 'static`
    /// stream (TCP socket, [`PrefixedStream`], duplex stream, etc.).
    pub async fn serve_stream<S>(
        &self,
        stream: S,
        peer_addr: Option<SocketAddr>,
    ) -> Result<Ssh2ServerSession>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let handler = self.make_handler(peer_addr);
        let conn_id = handler.conn_id;
        let running = server::run_stream(Arc::clone(&self.russh_config), stream, handler)
            .await
            .map_err(map_russh_error)?;
        Ok(Ssh2ServerSession {
            conn_id,
            inner: running,
        })
    }

    /// Serve a stream whose initial bytes (such as `b"SSH-"`) were already consumed by an
    /// upstream TCP protocol demultiplexer.
    pub async fn serve_prefixed_stream<S>(
        &self,
        prefix: impl Into<Bytes>,
        stream: S,
        peer_addr: Option<SocketAddr>,
    ) -> Result<Ssh2ServerSession>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.serve_stream(PrefixedStream::new(prefix, stream), peer_addr)
            .await
    }

    /// Accept TCP connections on `listener` until `shutdown_rx` becomes `true` (or is closed),
    /// spawning each accepted connection onto `serve_stream`.
    pub async fn serve_listener(
        &self,
        listener: TcpListener,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Result<()> {
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            tokio::select! {
                biased;

                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }

                accepted = listener.accept() => {
                    let (socket, peer_addr) = accepted?;
                    if self.russh_config.nodelay
                        && let Err(e) = socket.set_nodelay(true)
                    {
                        warn!(peer = %peer_addr, error = %e, "failed to set TCP_NODELAY");
                    }
                    let this = self.clone();
                    let mut conn_shutdown = shutdown_rx.clone();
                    tokio::spawn(async move {
                        let session = match this.serve_stream(socket, Some(peer_addr)).await {
                            Ok(s) => s,
                            Err(e) => {
                                debug!(peer = %peer_addr, error = %e, "SSH2 server handshake failed");
                                return;
                            }
                        };
                        let handle = session.handle();
                        tokio::select! {
                            res = session => {
                                if let Err(e) = res {
                                    debug!(peer = %peer_addr, error = %e, "SSH2 session ended with error");
                                }
                            }
                            changed = conn_shutdown.changed() => {
                                if changed.is_ok() && *conn_shutdown.borrow() {
                                    let _ = handle
                                        .disconnect(
                                            Disconnect::ByApplication,
                                            "server shutting down".into(),
                                            "en".into(),
                                        )
                                        .await;
                                }
                            }
                        }
                    });
                }
            }
        }
        Ok(())
    }
}

impl RusshServerTrait for Ssh2Server {
    type Handler = Ssh2ServerHandler;

    fn new_client(&mut self, peer_addr: Option<SocketAddr>) -> Self::Handler {
        self.make_handler(peer_addr)
    }

    fn handle_session_error(&mut self, error: russh::Error) {
        debug!(error = %error, "SSH2 server session error");
    }
}

/// Per-connection `russh::server::Handler` owned exclusively by its single connection task
/// (zero locks).
pub struct Ssh2ServerHandler {
    conn_id: ConnectionId,
    peer_addr: Option<SocketAddr>,
    auth: Arc<Ssh2ServerAuth>,
    policy: Option<Arc<ServerConfig>>,
    user_groups_resolver: Option<UserGroupsResolver>,
    banner: Option<Arc<String>>,
    nologin_check: Option<Ssh2NologinCheck>,
    max_auth_attempts: usize,
    auth_rejection_time: Duration,
    auth_rejection_time_initial: Option<Duration>,
    failed_auth_attempts: usize,
    ca_probe_cert: Option<Arc<Certificate>>,
    event_tx: mpsc::Sender<Ssh2ServerEvent>,
    authenticated_user: Option<String>,
    permissions: Option<AuthorizedPermissions>,
    effective_policy: Option<EffectiveServerConfig>,
    pending_session_channels: HashMap<ChannelId, Channel<server::Msg>>,
    stream_owned_channels: HashSet<ChannelId>,
}

impl Drop for Ssh2ServerHandler {
    fn drop(&mut self) {
        let ev = Ssh2ServerEvent::Disconnected {
            conn_id: self.conn_id,
            peer_addr: self.peer_addr,
            user: self.authenticated_user.take(),
        };
        if let Err(mpsc::error::TrySendError::Full(ev)) = self.event_tx.try_send(ev) {
            let tx = self.event_tx.clone();
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn(async move {
                    let _ = tx.send(ev).await;
                });
            }
        }
    }
}

impl Ssh2ServerHandler {
    fn peer_ip(&self) -> IpAddr {
        self.peer_addr
            .map(|a| a.ip())
            .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
    }

    fn resolve_policy(&self, user: &str) -> Option<EffectiveServerConfig> {
        let cfg = self.policy.as_ref()?;
        let groups: Vec<String> = match &self.user_groups_resolver {
            Some(resolver) => resolver(user),
            None => lookup_unix_user_groups(user),
        };
        let group_refs: Vec<&str> = groups.iter().map(String::as_str).collect();
        Some(cfg.resolve_for_login(user, &group_refs, self.peer_ip()))
    }

    fn has_global_trusted_user_ca(&self) -> bool {
        if let Some(ref cfg) = self.policy
            && (cfg.trusted_user_ca_keys.is_some()
                || cfg
                    .match_blocks
                    .iter()
                    .any(|m| m.trusted_user_ca_keys.is_some()))
        {
            return true;
        }
        match &self.auth.pubkey {
            PubkeyAuthSource::Static {
                verifier,
                may_have_cas,
            } => {
                *may_have_cas
                    && verifier_has_user_cas(verifier, None, self.ca_probe_cert.as_deref())
            }
            _ => false,
        }
    }

    fn is_pubkey_globally_disabled(&self) -> bool {
        if matches!(self.auth.pubkey, PubkeyAuthSource::Disabled) {
            return true;
        }
        if let Some(ref cfg) = self.policy
            && !cfg.pubkey_authentication
            && !cfg
                .match_blocks
                .iter()
                .any(|m| m.pubkey_authentication == Some(true))
        {
            return true;
        }
        false
    }

    async fn reject_pubkey_probe(
        &self,
        started: tokio::time::Instant,
    ) -> std::result::Result<Auth, russh::Error> {
        let floor = self.auth_rejection_time.min(Duration::from_millis(20));
        if !floor.is_zero() {
            tokio::time::sleep_until(started + floor).await;
        }
        Ok(Auth::reject())
    }

    fn check_nologin(&self, user: &str) -> Option<String> {
        self.nologin_check.as_ref().and_then(|f| f(user))
    }

    fn check_pubkey_policy(
        eff: Option<&EffectiveServerConfig>,
        user: &str,
        perms: &AuthorizedPermissions,
    ) -> bool {
        let Some(eff) = eff else {
            return true;
        };
        if !eff.login_allowed || !eff.pubkey_authentication {
            return false;
        }
        if user == "root" {
            match eff.permit_root_login {
                PermitRootLogin::No => return false,
                PermitRootLogin::ForcedCommandsOnly => {
                    if perms.force_command.is_none() && eff.force_command.is_none() {
                        return false;
                    }
                }
                PermitRootLogin::Yes | PermitRootLogin::ProhibitPassword => {}
            }
        }
        true
    }

    async fn resolve_pubkey_verifier(
        &self,
        user: &str,
    ) -> Option<(Arc<AuthorizedKeysVerifier>, bool)> {
        match &self.auth.pubkey {
            PubkeyAuthSource::Disabled => None,
            PubkeyAuthSource::Static {
                verifier,
                may_have_cas,
            } => Some((Arc::clone(verifier), *may_have_cas)),
            PubkeyAuthSource::Dynamic {
                resolver,
                may_have_cas,
            } => match resolver(user.to_owned(), self.peer_ip()).await {
                Ok(v) => Some((v, *may_have_cas)),
                Err(e) => {
                    debug!(user, error = %e, "dynamic authorized_keys resolution failed");
                    None
                }
            },
        }
    }

    fn effective_max_auth_attempts(&self, eff: Option<&EffectiveServerConfig>) -> usize {
        eff.map(|e| e.max_auth_tries).unwrap_or(self.max_auth_attempts)
    }

    fn is_auth_limit_reached(&self, eff: Option<&EffectiveServerConfig>) -> bool {
        let limit = self.effective_max_auth_attempts(eff);
        limit > 0 && self.failed_auth_attempts >= limit
    }

    /// Record an actual failed authentication attempt (`auth_publickey`,
    /// `auth_openssh_certificate`, `auth_password`, or `auth_keyboard_interactive`),
    /// apply constant-time `auth_rejection_time`, and disconnect once `max_auth_attempts`
    /// is reached. Unsigned `PublicKeyOffer` probes NEVER call this helper.
    async fn record_auth_failure(
        &mut self,
        started: tokio::time::Instant,
        eff: Option<&EffectiveServerConfig>,
    ) -> std::result::Result<Auth, russh::Error> {
        self.failed_auth_attempts = self.failed_auth_attempts.saturating_add(1);
        if !self.auth_rejection_time.is_zero() {
            tokio::time::sleep_until(started + self.auth_rejection_time).await;
        }
        let limit = self.effective_max_auth_attempts(eff);
        if limit > 0 && self.failed_auth_attempts >= limit {
            debug!(
                conn = %self.conn_id,
                failed_attempts = self.failed_auth_attempts,
                limit,
                "disconnecting client: exceeded max_auth_attempts"
            );
            return Err(russh::Error::Disconnect);
        }
        Ok(Auth::reject())
    }

    fn allows_pty(&self) -> bool {
        let perm_ok = self.permissions.as_ref().map(|p| p.allow_pty).unwrap_or(true);
        let pol_ok = self
            .effective_policy
            .as_ref()
            .map(|e| e.permit_tty)
            .unwrap_or(true);
        perm_ok && pol_ok
    }

    fn allows_agent_forwarding(&self) -> bool {
        let perm_ok = self
            .permissions
            .as_ref()
            .map(|p| p.allow_agent_forwarding)
            .unwrap_or(true);
        let pol_ok = self
            .effective_policy
            .as_ref()
            .map(|e| e.allow_agent_forwarding && !e.disable_forwarding)
            .unwrap_or(true);
        perm_ok && pol_ok
    }

    fn allows_x11_forwarding(&self) -> bool {
        let perm_ok = self
            .permissions
            .as_ref()
            .map(|p| p.allow_x11_forwarding)
            .unwrap_or(true);
        let pol_ok = self
            .effective_policy
            .as_ref()
            .map(|e| e.x11_forwarding && !e.disable_forwarding)
            .unwrap_or(true);
        perm_ok && pol_ok
    }

    fn allows_direct_tcpip(&self, host: &str, port: u16) -> bool {
        let perm_ok = self
            .permissions
            .as_ref()
            .map(|p| p.is_open_permitted(host, port))
            .unwrap_or(true);
        let pol_ok = self
            .effective_policy
            .as_ref()
            .map(|e| {
                !e.disable_forwarding
                    && e.allow_tcp_forwarding.allows_local()
                    && e.is_open_permitted(host, port)
            })
            .unwrap_or(true);
        perm_ok && pol_ok
    }

    fn allows_direct_streamlocal(&self) -> bool {
        let perm_ok = self
            .permissions
            .as_ref()
            .map(|p| p.allow_port_forwarding)
            .unwrap_or(true);
        let pol_ok = self
            .effective_policy
            .as_ref()
            .map(|e| !e.disable_forwarding && e.allow_stream_local_forwarding.allows_local())
            .unwrap_or(true);
        perm_ok && pol_ok
    }

    fn allows_remote_tcpip(&self, host: &str, port: u16) -> bool {
        let perm_ok = self
            .permissions
            .as_ref()
            .map(|p| p.is_listen_permitted(host, port))
            .unwrap_or(true);
        let pol_ok = self
            .effective_policy
            .as_ref()
            .map(|e| {
                !e.disable_forwarding
                    && e.allow_tcp_forwarding.allows_remote()
                    && e.is_listen_permitted(
                        if host.is_empty() { None } else { Some(host) },
                        port,
                    )
            })
            .unwrap_or(true);
        perm_ok && pol_ok
    }

    fn allows_remote_streamlocal(&self) -> bool {
        let perm_ok = self
            .permissions
            .as_ref()
            .map(|p| p.allow_port_forwarding)
            .unwrap_or(true);
        let pol_ok = self
            .effective_policy
            .as_ref()
            .map(|e| !e.disable_forwarding && e.allow_stream_local_forwarding.allows_remote())
            .unwrap_or(true);
        perm_ok && pol_ok
    }
}

impl server::Handler for Ssh2ServerHandler {
    type Error = russh::Error;

    async fn authentication_banner(&mut self) -> std::result::Result<Option<String>, Self::Error> {
        let nologin = self.check_nologin("__nologin_probe__");
        match (self.banner.as_deref(), nologin) {
            (Some(b), Some(nl)) => Ok(Some(format!("{b}\n{nl}\n"))),
            (Some(b), None) => Ok(Some(b.clone())),
            (None, Some(nl)) => Ok(Some(format!("{nl}\n"))),
            (None, None) => Ok(None),
        }
    }

    async fn auth_none(&mut self, user: &str) -> std::result::Result<Auth, Self::Error> {
        let started = tokio::time::Instant::now();
        if self.is_auth_limit_reached(None) {
            return Err(russh::Error::Disconnect);
        }
        if !self.auth.allow_none {
            if let Some(delay) = self.auth_rejection_time_initial
                && !delay.is_zero()
            {
                tokio::time::sleep_until(started + delay).await;
            }
            return Ok(Auth::Reject {
                proceed_with_methods: Some(self.auth.advertised_methods()),
                partial_success: false,
            });
        }
        if self.check_nologin(user).is_some() {
            return Ok(Auth::reject());
        }
        let eff = self.resolve_policy(user);
        if self.is_auth_limit_reached(eff.as_ref()) {
            return Err(russh::Error::Disconnect);
        }
        if let Some(ref e) = eff
            && (!e.login_allowed || (user == "root" && e.permit_root_login != PermitRootLogin::Yes))
        {
            return self.record_auth_failure(started, eff.as_ref()).await;
        }
        self.authenticated_user = Some(user.to_owned());
        self.permissions = Some(default_authorized_permissions());
        self.effective_policy = eff;
        Ok(Auth::Accept)
    }

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        offer: PublicKeyOffer<'_>,
    ) -> std::result::Result<Auth, Self::Error> {
        let started = tokio::time::Instant::now();
        if self.is_auth_limit_reached(None) {
            return Err(russh::Error::Disconnect);
        }
        if self.is_pubkey_globally_disabled() {
            return self.reject_pubkey_probe(started).await;
        }
        // Unsigned public-key offers never increment `failed_auth_attempts`, matching OpenSSH
        // `sshd` behavior so multi-key agents (e.g. 1Password with 15+ keys) can probe cleanly.
        if validate_ssh2_sig_algorithm(offer.algorithm).is_err() {
            debug!(
                conn = %self.conn_id,
                user,
                alg = %offer.algorithm,
                "rejecting weak offered publickey algorithm"
            );
            return self.reject_pubkey_probe(started).await;
        }
        if validate_public_key(offer.public_key).is_err() {
            debug!(conn = %self.conn_id, user, "rejecting weak offered public key");
            return self.reject_pubkey_probe(started).await;
        }

        // Eliminate the CA-presence username oracle: when global `TrustedUserCAKeys` (or a
        // static CA verifier) is configured, return `PK_OK` (`Auth::Accept`) uniformly for ALL
        // users (valid or unknown) and defer full authorization to the signed
        // `auth_openssh_certificate` / `auth_publickey` step (which enforces `auth_rejection_time`).
        if self.has_global_trusted_user_ca() {
            return Ok(Auth::Accept);
        }

        let eff = self.resolve_policy(user);
        if self.is_auth_limit_reached(eff.as_ref()) {
            return Err(russh::Error::Disconnect);
        }
        if self.check_nologin(user).is_some() {
            return Ok(Auth::reject());
        }
        if let Some(ref e) = eff
            && (!e.login_allowed || !e.pubkey_authentication)
        {
            return self.reject_pubkey_probe(started).await;
        }

        let Some((verifier, may_have_cas)) = self.resolve_pubkey_verifier(user).await else {
            return self.reject_pubkey_probe(started).await;
        };

        // Pre-check public keys against `authorized_keys` whenever no trusted user CAs are
        // configured so multi-key agents (1Password / ssh-agent) skip unauthorized keys during
        // the unsigned probe without prompting the user or consuming `max_auth_attempts`.
        // When user CAs (`TrustedUserCAKeys` or `cert-authority`) ARE configured, `russh` strips
        // the certificate wrapper before calling `auth_publickey_offered`, so we defer full
        // authorization to `auth_publickey` / `auth_openssh_certificate`.
        let has_user_cas = may_have_cas
            && verifier_has_user_cas(&verifier, eff.as_ref(), self.ca_probe_cert.as_deref());
        if !has_user_cas {
            match verifier.authorize(user, offer.public_key, self.peer_ip()) {
                Ok(perms) if Self::check_pubkey_policy(eff.as_ref(), user, &perms) => {
                    Ok(Auth::Accept)
                }
                _ => self.reject_pubkey_probe(started).await,
            }
        } else {
            Ok(Auth::Accept)
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> std::result::Result<Auth, Self::Error> {
        let started = tokio::time::Instant::now();
        let eff = self.resolve_policy(user);
        if self.is_auth_limit_reached(eff.as_ref()) {
            return Err(russh::Error::Disconnect);
        }
        if self.check_nologin(user).is_some() {
            return self.record_auth_failure(started, eff.as_ref()).await;
        }
        if validate_ssh2_sig_algorithm(key.algorithm).is_err() {
            return self.record_auth_failure(started, eff.as_ref()).await;
        }
        if validate_public_key(key.public_key).is_err() {
            return self.record_auth_failure(started, eff.as_ref()).await;
        }

        let Some((verifier, _)) = self.resolve_pubkey_verifier(user).await else {
            return self.record_auth_failure(started, eff.as_ref()).await;
        };

        match verifier.authorize(user, key.public_key, self.peer_ip()) {
            Ok(perms) => {
                if !Self::check_pubkey_policy(eff.as_ref(), user, &perms) {
                    debug!(conn = %self.conn_id, user, "pubkey login denied by server policy");
                    return self.record_auth_failure(started, eff.as_ref()).await;
                }
                self.authenticated_user = Some(user.to_owned());
                self.permissions = Some(perms);
                self.effective_policy = eff;
                Ok(Auth::Accept)
            }
            Err(e) => {
                debug!(conn = %self.conn_id, user, error = %e, "publickey auth rejected");
                self.record_auth_failure(started, eff.as_ref()).await
            }
        }
    }

    async fn auth_openssh_certificate(
        &mut self,
        user: &str,
        certificate: &Certificate,
    ) -> std::result::Result<Auth, Self::Error> {
        let started = tokio::time::Instant::now();
        let eff = self.resolve_policy(user);
        if self.is_auth_limit_reached(eff.as_ref()) {
            return Err(russh::Error::Disconnect);
        }
        if self.check_nologin(user).is_some() {
            return self.record_auth_failure(started, eff.as_ref()).await;
        }
        // Reject certificates signed with weak SHA-1 RSA or DSA CA signatures.
        if matches!(
            certificate.signature().algorithm(),
            Algorithm::Dsa | Algorithm::Rsa { hash: None }
        ) {
            return self.record_auth_failure(started, eff.as_ref()).await;
        }

        let Some((verifier, _)) = self.resolve_pubkey_verifier(user).await else {
            return self.record_auth_failure(started, eff.as_ref()).await;
        };

        let cert_pubkey = PublicKey::new(
            KeyData::Certificate(Box::new(certificate.clone())),
            certificate.comment(),
        );
        match verifier.authorize(user, &cert_pubkey, self.peer_ip()) {
            Ok(perms) => {
                if !Self::check_pubkey_policy(eff.as_ref(), user, &perms) {
                    debug!(conn = %self.conn_id, user, "cert login denied by server policy");
                    return self.record_auth_failure(started, eff.as_ref()).await;
                }
                self.authenticated_user = Some(user.to_owned());
                self.permissions = Some(perms);
                self.effective_policy = eff;
                Ok(Auth::Accept)
            }
            Err(e) => {
                debug!(conn = %self.conn_id, user, error = %e, "OpenSSH certificate auth rejected");
                self.record_auth_failure(started, eff.as_ref()).await
            }
        }
    }

    async fn auth_password(
        &mut self,
        user: &str,
        password: &str,
    ) -> std::result::Result<Auth, Self::Error> {
        let started = tokio::time::Instant::now();
        let eff = self.resolve_policy(user);
        if self.is_auth_limit_reached(eff.as_ref()) {
            return Err(russh::Error::Disconnect);
        }
        if self.check_nologin(user).is_some() {
            return self.record_auth_failure(started, eff.as_ref()).await;
        }
        let Some(ref verifier) = self.auth.password else {
            return self.record_auth_failure(started, eff.as_ref()).await;
        };
        if let Some(ref e) = eff
            && (!e.login_allowed || !e.allows_password_for(user))
        {
            return self.record_auth_failure(started, eff.as_ref()).await;
        }

        let pw = Zeroizing::new(password.to_owned());
        match verifier(user.to_owned(), pw, self.peer_ip()).await {
            Ok(Some(perms)) => {
                self.authenticated_user = Some(user.to_owned());
                self.permissions = Some(perms);
                self.effective_policy = eff;
                Ok(Auth::Accept)
            }
            Ok(None) => self.record_auth_failure(started, eff.as_ref()).await,
            Err(_) => {
                warn!(conn = %self.conn_id, user, "password verifier error");
                self.record_auth_failure(started, eff.as_ref()).await
            }
        }
    }

    async fn auth_keyboard_interactive<'a>(
        &'a mut self,
        user: &str,
        submethods: &str,
        response: Option<server::Response<'a>>,
    ) -> std::result::Result<Auth, Self::Error> {
        let started = tokio::time::Instant::now();
        let eff = self.resolve_policy(user);
        if self.is_auth_limit_reached(eff.as_ref()) {
            return Err(russh::Error::Disconnect);
        }
        if self.check_nologin(user).is_some() {
            return self.record_auth_failure(started, eff.as_ref()).await;
        }
        let Some(ref verifier) = self.auth.kbd_interactive else {
            return self.record_auth_failure(started, eff.as_ref()).await;
        };
        if let Some(ref e) = eff
            && (!e.login_allowed
                || !e.kbd_interactive_authentication
                || (user == "root" && e.permit_root_login != PermitRootLogin::Yes))
        {
            return self.record_auth_failure(started, eff.as_ref()).await;
        }

        // Never normalize distinct invalid byte sequences to the same credential.
        let answers = match response
            .map(|resp| {
                resp.map(|b| std::str::from_utf8(&b).map(str::to_owned))
                    .collect::<std::result::Result<Vec<_>, _>>()
            })
            .transpose()
        {
            Ok(answers) => answers,
            Err(_) => return self.record_auth_failure(started, eff.as_ref()).await,
        };

        match verifier(
            user.to_owned(),
            submethods.to_owned(),
            self.peer_ip(),
            answers,
        )
        .await
        {
            Ok(KbdInteractiveStep::Accept(perms)) => {
                self.authenticated_user = Some(user.to_owned());
                self.permissions = Some(perms);
                self.effective_policy = eff;
                Ok(Auth::Accept)
            }
            Ok(KbdInteractiveStep::Reject) => self.record_auth_failure(started, eff.as_ref()).await,
            Ok(KbdInteractiveStep::Prompt {
                name,
                instructions,
                prompts,
            }) => {
                let prompts: Vec<(Cow<'static, str>, bool)> = prompts
                    .into_iter()
                    .map(|(p, echo)| (Cow::Owned(p), echo))
                    .collect();
                Ok(Auth::Partial {
                    name: Cow::Owned(name),
                    instructions: Cow::Owned(instructions),
                    prompts: Cow::Owned(prompts),
                })
            }
            Err(_) => {
                warn!(conn = %self.conn_id, user, "keyboard-interactive verifier error");
                self.record_auth_failure(started, eff.as_ref()).await
            }
        }
    }

    async fn auth_succeeded(
        &mut self,
        session: &mut server::Session,
    ) -> std::result::Result<(), Self::Error> {
        let user = self.authenticated_user.clone().unwrap_or_default();
        if let Some(nologin_msg) = self.check_nologin(&user) {
            let _ = session.debug(true, &nologin_msg, "en");
            let _ = session.disconnect(
                Disconnect::NoMoreAuthMethodsAvailable,
                &nologin_msg,
                "en",
            );
            return Err(russh::Error::Disconnect);
        }
        let permissions = self
            .permissions
            .clone()
            .unwrap_or_else(default_authorized_permissions);
        let remote_sshid = String::from_utf8_lossy(session.remote_sshid()).into_owned();
        let ev = Ssh2ServerEvent::Authenticated {
            conn_id: self.conn_id,
            user,
            peer_addr: self.peer_addr,
            remote_sshid,
            permissions,
            effective_policy: self.effective_policy.clone().map(Box::new),
            session_handle: session.handle(),
        };
        if self.event_tx.send(ev).await.is_err() {
            return Err(russh::Error::Disconnect);
        }
        Ok(())
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<server::Msg>,
        reply: ChannelOpenHandle,
        session: &mut server::Session,
    ) -> std::result::Result<(), Self::Error> {
        let channel_id = channel.id();
        self.pending_session_channels.insert(channel_id, channel);

        let (tx, rx) = oneshot::channel();
        let ev = Ssh2ServerEvent::SessionOpened {
            conn_id: self.conn_id,
            channel_id,
            session_handle: session.handle(),
            reply: tx,
        };
        if self.event_tx.send(ev).await.is_err() {
            self.pending_session_channels.remove(&channel_id);
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }

        match rx.await {
            Ok(Ok(())) => reply.accept().await,
            Ok(Err(reason)) => {
                self.pending_session_channels.remove(&channel_id);
                reply.reject(reason).await;
            }
            Err(_) => {
                self.pending_session_channels.remove(&channel_id);
                reply
                    .reject(ChannelOpenFailure::AdministrativelyProhibited)
                    .await;
            }
        }
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        col_width: u32,
        row_height: u32,
        pix_width: u32,
        pix_height: u32,
        modes: &[(Pty, u32)],
        session: &mut server::Session,
    ) -> std::result::Result<(), Self::Error> {
        if !self.allows_pty() {
            session.channel_failure(channel)?;
            return Ok(());
        }
        let (tx, rx) = oneshot::channel();
        let ev = Ssh2ServerEvent::PtyRequest {
            conn_id: self.conn_id,
            channel_id: channel,
            term: term.to_owned(),
            window: WindowSize {
                cols: col_width,
                rows: row_height,
                pixel_width: pix_width,
                pixel_height: pix_height,
            },
            modes: modes.to_vec(),
            reply: tx,
        };
        if self.event_tx.send(ev).await.is_ok() && matches!(rx.await, Ok(true)) {
            session.channel_success(channel)?;
        } else {
            session.channel_failure(channel)?;
        }
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        col_width: u32,
        row_height: u32,
        pix_width: u32,
        pix_height: u32,
        session: &mut server::Session,
    ) -> std::result::Result<(), Self::Error> {
        let (tx, rx) = oneshot::channel();
        let ev = Ssh2ServerEvent::WindowChangeRequest {
            conn_id: self.conn_id,
            channel_id: channel,
            window: WindowSize {
                cols: col_width,
                rows: row_height,
                pixel_width: pix_width,
                pixel_height: pix_height,
            },
            reply: tx,
        };
        if self.event_tx.send(ev).await.is_ok() && matches!(rx.await, Ok(true)) {
            session.channel_success(channel)?;
        } else {
            session.channel_failure(channel)?;
        }
        Ok(())
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        variable_name: &str,
        variable_value: &str,
        session: &mut server::Session,
    ) -> std::result::Result<(), Self::Error> {
        if let Some(ref eff) = self.effective_policy
            && !eff.is_env_accepted(variable_name)
        {
            session.channel_failure(channel)?;
            return Ok(());
        }
        let (tx, rx) = oneshot::channel();
        let ev = Ssh2ServerEvent::EnvRequest {
            conn_id: self.conn_id,
            channel_id: channel,
            name: variable_name.to_owned(),
            value: variable_value.to_owned(),
            reply: tx,
        };
        if self.event_tx.send(ev).await.is_ok() && matches!(rx.await, Ok(true)) {
            session.channel_success(channel)?;
        } else {
            session.channel_failure(channel)?;
        }
        Ok(())
    }

    async fn agent_request(
        &mut self,
        channel: ChannelId,
        session: &mut server::Session,
    ) -> std::result::Result<bool, Self::Error> {
        if !self.allows_agent_forwarding() {
            return Ok(false);
        }
        let (tx, rx) = oneshot::channel();
        let ev = Ssh2ServerEvent::AgentRequest {
            conn_id: self.conn_id,
            channel_id: channel,
            session_handle: session.handle(),
            reply: tx,
        };
        if self.event_tx.send(ev).await.is_err() {
            return Ok(false);
        }
        Ok(matches!(rx.await, Ok(true)))
    }

    async fn x11_request(
        &mut self,
        channel: ChannelId,
        single_connection: bool,
        x11_auth_protocol: &str,
        x11_auth_cookie: &str,
        x11_screen_number: u32,
        session: &mut server::Session,
    ) -> std::result::Result<(), Self::Error> {
        if !self.allows_x11_forwarding() {
            session.channel_failure(channel)?;
            return Ok(());
        }
        let (tx, rx) = oneshot::channel();
        let ev = Ssh2ServerEvent::X11Request {
            conn_id: self.conn_id,
            channel_id: channel,
            single_connection,
            auth_protocol: x11_auth_protocol.to_owned(),
            auth_cookie: x11_auth_cookie.to_owned(),
            screen_number: x11_screen_number,
            reply: tx,
        };
        if self.event_tx.send(ev).await.is_ok() && matches!(rx.await, Ok(true)) {
            session.channel_success(channel)?;
        } else {
            session.channel_failure(channel)?;
        }
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut server::Session,
    ) -> std::result::Result<(), Self::Error> {
        let taken_channel = self.pending_session_channels.remove(&channel);
        let (tx, rx) = oneshot::channel();
        let ev = Ssh2ServerEvent::ShellRequest {
            conn_id: self.conn_id,
            channel_id: channel,
            session_handle: session.handle(),
            channel: taken_channel,
            reply: tx,
        };
        if self.event_tx.send(ev).await.is_err() {
            session.channel_failure(channel)?;
            return Ok(());
        }
        match rx.await {
            Ok(SessionRequestReply::AcceptStream) => {
                self.stream_owned_channels.insert(channel);
                session.channel_success(channel)?;
            }
            Ok(SessionRequestReply::AcceptEvents) => {
                session.channel_success(channel)?;
            }
            Ok(SessionRequestReply::Reject) | Err(_) => {
                session.channel_failure(channel)?;
            }
        }
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut server::Session,
    ) -> std::result::Result<(), Self::Error> {
        let taken_channel = self.pending_session_channels.remove(&channel);
        let (tx, rx) = oneshot::channel();
        let ev = Ssh2ServerEvent::ExecRequest {
            conn_id: self.conn_id,
            channel_id: channel,
            command: Bytes::copy_from_slice(data),
            session_handle: session.handle(),
            channel: taken_channel,
            reply: tx,
        };
        if self.event_tx.send(ev).await.is_err() {
            session.channel_failure(channel)?;
            return Ok(());
        }
        match rx.await {
            Ok(SessionRequestReply::AcceptStream) => {
                self.stream_owned_channels.insert(channel);
                session.channel_success(channel)?;
            }
            Ok(SessionRequestReply::AcceptEvents) => {
                session.channel_success(channel)?;
            }
            Ok(SessionRequestReply::Reject) | Err(_) => {
                session.channel_failure(channel)?;
            }
        }
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut server::Session,
    ) -> std::result::Result<(), Self::Error> {
        let taken_channel = self.pending_session_channels.remove(&channel);
        let (tx, rx) = oneshot::channel();
        let ev = Ssh2ServerEvent::SubsystemRequest {
            conn_id: self.conn_id,
            channel_id: channel,
            name: name.to_owned(),
            session_handle: session.handle(),
            channel: taken_channel,
            reply: tx,
        };
        if self.event_tx.send(ev).await.is_err() {
            session.channel_failure(channel)?;
            return Ok(());
        }
        match rx.await {
            Ok(SessionRequestReply::AcceptStream) => {
                self.stream_owned_channels.insert(channel);
                session.channel_success(channel)?;
            }
            Ok(SessionRequestReply::AcceptEvents) => {
                session.channel_success(channel)?;
            }
            Ok(SessionRequestReply::Reject) | Err(_) => {
                session.channel_failure(channel)?;
            }
        }
        Ok(())
    }

    async fn signal(
        &mut self,
        channel: ChannelId,
        signal: Sig,
        _session: &mut server::Session,
    ) -> std::result::Result<(), Self::Error> {
        let _ = self
            .event_tx
            .send(Ssh2ServerEvent::Signal {
                conn_id: self.conn_id,
                channel_id: channel,
                signal,
            })
            .await;
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        _session: &mut server::Session,
    ) -> std::result::Result<(), Self::Error> {
        if self.stream_owned_channels.contains(&channel) {
            return Ok(());
        }
        let _ = self
            .event_tx
            .send(Ssh2ServerEvent::ChannelData {
                conn_id: self.conn_id,
                channel_id: channel,
                data: Bytes::copy_from_slice(data),
            })
            .await;
        Ok(())
    }

    async fn extended_data(
        &mut self,
        channel: ChannelId,
        code: u32,
        data: &[u8],
        _session: &mut server::Session,
    ) -> std::result::Result<(), Self::Error> {
        if self.stream_owned_channels.contains(&channel) {
            return Ok(());
        }
        let _ = self
            .event_tx
            .send(Ssh2ServerEvent::ChannelExtendedData {
                conn_id: self.conn_id,
                channel_id: channel,
                ext: code,
                data: Bytes::copy_from_slice(data),
            })
            .await;
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        _session: &mut server::Session,
    ) -> std::result::Result<(), Self::Error> {
        if self.stream_owned_channels.contains(&channel) {
            return Ok(());
        }
        let _ = self
            .event_tx
            .send(Ssh2ServerEvent::ChannelEof {
                conn_id: self.conn_id,
                channel_id: channel,
            })
            .await;
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut server::Session,
    ) -> std::result::Result<(), Self::Error> {
        self.pending_session_channels.remove(&channel);
        let was_stream_owned = self.stream_owned_channels.remove(&channel);
        if !was_stream_owned {
            let _ = self
                .event_tx
                .send(Ssh2ServerEvent::ChannelClose {
                    conn_id: self.conn_id,
                    channel_id: channel,
                })
                .await;
        }
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<server::Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        originator_address: &str,
        originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut server::Session,
    ) -> std::result::Result<(), Self::Error> {
        let Ok(target_port) = u16::try_from(port_to_connect) else {
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        };
        if !self.allows_direct_tcpip(host_to_connect, target_port) {
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }

        let channel_id = channel.id();
        self.stream_owned_channels.insert(channel_id);
        let ev = Ssh2ServerEvent::DirectTcpipOpen {
            conn_id: self.conn_id,
            channel_id,
            host_to_connect: host_to_connect.to_owned(),
            port_to_connect: target_port,
            originator_address: originator_address.to_owned(),
            originator_port: u16::try_from(originator_port).unwrap_or(0),
            channel,
            acceptor: ChannelOpenAcceptor::new(reply),
        };
        if self.event_tx.send(ev).await.is_err() {
            self.stream_owned_channels.remove(&channel_id);
        }
        Ok(())
    }

    async fn channel_open_direct_streamlocal(
        &mut self,
        channel: Channel<server::Msg>,
        socket_path: &str,
        reply: ChannelOpenHandle,
        _session: &mut server::Session,
    ) -> std::result::Result<(), Self::Error> {
        if !self.allows_direct_streamlocal() {
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }

        let channel_id = channel.id();
        self.stream_owned_channels.insert(channel_id);
        let ev = Ssh2ServerEvent::DirectStreamLocalOpen {
            conn_id: self.conn_id,
            channel_id,
            socket_path: socket_path.to_owned(),
            channel,
            acceptor: ChannelOpenAcceptor::new(reply),
        };
        if self.event_tx.send(ev).await.is_err() {
            self.stream_owned_channels.remove(&channel_id);
        }
        Ok(())
    }

    async fn tcpip_forward(
        &mut self,
        address: &str,
        port: &mut u32,
        session: &mut server::Session,
    ) -> std::result::Result<bool, Self::Error> {
        let Ok(req_port) = u16::try_from(*port) else {
            return Ok(false);
        };
        if !self.allows_remote_tcpip(address, req_port) {
            return Ok(false);
        }
        let (tx, rx) = oneshot::channel();
        let ev = Ssh2ServerEvent::TcpipForward {
            conn_id: self.conn_id,
            address: address.to_owned(),
            port: req_port,
            session_handle: session.handle(),
            reply: tx,
        };
        if self.event_tx.send(ev).await.is_err() {
            return Ok(false);
        }
        match rx.await {
            Ok(TcpipForwardReply::Accepted { bound_port }) => {
                if *port == 0 {
                    *port = u32::from(bound_port);
                }
                Ok(true)
            }
            Ok(TcpipForwardReply::Rejected) | Err(_) => Ok(false),
        }
    }

    async fn cancel_tcpip_forward(
        &mut self,
        address: &str,
        port: u32,
        _session: &mut server::Session,
    ) -> std::result::Result<bool, Self::Error> {
        let Ok(req_port) = u16::try_from(port) else {
            return Ok(false);
        };
        let (tx, rx) = oneshot::channel();
        let ev = Ssh2ServerEvent::CancelTcpipForward {
            conn_id: self.conn_id,
            address: address.to_owned(),
            port: req_port,
            reply: tx,
        };
        if self.event_tx.send(ev).await.is_err() {
            return Ok(false);
        }
        Ok(matches!(rx.await, Ok(true)))
    }

    async fn streamlocal_forward(
        &mut self,
        socket_path: &str,
        session: &mut server::Session,
    ) -> std::result::Result<bool, Self::Error> {
        if !self.allows_remote_streamlocal() {
            return Ok(false);
        }
        let (tx, rx) = oneshot::channel();
        let ev = Ssh2ServerEvent::StreamLocalForward {
            conn_id: self.conn_id,
            socket_path: socket_path.to_owned(),
            session_handle: session.handle(),
            reply: tx,
        };
        if self.event_tx.send(ev).await.is_err() {
            return Ok(false);
        }
        Ok(matches!(rx.await, Ok(true)))
    }

    async fn cancel_streamlocal_forward(
        &mut self,
        socket_path: &str,
        _session: &mut server::Session,
    ) -> std::result::Result<bool, Self::Error> {
        let (tx, rx) = oneshot::channel();
        let ev = Ssh2ServerEvent::CancelStreamLocalForward {
            conn_id: self.conn_id,
            socket_path: socket_path.to_owned(),
            reply: tx,
        };
        if self.event_tx.send(ev).await.is_err() {
            return Ok(false);
        }
        Ok(matches!(rx.await, Ok(true)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ssh_key::private::{Ed25519Keypair, KeypairData};

    #[tokio::test]
    async fn root_policy_applies_to_none_and_keyboard_interactive() {
        use russh::server::Handler;
        let host = HostKeyPair::generate_ed25519("test").unwrap();
        for policy in [
            PermitRootLogin::No,
            PermitRootLogin::ProhibitPassword,
            PermitRootLogin::ForcedCommandsOnly,
            PermitRootLogin::Yes,
        ] {
            let auth = Ssh2ServerAuth {
                allow_none: true,
                ..Default::default()
            }
            .with_kbd_interactive_verifier(Arc::new(|_, _, _, _| {
                Box::pin(async { Ok(KbdInteractiveStep::Accept(default_authorized_permissions())) })
            }));
            let mut cfg = Ssh2ServerConfig::from_host_key_pair(&host, auth)
                .with_server_policy(Arc::new(ServerConfig {
                    permit_root_login: policy,
                    kbd_interactive_authentication: true,
                    ..Default::default()
                }));
            cfg.auth_rejection_time = Duration::ZERO;
            let (server, _backend) = Ssh2Server::new(cfg).unwrap();
            let none = server.make_handler(None).auth_none("root").await.unwrap();
            let kbd = server.make_handler(None)
                .auth_keyboard_interactive("root", "", None).await.unwrap();
            assert_eq!(matches!(none, Auth::Accept), policy == PermitRootLogin::Yes);
            assert_eq!(matches!(kbd, Auth::Accept), policy == PermitRootLogin::Yes);
        }
    }

    #[test]
    fn ca_probe_certificate_distinguishes_plain_vs_ca_verifiers() {
        let probe = build_ca_probe_certificate().expect("CA probe cert must build");

        let user_sk = PrivateKey::new(
            KeypairData::Ed25519(Ed25519Keypair::from_seed(&[1u8; 32])),
            "",
        )
        .unwrap();
        let ca_sk = PrivateKey::new(
            KeypairData::Ed25519(Ed25519Keypair::from_seed(&[2u8; 32])),
            "",
        )
        .unwrap();

        let plain = AuthorizedKeysVerifier::parse(&format!(
            "{}\n",
            user_sk.public_key().to_openssh().unwrap()
        ));
        assert!(
            !verifier_has_user_cas(&plain, None, Some(&probe)),
            "plain authorized_keys must not be treated as CA-enabled"
        );

        let inline_ca = AuthorizedKeysVerifier::parse(&format!(
            "cert-authority {}\n",
            ca_sk.public_key().to_openssh().unwrap()
        ));
        assert!(
            verifier_has_user_cas(&inline_ca, None, Some(&probe)),
            "inline cert-authority line must be detected as CA-enabled"
        );

        let global_ca = AuthorizedKeysVerifier::new()
            .with_trusted_user_cas(vec![ca_sk.public_key().clone()])
            .unwrap();
        assert!(
            verifier_has_user_cas(&global_ca, None, Some(&probe)),
            "TrustedUserCAKeys verifier must be detected as CA-enabled"
        );
    }
}
