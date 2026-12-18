//! Lock-free, actor-backed SSHv2 client built on `russh 0.66` and `russh-sftp 4.0`.
//!
//! Features:
//! - Post-quantum hybrid KEX first (`mlkem768x25519-sha256`, `sntrup761x25519-sha512@openssh.com`)
//! - Connects over TCP (`connect_tcp`) or any pre-connected `AsyncRead + AsyncWrite` stream
//!   (`connect_stream` — used for ProxyJump over QUIC/SSH2 and `ProxyCommand`)
//! - Host key and OpenSSH host certificate verification via `oxssh_crypto::known_hosts`
//!   (plain, `[host]:port`, HMAC-SHA1 hashed, `@cert-authority`, `@revoked`, `HostKeyPolicy`)
//! - Full OpenSSH authentication sequence: `ssh-agent` (with `session-bind@openssh.com`),
//!   private key files (Ed25519, ECDSA, RSA >= 2048, ML-DSA, encrypted keys, OpenSSH user
//!   certificates), keyboard-interactive, and password
//! - Session channels (PTY, exec, shell, subsystem, env, window-change, signal, agent/X11 forward),
//!   `direct-tcpip`, `direct-streamlocal`, remote `-R` `tcpip-forward` & `streamlocal-forward`,
//!   and high-level SFTP (`russh_sftp::client::SftpSession`)
//! - [`Ssh2ParallelTcpConnector`] implementing [`oxssh_udpmux::LinkConnector`] by opening `N`
//!   independent TCP SSHv2 connections (avoiding TCP head-of-line collapse)

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures::future::try_join_all;
use oxssh_config::{
    ForwardAgent, IdentityAgent, PubkeyAuthentication, ResolvedHostConfig, StrictHostKeyChecking,
};
use oxssh_core::{OxError, Result, WindowSize};
use oxssh_crypto::keys::{
    parse_openssh_certificate, ssh_fingerprint_sha256, validate_certificate_keys,
    validate_private_key,
};
use oxssh_crypto::known_hosts::{
    HostKeyPolicy, HostPolicyDecision, HostVerifyResult, KnownHostMarker, KnownHostsStore,
    append_known_host,
};
use oxssh_udpmux::{BoxRead, BoxWrite, Hello, LinkConnector, SESSION_TOKEN_LEN, write_hello};
use russh::client::{self, KeyboardInteractiveAuthResponse, Prompt};
use russh::keys::agent::client::{AgentClient, AgentStream};
use russh::keys::agent::{AgentIdentity, AgentSessionBinding};
use russh::keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{
    Channel, ChannelId, ChannelMsg, ChannelOpenFailure, ChannelStream, Disconnect, MethodKind,
    Preferred, Pty, Sig, SshId,
};
use russh_sftp::client::SftpSession;
use ssh_key::public::KeyData;
use ssh_key::{Certificate, HashAlg, PrivateKey, PublicKey};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpStream, ToSocketAddrs};
use tokio::sync::{mpsc, oneshot, watch};
use tracing::{debug, warn};
use zeroize::Zeroizing;

use crate::kex::{
    NegotiatedAlgorithms, is_post_quantum_kex, preferred_algorithms,
};
use crate::stream::{map_russh_error, split_channel_boxed};

/// Default SSH client identification string sent during protocol version exchange.
pub const DEFAULT_CLIENT_ID: &str = concat!("SSH-2.0-OxSSH_", env!("CARGO_PKG_VERSION"));

/// Default Windows OpenSSH agent named pipe path.
#[cfg(windows)]
pub const DEFAULT_WINDOWS_AGENT_PIPE: &str = r"\\.\pipe\openssh-ssh-agent";

/// Boxed async stream for SSH agent communication.
pub type BoxAgentStream = Box<dyn AgentStream + Send + Unpin + 'static>;

/// Async callback invoked when `HostKeyPolicy::Ask` encounters an unknown host key.
/// Returns `true` if the user approves connecting (and persisting the key).
pub type HostKeyPromptFn =
    Arc<dyn Fn(HostKeyPromptInfo) -> Pin<Box<dyn Future<Output = bool> + Send>> + Send + Sync>;

/// Async callback invoked to obtain a passphrase for an encrypted private key file.
pub type PassphraseCallback = Arc<
    dyn Fn(PathBuf) -> Pin<Box<dyn Future<Output = Option<Zeroizing<String>>> + Send>>
        + Send
        + Sync,
>;

/// Async callback invoked to obtain a password for `password` authentication.
pub type PasswordCallback = Arc<
    dyn Fn(String, String) -> Pin<Box<dyn Future<Output = Option<Zeroizing<String>>> + Send>>
        + Send
        + Sync,
>;

/// Async callback invoked for `keyboard-interactive` authentication prompts.
pub type KbdInteractiveCallback = Arc<
    dyn Fn(KbdInteractiveChallenge) -> Pin<Box<dyn Future<Output = Option<Vec<String>>> + Send>>
        + Send
        + Sync,
>;

/// Async factory for custom SSH agent streams (used for testing or embedded agents).
pub type CustomAgentConnector =
    Arc<dyn Fn() -> Pin<Box<dyn Future<Output = Result<BoxAgentStream>> + Send>> + Send + Sync>;

/// Information presented to the user when prompting for an unknown host key.
#[derive(Debug, Clone)]
pub struct HostKeyPromptInfo {
    pub host: String,
    pub port: u16,
    pub key_type: String,
    pub fingerprint_sha256: String,
    pub public_key: PublicKey,
}

/// Prompt details delivered during `keyboard-interactive` authentication.
#[derive(Debug, Clone)]
pub struct KbdInteractivePrompt {
    pub prompt: String,
    pub echo: bool,
}

/// Challenge batch sent by the server during `keyboard-interactive` authentication.
#[derive(Debug, Clone)]
pub struct KbdInteractiveChallenge {
    pub name: String,
    pub instructions: String,
    pub prompts: Vec<KbdInteractivePrompt>,
}

/// How to connect to the local SSH agent.
#[derive(Clone)]
pub enum AgentConnectSpec {
    /// Use `SSH_AUTH_SOCK` on Unix or the standard OpenSSH named pipe on Windows.
    Env,
    /// Connect to an explicit Unix domain socket path or Windows named pipe path.
    Path(PathBuf),
    /// Use a custom async stream factory (useful for in-memory / embedded agents).
    Custom(CustomAgentConnector),
}

impl fmt::Debug for AgentConnectSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Env => f.write_str("AgentConnectSpec::Env"),
            Self::Path(p) => f.debug_tuple("AgentConnectSpec::Path").field(p).finish(),
            Self::Custom(_) => f.write_str("AgentConnectSpec::Custom(<fn>)"),
        }
    }
}

/// Convert `oxssh_config::StrictHostKeyChecking` into `oxssh_crypto::known_hosts::HostKeyPolicy`.
pub fn host_key_policy_from_config(strict: StrictHostKeyChecking) -> HostKeyPolicy {
    match strict {
        StrictHostKeyChecking::Yes => HostKeyPolicy::Yes,
        StrictHostKeyChecking::Ask => HostKeyPolicy::Ask,
        StrictHostKeyChecking::AcceptNew => HostKeyPolicy::AcceptNew,
        StrictHostKeyChecking::No | StrictHostKeyChecking::Off => HostKeyPolicy::No,
    }
}

/// Configuration for establishing an [`Ssh2Client`] connection.
#[derive(Clone)]
pub struct Ssh2ClientConfig {
    /// Logical host name (or `HostKeyAlias`) used for `known_hosts` lookup.
    pub host: String,
    /// Logical remote port used for `[host]:port` `known_hosts` lookup.
    pub port: u16,
    /// Host key verification policy.
    pub host_key_policy: HostKeyPolicy,
    /// Pre-loaded `known_hosts` database.
    pub known_hosts: KnownHostsStore,
    /// Optional `known_hosts` file path where newly trusted host keys are appended.
    pub known_hosts_write_path: Option<PathBuf>,
    /// Whether appended `known_hosts` entries use OpenSSH HMAC-SHA1 hostname hashing.
    pub hash_known_hosts: bool,
    /// Optional interactive approval callback for `HostKeyPolicy::Ask`.
    pub host_key_prompt: Option<HostKeyPromptFn>,
    /// Optional explicit `russh::Preferred` algorithm suite (defaults to PQ-first).
    pub preferred: Option<Preferred>,
    /// If `true`, refuse connections unless a post-quantum hybrid KEX is negotiated.
    pub require_post_quantum: bool,
    /// SSH client identification string (must begin with `"SSH-2.0-"`).
    pub client_id: String,
    /// TCP connection timeout.
    pub connect_timeout: Duration,
    /// Optional inactivity timeout.
    pub inactivity_timeout: Option<Duration>,
    /// Optional SSH keepalive interval.
    pub keepalive_interval: Option<Duration>,
    /// Max unanswered keepalives before disconnecting.
    pub keepalive_max: usize,
    /// Enable `TCP_NODELAY` on TCP sockets (default: `true`).
    pub nodelay: bool,
    /// Initial channel flow-control window size in bytes.
    pub window_size: u32,
    /// Maximum single channel packet size in bytes.
    pub maximum_packet_size: u32,
    /// Per-channel message queue depth.
    pub channel_buffer_size: usize,
    /// When `Some`, incoming `auth-agent@openssh.com` channels are automatically bridged
    /// to the local SSH agent using OpenSSH `session-bind@openssh.com` (`forwarding = true`).
    pub forward_agent: Option<AgentConnectSpec>,
    /// Require `session-bind@openssh.com` to succeed before relaying forwarded agent channels.
    pub require_agent_session_bind: bool,
    /// Accept server-opened `auth-agent@openssh.com` channels for manual consumption even if
    /// `forward_agent` is `None`.
    pub allow_manual_agent_channels: bool,
    /// Accept server-opened `x11` channels and deliver them via [`Ssh2Client::take_x11_receiver`].
    pub allow_x11_forwarding: bool,
}

impl fmt::Debug for Ssh2ClientConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ssh2ClientConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("host_key_policy", &self.host_key_policy)
            .field("known_hosts_entries", &self.known_hosts.entries().len())
            .field("require_post_quantum", &self.require_post_quantum)
            .field("client_id", &self.client_id)
            .field("connect_timeout", &self.connect_timeout)
            .field("nodelay", &self.nodelay)
            .field("forward_agent", &self.forward_agent)
            .finish_non_exhaustive()
    }
}

impl Ssh2ClientConfig {
    /// Create a default post-quantum-first SSHv2 client config targeting `(host, port)`.
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
            host_key_policy: HostKeyPolicy::Ask,
            known_hosts: KnownHostsStore::new(),
            known_hosts_write_path: None,
            hash_known_hosts: true,
            host_key_prompt: None,
            preferred: None,
            require_post_quantum: false,
            client_id: DEFAULT_CLIENT_ID.to_owned(),
            connect_timeout: Duration::from_secs(30),
            inactivity_timeout: None,
            keepalive_interval: None,
            keepalive_max: 3,
            nodelay: true,
            window_size: 2 * 1024 * 1024,
            maximum_packet_size: 32 * 1024,
            channel_buffer_size: 256,
            forward_agent: None,
            require_agent_session_bind: false,
            allow_manual_agent_channels: false,
            allow_x11_forwarding: false,
        }
    }

    /// Build an [`Ssh2ClientConfig`] from a resolved OpenSSH / OxSSH host configuration.
    pub fn from_resolved(resolved: &ResolvedHostConfig) -> Result<Self> {
        let mut store = KnownHostsStore::new();
        for p in &resolved.user_known_hosts_files {
            if p != Path::new("/dev/null") && p != Path::new("none") {
                store.load_file(p)?;
            }
        }
        for p in &resolved.global_known_hosts_files {
            if p != Path::new("/dev/null") && p != Path::new("none") {
                store.load_file(p)?;
            }
        }

        let write_path = resolved
            .user_known_hosts_files
            .first()
            .filter(|p| *p != Path::new("/dev/null") && *p != Path::new("none"))
            .cloned();

        let has_ca = store
            .entries()
            .iter()
            .any(|e| e.marker == KnownHostMarker::CertAuthority);
        let base_pref = preferred_algorithms(resolved.require_post_quantum, has_ca);
        let (preferred, warnings, errors) = crate::kex::resolve_compat_overrides(base_pref, &resolved.compat_options);
        for message in warnings { tracing::warn!(%message, "SSH2 configuration"); }
        for message in errors { tracing::error!(%message, "SSH2 configuration"); }

        let forward_agent = match &resolved.forward_agent {
            ForwardAgent::No => None,
            ForwardAgent::Yes => Some(AgentConnectSpec::Env),
            ForwardAgent::Path(p) => Some(AgentConnectSpec::Path(p.clone())),
            ForwardAgent::EnvVar(var) => std::env::var_os(var)
                .map(|v| AgentConnectSpec::Path(PathBuf::from(v)))
                .or(Some(AgentConnectSpec::Env)),
        };

        let host_key_name = resolved
            .host_key_alias
            .clone()
            .unwrap_or_else(|| resolved.hostname.clone());

        let mut cfg = Self::new(host_key_name, resolved.port);
        cfg.host_key_policy = host_key_policy_from_config(resolved.strict_host_key_checking);
        cfg.known_hosts = store;
        cfg.known_hosts_write_path = write_path;
        cfg.hash_known_hosts = resolved.hash_known_hosts;
        cfg.preferred = Some(preferred);
        cfg.require_post_quantum = resolved.require_post_quantum;
        cfg.connect_timeout = Duration::from_secs(resolved.connect_timeout_secs.unwrap_or(30));
        cfg.keepalive_interval = if resolved.server_alive_interval_secs > 0 {
            Some(Duration::from_secs(resolved.server_alive_interval_secs))
        } else {
            None
        };
        cfg.keepalive_max = resolved.server_alive_count_max as usize;
        cfg.forward_agent = forward_agent;
        cfg.allow_x11_forwarding = resolved.forward_x11;
        Ok(cfg)
    }

    fn effective_preferred(&self) -> Preferred {
        if let Some(ref pref) = self.preferred {
            pref.clone()
        } else {
            let has_ca = self
                .known_hosts
                .entries()
                .iter()
                .any(|e| e.marker == KnownHostMarker::CertAuthority);
            preferred_algorithms(self.require_post_quantum, has_ca)
        }
    }

    fn to_russh_config(&self) -> Result<Arc<client::Config>> {
        let mut preferred = self.effective_preferred();
        if self.require_post_quantum {
            crate::kex::require_pq_kex(&mut preferred)?;
        }
        Ok(Arc::new(client::Config {
            client_id: SshId::Standard(Cow::Owned(self.client_id.clone())),
            window_size: self.window_size,
            maximum_packet_size: self.maximum_packet_size,
            channel_buffer_size: self.channel_buffer_size,
            preferred,
            inactivity_timeout: self.inactivity_timeout,
            keepalive_interval: self.keepalive_interval,
            keepalive_max: self.keepalive_max,
            nodelay: self.nodelay,
            ..client::Config::default()
        }))
    }
}

/// In-memory private key identity with optional OpenSSH user certificate.
#[derive(Clone)]
pub struct InMemoryIdentity {
    pub private_key: PrivateKey,
    pub certificate: Option<Certificate>,
}

impl fmt::Debug for InMemoryIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InMemoryIdentity")
            .field("algorithm", &self.private_key.algorithm())
            .field("has_certificate", &self.certificate.is_some())
            .finish()
    }
}

impl InMemoryIdentity {
    pub fn key(private_key: PrivateKey) -> Self {
        Self {
            private_key,
            certificate: None,
        }
    }

    pub fn with_certificate(private_key: PrivateKey, certificate: Certificate) -> Self {
        Self {
            private_key,
            certificate: Some(certificate),
        }
    }
}

/// Full OpenSSH-style client authentication configuration.
#[derive(Clone)]
pub struct Ssh2AuthConfig {
    pub username: String,
    pub pubkey_auth: bool,
    pub try_agent: bool,
    pub agent: AgentConnectSpec,
    pub identities_only: bool,
    pub in_memory_keys: Vec<InMemoryIdentity>,
    pub identity_files: Vec<PathBuf>,
    pub certificate_files: Vec<PathBuf>,
    pub passphrase_provider: Option<PassphraseCallback>,
    pub password_auth: bool,
    pub password: Option<Zeroizing<String>>,
    pub password_provider: Option<PasswordCallback>,
    pub kbd_interactive_auth: bool,
    pub kbd_interactive_submethods: Option<String>,
    pub kbd_interactive_handler: Option<KbdInteractiveCallback>,
    pub allow_none_auth: bool,
    pub batch_mode: bool,
}

impl fmt::Debug for Ssh2AuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ssh2AuthConfig")
            .field("username", &self.username)
            .field("pubkey_auth", &self.pubkey_auth)
            .field("try_agent", &self.try_agent)
            .field("identities_only", &self.identities_only)
            .field("in_memory_keys", &self.in_memory_keys.len())
            .field("identity_files", &self.identity_files.len())
            .field("password_auth", &self.password_auth)
            .field("kbd_interactive_auth", &self.kbd_interactive_auth)
            .field("batch_mode", &self.batch_mode)
            .finish_non_exhaustive()
    }
}

impl Ssh2AuthConfig {
    /// Minimal auth config for `username` with public key + agent enabled.
    pub fn new(username: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            pubkey_auth: true,
            try_agent: true,
            agent: AgentConnectSpec::Env,
            identities_only: false,
            in_memory_keys: Vec::new(),
            identity_files: Vec::new(),
            certificate_files: Vec::new(),
            passphrase_provider: None,
            password_auth: true,
            password: None,
            password_provider: None,
            kbd_interactive_auth: true,
            kbd_interactive_submethods: None,
            kbd_interactive_handler: None,
            allow_none_auth: false,
            batch_mode: false,
        }
    }

    /// Auth config using a single in-memory private key (disables agent and password prompts).
    pub fn with_private_key(username: impl Into<String>, private_key: PrivateKey) -> Self {
        let mut cfg = Self::new(username);
        cfg.try_agent = false;
        cfg.password_auth = false;
        cfg.kbd_interactive_auth = false;
        cfg.in_memory_keys.push(InMemoryIdentity::key(private_key));
        cfg
    }

    /// Auth config using an in-memory private key + OpenSSH user certificate.
    pub fn with_certificate(
        username: impl Into<String>,
        private_key: PrivateKey,
        certificate: Certificate,
    ) -> Self {
        let mut cfg = Self::new(username);
        cfg.try_agent = false;
        cfg.password_auth = false;
        cfg.kbd_interactive_auth = false;
        cfg.in_memory_keys
            .push(InMemoryIdentity::with_certificate(private_key, certificate));
        cfg
    }

    /// Auth config using a password only.
    pub fn with_password(username: impl Into<String>, password: impl Into<String>) -> Self {
        let mut cfg = Self::new(username);
        cfg.pubkey_auth = false;
        cfg.try_agent = false;
        cfg.kbd_interactive_auth = false;
        cfg.password_auth = true;
        cfg.password = Some(Zeroizing::new(password.into()));
        cfg
    }

    /// Construct from a resolved OpenSSH / OxSSH host configuration.
    pub fn from_resolved(resolved: &ResolvedHostConfig) -> Self {
        let (try_agent, agent) = match &resolved.identity_agent {
            IdentityAgent::Disabled => (false, AgentConnectSpec::Env),
            IdentityAgent::Default | IdentityAgent::SshAuthSock => (true, AgentConnectSpec::Env),
            IdentityAgent::Path(p) => (true, AgentConnectSpec::Path(p.clone())),
        };
        let mut cfg = Self::new(resolved.user.clone());
        cfg.pubkey_auth = !matches!(resolved.pubkey_authentication, PubkeyAuthentication::No);
        cfg.try_agent = try_agent && cfg.pubkey_auth;
        cfg.agent = agent;
        cfg.identities_only = resolved.identities_only;
        cfg.identity_files = resolved.identity_files.clone();
        cfg.certificate_files = resolved.certificate_files.clone();
        cfg.password_auth = resolved.password_authentication && !resolved.batch_mode;
        cfg.kbd_interactive_auth =
            resolved.kbd_interactive_authentication && !resolved.batch_mode;
        cfg.batch_mode = resolved.batch_mode;
        cfg
    }
}

/// Outcome of a single authentication attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthOutcome {
    Success,
    PartialSuccess { remaining_methods: Vec<MethodKind> },
    Rejected { remaining_methods: Vec<MethodKind> },
}

impl AuthOutcome {
    pub fn is_success(&self) -> bool {
        matches!(self, Self::Success)
    }

    fn from_russh(res: client::AuthResult) -> Self {
        match res {
            client::AuthResult::Success => Self::Success,
            client::AuthResult::Failure {
                remaining_methods,
                partial_success: true,
            } => Self::PartialSuccess {
                remaining_methods: remaining_methods.to_vec(),
            },
            client::AuthResult::Failure {
                remaining_methods,
                partial_success: false,
            } => Self::Rejected {
                remaining_methods: remaining_methods.to_vec(),
            },
        }
    }
}

/// Summary returned when [`Ssh2Client::authenticate`] completes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthSummary {
    pub username: String,
    pub method: String,
    pub key_fingerprint: Option<String>,
}

/// Connection handshake snapshot exposed by [`Ssh2Client::connection_info`].
#[derive(Debug, Clone)]
pub struct Ssh2ConnectionInfo {
    pub negotiated: NegotiatedAlgorithms,
    pub server_host_key: Option<PublicKey>,
    pub has_agent_session_binding: bool,
    pub remote_sshid: Option<String>,
    pub host_key_status: Option<String>,
}

/// Inbound server-opened `forwarded-tcpip` channel (from `-R`).
pub struct InboundForwardedTcpip {
    pub connected_address: String,
    pub connected_port: u16,
    pub originator_address: String,
    pub originator_port: u16,
    pub stream: ChannelStream<client::Msg>,
}

impl fmt::Debug for InboundForwardedTcpip {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InboundForwardedTcpip")
            .field("connected_address", &self.connected_address)
            .field("connected_port", &self.connected_port)
            .field("originator_address", &self.originator_address)
            .field("originator_port", &self.originator_port)
            .finish()
    }
}

/// Inbound server-opened `forwarded-streamlocal@openssh.com` channel (from `-R` Unix socket).
pub struct InboundForwardedStreamLocal {
    pub socket_path: String,
    pub stream: ChannelStream<client::Msg>,
}

impl fmt::Debug for InboundForwardedStreamLocal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InboundForwardedStreamLocal")
            .field("socket_path", &self.socket_path)
            .finish()
    }
}

/// Inbound server-opened `auth-agent@openssh.com` channel (when manually handled).
pub struct InboundAgentChannel {
    pub stream: ChannelStream<client::Msg>,
    pub session_binding: Option<AgentSessionBinding>,
}

/// Inbound server-opened `x11` channel.
pub struct InboundX11Channel {
    pub originator_address: String,
    pub originator_port: u16,
    pub stream: ChannelStream<client::Msg>,
}

/// Events yielded from an [`Ssh2SessionChannel`].
#[derive(Debug, Clone)]
pub enum SessionChannelEvent {
    Stdout(Bytes),
    Stderr(Bytes),
    ExtendedData {
        ext: u32,
        data: Bytes,
    },
    Eof,
    ExitStatus(u32),
    ExitSignal {
        signal: Sig,
        core_dumped: bool,
        error_message: String,
        lang_tag: String,
    },
    Success,
    Failure,
    WindowAdjusted(u32),
    Closed,
}

impl SessionChannelEvent {
    fn from_channel_msg(msg: ChannelMsg) -> Option<Self> {
        match msg {
            ChannelMsg::Data { data } => Some(Self::Stdout(data)),
            ChannelMsg::ExtendedData { data, ext: 1 } => Some(Self::Stderr(data)),
            ChannelMsg::ExtendedData { data, ext } => Some(Self::ExtendedData { ext, data }),
            ChannelMsg::Eof => Some(Self::Eof),
            ChannelMsg::ExitStatus { exit_status } => Some(Self::ExitStatus(exit_status)),
            ChannelMsg::ExitSignal {
                signal_name,
                core_dumped,
                error_message,
                lang_tag,
            } => Some(Self::ExitSignal {
                signal: signal_name,
                core_dumped,
                error_message,
                lang_tag,
            }),
            ChannelMsg::Success => Some(Self::Success),
            ChannelMsg::Failure => Some(Self::Failure),
            ChannelMsg::WindowAdjusted { new_size } => Some(Self::WindowAdjusted(new_size)),
            ChannelMsg::Close => Some(Self::Closed),
            _ => None,
        }
    }
}

/// Captured output from [`Ssh2Client::exec_capture`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub exit_status: Option<u32>,
    pub exit_signal: Option<String>,
}

/// Ergonomic wrapper around a client SSHv2 `"session"` channel.
pub struct Ssh2SessionChannel {
    inner: Channel<client::Msg>,
}

impl fmt::Debug for Ssh2SessionChannel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ssh2SessionChannel")
            .field("id", &self.inner.id())
            .finish()
    }
}

impl Ssh2SessionChannel {
    pub fn id(&self) -> ChannelId {
        self.inner.id()
    }

    pub async fn request_pty(
        &self,
        term: &str,
        window: WindowSize,
        modes: &[(Pty, u32)],
        want_reply: bool,
    ) -> Result<()> {
        self.inner
            .request_pty(
                want_reply,
                term,
                window.cols,
                window.rows,
                window.pixel_width,
                window.pixel_height,
                modes,
            )
            .await
            .map_err(map_russh_error)
    }

    pub async fn set_env(&self, name: &str, value: &str, want_reply: bool) -> Result<()> {
        self.inner
            .set_env(want_reply, name, value)
            .await
            .map_err(map_russh_error)
    }

    pub async fn request_agent_forwarding(&self, want_reply: bool) -> Result<()> {
        self.inner
            .agent_forward(want_reply)
            .await
            .map_err(map_russh_error)
    }

    pub async fn request_x11_forwarding(
        &self,
        single_connection: bool,
        auth_protocol: &str,
        auth_cookie: &str,
        screen_number: u32,
        want_reply: bool,
    ) -> Result<()> {
        self.inner
            .request_x11(
                want_reply,
                single_connection,
                auth_protocol,
                auth_cookie,
                screen_number,
            )
            .await
            .map_err(map_russh_error)
    }

    pub async fn exec(&self, command: impl Into<Vec<u8>>, want_reply: bool) -> Result<()> {
        self.inner
            .exec(want_reply, command)
            .await
            .map_err(map_russh_error)
    }

    pub async fn request_shell(&self, want_reply: bool) -> Result<()> {
        self.inner
            .request_shell(want_reply)
            .await
            .map_err(map_russh_error)
    }

    pub async fn request_subsystem(
        &self,
        name: impl Into<String>,
        want_reply: bool,
    ) -> Result<()> {
        self.inner
            .request_subsystem(want_reply, name)
            .await
            .map_err(map_russh_error)
    }

    pub async fn window_change(&self, window: WindowSize) -> Result<()> {
        self.inner
            .window_change(
                window.cols,
                window.rows,
                window.pixel_width,
                window.pixel_height,
            )
            .await
            .map_err(map_russh_error)
    }

    pub async fn signal(&self, sig: Sig) -> Result<()> {
        self.inner.signal(sig).await.map_err(map_russh_error)
    }

    pub async fn write_stdin(&self, data: impl Into<Bytes>) -> Result<()> {
        self.inner
            .data_bytes(data)
            .await
            .map_err(map_russh_error)
    }

    pub async fn eof(&self) -> Result<()> {
        self.inner.eof().await.map_err(map_russh_error)
    }

    pub async fn close(&self) -> Result<()> {
        self.inner.close().await.map_err(map_russh_error)
    }

    /// Receive the next session event (`Stdout`, `Stderr`, `ExitStatus`, `Eof`, `Closed`, etc.).
    pub async fn next_event(&mut self) -> Option<SessionChannelEvent> {
        loop {
            let msg = self.inner.wait().await?;
            if let Some(ev) = SessionChannelEvent::from_channel_msg(msg) {
                return Some(ev);
            }
        }
    }

    /// Split into independent reader and writer halves for lock-free concurrent I/O.
    pub fn split(self) -> (Ssh2SessionReader, Ssh2SessionWriter) {
        let (read_half, write_half) = self.inner.split();
        (
            Ssh2SessionReader { inner: read_half },
            Ssh2SessionWriter { inner: write_half },
        )
    }

    /// Convert into a bidirectional `AsyncRead + AsyncWrite` byte stream (e.g. for SFTP).
    pub fn into_stream(self) -> ChannelStream<client::Msg> {
        self.inner.into_stream()
    }

    /// Unwrap the underlying `russh::Channel`.
    pub fn into_inner(self) -> Channel<client::Msg> {
        self.inner
    }
}

/// Read half of a split [`Ssh2SessionChannel`].
pub struct Ssh2SessionReader {
    inner: russh::ChannelReadHalf,
}

impl Ssh2SessionReader {
    pub async fn next_event(&mut self) -> Option<SessionChannelEvent> {
        loop {
            let msg = self.inner.wait().await?;
            if let Some(ev) = SessionChannelEvent::from_channel_msg(msg) {
                return Some(ev);
            }
        }
    }
}

/// Write/control half of a split [`Ssh2SessionChannel`].
pub struct Ssh2SessionWriter {
    inner: russh::ChannelWriteHalf<client::Msg>,
}

impl Ssh2SessionWriter {
    pub fn id(&self) -> ChannelId {
        self.inner.id()
    }

    pub async fn write_stdin(&self, data: impl Into<Bytes>) -> Result<()> {
        self.inner.data_bytes(data).await.map_err(map_russh_error)
    }

    pub async fn window_change(&self, window: WindowSize) -> Result<()> {
        self.inner
            .window_change(
                window.cols,
                window.rows,
                window.pixel_width,
                window.pixel_height,
            )
            .await
            .map_err(map_russh_error)
    }

    pub async fn signal(&self, sig: Sig) -> Result<()> {
        self.inner.signal(sig).await.map_err(map_russh_error)
    }

    pub async fn eof(&self) -> Result<()> {
        self.inner.eof().await.map_err(map_russh_error)
    }

    pub async fn close(&self) -> Result<()> {
        self.inner.close().await.map_err(map_russh_error)
    }
}

/// Active remote TCP port forward (`-R`) registered with the server.
pub struct RemoteTcpipForward {
    client: Ssh2Client,
    bind_host: String,
    bound_port: u16,
    inbound_rx: mpsc::Receiver<InboundForwardedTcpip>,
}

impl RemoteTcpipForward {
    pub fn bind_host(&self) -> &str {
        &self.bind_host
    }

    pub fn bound_port(&self) -> u16 {
        self.bound_port
    }

    /// Receive the next inbound forwarded TCP connection from the server.
    pub async fn accept(&mut self) -> Option<InboundForwardedTcpip> {
        self.inbound_rx.recv().await
    }

    /// Consume this handle and yield the underlying `mpsc::Receiver`.
    pub fn into_receiver(self) -> mpsc::Receiver<InboundForwardedTcpip> {
        self.inbound_rx
    }

    /// Cancel the remote forwarding listener on the server.
    pub async fn cancel(self) -> Result<()> {
        self.client
            .cancel_remote_tcpip(&self.bind_host, self.bound_port)
            .await
    }
}

/// Active remote Unix domain socket forward (`-R`) registered with the server.
pub struct RemoteStreamLocalForward {
    client: Ssh2Client,
    socket_path: String,
    inbound_rx: mpsc::Receiver<InboundForwardedStreamLocal>,
}

impl RemoteStreamLocalForward {
    pub fn socket_path(&self) -> &str {
        &self.socket_path
    }

    pub async fn accept(&mut self) -> Option<InboundForwardedStreamLocal> {
        self.inbound_rx.recv().await
    }

    pub fn into_receiver(self) -> mpsc::Receiver<InboundForwardedStreamLocal> {
        self.inbound_rx
    }

    pub async fn cancel(self) -> Result<()> {
        self.client
            .cancel_remote_streamlocal(&self.socket_path)
            .await
    }
}

// ============================================================================
// Internal lock-free Handler + InboundRouterActor + ClientActor
// ============================================================================

#[derive(Debug, Clone)]
struct HandshakeInfo {
    negotiated: NegotiatedAlgorithms,
    server_host_key: Option<PublicKey>,
    remote_sshid: Option<String>,
    host_key_status: Option<String>,
}

enum InboundChannelEvent {
    ForwardedTcpip {
        connected_address: String,
        connected_port: u16,
        originator_address: String,
        originator_port: u16,
        channel: Channel<client::Msg>,
        reply: client::ChannelOpenHandle,
    },
    ForwardedStreamLocal {
        socket_path: String,
        channel: Channel<client::Msg>,
        reply: client::ChannelOpenHandle,
    },
    AgentForward {
        channel: Channel<client::Msg>,
        reply: client::ChannelOpenHandle,
    },
    X11 {
        originator_address: String,
        originator_port: u16,
        channel: Channel<client::Msg>,
        reply: client::ChannelOpenHandle,
    },
}

enum RouterCmd {
    SetSessionBinding(Option<AgentSessionBinding>),
    RegisterTcpip {
        bind_host: String,
        port: u16,
        tx: mpsc::Sender<InboundForwardedTcpip>,
        ack: oneshot::Sender<()>,
    },
    BeginEphemeralTcpip {
        ack: oneshot::Sender<()>,
    },
    FinishEphemeralTcpip {
        bind_host: String,
        bound_port: Option<u16>,
        tx: Option<mpsc::Sender<InboundForwardedTcpip>>,
        ack: oneshot::Sender<()>,
    },
    UnregisterTcpip {
        bind_host: String,
        port: u16,
        ack: oneshot::Sender<()>,
    },
    RegisterStreamLocal {
        socket_path: String,
        tx: mpsc::Sender<InboundForwardedStreamLocal>,
        ack: oneshot::Sender<()>,
    },
    UnregisterStreamLocal {
        socket_path: String,
        ack: oneshot::Sender<()>,
    },
    SetAgentReceiver {
        tx: mpsc::Sender<InboundAgentChannel>,
        ack: oneshot::Sender<()>,
    },
    SetX11Receiver {
        tx: mpsc::Sender<InboundX11Channel>,
        ack: oneshot::Sender<()>,
    },
}

struct PendingEphemeralTcpip {
    connected_address: String,
    connected_port: u16,
    originator_address: String,
    originator_port: u16,
    stream: ChannelStream<client::Msg>,
}

struct InboundRouterActor {
    tcpip_routes: HashMap<(String, u16), mpsc::Sender<InboundForwardedTcpip>>,
    pending_ephemeral_count: usize,
    pending_ephemeral_channels: Vec<PendingEphemeralTcpip>,
    streamlocal_routes: HashMap<String, mpsc::Sender<InboundForwardedStreamLocal>>,
    forward_agent: Option<AgentConnectSpec>,
    require_agent_session_bind: bool,
    agent_session_binding: Option<AgentSessionBinding>,
    custom_agent_tx: Option<mpsc::Sender<InboundAgentChannel>>,
    x11_tx: Option<mpsc::Sender<InboundX11Channel>>,
}

impl InboundRouterActor {
    fn spawn(
        forward_agent: Option<AgentConnectSpec>,
        require_agent_session_bind: bool,
        inbound_rx: mpsc::Receiver<InboundChannelEvent>,
    ) -> mpsc::Sender<RouterCmd> {
        let (cmd_tx, cmd_rx) = mpsc::channel(64);
        let actor = Self {
            tcpip_routes: HashMap::new(),
            pending_ephemeral_count: 0,
            pending_ephemeral_channels: Vec::new(),
            streamlocal_routes: HashMap::new(),
            forward_agent,
            require_agent_session_bind,
            agent_session_binding: None,
            custom_agent_tx: None,
            x11_tx: None,
        };
        tokio::spawn(actor.run(inbound_rx, cmd_rx));
        cmd_tx
    }

    async fn run(
        mut self,
        mut inbound_rx: mpsc::Receiver<InboundChannelEvent>,
        mut cmd_rx: mpsc::Receiver<RouterCmd>,
    ) {
        let mut inbound_closed = false;
        let mut cmd_closed = false;

        while !(inbound_closed && cmd_closed) {
            tokio::select! {
                biased;

                maybe_cmd = cmd_rx.recv(), if !cmd_closed => {
                    match maybe_cmd {
                        Some(cmd) => self.handle_cmd(cmd),
                        None => cmd_closed = true,
                    }
                }

                maybe_ev = inbound_rx.recv(), if !inbound_closed => {
                    match maybe_ev {
                        Some(ev) => self.handle_inbound(ev).await,
                        None => inbound_closed = true,
                    }
                }
            }
        }
    }

    fn find_tcpip_sender(
        &self,
        connected_address: &str,
        connected_port: u16,
    ) -> Option<mpsc::Sender<InboundForwardedTcpip>> {
        let norm = normalize_bind_host(connected_address);
        if let Some(tx) = self.tcpip_routes.get(&(norm.clone(), connected_port)) {
            return Some(tx.clone());
        }
        // Fallback: match wildcard bind ("", "0.0.0.0", "::", "localhost") on the same port.
        let mut port_matches = self
            .tcpip_routes
            .iter()
            .filter(|((h, p), _)| *p == connected_port && is_compatible_bind_host(h, &norm))
            .map(|(_, tx)| tx.clone());
        if let Some(first) = port_matches.next() {
            return Some(first);
        }
        // Final fallback: unique listener bound to this port regardless of address alias.
        let all_on_port: Vec<_> = self
            .tcpip_routes
            .iter()
            .filter(|((_, p), _)| *p == connected_port)
            .map(|(_, tx)| tx.clone())
            .collect();
        if all_on_port.len() == 1 {
            return all_on_port.into_iter().next();
        }
        None
    }

    fn handle_cmd(&mut self, cmd: RouterCmd) {
        match cmd {
            RouterCmd::SetSessionBinding(binding) => {
                self.agent_session_binding = binding;
            }
            RouterCmd::RegisterTcpip {
                bind_host,
                port,
                tx,
                ack,
            } => {
                self.tcpip_routes
                    .insert((normalize_bind_host(&bind_host), port), tx);
                let _ = ack.send(());
            }
            RouterCmd::BeginEphemeralTcpip { ack } => {
                self.pending_ephemeral_count = self.pending_ephemeral_count.saturating_add(1);
                let _ = ack.send(());
            }
            RouterCmd::FinishEphemeralTcpip {
                bind_host,
                bound_port,
                tx,
                ack,
            } => {
                self.pending_ephemeral_count = self.pending_ephemeral_count.saturating_sub(1);
                if let (Some(port), Some(tx)) = (bound_port, tx) {
                    let norm = normalize_bind_host(&bind_host);
                    self.tcpip_routes.insert((norm, port), tx);
                }
                // Flush any channels buffered while ephemeral bind was in flight.
                let buffered = std::mem::take(&mut self.pending_ephemeral_channels);
                for item in buffered {
                    if let Some(target_tx) =
                        self.find_tcpip_sender(&item.connected_address, item.connected_port)
                    {
                        let _ = target_tx.try_send(InboundForwardedTcpip {
                            connected_address: item.connected_address,
                            connected_port: item.connected_port,
                            originator_address: item.originator_address,
                            originator_port: item.originator_port,
                            stream: item.stream,
                        });
                    } else if self.pending_ephemeral_count > 0 {
                        self.pending_ephemeral_channels.push(item);
                    }
                }
                let _ = ack.send(());
            }
            RouterCmd::UnregisterTcpip {
                bind_host,
                port,
                ack,
            } => {
                self.tcpip_routes
                    .remove(&(normalize_bind_host(&bind_host), port));
                let _ = ack.send(());
            }
            RouterCmd::RegisterStreamLocal {
                socket_path,
                tx,
                ack,
            } => {
                self.streamlocal_routes.insert(socket_path, tx);
                let _ = ack.send(());
            }
            RouterCmd::UnregisterStreamLocal { socket_path, ack } => {
                self.streamlocal_routes.remove(&socket_path);
                let _ = ack.send(());
            }
            RouterCmd::SetAgentReceiver { tx, ack } => {
                self.custom_agent_tx = Some(tx);
                let _ = ack.send(());
            }
            RouterCmd::SetX11Receiver { tx, ack } => {
                self.x11_tx = Some(tx);
                let _ = ack.send(());
            }
        }
    }

    async fn handle_inbound(&mut self, ev: InboundChannelEvent) {
        match ev {
            InboundChannelEvent::ForwardedTcpip {
                connected_address,
                connected_port,
                originator_address,
                originator_port,
                channel,
                reply,
            } => {
                if let Some(tx) = self.find_tcpip_sender(&connected_address, connected_port) {
                    reply.accept().await;
                    let inbound = InboundForwardedTcpip {
                        connected_address,
                        connected_port,
                        originator_address,
                        originator_port,
                        stream: channel.into_stream(),
                    };
                    if tx.try_send(inbound).is_err() {
                        warn!(
                            port = connected_port,
                            "dropped forwarded-tcpip channel: receiver full or closed"
                        );
                    }
                } else if self.pending_ephemeral_count > 0
                    && self.pending_ephemeral_channels.len() < 32
                {
                    reply.accept().await;
                    self.pending_ephemeral_channels.push(PendingEphemeralTcpip {
                        connected_address,
                        connected_port,
                        originator_address,
                        originator_port,
                        stream: channel.into_stream(),
                    });
                } else {
                    reply
                        .reject(ChannelOpenFailure::AdministrativelyProhibited)
                        .await;
                }
            }
            InboundChannelEvent::ForwardedStreamLocal {
                socket_path,
                channel,
                reply,
            } => {
                if let Some(tx) = self.streamlocal_routes.get(&socket_path).cloned() {
                    reply.accept().await;
                    let inbound = InboundForwardedStreamLocal {
                        socket_path,
                        stream: channel.into_stream(),
                    };
                    if tx.try_send(inbound).is_err() {
                        warn!("dropped forwarded-streamlocal channel: receiver full or closed");
                    }
                } else {
                    reply
                        .reject(ChannelOpenFailure::AdministrativelyProhibited)
                        .await;
                }
            }
            InboundChannelEvent::AgentForward { channel, reply } => {
                if let Some(ref tx) = self.custom_agent_tx {
                    reply.accept().await;
                    let inbound = InboundAgentChannel {
                        stream: channel.into_stream(),
                        session_binding: self.agent_session_binding.clone(),
                    };
                    let _ = tx.try_send(inbound);
                } else if let Some(ref spec) = self.forward_agent {
                    reply.accept().await;
                    let spec = spec.clone();
                    let binding = self.agent_session_binding.clone();
                    let require_bind = self.require_agent_session_bind;
                    tokio::spawn(async move {
                        if let Err(e) =
                            relay_forwarded_agent(channel.into_stream(), &spec, binding.as_ref(), require_bind)
                                .await
                        {
                            debug!(error = %e, "agent forwarding relay ended");
                        }
                    });
                } else {
                    reply
                        .reject(ChannelOpenFailure::AdministrativelyProhibited)
                        .await;
                }
            }
            InboundChannelEvent::X11 {
                originator_address,
                originator_port,
                channel,
                reply,
            } => {
                if let Some(ref tx) = self.x11_tx {
                    reply.accept().await;
                    let _ = tx.try_send(InboundX11Channel {
                        originator_address,
                        originator_port,
                        stream: channel.into_stream(),
                    });
                } else {
                    reply
                        .reject(ChannelOpenFailure::AdministrativelyProhibited)
                        .await;
                }
            }
        }
    }
}

async fn relay_forwarded_agent(
    mut ssh_stream: ChannelStream<client::Msg>,
    spec: &AgentConnectSpec,
    session_binding: Option<&AgentSessionBinding>,
    require_bind: bool,
) -> Result<()> {
    let mut agent = connect_agent_client(spec).await?;
    if let Some(binding) = session_binding {
        match agent.bind_session(binding, true).await {
            Ok(()) => {
                debug!("bound forwarded ssh-agent session via session-bind@openssh.com");
            }
            Err(e) => {
                if require_bind {
                    return Err(OxError::AuthFailed(format!(
                        "ssh-agent refused required session-bind@openssh.com: {e}"
                    )));
                }
                debug!(
                    error = %e,
                    "ssh-agent did not support session-bind@openssh.com for forwarding; continuing"
                );
            }
        }
    }
    let mut agent_stream = agent.into_inner();
    let _ = tokio::io::copy_bidirectional(&mut ssh_stream, &mut agent_stream).await;
    Ok(())
}

fn normalize_bind_host(host: &str) -> String {
    host.trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host.trim())
        .to_ascii_lowercase()
}

fn is_compatible_bind_host(registered: &str, reported: &str) -> bool {
    if registered == reported {
        return true;
    }
    if matches!(registered, "" | "*" | "0.0.0.0" | "::") {
        return true;
    }
    matches!(
        (registered, reported),
        ("localhost", "127.0.0.1" | "::1") | ("127.0.0.1" | "::1", "localhost")
    )
}

/// Internal `russh::client::Handler` owned exclusively by the `russh` session task.
struct OxClientHandler {
    host: String,
    port: u16,
    host_key_policy: HostKeyPolicy,
    known_hosts: KnownHostsStore,
    known_hosts_write_path: Option<PathBuf>,
    hash_known_hosts: bool,
    host_key_prompt: Option<HostKeyPromptFn>,
    require_post_quantum: bool,
    allow_agent_forward: bool,
    allow_x11_forward: bool,
    verified_host_key: Option<PublicKey>,
    host_key_status: Option<String>,
    host_key_error_tx: Option<oneshot::Sender<OxError>>,
    handshake_tx: watch::Sender<Option<HandshakeInfo>>,
    banner_tx: watch::Sender<Option<String>>,
    disconnect_tx: watch::Sender<Option<String>>,
    inbound_tx: mpsc::Sender<InboundChannelEvent>,
}

impl OxClientHandler {
    fn record_host_key_error(&mut self, err: OxError) {
        if let Some(tx) = self.host_key_error_tx.take() {
            let _ = tx.send(err);
        }
    }
}

impl client::Handler for OxClientHandler {
    type Error = russh::Error;

    async fn auth_banner(
        &mut self,
        banner: &str,
        _session: &mut client::Session,
    ) -> std::result::Result<(), Self::Error> {
        self.banner_tx.send_replace(Some(banner.to_owned()));
        Ok(())
    }

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        let presented: PublicKey = match server_public_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key.clone(),
            PublicKeyOrCertificate::Certificate(cert) => {
                PublicKey::new(KeyData::Certificate(Box::new(cert.clone())), cert.comment())
            }
        };

        let verify_result = self.known_hosts.verify(&self.host, self.port, &presented);
        let decision = self.host_key_policy.evaluate(&verify_result);
        let alg = presented.algorithm().to_string();
        let fp = ssh_fingerprint_sha256(&presented);

        match decision {
            HostPolicyDecision::Allow => {
                let status = match verify_result {
                    HostVerifyResult::Trusted => {
                        format!("known and matches the {alg} host key")
                    }
                    HostVerifyResult::Unknown => format!(
                        "accepted without verification (StrictHostKeyChecking={:?})",
                        self.host_key_policy
                    ),
                    _ => format!("accepted under policy {:?}", self.host_key_policy),
                };
                debug!(
                    target: "oxssh_diag::d2",
                    "SSHv2 server host key: {} {} ({})",
                    alg,
                    fp,
                    status
                );
                self.verified_host_key = Some(presented);
                self.host_key_status = Some(status);
                Ok(true)
            }
            HostPolicyDecision::AllowAndPersist => {
                let mut persisted_note = String::new();
                if let Some(ref path) = self.known_hosts_write_path {
                    match append_known_host(
                        path,
                        &self.host,
                        self.port,
                        &presented,
                        self.hash_known_hosts,
                    ) {
                        Ok(()) => {
                            persisted_note = format!(" and added to {}", path.display());
                        }
                        Err(e) => {
                            warn!(path = %path.display(), error = %e, "failed to persist known_hosts entry");
                        }
                    }
                }
                let status = format!(
                    "accepted (StrictHostKeyChecking={:?}){persisted_note}",
                    self.host_key_policy
                );
                debug!(
                    target: "oxssh_diag::d2",
                    "SSHv2 server host key: {} {} ({})",
                    alg,
                    fp,
                    status
                );
                self.verified_host_key = Some(presented);
                self.host_key_status = Some(status);
                Ok(true)
            }
            HostPolicyDecision::PromptUser => {
                let approved = if let Some(ref prompt_fn) = self.host_key_prompt {
                    let info = HostKeyPromptInfo {
                        host: self.host.clone(),
                        port: self.port,
                        key_type: alg.clone(),
                        fingerprint_sha256: fp.clone(),
                        public_key: presented.clone(),
                    };
                    prompt_fn(info).await
                } else {
                    false
                };

                if approved {
                    let mut persisted_note = String::new();
                    if let Some(ref path) = self.known_hosts_write_path {
                        match append_known_host(
                            path,
                            &self.host,
                            self.port,
                            &presented,
                            self.hash_known_hosts,
                        ) {
                            Ok(()) => {
                                persisted_note = format!(" and added to {}", path.display());
                            }
                            Err(e) => {
                                warn!(path = %path.display(), error = %e, "failed to persist known_hosts entry");
                            }
                        }
                    }
                    let status = format!("accepted by user prompt{persisted_note}");
                    debug!(
                        target: "oxssh_diag::d2",
                        "SSHv2 server host key: {} {} ({})",
                        alg,
                        fp,
                        status
                    );
                    self.verified_host_key = Some(presented);
                    self.host_key_status = Some(status);
                    Ok(true)
                } else {
                    debug!(
                        target: "oxssh_diag::d1",
                        "Host key verification failed for {}:{} ({} {}): user declined or non-interactive",
                        self.host,
                        self.port,
                        alg,
                        fp
                    );
                    self.record_host_key_error(OxError::HostKeyMismatch(format!(
                        "host key verification failed for {}:{} (fingerprint {})",
                        self.host, self.port, fp
                    )));
                    Ok(false)
                }
            }
            HostPolicyDecision::Reject(reason) => {
                debug!(
                    target: "oxssh_diag::d1",
                    "Host key verification failed for {}:{} ({} {}): {}",
                    self.host,
                    self.port,
                    alg,
                    fp,
                    reason
                );
                self.record_host_key_error(OxError::HostKeyMismatch(reason));
                Ok(false)
            }
        }
    }

    async fn kex_done(
        &mut self,
        _shared_secret: Option<&[u8]>,
        names: &russh::Names,
        session: &mut client::Session,
    ) -> std::result::Result<(), Self::Error> {
        if self.require_post_quantum && !is_post_quantum_kex(&names.kex) {
            self.record_host_key_error(OxError::Crypto(format!(
                "server negotiated non-post-quantum KEX '{}', violating require_post_quantum",
                names.kex.as_ref()
            )));
            return Err(russh::Error::Kex);
        }
        let remote_raw = String::from_utf8_lossy(session.remote_sshid())
            .trim()
            .to_owned();
        let remote_sshid = (!remote_raw.is_empty()).then_some(remote_raw);
        let negotiated = NegotiatedAlgorithms::from_russh_names(names);
        debug!(
            target: "oxssh_diag::d2",
            "SSHv2 KEX done: remote={} kex={} hostkey={} cipher={}/{} mac={}/{} strict_kex={} pq={}",
            remote_sshid.as_deref().unwrap_or("unknown"),
            negotiated.kex,
            negotiated.host_key_algorithm,
            negotiated.client_to_server_cipher,
            negotiated.server_to_client_cipher,
            negotiated.client_to_server_mac,
            negotiated.server_to_client_mac,
            if negotiated.strict_kex { "yes" } else { "no" },
            if negotiated.is_post_quantum { "yes" } else { "no" },
        );
        let info = HandshakeInfo {
            negotiated,
            server_host_key: self.verified_host_key.clone(),
            remote_sshid,
            host_key_status: self.host_key_status.clone(),
        };
        self.handshake_tx.send_replace(Some(info));
        Ok(())
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: Channel<client::Msg>,
        connected_address: &str,
        connected_port: u32,
        originator_address: &str,
        originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> std::result::Result<(), Self::Error> {
        let Ok(cport) = u16::try_from(connected_port) else {
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        };
        let oport = u16::try_from(originator_port).unwrap_or(0);
        let ev = InboundChannelEvent::ForwardedTcpip {
            connected_address: connected_address.to_owned(),
            connected_port: cport,
            originator_address: originator_address.to_owned(),
            originator_port: oport,
            channel,
            reply,
        };
        if self.inbound_tx.send(ev).await.is_err() {
            debug!("inbound router closed while handling forwarded-tcpip");
        }
        Ok(())
    }

    async fn server_channel_open_forwarded_streamlocal(
        &mut self,
        channel: Channel<client::Msg>,
        socket_path: &str,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> std::result::Result<(), Self::Error> {
        let ev = InboundChannelEvent::ForwardedStreamLocal {
            socket_path: socket_path.to_owned(),
            channel,
            reply,
        };
        if self.inbound_tx.send(ev).await.is_err() {
            debug!("inbound router closed while handling forwarded-streamlocal");
        }
        Ok(())
    }

    async fn server_channel_open_agent_forward(
        &mut self,
        channel: Channel<client::Msg>,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> std::result::Result<(), Self::Error> {
        if !self.allow_agent_forward {
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }
        let ev = InboundChannelEvent::AgentForward { channel, reply };
        if self.inbound_tx.send(ev).await.is_err() {
            debug!("inbound router closed while handling auth-agent@openssh.com");
        }
        Ok(())
    }

    async fn server_channel_open_x11(
        &mut self,
        channel: Channel<client::Msg>,
        originator_address: &str,
        originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> std::result::Result<(), Self::Error> {
        if !self.allow_x11_forward {
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }
        let oport = u16::try_from(originator_port).unwrap_or(0);
        let ev = InboundChannelEvent::X11 {
            originator_address: originator_address.to_owned(),
            originator_port: oport,
            channel,
            reply,
        };
        if self.inbound_tx.send(ev).await.is_err() {
            debug!("inbound router closed while handling x11");
        }
        Ok(())
    }

    async fn disconnected(
        &mut self,
        reason: client::DisconnectReason<Self::Error>,
    ) -> std::result::Result<(), Self::Error> {
        match reason {
            client::DisconnectReason::ReceivedDisconnect(info) => {
                self.disconnect_tx
                    .send_replace(Some(format!("{:?}: {}", info.reason_code, info.message)));
                Ok(())
            }
            client::DisconnectReason::Error(e) => {
                self.disconnect_tx.send_replace(Some(e.to_string()));
                Err(e)
            }
        }
    }
}

enum ClientCmd {
    AuthenticateNone {
        user: String,
        reply: oneshot::Sender<Result<AuthOutcome>>,
    },
    AuthenticatePassword {
        user: String,
        password: Zeroizing<String>,
        reply: oneshot::Sender<Result<AuthOutcome>>,
    },
    AuthenticatePrivateKey {
        user: String,
        credentials: Box<(PrivateKey, Option<Certificate>)>,
        reply: oneshot::Sender<Result<AuthOutcome>>,
    },
    AuthenticateAgent {
        user: String,
        spec: AgentConnectSpec,
        filter_keys: Option<Vec<PublicKey>>,
        reply: oneshot::Sender<Result<AuthOutcome>>,
    },
    AuthenticateKbdInteractive {
        user: String,
        submethods: Option<String>,
        callback: KbdInteractiveCallback,
        reply: oneshot::Sender<Result<AuthOutcome>>,
    },
    AuthenticateSequence {
        config: Box<Ssh2AuthConfig>,
        reply: oneshot::Sender<Result<AuthSummary>>,
    },
    OpenSession {
        reply: oneshot::Sender<Result<Channel<client::Msg>>>,
    },
    OpenDirectTcpip {
        target_host: String,
        target_port: u16,
        origin_host: String,
        origin_port: u16,
        reply: oneshot::Sender<Result<Channel<client::Msg>>>,
    },
    OpenDirectStreamLocal {
        socket_path: String,
        reply: oneshot::Sender<Result<Channel<client::Msg>>>,
    },
    TcpipForward {
        bind_host: String,
        bind_port: u16,
        reply: oneshot::Sender<Result<u16>>,
    },
    CancelTcpipForward {
        bind_host: String,
        bind_port: u16,
        reply: oneshot::Sender<Result<()>>,
    },
    StreamLocalForward {
        socket_path: String,
        reply: oneshot::Sender<Result<()>>,
    },
    CancelStreamLocalForward {
        socket_path: String,
        reply: oneshot::Sender<Result<()>>,
    },
    SendKeepalive {
        want_reply: bool,
        reply: oneshot::Sender<Result<()>>,
    },
    SendPing {
        reply: oneshot::Sender<Result<()>>,
    },
    RekeySoon {
        reply: oneshot::Sender<Result<()>>,
    },
    Disconnect {
        reason: Disconnect,
        description: String,
        reply: Option<oneshot::Sender<Result<()>>>,
    },
}

enum HandleOwner {
    Unauthenticated(client::Handle<OxClientHandler>),
    Authenticated(Arc<client::Handle<OxClientHandler>>),
    Closed,
}

impl HandleOwner {
    fn as_unauthenticated_mut(&mut self) -> Result<&mut client::Handle<OxClientHandler>> {
        match self {
            Self::Unauthenticated(h) => Ok(h),
            Self::Authenticated(_) => Err(OxError::Protocol(
                "SSH2 client is already authenticated".into(),
            )),
            Self::Closed => Err(OxError::ActorClosed("SSH2 client is disconnected".into())),
        }
    }

    fn promote_authenticated(&mut self) {
        let taken = std::mem::replace(self, Self::Closed);
        *self = match taken {
            Self::Unauthenticated(h) => Self::Authenticated(Arc::new(h)),
            Self::Authenticated(a) => Self::Authenticated(a),
            Self::Closed => Self::Closed,
        };
    }

    fn get_arc_handle(&mut self) -> Result<Arc<client::Handle<OxClientHandler>>> {
        if matches!(self, Self::Unauthenticated(_)) {
            self.promote_authenticated();
        }
        match self {
            Self::Authenticated(a) => Ok(Arc::clone(a)),
            _ => Err(OxError::ActorClosed("SSH2 client is disconnected".into())),
        }
    }
}

struct ClientActor {
    handle: HandleOwner,
    cached_rsa_hash: Option<Option<HashAlg>>,
    auth_summary_tx: watch::Sender<Option<AuthSummary>>,
}

impl ClientActor {
    fn spawn(
        handle: client::Handle<OxClientHandler>,
        auth_summary_tx: watch::Sender<Option<AuthSummary>>,
    ) -> mpsc::Sender<ClientCmd> {
        let (tx, rx) = mpsc::channel(128);
        let actor = Self {
            handle: HandleOwner::Unauthenticated(handle),
            cached_rsa_hash: None,
            auth_summary_tx,
        };
        tokio::spawn(actor.run(rx));
        tx
    }

    async fn run(mut self, mut rx: mpsc::Receiver<ClientCmd>) {
        while let Some(cmd) = rx.recv().await {
            match cmd {
                ClientCmd::AuthenticateNone { user, reply } => {
                    let res = self.do_auth_none(&user).await;
                    let _ = reply.send(res);
                }
                ClientCmd::AuthenticatePassword {
                    user,
                    password,
                    reply,
                } => {
                    let res = self.do_auth_password(&user, &password).await;
                    let _ = reply.send(res);
                }
                ClientCmd::AuthenticatePrivateKey {
                    user,
                    credentials,
                    reply,
                } => {
                    let (private_key, certificate) = *credentials;
                    let res = self
                        .do_auth_private_key(&user, private_key, certificate)
                        .await;
                    let _ = reply.send(res);
                }
                ClientCmd::AuthenticateAgent {
                    user,
                    spec,
                    filter_keys,
                    reply,
                } => {
                    let res = self
                        .do_auth_agent(&user, &spec, filter_keys.as_deref())
                        .await;
                    let _ = reply.send(res);
                }
                ClientCmd::AuthenticateKbdInteractive {
                    user,
                    submethods,
                    callback,
                    reply,
                } => {
                    let res = self
                        .do_auth_kbd_interactive(&user, submethods, &callback)
                        .await;
                    let _ = reply.send(res);
                }
                ClientCmd::AuthenticateSequence { config, reply } => {
                    let res = self.do_auth_sequence(&config).await;
                    if let Ok(ref summary) = res {
                        self.auth_summary_tx.send_replace(Some(summary.clone()));
                    }
                    let _ = reply.send(res);
                }
                ClientCmd::OpenSession { reply } => {
                    match self.handle.get_arc_handle() {
                        Ok(h) => {
                            tokio::spawn(async move {
                                let res = h.channel_open_session().await.map_err(map_russh_error);
                                let _ = reply.send(res);
                            });
                        }
                        Err(e) => {
                            let _ = reply.send(Err(e));
                        }
                    }
                }
                ClientCmd::OpenDirectTcpip {
                    target_host,
                    target_port,
                    origin_host,
                    origin_port,
                    reply,
                } => match self.handle.get_arc_handle() {
                    Ok(h) => {
                        tokio::spawn(async move {
                            let res = h
                                .channel_open_direct_tcpip(
                                    target_host,
                                    u32::from(target_port),
                                    origin_host,
                                    u32::from(origin_port),
                                )
                                .await
                                .map_err(map_russh_error);
                            let _ = reply.send(res);
                        });
                    }
                    Err(e) => {
                        let _ = reply.send(Err(e));
                    }
                },
                ClientCmd::OpenDirectStreamLocal { socket_path, reply } => {
                    match self.handle.get_arc_handle() {
                        Ok(h) => {
                            tokio::spawn(async move {
                                let res = h
                                    .channel_open_direct_streamlocal(socket_path)
                                    .await
                                    .map_err(map_russh_error);
                                let _ = reply.send(res);
                            });
                        }
                        Err(e) => {
                            let _ = reply.send(Err(e));
                        }
                    }
                }
                ClientCmd::TcpipForward {
                    bind_host,
                    bind_port,
                    reply,
                } => match self.handle.get_arc_handle() {
                    Ok(h) => {
                        tokio::spawn(async move {
                            let res = h
                                .tcpip_forward(bind_host, u32::from(bind_port))
                                .await
                                .map_err(map_russh_error)
                                .and_then(|allocated| {
                                    let effective = if bind_port == 0 {
                                        allocated
                                    } else if allocated == 0 {
                                        u32::from(bind_port)
                                    } else {
                                        allocated
                                    };
                                    u16::try_from(effective).map_err(|_| {
                                        OxError::Protocol(format!(
                                            "server allocated out-of-range port {effective}"
                                        ))
                                    })
                                });
                            let _ = reply.send(res);
                        });
                    }
                    Err(e) => {
                        let _ = reply.send(Err(e));
                    }
                },
                ClientCmd::CancelTcpipForward {
                    bind_host,
                    bind_port,
                    reply,
                } => match self.handle.get_arc_handle() {
                    Ok(h) => {
                        tokio::spawn(async move {
                            let res = h
                                .cancel_tcpip_forward(bind_host, u32::from(bind_port))
                                .await
                                .map_err(map_russh_error);
                            let _ = reply.send(res);
                        });
                    }
                    Err(e) => {
                        let _ = reply.send(Err(e));
                    }
                },
                ClientCmd::StreamLocalForward { socket_path, reply } => {
                    match self.handle.get_arc_handle() {
                        Ok(h) => {
                            tokio::spawn(async move {
                                let res = h
                                    .streamlocal_forward(socket_path)
                                    .await
                                    .map_err(map_russh_error);
                                let _ = reply.send(res);
                            });
                        }
                        Err(e) => {
                            let _ = reply.send(Err(e));
                        }
                    }
                }
                ClientCmd::CancelStreamLocalForward { socket_path, reply } => {
                    match self.handle.get_arc_handle() {
                        Ok(h) => {
                            tokio::spawn(async move {
                                let res = h
                                    .cancel_streamlocal_forward(socket_path)
                                    .await
                                    .map_err(map_russh_error);
                                let _ = reply.send(res);
                            });
                        }
                        Err(e) => {
                            let _ = reply.send(Err(e));
                        }
                    }
                }
                ClientCmd::SendKeepalive { want_reply, reply } => {
                    match self.handle.get_arc_handle() {
                        Ok(h) => {
                            tokio::spawn(async move {
                                let res = h.send_keepalive(want_reply).await.map_err(map_russh_error);
                                let _ = reply.send(res);
                            });
                        }
                        Err(e) => {
                            let _ = reply.send(Err(e));
                        }
                    }
                }
                ClientCmd::SendPing { reply } => match self.handle.get_arc_handle() {
                    Ok(h) => {
                        tokio::spawn(async move {
                            let res = h.send_ping().await.map_err(map_russh_error);
                            let _ = reply.send(res);
                        });
                    }
                    Err(e) => {
                        let _ = reply.send(Err(e));
                    }
                },
                ClientCmd::RekeySoon { reply } => match self.handle.get_arc_handle() {
                    Ok(h) => {
                        tokio::spawn(async move {
                            let res = h.rekey_soon().await.map_err(map_russh_error);
                            let _ = reply.send(res);
                        });
                    }
                    Err(e) => {
                        let _ = reply.send(Err(e));
                    }
                },
                ClientCmd::Disconnect {
                    reason,
                    description,
                    reply,
                } => {
                    let res = match std::mem::replace(&mut self.handle, HandleOwner::Closed) {
                        HandleOwner::Unauthenticated(h) => h
                            .disconnect(reason, &description, "en")
                            .await
                            .map_err(map_russh_error),
                        HandleOwner::Authenticated(h) => h
                            .disconnect(reason, &description, "en")
                            .await
                            .map_err(map_russh_error),
                        HandleOwner::Closed => Ok(()),
                    };
                    if let Some(tx) = reply {
                        let _ = tx.send(res);
                    }
                    break;
                }
            }
        }
    }

    async fn resolve_rsa_hash(&mut self) -> Result<Option<HashAlg>> {
        if let Some(cached) = self.cached_rsa_hash {
            return Ok(cached);
        }
        let h = self.handle.as_unauthenticated_mut()?;
        let server_best = h.best_supported_rsa_hash().await.map_err(map_russh_error)?;
        let chosen = match server_best {
            Some(Some(HashAlg::Sha512)) => Some(HashAlg::Sha512),
            Some(Some(HashAlg::Sha256)) => Some(HashAlg::Sha256),
            Some(Some(other)) => {
                return Err(OxError::AuthFailed(format!(
                    "server advertised unsupported RSA hash algorithm: {other:?}"
                )));
            }
            // Never downgrade to SHA-1 RSA (`ssh-rsa`); default to RSA-SHA2-512 if ext-info absent.
            Some(None) => {
                return Err(OxError::AuthFailed(
                    "server only advertised insecure SHA-1 ssh-rsa signatures".into(),
                ));
            }
            None => Some(HashAlg::Sha512),
        };
        self.cached_rsa_hash = Some(chosen);
        Ok(chosen)
    }

    async fn do_auth_none(&mut self, user: &str) -> Result<AuthOutcome> {
        let h = self.handle.as_unauthenticated_mut()?;
        let res = h
            .authenticate_none(user)
            .await
            .map_err(map_russh_error)?;
        let outcome = AuthOutcome::from_russh(res);
        if outcome.is_success() {
            self.handle.promote_authenticated();
        }
        Ok(outcome)
    }

    async fn do_auth_password(&mut self, user: &str, password: &str) -> Result<AuthOutcome> {
        let h = self.handle.as_unauthenticated_mut()?;
        let res = h
            .authenticate_password(user, password)
            .await
            .map_err(map_russh_error)?;
        let outcome = AuthOutcome::from_russh(res);
        if outcome.is_success() {
            self.handle.promote_authenticated();
        }
        Ok(outcome)
    }

    async fn do_auth_private_key(
        &mut self,
        user: &str,
        private_key: PrivateKey,
        certificate: Option<Certificate>,
    ) -> Result<AuthOutcome> {
        validate_private_key(&private_key)?;
        let hash_alg = if private_key.algorithm().is_rsa() {
            self.resolve_rsa_hash().await?
        } else {
            None
        };
        let key_with_hash = PrivateKeyWithHashAlg::new(Arc::new(private_key), hash_alg);
        let h = self.handle.as_unauthenticated_mut()?;
        let res = match certificate {
            Some(cert) => {
                validate_certificate_keys(&cert)?;
                h.authenticate_openssh_cert(user, key_with_hash, cert)
                    .await
                    .map_err(map_russh_error)?
            }
            None => h
                .authenticate_publickey(user, key_with_hash)
                .await
                .map_err(map_russh_error)?,
        };
        let outcome = AuthOutcome::from_russh(res);
        if outcome.is_success() {
            self.handle.promote_authenticated();
        }
        Ok(outcome)
    }

    async fn connect_and_list_agent(
        &mut self,
        spec: &AgentConnectSpec,
    ) -> Result<(AgentClient<BoxAgentStream>, Vec<AgentIdentity>)> {
        let mut agent = connect_agent_client(spec).await?;
        let binding = self
            .handle
            .as_unauthenticated_mut()?
            .agent_session_binding()
            .cloned();
        if let Some(ref b) = binding
            && let Err(e) = agent.bind_session(b, false).await
        {
            debug!(
                error = %e,
                "ssh-agent did not accept session-bind@openssh.com during auth; continuing"
            );
        }

        let identities = agent
            .request_identities()
            .await
            .map_err(|e| OxError::AuthFailed(format!("failed to list ssh-agent identities: {e}")))?;

        Ok((agent, identities))
    }

    async fn try_agent_identities(
        &mut self,
        user: &str,
        agent: &mut AgentClient<BoxAgentStream>,
        identities: Vec<AgentIdentity>,
    ) -> Result<AgentBatchResult> {
        let mut last_remaining = Vec::new();
        let mut rejected_raw_keys = Vec::new();
        let mut rejected_certs = Vec::new();

        for identity in identities {
            let pubkey = identity.public_key();
            let alg = pubkey.algorithm().to_string();
            let fp = ssh_fingerprint_sha256(&pubkey);
            let comment = pubkey.comment();
            let label = if comment.is_empty() {
                "agent".to_owned()
            } else {
                comment.to_string()
            };
            // Enforce algorithm strength before offering to server.
            if let Err(e) = oxssh_crypto::keys::validate_public_key(&pubkey) {
                debug!(
                    target: "oxssh_diag::d2",
                    "Skipping SSH agent key {} {} ({}): {}",
                    label,
                    alg,
                    fp,
                    e
                );
                continue;
            }

            let hash_alg = if pubkey.algorithm().is_rsa() {
                match self.resolve_rsa_hash().await {
                    Ok(h) => h,
                    Err(_) => continue,
                }
            } else {
                None
            };

            let (raw_key_for_reject, cert_for_reject) = match &identity {
                AgentIdentity::PublicKey { key, .. } => (Some(key.key_data().clone()), None),
                AgentIdentity::Certificate { certificate, .. } => (None, Some(certificate.clone())),
            };

            debug!(
                target: "oxssh_diag::d1",
                "Offering public key: {} {} {} agent",
                label,
                alg,
                fp
            );

            let h = self.handle.as_unauthenticated_mut()?;
            let attempt = match identity {
                AgentIdentity::Certificate { certificate, .. } => {
                    if let Err(e) = validate_certificate_keys(&certificate) {
                        debug!(
                            target: "oxssh_diag::d2",
                            "Skipping SSH agent certificate {} {}: {}",
                            label,
                            fp,
                            e
                        );
                        continue;
                    }
                    h.authenticate_certificate_with(user, certificate, hash_alg, agent)
                        .await
                }
                AgentIdentity::PublicKey { key, .. } => {
                    h.authenticate_publickey_with(user, key, hash_alg, agent)
                        .await
                }
            };

            match attempt {
                Ok(res) => match AuthOutcome::from_russh(res) {
                    AuthOutcome::Success => {
                        debug!(
                            target: "oxssh_diag::d1",
                            "Server accepts key: {} {} {} agent",
                            label,
                            alg,
                            fp
                        );
                        self.handle.promote_authenticated();
                        return Ok(AgentBatchResult {
                            outcome: AuthOutcome::Success,
                            matched_fingerprint: Some(fp),
                            rejected_raw_keys,
                            rejected_certs,
                        });
                    }
                    AuthOutcome::PartialSuccess { remaining_methods } => {
                        debug!(
                            target: "oxssh_diag::d1",
                            "Server accepts key (partial): {} {} {} agent",
                            label,
                            alg,
                            fp
                        );
                        return Ok(AgentBatchResult {
                            outcome: AuthOutcome::PartialSuccess { remaining_methods },
                            matched_fingerprint: Some(fp),
                            rejected_raw_keys,
                            rejected_certs,
                        });
                    }
                    AuthOutcome::Rejected { remaining_methods } => {
                        debug!(
                            target: "oxssh_diag::d2",
                            "Server rejected agent key: {} {} {}",
                            label,
                            alg,
                            fp
                        );
                        if let Some(kd) = raw_key_for_reject {
                            rejected_raw_keys.push(kd);
                        }
                        if let Some(cert) = cert_for_reject {
                            rejected_certs.push(cert);
                        }
                        if !remaining_methods.is_empty() {
                            let still_allows_pubkey =
                                remaining_methods.contains(&MethodKind::PublicKey);
                            last_remaining = remaining_methods;
                            if !still_allows_pubkey {
                                break;
                            }
                        }
                    }
                },
                Err(russh::AgentAuthError::Key(e)) => {
                    debug!(
                        target: "oxssh_diag::d2",
                        "SSH agent declined signing with {} {} ({}): {}",
                        label,
                        alg,
                        fp,
                        e
                    );
                }
                Err(russh::AgentAuthError::Send(_)) => {
                    return Err(OxError::Transport(
                        "SSH session closed during agent auth".into(),
                    ));
                }
            }
        }

        Ok(AgentBatchResult {
            outcome: AuthOutcome::Rejected {
                remaining_methods: last_remaining,
            },
            matched_fingerprint: None,
            rejected_raw_keys,
            rejected_certs,
        })
    }

    async fn do_auth_agent(
        &mut self,
        user: &str,
        spec: &AgentConnectSpec,
        filter_keys: Option<&[PublicKey]>,
    ) -> Result<AuthOutcome> {
        let (mut agent, identities) = self.connect_and_list_agent(spec).await?;
        let filtered: Vec<AgentIdentity> = match filter_keys {
            Some(allowed) => identities
                .into_iter()
                .filter(|id| {
                    let pk = id.public_key();
                    allowed.iter().any(|a| a.key_data() == pk.key_data())
                })
                .collect(),
            None => identities,
        };
        let batch = self.try_agent_identities(user, &mut agent, filtered).await?;
        Ok(batch.outcome)
    }

    async fn do_auth_kbd_interactive(
        &mut self,
        user: &str,
        submethods: Option<String>,
        callback: &KbdInteractiveCallback,
    ) -> Result<AuthOutcome> {
        let h = self.handle.as_unauthenticated_mut()?;
        let mut resp = h
            .authenticate_keyboard_interactive_start(user, submethods)
            .await
            .map_err(map_russh_error)?;

        loop {
            match resp {
                KeyboardInteractiveAuthResponse::Success => {
                    self.handle.promote_authenticated();
                    return Ok(AuthOutcome::Success);
                }
                KeyboardInteractiveAuthResponse::Failure {
                    remaining_methods,
                    partial_success,
                } => {
                    return Ok(if partial_success {
                        AuthOutcome::PartialSuccess {
                            remaining_methods: remaining_methods.to_vec(),
                        }
                    } else {
                        AuthOutcome::Rejected {
                            remaining_methods: remaining_methods.to_vec(),
                        }
                    });
                }
                KeyboardInteractiveAuthResponse::InfoRequest {
                    name,
                    instructions,
                    prompts,
                } => {
                    let challenge = KbdInteractiveChallenge {
                        name,
                        instructions,
                        prompts: prompts
                            .into_iter()
                            .map(|Prompt { prompt, echo }| KbdInteractivePrompt { prompt, echo })
                            .collect(),
                    };
                    let Some(answers) = callback(challenge).await else {
                        return Err(OxError::AuthFailed(
                            "keyboard-interactive authentication cancelled by user".into(),
                        ));
                    };
                    let h = self.handle.as_unauthenticated_mut()?;
                    resp = h
                        .authenticate_keyboard_interactive_respond(answers)
                        .await
                        .map_err(map_russh_error)?;
                }
            }
        }
    }

    async fn do_auth_sequence(&mut self, cfg: &Ssh2AuthConfig) -> Result<AuthSummary> {
        let user = &cfg.username;

        // 1. Initial "none" probe to discover server-supported methods (matches OpenSSH).
        let mut allowed_methods: Option<Vec<MethodKind>> = None;
        match self.do_auth_none(user).await? {
            AuthOutcome::Success => {
                if cfg.allow_none_auth {
                    return Ok(AuthSummary {
                        username: user.clone(),
                        method: "none".into(),
                        key_fingerprint: None,
                    });
                }
                return Ok(AuthSummary {
                    username: user.clone(),
                    method: "none".into(),
                    key_fingerprint: None,
                });
            }
            AuthOutcome::PartialSuccess { remaining_methods }
            | AuthOutcome::Rejected { remaining_methods } => {
                if !remaining_methods.is_empty() {
                    debug!(
                        target: "oxssh_diag::d1",
                        "Authentications that can continue: {}",
                        format_method_kinds(&remaining_methods)
                    );
                    allowed_methods = Some(remaining_methods);
                }
            }
        }

        let method_allowed = |allowed: &Option<Vec<MethodKind>>, kind: MethodKind| -> bool {
            allowed
                .as_ref()
                .map(|m| m.contains(&kind))
                .unwrap_or(true)
        };

        // 2. Public-key authentication (OpenSSH parity ordering):
        //    2a. ssh-agent identities matching explicitly configured in-memory keys / IdentityFiles
        //        (avoids passphrase prompts for encrypted keys already loaded in the agent while
        //        NEVER offering unrelated generic agent keys ahead of `-i` / `IdentityFile`)
        //    2b. In-memory private keys / certificates
        //    2c. Disk IdentityFiles + companion / explicit CertificateFiles
        //    2d. Remaining generic ssh-agent identities (only when `!identities_only`)
        if cfg.pubkey_auth && method_allowed(&allowed_methods, MethodKind::PublicKey) {
            let configured_pubkeys =
                load_filter_public_keys(&cfg.in_memory_keys, &cfg.identity_files);
            let mut agent_conn: Option<AgentClient<BoxAgentStream>> = None;
            let mut remaining_agent_identities: Vec<AgentIdentity> = Vec::new();
            let mut rejected_raw_keys: Vec<KeyData> = Vec::new();
            let mut rejected_certs: Vec<Certificate> = Vec::new();

            if cfg.try_agent {
                debug!(
                    target: "oxssh_diag::d1",
                    "Trying SSH agent ({})",
                    describe_agent_spec(&cfg.agent)
                );
                match self.connect_and_list_agent(&cfg.agent).await {
                    Ok((mut agent, identities)) => {
                        debug!(
                            target: "oxssh_diag::d2",
                            "SSH agent returned {} identity(ies)",
                            identities.len()
                        );
                        let mut matching: Vec<(usize, bool, AgentIdentity)> = Vec::new();
                        for (idx, id) in identities.into_iter().enumerate() {
                            let pk = id.public_key();
                            let alg = pk.algorithm().to_string();
                            let fp = ssh_fingerprint_sha256(&pk);
                            let comment = pk.comment();
                            if let Some(pos) = configured_pubkeys
                                .iter()
                                .position(|allowed| allowed.key_data() == pk.key_data())
                            {
                                debug!(
                                    target: "oxssh_diag::d2",
                                    "Agent key #{}: {} {} comment=\"{}\" (matched configured identity)",
                                    idx + 1,
                                    alg,
                                    fp,
                                    comment
                                );
                                // Try certificates before raw keys for the same configured identity.
                                let is_raw = matches!(id, AgentIdentity::PublicKey { .. });
                                matching.push((pos, is_raw, id));
                            } else if !cfg.identities_only {
                                debug!(
                                    target: "oxssh_diag::d2",
                                    "Agent key #{}: {} {} comment=\"{}\" (queued)",
                                    idx + 1,
                                    alg,
                                    fp,
                                    comment
                                );
                                remaining_agent_identities.push(id);
                            } else {
                                debug!(
                                    target: "oxssh_diag::d2",
                                    "Agent key #{}: {} {} comment=\"{}\" (skipped: IdentitiesOnly=yes)",
                                    idx + 1,
                                    alg,
                                    fp,
                                    comment
                                );
                            }
                        }
                        matching.sort_by_key(|(pos, is_raw, _)| (*pos, *is_raw));
                        let matching_ids: Vec<AgentIdentity> =
                            matching.into_iter().map(|(_, _, id)| id).collect();

                        // 2a. Try agent identities matching configured keys/files first.
                        if !matching_ids.is_empty() {
                            match self
                                .try_agent_identities(user, &mut agent, matching_ids)
                                .await
                            {
                                Ok(batch) => {
                                    rejected_raw_keys.extend(batch.rejected_raw_keys);
                                    rejected_certs.extend(batch.rejected_certs);
                                    match batch.outcome {
                                        AuthOutcome::Success => {
                                            return Ok(AuthSummary {
                                                username: user.clone(),
                                                method: "publickey(agent)".into(),
                                                key_fingerprint: batch.matched_fingerprint,
                                            });
                                        }
                                        AuthOutcome::PartialSuccess { remaining_methods } => {
                                            allowed_methods = Some(remaining_methods);
                                        }
                                        AuthOutcome::Rejected { remaining_methods } => {
                                            if !remaining_methods.is_empty() {
                                                allowed_methods = Some(remaining_methods);
                                            }
                                        }
                                    }
                                }
                                Err(e) => {
                                    if matches!(e, OxError::Transport(_)) {
                                        return Err(e);
                                    }
                                    debug!(error = %e, "ssh-agent auth failed; falling back to identity files");
                                }
                            }
                        }

                        agent_conn = Some(agent);
                    }
                    Err(e) => {
                        debug!(
                            target: "oxssh_diag::d2",
                            "SSH agent unavailable ({}); falling back to identity files",
                            e
                        );
                    }
                }
            }

            // 2b. In-memory private keys / certificates
            if method_allowed(&allowed_methods, MethodKind::PublicKey) {
                for ident in &cfg.in_memory_keys {
                    let already_rejected = match &ident.certificate {
                        Some(c) => rejected_certs.iter().any(|rc| rc == c),
                        None => rejected_raw_keys
                            .iter()
                            .any(|rk| rk == ident.private_key.public_key().key_data()),
                    };
                    if already_rejected {
                        continue;
                    }
                    let alg = ident.private_key.public_key().algorithm().to_string();
                    let fp = ssh_fingerprint_sha256(ident.private_key.public_key());
                    debug!(
                        target: "oxssh_diag::d1",
                        "Offering public key: <in-memory> {} {}",
                        alg,
                        fp
                    );
                    let outcome = self
                        .do_auth_private_key(
                            user,
                            ident.private_key.clone(),
                            ident.certificate.clone(),
                        )
                        .await?;
                    match outcome {
                        AuthOutcome::Success => {
                            debug!(
                                target: "oxssh_diag::d1",
                                "Server accepts key: <in-memory> {} {}",
                                alg,
                                fp
                            );
                            return Ok(AuthSummary {
                                username: user.clone(),
                                method: if ident.certificate.is_some() {
                                    "publickey(cert)".into()
                                } else {
                                    "publickey".into()
                                },
                                key_fingerprint: Some(fp),
                            });
                        }
                        AuthOutcome::PartialSuccess { remaining_methods } => {
                            allowed_methods = Some(remaining_methods);
                            break;
                        }
                        AuthOutcome::Rejected { remaining_methods } => {
                            debug!(
                                target: "oxssh_diag::d2",
                                "Server rejected key: <in-memory> {} {}",
                                alg,
                                fp
                            );
                            if let Some(ref c) = ident.certificate {
                                rejected_certs.push(c.clone());
                            } else {
                                rejected_raw_keys
                                    .push(ident.private_key.public_key().key_data().clone());
                            }
                            if !remaining_methods.is_empty() {
                                allowed_methods = Some(remaining_methods);
                                if !method_allowed(&allowed_methods, MethodKind::PublicKey) {
                                    break;
                                }
                            }
                        }
                    }
                }
            }

            // 2c. Disk IdentityFiles + companion / explicit CertificateFiles
            if method_allowed(&allowed_methods, MethodKind::PublicKey) {
                let explicit_certs = load_certificate_files(&cfg.certificate_files);
                for key_path in &cfg.identity_files {
                    if !key_path.exists() {
                        debug!(
                            target: "oxssh_diag::d2",
                            "Trying private key: {} (no such identity)",
                            key_path.display()
                        );
                        continue;
                    }
                    if let Some(ref known_pub) = load_identity_public_key(key_path) {
                        let raw_rejected = rejected_raw_keys
                            .iter()
                            .any(|rk| rk == known_pub.key_data());
                        let cert_candidate =
                            find_matching_certificate(key_path, known_pub, &explicit_certs);
                        let cert_still_needed = cert_candidate
                            .as_ref()
                            .is_some_and(|c| !rejected_certs.iter().any(|rc| rc == c));
                        if raw_rejected && !cert_still_needed {
                            debug!(
                                target: "oxssh_diag::d2",
                                "Skipping {} (already rejected via agent)",
                                key_path.display()
                            );
                            continue;
                        }
                    }

                    let private_key = match load_client_private_key(
                        key_path,
                        cfg.passphrase_provider.as_ref(),
                        cfg.batch_mode,
                    )
                    .await
                    {
                        Ok(k) => k,
                        Err(e) => {
                            debug!(
                                target: "oxssh_diag::d2",
                                "Skipping identity file {}: {}",
                                key_path.display(),
                                e
                            );
                            continue;
                        }
                    };
                    let alg = private_key.public_key().algorithm().to_string();
                    let fp = ssh_fingerprint_sha256(private_key.public_key());
                    let matching_cert = find_matching_certificate(
                        key_path,
                        private_key.public_key(),
                        &explicit_certs,
                    );

                    // If a matching user certificate exists (and wasn't already rejected), try it first.
                    if let Some(cert) = matching_cert
                        && !rejected_certs.iter().any(|rc| rc == &cert)
                    {
                        debug!(
                            target: "oxssh_diag::d1",
                            "Offering public key: {} {} {} cert",
                            key_path.display(),
                            alg,
                            fp
                        );
                        match self
                            .do_auth_private_key(user, private_key.clone(), Some(cert.clone()))
                            .await?
                        {
                            AuthOutcome::Success => {
                                debug!(
                                    target: "oxssh_diag::d1",
                                    "Server accepts key: {} {} {} cert",
                                    key_path.display(),
                                    alg,
                                    fp
                                );
                                return Ok(AuthSummary {
                                    username: user.clone(),
                                    method: "publickey(cert)".into(),
                                    key_fingerprint: Some(fp),
                                });
                            }
                            AuthOutcome::PartialSuccess { remaining_methods } => {
                                allowed_methods = Some(remaining_methods);
                                break;
                            }
                            AuthOutcome::Rejected { remaining_methods } => {
                                debug!(
                                    target: "oxssh_diag::d2",
                                    "Server rejected key: {} {} {} cert",
                                    key_path.display(),
                                    alg,
                                    fp
                                );
                                rejected_certs.push(cert);
                                if !remaining_methods.is_empty() {
                                    allowed_methods = Some(remaining_methods);
                                    if !method_allowed(&allowed_methods, MethodKind::PublicKey) {
                                        break;
                                    }
                                }
                            }
                        }
                    }

                    if !rejected_raw_keys
                        .iter()
                        .any(|rk| rk == private_key.public_key().key_data())
                    {
                        let raw_kd = private_key.public_key().key_data().clone();
                        debug!(
                            target: "oxssh_diag::d1",
                            "Offering public key: {} {} {}",
                            key_path.display(),
                            alg,
                            fp
                        );
                        match self.do_auth_private_key(user, private_key, None).await? {
                            AuthOutcome::Success => {
                                debug!(
                                    target: "oxssh_diag::d1",
                                    "Server accepts key: {} {} {}",
                                    key_path.display(),
                                    alg,
                                    fp
                                );
                                return Ok(AuthSummary {
                                    username: user.clone(),
                                    method: "publickey".into(),
                                    key_fingerprint: Some(fp),
                                });
                            }
                            AuthOutcome::PartialSuccess { remaining_methods } => {
                                allowed_methods = Some(remaining_methods);
                                break;
                            }
                            AuthOutcome::Rejected { remaining_methods } => {
                                debug!(
                                    target: "oxssh_diag::d2",
                                    "Server rejected key: {} {} {}",
                                    key_path.display(),
                                    alg,
                                    fp
                                );
                                rejected_raw_keys.push(raw_kd);
                                if !remaining_methods.is_empty() {
                                    allowed_methods = Some(remaining_methods);
                                    if !method_allowed(&allowed_methods, MethodKind::PublicKey) {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // 2d. Remaining generic ssh-agent identities (only when `!identities_only`)
            if cfg.try_agent
                && !cfg.identities_only
                && method_allowed(&allowed_methods, MethodKind::PublicKey)
                && let Some(mut agent) = agent_conn
                && !remaining_agent_identities.is_empty()
            {
                match self
                    .try_agent_identities(user, &mut agent, remaining_agent_identities)
                    .await
                {
                    Ok(batch) => match batch.outcome {
                        AuthOutcome::Success => {
                            return Ok(AuthSummary {
                                username: user.clone(),
                                method: "publickey(agent)".into(),
                                key_fingerprint: batch.matched_fingerprint,
                            });
                        }
                        AuthOutcome::PartialSuccess { remaining_methods } => {
                            allowed_methods = Some(remaining_methods);
                        }
                        AuthOutcome::Rejected { remaining_methods } => {
                            if !remaining_methods.is_empty() {
                                allowed_methods = Some(remaining_methods);
                            }
                        }
                    },
                    Err(e) => {
                        if matches!(e, OxError::Transport(_)) {
                            return Err(e);
                        }
                        debug!(error = %e, "generic ssh-agent auth failed; continuing");
                    }
                }
            }
        }

        // 3. Keyboard-interactive authentication.
        if cfg.kbd_interactive_auth
            && !cfg.batch_mode
            && method_allowed(&allowed_methods, MethodKind::KeyboardInteractive)
            && let Some(ref callback) = cfg.kbd_interactive_handler
        {
            debug!(
                target: "oxssh_diag::d1",
                "Next authentication method: keyboard-interactive"
            );
            match self
                .do_auth_kbd_interactive(user, cfg.kbd_interactive_submethods.clone(), callback)
                .await?
            {
                AuthOutcome::Success => {
                    return Ok(AuthSummary {
                        username: user.clone(),
                        method: "keyboard-interactive".into(),
                        key_fingerprint: None,
                    });
                }
                AuthOutcome::PartialSuccess { remaining_methods } => {
                    allowed_methods = Some(remaining_methods);
                }
                AuthOutcome::Rejected { remaining_methods } => {
                    if !remaining_methods.is_empty() {
                        allowed_methods = Some(remaining_methods);
                    }
                }
            }
        }

        // 4. Password authentication.
        if cfg.password_auth && method_allowed(&allowed_methods, MethodKind::Password) {
            debug!(
                target: "oxssh_diag::d1",
                "Next authentication method: password"
            );
            let pw = if let Some(ref static_pw) = cfg.password {
                Some(static_pw.clone())
            } else if !cfg.batch_mode {
                if let Some(ref provider) = cfg.password_provider {
                    provider(user.clone(), String::new()).await
                } else {
                    None
                }
            } else {
                None
            };

            if let Some(password) = pw {
                match self.do_auth_password(user, &password).await? {
                    AuthOutcome::Success => {
                        return Ok(AuthSummary {
                            username: user.clone(),
                            method: "password".into(),
                            key_fingerprint: None,
                        });
                    }
                    AuthOutcome::PartialSuccess { remaining_methods } => {
                        return Err(OxError::AuthFailed(format!(
                            "authentication partially succeeded; remaining methods required: {remaining_methods:?}"
                        )));
                    }
                    AuthOutcome::Rejected { .. } => {}
                }
            }
        }

        Err(OxError::AuthFailed(format!(
            "all configured SSH authentication methods failed for user '{user}'"
        )))
    }
}

/// Lock-free, cheaply cloneable handle to an actor-backed SSHv2 client connection.
#[derive(Clone)]
pub struct Ssh2Client {
    cmd_tx: mpsc::Sender<ClientCmd>,
    router_tx: mpsc::Sender<RouterCmd>,
    handshake_rx: watch::Receiver<Option<HandshakeInfo>>,
    banner_rx: watch::Receiver<Option<String>>,
    disconnect_rx: watch::Receiver<Option<String>>,
    auth_summary_rx: watch::Receiver<Option<AuthSummary>>,
    peer_addr: Option<SocketAddr>,
    has_agent_session_binding: bool,
}

impl fmt::Debug for Ssh2Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ssh2Client")
            .field("closed", &self.is_closed())
            .field("peer_addr", &self.peer_addr)
            .field("has_agent_session_binding", &self.has_agent_session_binding)
            .finish()
    }
}

impl Ssh2Client {
    /// Connect to an SSHv2 server over TCP and complete the post-quantum KEX and
    /// `known_hosts` host key verification.
    pub async fn connect_tcp<A: ToSocketAddrs>(
        addr: A,
        config: Ssh2ClientConfig,
    ) -> Result<Self> {
        let stream = tokio::time::timeout(config.connect_timeout, TcpStream::connect(addr))
            .await
            .map_err(|_| {
                OxError::Timeout(format!(
                    "SSH2 TCP connect timed out for {}:{}",
                    config.host, config.port
                ))
            })??;
        let peer_addr = stream.peer_addr().ok();
        if config.nodelay
            && let Err(e) = stream.set_nodelay(true)
        {
            warn!(error = %e, "failed to set TCP_NODELAY on SSH2 client socket");
        }
        let mut client = Self::connect_stream(stream, config).await?;
        client.peer_addr = peer_addr;
        Ok(client)
    }

    /// Connect to an SSHv2 server over any pre-connected bidirectional async stream
    /// (TCP, ProxyJump `direct-tcpip` / QUIC stream, `ProxyCommand` pipe, or duplex stream).
    pub async fn connect_stream<S>(stream: S, config: Ssh2ClientConfig) -> Result<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        tracing::trace!(
            target: "oxssh_diag::d3",
            "SSHv2 connect_stream ({}:{}): client_id={}, timeout={}s, require_pq={}, known_hosts_entries={}",
            config.host,
            config.port,
            config.client_id,
            config.connect_timeout.as_secs(),
            config.require_post_quantum,
            config.known_hosts.entries().len()
        );
        let russh_cfg = config.to_russh_config()?;
        let (host_key_err_tx, mut host_key_err_rx) = oneshot::channel();
        let (handshake_tx, handshake_rx) = watch::channel(None);
        let (banner_tx, banner_rx) = watch::channel(None);
        let (disconnect_tx, disconnect_rx) = watch::channel(None);
        let (auth_summary_tx, auth_summary_rx) = watch::channel(None);
        let (inbound_tx, inbound_rx) = mpsc::channel(128);

        let router_tx = InboundRouterActor::spawn(
            config.forward_agent.clone(),
            config.require_agent_session_bind,
            inbound_rx,
        );

        let handler = OxClientHandler {
            host: config.host.clone(),
            port: config.port,
            host_key_policy: config.host_key_policy,
            known_hosts: config.known_hosts.clone(),
            known_hosts_write_path: config.known_hosts_write_path.clone(),
            hash_known_hosts: config.hash_known_hosts,
            host_key_prompt: config.host_key_prompt.clone(),
            require_post_quantum: config.require_post_quantum,
            allow_agent_forward: config.forward_agent.is_some()
                || config.allow_manual_agent_channels,
            allow_x11_forward: config.allow_x11_forwarding,
            verified_host_key: None,
            host_key_status: None,
            host_key_error_tx: Some(host_key_err_tx),
            handshake_tx,
            banner_tx,
            disconnect_tx,
            inbound_tx,
        };

        let handle = match tokio::time::timeout(
            config.connect_timeout,
            client::connect_stream(russh_cfg, stream, handler),
        )
        .await
        {
            Ok(Ok(h)) => h,
            Ok(Err(e)) => {
                if let Ok(detailed) = host_key_err_rx.try_recv() {
                    return Err(detailed);
                }
                return Err(map_russh_error(e));
            }
            Err(_) => {
                return Err(OxError::Timeout(format!(
                    "SSH2 handshake timed out for {}:{}",
                    config.host, config.port
                )));
            }
        };

        let binding = handle.agent_session_binding().cloned();
        let has_agent_session_binding = binding.is_some();
        let _ = router_tx
            .send(RouterCmd::SetSessionBinding(binding))
            .await;

        let cmd_tx = ClientActor::spawn(handle, auth_summary_tx);

        Ok(Self {
            cmd_tx,
            router_tx,
            handshake_rx,
            banner_rx,
            disconnect_rx,
            auth_summary_rx,
            peer_addr: None,
            has_agent_session_binding,
        })
    }

    /// Attach the resolved remote socket address when connecting over a pre-connected `TcpStream`.
    pub fn with_peer_addr(mut self, addr: SocketAddr) -> Self {
        self.peer_addr = Some(addr);
        self
    }

    /// Remote TCP peer address if connected over TCP.
    pub fn peer_addr(&self) -> Option<SocketAddr> {
        self.peer_addr
    }

    /// Return the completed authentication summary if `authenticate` succeeded.
    pub fn auth_summary(&self) -> Option<AuthSummary> {
        self.auth_summary_rx.borrow().clone()
    }

    /// Connect over TCP and run the full OpenSSH authentication sequence.
    pub async fn connect_tcp_and_authenticate<A: ToSocketAddrs>(
        addr: A,
        config: Ssh2ClientConfig,
        auth: &Ssh2AuthConfig,
    ) -> Result<(Self, AuthSummary)> {
        let client = Self::connect_tcp(addr, config).await?;
        let summary = client.authenticate(auth).await?;
        Ok((client, summary))
    }

    /// Connect over a pre-connected stream and run the full OpenSSH authentication sequence.
    pub async fn connect_stream_and_authenticate<S>(
        stream: S,
        config: Ssh2ClientConfig,
        auth: &Ssh2AuthConfig,
    ) -> Result<(Self, AuthSummary)>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let client = Self::connect_stream(stream, config).await?;
        let summary = client.authenticate(auth).await?;
        Ok((client, summary))
    }

    /// Return the negotiated algorithms and verified server host key from KEX.
    pub fn connection_info(&self) -> Option<Ssh2ConnectionInfo> {
        self.handshake_rx
            .borrow()
            .as_ref()
            .map(|h| Ssh2ConnectionInfo {
                negotiated: h.negotiated.clone(),
                server_host_key: h.server_host_key.clone(),
                has_agent_session_binding: self.has_agent_session_binding,
                remote_sshid: h.remote_sshid.clone(),
                host_key_status: h.host_key_status.clone(),
            })
    }

    /// Return the authentication banner sent by the server, if any.
    pub fn auth_banner(&self) -> Option<String> {
        self.banner_rx.borrow().clone()
    }

    /// Return the disconnect reason once the connection has terminated.
    pub fn disconnect_reason(&self) -> Option<String> {
        self.disconnect_rx.borrow().clone()
    }

    /// True if the underlying client actor or SSH connection has closed.
    pub fn is_closed(&self) -> bool {
        self.cmd_tx.is_closed() || self.disconnect_rx.borrow().is_some()
    }

    /// Run the full OpenSSH authentication sequence (explicit identity files & matching
    /// agent keys -> generic agent keys -> kbd-interactive -> password).
    pub async fn authenticate(&self, auth: &Ssh2AuthConfig) -> Result<AuthSummary> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(ClientCmd::AuthenticateSequence {
                config: Box::new(auth.clone()),
                reply,
            })
            .await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor dropped auth reply".into()))?
    }

    /// Attempt `"none"` authentication.
    pub async fn authenticate_none(&self, user: &str) -> Result<AuthOutcome> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(ClientCmd::AuthenticateNone {
                user: user.to_owned(),
                reply,
            })
            .await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor dropped reply".into()))?
    }

    /// Authenticate with a password.
    pub async fn authenticate_password(&self, user: &str, password: &str) -> Result<AuthOutcome> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(ClientCmd::AuthenticatePassword {
                user: user.to_owned(),
                password: Zeroizing::new(password.to_owned()),
                reply,
            })
            .await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor dropped reply".into()))?
    }

    /// Authenticate with an in-memory private key and optional OpenSSH user certificate.
    pub async fn authenticate_private_key(
        &self,
        user: &str,
        private_key: PrivateKey,
        certificate: Option<Certificate>,
    ) -> Result<AuthOutcome> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(ClientCmd::AuthenticatePrivateKey {
                user: user.to_owned(),
                credentials: Box::new((private_key, certificate)),
                reply,
            })
            .await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor dropped reply".into()))?
    }

    /// Authenticate via an SSH agent (with `session-bind@openssh.com` when supported).
    pub async fn authenticate_agent(
        &self,
        user: &str,
        spec: AgentConnectSpec,
        filter_keys: Option<Vec<PublicKey>>,
    ) -> Result<AuthOutcome> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(ClientCmd::AuthenticateAgent {
                user: user.to_owned(),
                spec,
                filter_keys,
                reply,
            })
            .await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor dropped reply".into()))?
    }

    /// Authenticate using `keyboard-interactive`.
    pub async fn authenticate_keyboard_interactive(
        &self,
        user: &str,
        submethods: Option<String>,
        callback: KbdInteractiveCallback,
    ) -> Result<AuthOutcome> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(ClientCmd::AuthenticateKbdInteractive {
                user: user.to_owned(),
                submethods,
                callback,
                reply,
            })
            .await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor dropped reply".into()))?
    }

    /// Open a new interactive / exec / subsystem `"session"` channel.
    pub async fn open_session(&self) -> Result<Ssh2SessionChannel> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(ClientCmd::OpenSession { reply })
            .await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor closed".into()))?;
        let inner = rx
            .await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor dropped reply".into()))??;
        Ok(Ssh2SessionChannel { inner })
    }

    /// Convenience helper: execute a command on a fresh session channel and capture
    /// stdout, stderr, and exit status.
    pub async fn exec_capture(&self, command: &str) -> Result<ExecOutput> {
        let mut session = self.open_session().await?;
        session.exec(command.as_bytes().to_vec(), true).await?;

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut exit_status = None;
        let mut exit_signal = None;

        while let Some(ev) = session.next_event().await {
            match ev {
                SessionChannelEvent::Stdout(data) => stdout.extend_from_slice(&data),
                SessionChannelEvent::Stderr(data) => stderr.extend_from_slice(&data),
                SessionChannelEvent::ExitStatus(code) => exit_status = Some(code),
                SessionChannelEvent::ExitSignal { signal, .. } => {
                    exit_signal = Some(format!("{signal:?}"));
                }
                SessionChannelEvent::Failure => {
                    return Err(OxError::PermissionDenied(format!(
                        "remote server rejected exec request for {command:?}"
                    )));
                }
                SessionChannelEvent::Closed => break,
                _ => {}
            }
        }

        Ok(ExecOutput {
            stdout,
            stderr,
            exit_status,
            exit_signal,
        })
    }

    /// Open a `"direct-tcpip"` forwarding channel and return it as a bidirectional `ChannelStream`
    /// (used for `-L`, `-D`, `-W`, ProxyJump, and `oxssh-udpmux`).
    pub async fn open_direct_tcpip(
        &self,
        target_host: &str,
        target_port: u16,
        origin_host: &str,
        origin_port: u16,
    ) -> Result<ChannelStream<client::Msg>> {
        let ch = self
            .open_direct_tcpip_channel(target_host, target_port, origin_host, origin_port)
            .await?;
        Ok(ch.into_stream())
    }

    /// Open a raw `"direct-tcpip"` `russh::Channel` (useful when splitting lock-free into
    /// `(BoxRead, BoxWrite)`).
    pub async fn open_direct_tcpip_channel(
        &self,
        target_host: &str,
        target_port: u16,
        origin_host: &str,
        origin_port: u16,
    ) -> Result<Channel<client::Msg>> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(ClientCmd::OpenDirectTcpip {
                target_host: target_host.to_owned(),
                target_port,
                origin_host: origin_host.to_owned(),
                origin_port,
                reply,
            })
            .await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor dropped reply".into()))?
    }

    /// Open a `"direct-streamlocal@openssh.com"` Unix domain socket forwarding channel (`-L`).
    pub async fn open_direct_streamlocal(
        &self,
        socket_path: &str,
    ) -> Result<ChannelStream<client::Msg>> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(ClientCmd::OpenDirectStreamLocal {
                socket_path: socket_path.to_owned(),
                reply,
            })
            .await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor closed".into()))?;
        let ch = rx
            .await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor dropped reply".into()))??;
        Ok(ch.into_stream())
    }

    /// Request remote TCP port forwarding (`-R`) and receive inbound `"forwarded-tcpip"`
    /// streams over an `mpsc::Receiver`.
    ///
    /// Pass `bind_port == 0` to let the server allocate an ephemeral port (returned by
    /// [`RemoteTcpipForward::bound_port`]).
    pub async fn listen_remote_tcpip(
        &self,
        bind_host: &str,
        bind_port: u16,
    ) -> Result<RemoteTcpipForward> {
        let (tx, rx) = mpsc::channel(128);
        if bind_port == 0 {
            let (ack_tx, ack_rx) = oneshot::channel();
            self.router_tx
                .send(RouterCmd::BeginEphemeralTcpip { ack: ack_tx })
                .await
                .map_err(|_| OxError::ActorClosed("inbound router closed".into()))?;
            let _ = ack_rx.await;
        } else {
            let (ack_tx, ack_rx) = oneshot::channel();
            self.router_tx
                .send(RouterCmd::RegisterTcpip {
                    bind_host: bind_host.to_owned(),
                    port: bind_port,
                    tx: tx.clone(),
                    ack: ack_tx,
                })
                .await
                .map_err(|_| OxError::ActorClosed("inbound router closed".into()))?;
            let _ = ack_rx.await;
        }

        let (reply, reply_rx) = oneshot::channel();
        if self
            .cmd_tx
            .send(ClientCmd::TcpipForward {
                bind_host: bind_host.to_owned(),
                bind_port,
                reply,
            })
            .await
            .is_err()
        {
            self.cleanup_failed_tcpip_registration(bind_host, bind_port)
                .await;
            return Err(OxError::ActorClosed("SSH2 client actor closed".into()));
        }

        let bound_port = match reply_rx.await {
            Ok(Ok(port)) => port,
            Ok(Err(e)) => {
                self.cleanup_failed_tcpip_registration(bind_host, bind_port)
                    .await;
                return Err(e);
            }
            Err(_) => {
                self.cleanup_failed_tcpip_registration(bind_host, bind_port)
                    .await;
                return Err(OxError::ActorClosed(
                    "SSH2 client actor dropped tcpip_forward reply".into(),
                ));
            }
        };

        if bind_port == 0 {
            let (ack_tx, ack_rx) = oneshot::channel();
            let _ = self
                .router_tx
                .send(RouterCmd::FinishEphemeralTcpip {
                    bind_host: bind_host.to_owned(),
                    bound_port: Some(bound_port),
                    tx: Some(tx),
                    ack: ack_tx,
                })
                .await;
            let _ = ack_rx.await;
        }

        Ok(RemoteTcpipForward {
            client: self.clone(),
            bind_host: bind_host.to_owned(),
            bound_port,
            inbound_rx: rx,
        })
    }

    async fn cleanup_failed_tcpip_registration(&self, bind_host: &str, bind_port: u16) {
        let (ack_tx, ack_rx) = oneshot::channel();
        if bind_port == 0 {
            let _ = self
                .router_tx
                .send(RouterCmd::FinishEphemeralTcpip {
                    bind_host: bind_host.to_owned(),
                    bound_port: None,
                    tx: None,
                    ack: ack_tx,
                })
                .await;
        } else {
            let _ = self
                .router_tx
                .send(RouterCmd::UnregisterTcpip {
                    bind_host: bind_host.to_owned(),
                    port: bind_port,
                    ack: ack_tx,
                })
                .await;
        }
        let _ = ack_rx.await;
    }

    /// Cancel a previously registered remote TCP forward (`-R`).
    pub async fn cancel_remote_tcpip(&self, bind_host: &str, bind_port: u16) -> Result<()> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(ClientCmd::CancelTcpipForward {
                bind_host: bind_host.to_owned(),
                bind_port,
                reply,
            })
            .await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor closed".into()))?;
        let res = rx
            .await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor dropped reply".into()))?;

        let (ack_tx, ack_rx) = oneshot::channel();
        let _ = self
            .router_tx
            .send(RouterCmd::UnregisterTcpip {
                bind_host: bind_host.to_owned(),
                port: bind_port,
                ack: ack_tx,
            })
            .await;
        let _ = ack_rx.await;
        res
    }

    /// Request remote Unix domain socket forwarding (`-R` streamlocal).
    pub async fn listen_remote_streamlocal(
        &self,
        socket_path: &str,
    ) -> Result<RemoteStreamLocalForward> {
        let (tx, rx) = mpsc::channel(128);
        let (ack_tx, ack_rx) = oneshot::channel();
        self.router_tx
            .send(RouterCmd::RegisterStreamLocal {
                socket_path: socket_path.to_owned(),
                tx,
                ack: ack_tx,
            })
            .await
            .map_err(|_| OxError::ActorClosed("inbound router closed".into()))?;
        let _ = ack_rx.await;

        let (reply, reply_rx) = oneshot::channel();
        if self
            .cmd_tx
            .send(ClientCmd::StreamLocalForward {
                socket_path: socket_path.to_owned(),
                reply,
            })
            .await
            .is_err()
        {
            let (u_tx, u_rx) = oneshot::channel();
            let _ = self
                .router_tx
                .send(RouterCmd::UnregisterStreamLocal {
                    socket_path: socket_path.to_owned(),
                    ack: u_tx,
                })
                .await;
            let _ = u_rx.await;
            return Err(OxError::ActorClosed("SSH2 client actor closed".into()));
        }

        match reply_rx.await {
            Ok(Ok(())) => Ok(RemoteStreamLocalForward {
                client: self.clone(),
                socket_path: socket_path.to_owned(),
                inbound_rx: rx,
            }),
            Ok(Err(e)) => {
                let (u_tx, u_rx) = oneshot::channel();
                let _ = self
                    .router_tx
                    .send(RouterCmd::UnregisterStreamLocal {
                        socket_path: socket_path.to_owned(),
                        ack: u_tx,
                    })
                    .await;
                let _ = u_rx.await;
                Err(e)
            }
            Err(_) => Err(OxError::ActorClosed(
                "SSH2 client actor dropped streamlocal reply".into(),
            )),
        }
    }

    /// Cancel a previously registered remote Unix domain socket forward.
    pub async fn cancel_remote_streamlocal(&self, socket_path: &str) -> Result<()> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(ClientCmd::CancelStreamLocalForward {
                socket_path: socket_path.to_owned(),
                reply,
            })
            .await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor closed".into()))?;
        let res = rx
            .await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor dropped reply".into()))?;

        let (ack_tx, ack_rx) = oneshot::channel();
        let _ = self
            .router_tx
            .send(RouterCmd::UnregisterStreamLocal {
                socket_path: socket_path.to_owned(),
                ack: ack_tx,
            })
            .await;
        let _ = ack_rx.await;
        res
    }

    /// Install a manual receiver for server-opened `auth-agent@openssh.com` channels
    /// (overrides automatic agent relay).
    pub async fn register_agent_receiver(&self) -> Result<mpsc::Receiver<InboundAgentChannel>> {
        let (tx, rx) = mpsc::channel(64);
        let (ack, ack_rx) = oneshot::channel();
        self.router_tx
            .send(RouterCmd::SetAgentReceiver { tx, ack })
            .await
            .map_err(|_| OxError::ActorClosed("inbound router closed".into()))?;
        let _ = ack_rx.await;
        Ok(rx)
    }

    /// Install a receiver for server-opened `x11` channels.
    pub async fn register_x11_receiver(&self) -> Result<mpsc::Receiver<InboundX11Channel>> {
        let (tx, rx) = mpsc::channel(64);
        let (ack, ack_rx) = oneshot::channel();
        self.router_tx
            .send(RouterCmd::SetX11Receiver { tx, ack })
            .await
            .map_err(|_| OxError::ActorClosed("inbound router closed".into()))?;
        let _ = ack_rx.await;
        Ok(rx)
    }

    /// Open a high-level SFTP session (`russh_sftp::client::SftpSession`) over the `"sftp"` subsystem.
    pub async fn open_sftp(&self) -> Result<SftpSession> {
        self.open_sftp_with_config(russh_sftp::client::Config::default())
            .await
    }

    /// Open a high-level SFTP session with custom `russh_sftp::client::Config`.
    pub async fn open_sftp_with_config(
        &self,
        cfg: russh_sftp::client::Config,
    ) -> Result<SftpSession> {
        let mut session = self.open_session().await?;
        session.request_subsystem("sftp", true).await?;

        // Wait for CHANNEL_SUCCESS / CHANNEL_FAILURE before starting SFTP init.
        while let Some(ev) = session.next_event().await {
            match ev {
                SessionChannelEvent::Success => break,
                SessionChannelEvent::Failure => {
                    return Err(OxError::Unsupported(
                        "remote server rejected 'sftp' subsystem request".into(),
                    ));
                }
                SessionChannelEvent::Closed => {
                    return Err(OxError::Transport(
                        "session channel closed before 'sftp' subsystem started".into(),
                    ));
                }
                _ => {}
            }
        }

        SftpSession::new_with_config(session.into_stream(), cfg)
            .await
            .map_err(|e| OxError::Protocol(format!("SFTP session initialization failed: {e}")))
    }

    /// Send an SSH keepalive request.
    pub async fn send_keepalive(&self, want_reply: bool) -> Result<()> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(ClientCmd::SendKeepalive { want_reply, reply })
            .await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor dropped reply".into()))?
    }

    /// Send an SSH keepalive ping and wait for the server's reply.
    pub async fn send_ping(&self) -> Result<()> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(ClientCmd::SendPing { reply })
            .await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor dropped reply".into()))?
    }

    /// Request an immediate key re-exchange.
    pub async fn rekey_soon(&self) -> Result<()> {
        let (reply, rx) = oneshot::channel();
        self.cmd_tx
            .send(ClientCmd::RekeySoon { reply })
            .await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor closed".into()))?;
        rx.await
            .map_err(|_| OxError::ActorClosed("SSH2 client actor dropped reply".into()))?
    }

    /// Gracefully disconnect the SSHv2 session.
    pub async fn disconnect(&self) -> Result<()> {
        let (reply, rx) = oneshot::channel();
        if self
            .cmd_tx
            .send(ClientCmd::Disconnect {
                reason: Disconnect::ByApplication,
                description: "client disconnect".into(),
                reply: Some(reply),
            })
            .await
            .is_err()
        {
            return Ok(());
        }
        let _ = rx.await;
        Ok(())
    }

    /// Best-effort non-blocking disconnect (safe to call from `Drop`).
    pub fn try_disconnect(&self) {
        let cmd = ClientCmd::Disconnect {
            reason: Disconnect::ByApplication,
            description: "client closed".into(),
            reply: None,
        };
        if let Err(mpsc::error::TrySendError::Full(cmd)) = self.cmd_tx.try_send(cmd) {
            let tx = self.cmd_tx.clone();
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn(async move {
                    let _ = tx.send(cmd).await;
                });
            }
        }
    }
}

// ============================================================================
// Parallel SSH2 Tunnel Factory (implements oxssh_udpmux::LinkConnector)
// ============================================================================

/// Optional 24-byte `"QMUX"` stream handshake written onto each parallel SSH2
/// `direct-tcpip` channel so `oxssh-udpmux` servers can group all `N` links into
/// a single virtual UDP session.
#[derive(Debug, Clone, Copy)]
pub struct QmuxHelloConfig {
    pub session_token: [u8; SESSION_TOKEN_LEN],
    pub total_slots: u16,
}

/// Lifetime guard attached to both `(BoxRead, BoxWrite)` halves of a parallel slot.
/// When both halves drop, the dedicated TCP SSHv2 connection for that slot is
/// gracefully disconnected.
#[derive(Clone)]
struct ParallelSlotGuard {
    _client: Arc<ParallelSlotDrop>,
}

struct ParallelSlotDrop {
    client: Ssh2Client,
}

impl Drop for ParallelSlotDrop {
    fn drop(&mut self) {
        self.client.try_disconnect();
    }
}

/// Parallel SSHv2 tunnel factory for `oxssh-udpmux`.
///
/// Each call to [`LinkConnector::connect_slot`] establishes an **independent TCP
/// connection** and full SSHv2 handshake to the bastion (NOT multiplexed channels
/// over one TCP socket, eliminating single-TCP head-of-line collapse), authenticates,
/// opens a `direct-tcpip` channel to `(target_host, target_port)`, optionally writes
/// the `"QMUX"` [`Hello`] handshake, and returns lock-free `(BoxRead, BoxWrite)` halves.
#[derive(Clone)]
pub struct Ssh2ParallelTcpConnector {
    bastion_addr: String,
    client_config: Ssh2ClientConfig,
    auth_config: Ssh2AuthConfig,
    target_host: String,
    target_port: u16,
    origin_host: String,
    origin_port: u16,
    qmux_hello: Option<QmuxHelloConfig>,
}

impl fmt::Debug for Ssh2ParallelTcpConnector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ssh2ParallelTcpConnector")
            .field("bastion_addr", &self.bastion_addr)
            .field("target_host", &self.target_host)
            .field("target_port", &self.target_port)
            .field("qmux_hello", &self.qmux_hello.is_some())
            .finish()
    }
}

impl Ssh2ParallelTcpConnector {
    /// Construct a parallel SSH2 connector dialing `bastion_addr` (`"host:port"`)
    /// and opening a `direct-tcpip` tunnel to `(target_host, target_port)` on each
    /// independent TCP connection.
    pub fn new(
        bastion_addr: impl Into<String>,
        mut client_config: Ssh2ClientConfig,
        auth_config: Ssh2AuthConfig,
        target_host: impl Into<String>,
        target_port: u16,
    ) -> Self {
        // Low-latency framing requires TCP_NODELAY on every parallel link.
        client_config.nodelay = true;
        Self {
            bastion_addr: bastion_addr.into(),
            client_config,
            auth_config,
            target_host: target_host.into(),
            target_port,
            origin_host: "127.0.0.1".into(),
            origin_port: 0,
            qmux_hello: None,
        }
    }

    /// Enable writing the 24-byte `"QMUX"` [`Hello`] header on each newly opened
    /// `direct-tcpip` channel (ready for `oxssh_udpmux::MuxServerBridge`).
    pub fn with_qmux_hello(
        mut self,
        session_token: [u8; SESSION_TOKEN_LEN],
        total_slots: u16,
    ) -> Self {
        self.qmux_hello = Some(QmuxHelloConfig {
            session_token,
            total_slots,
        });
        self
    }

    /// Customize the `originator_address` and `originator_port` sent in `direct-tcpip`.
    pub fn with_origin(mut self, origin_host: impl Into<String>, origin_port: u16) -> Self {
        self.origin_host = origin_host.into();
        self.origin_port = origin_port;
        self
    }

    /// Open `count` independent TCP SSHv2 `direct-tcpip` links concurrently.
    pub async fn connect_parallel(&self, count: usize) -> Result<Vec<(BoxRead, BoxWrite)>> {
        let futs = (0..count).map(|slot_idx| self.connect_slot(slot_idx));
        try_join_all(futs).await
    }
}

impl LinkConnector for Ssh2ParallelTcpConnector {
    async fn connect_slot(&self, slot_idx: usize) -> Result<(BoxRead, BoxWrite)> {
        let (client, _summary) = Ssh2Client::connect_tcp_and_authenticate(
            &self.bastion_addr,
            self.client_config.clone(),
            &self.auth_config,
        )
        .await?;

        let channel = client
            .open_direct_tcpip_channel(
                &self.target_host,
                self.target_port,
                &self.origin_host,
                self.origin_port,
            )
            .await?;

        let guard = ParallelSlotGuard {
            _client: Arc::new(ParallelSlotDrop { client }),
        };
        let (rd, mut wr) = split_channel_boxed(channel, guard);

        if let Some(hello_cfg) = self.qmux_hello {
            let slot_u16 = u16::try_from(slot_idx).map_err(|_| {
                OxError::Protocol(format!("slot_idx {slot_idx} exceeds u16::MAX"))
            })?;
            let hello = Hello::new(hello_cfg.session_token, slot_u16, hello_cfg.total_slots)?;
            write_hello(&mut wr, &hello).await?;
        }

        Ok((rd, wr))
    }
}

// ============================================================================
// SSH Agent & Identity File helpers
// ============================================================================

/// Connect to an SSH agent using [`AgentConnectSpec`] across Unix and Windows.
pub async fn connect_agent_client(spec: &AgentConnectSpec) -> Result<AgentClient<BoxAgentStream>> {
    match spec {
        AgentConnectSpec::Custom(factory) => {
            let stream = factory().await?;
            Ok(AgentClient::connect(stream))
        }
        AgentConnectSpec::Env => {
            #[cfg(unix)]
            {
                let client = AgentClient::connect_env().await.map_err(|e| {
                    OxError::AuthFailed(format!("unable to connect to ssh-agent: {e}"))
                })?;
                Ok(client.dynamic())
            }
            #[cfg(windows)]
            {
                let pipe = std::env::var("SSH_AUTH_SOCK")
                    .unwrap_or_else(|_| DEFAULT_WINDOWS_AGENT_PIPE.to_owned());
                let client = AgentClient::connect_named_pipe(pipe).await.map_err(|e| {
                    OxError::AuthFailed(format!("unable to connect to Windows ssh-agent: {e}"))
                })?;
                Ok(client.dynamic())
            }
            #[cfg(not(any(unix, windows)))]
            {
                Err(OxError::Unsupported(
                    "ssh-agent is not supported on this platform".into(),
                ))
            }
        }
        AgentConnectSpec::Path(path) => {
            #[cfg(unix)]
            {
                let client = AgentClient::connect_uds(path).await.map_err(|e| {
                    OxError::AuthFailed(format!(
                        "unable to connect to ssh-agent at {}: {e}",
                        path.display()
                    ))
                })?;
                Ok(client.dynamic())
            }
            #[cfg(windows)]
            {
                let client = AgentClient::connect_named_pipe(path).await.map_err(|e| {
                    OxError::AuthFailed(format!(
                        "unable to connect to ssh-agent pipe {}: {e}",
                        path.display()
                    ))
                })?;
                Ok(client.dynamic())
            }
            #[cfg(not(any(unix, windows)))]
            {
                let _ = path;
                Err(OxError::Unsupported(
                    "ssh-agent is not supported on this platform".into(),
                ))
            }
        }
    }
}

async fn load_client_private_key(
    path: &Path,
    passphrase_provider: Option<&PassphraseCallback>,
    batch_mode: bool,
) -> Result<PrivateKey> {
    let pem = oxssh_crypto::read_private_key_text(path).await?;

    // First try OpenSSH private key format directly (covers Ed25519, ECDSA, RSA, ML-DSA).
    if let Ok(key) = PrivateKey::from_openssh(&*pem) {
        let decrypted = if key.is_encrypted() {
            if batch_mode {
                return Err(OxError::AuthFailed(format!(
                    "key {} is encrypted and BatchMode is enabled",
                    path.display()
                )));
            }
            let provider = passphrase_provider.ok_or_else(|| {
                OxError::AuthFailed(format!(
                    "key {} is encrypted and no passphrase provider is configured",
                    path.display()
                ))
            })?;
            let pass = provider(path.to_path_buf()).await.ok_or_else(|| {
                OxError::AuthFailed(format!(
                    "passphrase entry cancelled for {}",
                    path.display()
                ))
            })?;
            key.decrypt(&*pass).map_err(|e| {
                OxError::AuthFailed(format!("failed to decrypt key {}: {e}", path.display()))
            })?
        } else {
            key
        };
        validate_private_key(&decrypted)?;
        return Ok(decrypted);
    }

    // Fallback: PKCS#1 / PKCS#8 PEM via russh::keys::decode_secret_key.
    match russh::keys::decode_secret_key(&pem, None) {
        Ok(key) => {
            validate_private_key(&key)?;
            Ok(key)
        }
        Err(russh::keys::Error::KeyIsEncrypted) => {
            if batch_mode {
                return Err(OxError::AuthFailed(format!(
                    "key {} is encrypted and BatchMode is enabled",
                    path.display()
                )));
            }
            let provider = passphrase_provider.ok_or_else(|| {
                OxError::AuthFailed(format!(
                    "key {} is encrypted and no passphrase provider is configured",
                    path.display()
                ))
            })?;
            let pass = provider(path.to_path_buf()).await.ok_or_else(|| {
                OxError::AuthFailed(format!(
                    "passphrase entry cancelled for {}",
                    path.display()
                ))
            })?;
            let key = russh::keys::decode_secret_key(&pem, Some(&*pass)).map_err(|e| {
                OxError::AuthFailed(format!("failed to decrypt key {}: {e}", path.display()))
            })?;
            validate_private_key(&key)?;
            Ok(key)
        }
        Err(e) => Err(OxError::Crypto(format!(
            "failed to parse private key {}: {e}",
            path.display()
        ))),
    }
}

struct AgentBatchResult {
    outcome: AuthOutcome,
    matched_fingerprint: Option<String>,
    rejected_raw_keys: Vec<KeyData>,
    rejected_certs: Vec<Certificate>,
}

fn load_identity_public_key(path: &Path) -> Option<PublicKey> {
    let mut pub_os = path.as_os_str().to_os_string();
    pub_os.push(".pub");
    let pub_path = PathBuf::from(pub_os);
    if let Ok(pk) = oxssh_crypto::keys::load_public_key(&pub_path) {
        return Some(pk);
    }
    if let Ok(pk) = oxssh_crypto::keys::load_public_key(path) {
        return Some(pk);
    }
    // Public material is also embedded in encrypted OpenSSH private keys.
    if let Ok(pk) = oxssh_crypto::keys::identity_public_component(path) {
        return Some(pk);
    }
    if let Ok(sk) = oxssh_crypto::keys::load_private_key(path, None) {
        return Some(sk.public_key().clone());
    }
    None
}

fn load_filter_public_keys(
    in_memory: &[InMemoryIdentity],
    identity_files: &[PathBuf],
) -> Vec<PublicKey> {
    let mut out = Vec::new();
    for ident in in_memory {
        out.push(ident.private_key.public_key().clone());
    }
    for path in identity_files {
        if let Some(pk) = load_identity_public_key(path) {
            out.push(pk);
        }
    }
    out
}

fn load_certificate_files(paths: &[PathBuf]) -> Vec<Certificate> {
    let mut certs = Vec::new();
    for path in paths {
        if let Ok(text) = std::fs::read_to_string(path)
            && let Ok(cert) = parse_openssh_certificate(&text)
        {
            certs.push(cert);
        }
    }
    certs
}

fn find_matching_certificate(
    key_path: &Path,
    pubkey: &PublicKey,
    explicit_certs: &[Certificate],
) -> Option<Certificate> {
    for cert in explicit_certs {
        if cert.public_key() == pubkey.key_data() && cert.cert_type().is_user() {
            return Some(cert.clone());
        }
    }
    let mut cert_os = key_path.as_os_str().to_os_string();
    cert_os.push("-cert.pub");
    let companion = PathBuf::from(cert_os);
    if let Ok(text) = std::fs::read_to_string(&companion)
        && let Ok(cert) = parse_openssh_certificate(&text)
        && cert.public_key() == pubkey.key_data()
        && cert.cert_type().is_user()
    {
        return Some(cert);
    }
    None
}

fn format_method_kinds(methods: &[MethodKind]) -> String {
    methods
        .iter()
        .map(|m| match m {
            MethodKind::None => "none",
            MethodKind::Password => "password",
            MethodKind::PublicKey => "publickey",
            MethodKind::HostBased => "hostbased",
            MethodKind::KeyboardInteractive => "keyboard-interactive",
            MethodKind::GssapiWithMic => "gssapi-with-mic",
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn describe_agent_spec(spec: &AgentConnectSpec) -> String {
    match spec {
        AgentConnectSpec::Env => std::env::var("SSH_AUTH_SOCK")
            .unwrap_or_else(|_| "SSH_AUTH_SOCK (unset)".into()),
        AgentConnectSpec::Path(p) => p.display().to_string(),
        AgentConnectSpec::Custom(_) => "<custom agent>".into(),
    }
}
