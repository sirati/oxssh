//! Unified dual-protocol handshake racer (`HandshakeRacer`) and 4-topology
//! `ProxyJump` engine (including 20-link in-process `oxssh-udpmux` over plain SSH2).
//!
//! Supported transport modes:
//! - [`TransportMode::Auto`]: Simultaneously races 2 redundant UDP QUIC sockets
//!   (`attempt_idx = 0` & `1`, ALPN `["oxssh/1", "h3"]`, sharing one 128-bit `HandshakeId`)
//!   against 1 TCP SSHv2 connection (`Ssh2Client`).
//! - [`TransportMode::Quic`]: Races only the 2 redundant UDP sockets with ALPN `["oxssh/1"]`.
//! - [`TransportMode::Ssh3`]: Dials ALPN `["h3"]` -> [`Ssh3Client`].
//! - [`TransportMode::Ssh2Tcp`]: Dials [`Ssh2Client`] directly over TCP.
//! - [`TransportMode::QuicOverUdpMux`]: Dials `N` (default 20) parallel TCP `"QMUX"` links
//!   via [`oxssh_udpmux::MuxPool`] + [`oxssh_udpmux::VirtualUdpSocket`] and runs [`OxQuicClient`]
//!   end-to-end over them.
//!
//! All 4 `ProxyJump` topologies are supported seamlessly:
//! 1. QUIC bastion -> QUIC target (end-to-end QUIC over `ProxyJumpUdpOpen` datagram relay)
//! 2. QUIC bastion -> plain SSH2 target (end-to-end SSH2 over `DirectTcpOpen` stream)
//! 3. Plain SSH2 bastion -> QUIC target (`N` independent TCP SSH2 connections via
//!    [`Ssh2ParallelTcpConnector`] + `"QMUX"` + [`VirtualUdpSocket`], with automatic fallback
//!    to Topology 4 if the target speaks only SSH2)
//! 4. Plain SSH2 bastion -> plain SSH2 target (`direct-tcpip` -> `Ssh2Client::connect_stream`)

use std::any::Any;
use std::collections::HashSet;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use oxssh_config::{
    AddressFamily, DEFAULT_SSH3_URL_PATH, MultipathMode, RedundancyMode, ResolvedHostConfig,
    ScreenDiffMode, TcpCompanionMode,
};
use oxssh_core::{
    ALPN_HTTP3, ALPN_OXSSH_V1, DEFAULT_UDPMUX_LINKS, HandshakeId, OxError, Result, ResumeSecret,
    SessionId, TCP_MAGIC_SSH2, TransportMode,
};
use oxssh_crypto::{
    ClientTlsOptions, HostKeyPolicy, HostKeyPromptCallback, HostVerifyResult, KnownHostsStore,
    SealedSpearheadBatch, VerifiedServerHost, append_known_host, build_client_tls_config_with_pq,
    build_pinned_client_tls_config_with_pq, load_private_key,
};
use quinn_flaky::{
    AdaptiveRedundancySocket, RedundancyConfig, build_client_config, flaky_endpoint_config,
    flaky_transport_config,
};
use oxssh_multipath::{
    AddressFamilyFilter, PathId, SplitPolicy, parse_target_spec, resolve_all_targets,
};
use oxssh_proto::{Capabilities, ZeroRttEnvelope};
use oxssh_ssh2::{
    AgentConnectSpec, HostKeyPromptFn, InMemoryIdentity, KbdInteractiveCallback,
    PassphraseCallback, PasswordCallback, Ssh2AuthConfig, Ssh2Client, Ssh2ClientConfig,
    Ssh2ParallelTcpConnector, host_key_policy_from_config, split_channel_boxed,
};
use oxssh_ssh3::{Ssh3Client, Ssh3ClientAuth, Ssh3ClientConfig, Ssh3TcpStream};
use oxssh_udpmux::{
    BoxRead, BoxWrite, Hello, LinkConnector, MuxPool, MuxPoolConfig, MuxPoolHandle,
    SESSION_TOKEN_LEN, SupervisorConfig, SupervisorGroup, TcpLinkConnector, VirtualUdpSocket,
    random_session_token, spawn_link_supervisors_with_config, write_hello,
};
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tracing::{debug, warn};
use zeroize::Zeroizing;

use crate::oxssh_quic::{
    OxAuthConfig, OxHandshakeOptions, OxQuicClient, SessionHandoffInfo, ZeroRttClientSpec,
    negotiated_alpn,
};

/// Default short preference grace period given to in-flight UDP QUIC handshakes when TCP
/// finishes slightly earlier on a dual-stack server (cut short immediately if UDP errors).
pub const DEFAULT_UDP_PREFERENCE_GRACE: Duration = Duration::from_millis(60);

/// Default number of lightweight parallel TCP links maintained for the warm TCP `QMUX` companion
/// path and automatic UDP-blocked TCP `QMUX` failover.
pub const DEFAULT_TCP_COMPANION_LINKS: usize = 4;

/// Head-start given to UDP QUIC + TCP `QMUX` before dialing plain TCP SSHv2 in `Auto` mode when
/// TCP companion is active (prevents spurious SSHv2 pre-auth connects against fast `oxsshd` peers).
const AUTO_SSH2_HEADSTART: Duration = Duration::from_millis(15);

/// Preference grace given to an in-flight TCP `QMUX` handshake over plain TCP SSHv2 so UDP-blocked
/// `oxsshd` servers upgrade to native `oxssh/1` over TCP `QMUX` instead of falling back to SSHv2.
const QMUX_PREFERENCE_GRACE_OVER_SSH2: Duration = Duration::from_millis(300);

/// Upper bound for RTT-scaled grace waiting on in-flight UDP QUIC auth after TCP `QMUX` TLS
/// finishes first on high-RTT links (prevents premature TCP `QMUX` promotion / duplicate auth
/// prompts on 300-500 ms RTT links while keeping UDP-blocked failover prompt on LANs).
const MAX_QMUX_UDP_GRACE: Duration = Duration::from_secs(4);

/// Maximum distinct resolved IPv4/IPv6/alternate-target endpoints dialed concurrently per attempt.
pub const MAX_CONCURRENT_DIAL_ENDPOINTS: usize = 8;

/// Maximum window given to background sibling multipath bonding after the primary path authenticates.
const DEFAULT_SIBLING_BOND_WINDOW: Duration = Duration::from_secs(5);

/// Winning authenticated connection returned by [`HandshakeRacer`].
// One winner per login. Keep the public variants directly usable by callers.
#[allow(clippy::large_enum_variant)]
pub enum RacedConnection {
    OxQuic(OxQuicClient),
    Ssh3(Ssh3Client),
    Ssh2(Ssh2Client),
}

impl fmt::Debug for RacedConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::OxQuic(c) => f.debug_tuple("RacedConnection::OxQuic").field(c).finish(),
            Self::Ssh3(c) => f
                .debug_tuple("RacedConnection::Ssh3")
                .field(&c.connection().remote_address())
                .finish(),
            Self::Ssh2(c) => f.debug_tuple("RacedConnection::Ssh2").field(c).finish(),
        }
    }
}

impl RacedConnection {
    pub fn is_ox_quic(&self) -> bool {
        matches!(self, Self::OxQuic(_))
    }

    pub fn is_ssh3(&self) -> bool {
        matches!(self, Self::Ssh3(_))
    }

    pub fn is_ssh2(&self) -> bool {
        matches!(self, Self::Ssh2(_))
    }

    pub fn into_ox_quic(self) -> Option<OxQuicClient> {
        match self {
            Self::OxQuic(c) => Some(c),
            _ => None,
        }
    }

    pub fn into_ssh3(self) -> Option<Ssh3Client> {
        match self {
            Self::Ssh3(c) => Some(c),
            _ => None,
        }
    }

    pub fn into_ssh2(self) -> Option<Ssh2Client> {
        match self {
            Self::Ssh2(c) => Some(c),
            _ => None,
        }
    }
}

/// Unified client authentication configuration usable across `oxssh/1`, `h3` (SSH3), and SSHv2.
#[derive(Clone)]
pub struct UnifiedAuthConfig {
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
    pub kbd_interactive_handler: Option<KbdInteractiveCallback>,
    pub ssh3_bearer_token: Option<Zeroizing<String>>,
    pub session_resume: Option<(SessionId, ResumeSecret)>,
    /// Additional SSH host identity pin for a live reconnect to the daemon.
    /// A direct holder uses its independently pinned TLS certificate instead.
    pub resume_host_fingerprint: Option<String>,
    pub batch_mode: bool,
}

impl fmt::Debug for UnifiedAuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnifiedAuthConfig")
            .field("username", &self.username)
            .field("pubkey_auth", &self.pubkey_auth)
            .field("in_memory_keys", &self.in_memory_keys.len())
            .field("identity_files", &self.identity_files.len())
            .field("password_auth", &self.password_auth)
            .field("kbd_interactive_auth", &self.kbd_interactive_auth)
            .field("has_ssh3_bearer_token", &self.ssh3_bearer_token.is_some())
            .finish()
    }
}

impl UnifiedAuthConfig {
    pub fn new(username: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            pubkey_auth: true,
            try_agent: false,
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
            kbd_interactive_handler: None,
            ssh3_bearer_token: None,
            session_resume: None,
            resume_host_fingerprint: None,
            batch_mode: false,
        }
    }

    pub fn with_private_key(username: impl Into<String>, private_key: ssh_key::PrivateKey) -> Self {
        let mut cfg = Self::new(username);
        cfg.password_auth = false;
        cfg.kbd_interactive_auth = false;
        cfg.in_memory_keys.push(InMemoryIdentity::key(private_key));
        cfg
    }

    pub fn with_certificate(
        username: impl Into<String>,
        private_key: ssh_key::PrivateKey,
        certificate: ssh_key::Certificate,
    ) -> Self {
        let mut cfg = Self::new(username);
        cfg.password_auth = false;
        cfg.kbd_interactive_auth = false;
        cfg.in_memory_keys
            .push(InMemoryIdentity::with_certificate(private_key, certificate));
        cfg
    }

    pub fn with_password(username: impl Into<String>, password: impl Into<String>) -> Self {
        let mut cfg = Self::new(username);
        cfg.pubkey_auth = false;
        cfg.kbd_interactive_auth = false;
        cfg.password_auth = true;
        cfg.password = Some(Zeroizing::new(password.into()));
        cfg
    }

    pub fn from_resolved(resolved: &ResolvedHostConfig) -> Self {
        let ssh2 = Ssh2AuthConfig::from_resolved(resolved);
        Self {
            username: ssh2.username,
            pubkey_auth: ssh2.pubkey_auth,
            try_agent: ssh2.try_agent,
            agent: ssh2.agent,
            identities_only: ssh2.identities_only,
            in_memory_keys: Vec::new(),
            identity_files: ssh2.identity_files,
            certificate_files: ssh2.certificate_files,
            passphrase_provider: None,
            password_auth: ssh2.password_auth,
            password: None,
            password_provider: None,
            kbd_interactive_auth: ssh2.kbd_interactive_auth,
            kbd_interactive_handler: None,
            ssh3_bearer_token: None,
            session_resume: None,
            resume_host_fingerprint: None,
            batch_mode: ssh2.batch_mode,
        }
    }

    pub fn to_ox_auth_config(&self) -> OxAuthConfig {
        OxAuthConfig {
            username: self.username.clone(),
            pubkey_auth: self.pubkey_auth,
            try_agent: self.try_agent,
            agent: self.agent.clone(),
            identities_only: self.identities_only,
            in_memory_keys: self.in_memory_keys.clone(),
            identity_files: self.identity_files.clone(),
            certificate_files: self.certificate_files.clone(),
            passphrase_provider: self.passphrase_provider.clone(),
            password_auth: self.password_auth,
            password: self.password.clone(),
            password_provider: self.password_provider.clone(),
            kbd_interactive_auth: self.kbd_interactive_auth,
            kbd_interactive_handler: self.kbd_interactive_handler.clone(),
            session_resume: self.session_resume.clone(),
            resume_host_fingerprint: self.resume_host_fingerprint.clone(),
            batch_mode: self.batch_mode,
        }
    }

    pub fn to_ssh2_auth_config(&self) -> Ssh2AuthConfig {
        Ssh2AuthConfig {
            username: self.username.clone(),
            pubkey_auth: self.pubkey_auth,
            try_agent: self.try_agent,
            agent: self.agent.clone(),
            identities_only: self.identities_only,
            in_memory_keys: self.in_memory_keys.clone(),
            identity_files: self.identity_files.clone(),
            certificate_files: self.certificate_files.clone(),
            passphrase_provider: self.passphrase_provider.clone(),
            password_auth: self.password_auth,
            password: self.password.clone(),
            password_provider: self.password_provider.clone(),
            kbd_interactive_auth: self.kbd_interactive_auth,
            kbd_interactive_submethods: None,
            kbd_interactive_handler: self.kbd_interactive_handler.clone(),
            allow_none_auth: false,
            batch_mode: self.batch_mode,
        }
    }

    pub fn to_ssh3_client_auth(&self) -> Result<Ssh3ClientAuth> {
        if let Some(ref token) = self.ssh3_bearer_token {
            return Ok(Ssh3ClientAuth::BearerToken((**token).clone()));
        }
        if self.pubkey_auth {
            if let Some(first) = self.in_memory_keys.first() {
                return Ok(Ssh3ClientAuth::public_key(first.private_key.clone()));
            }
            for path in &self.identity_files {
                if path.exists()
                    && let Ok(key) = load_private_key(path, None)
                {
                    return Ok(Ssh3ClientAuth::public_key(key));
                }
            }
        }
        if self.password_auth
            && let Some(ref pw) = self.password
        {
            return Ok(Ssh3ClientAuth::Password((**pw).clone()));
        }
        Err(OxError::AuthFailed(
            "no compatible SSH3 authentication credential (key, password, or bearer token) available"
                .into(),
        ))
    }
}

/// Complete connection parameters consumed by [`HandshakeRacer`].
#[derive(Clone)]
pub struct ConnectParams {
    /// Logical host name (used for TLS SNI, SSH3 `:authority`, and `known_hosts`).
    pub host: String,
    /// Optional explicit dial host/IP if different from `host`.
    pub connect_host: Option<String>,
    /// Additional target endpoints (`HostNames` / `AltHostName`) dialed concurrently in parallel.
    pub alt_targets: Vec<String>,
    /// Target TCP port (also default UDP port unless `quic_port` is set).
    pub port: u16,
    /// Optional separate UDP QUIC port.
    pub quic_port: Option<u16>,
    /// Address family selection (`Any` dual-stack IPv4+IPv6, `Inet`, or `Inet6`).
    pub address_family: AddressFamily,
    /// Multipath split-tunneling & sibling bonding policy (`Auto`, `Off`, `FastestOnly`, `EqualSplit`).
    pub multipath_mode: MultipathMode,
    /// Dual UDP + TCP (`QMUX`) companion & UDP-blocked failover policy (`Auto`, `Yes`, `No`).
    pub tcp_companion: TcpCompanionMode,
    /// Number of parallel TCP links used by the warm TCP `QMUX` companion / `Auto` QMUX path.
    pub tcp_companion_links: usize,
    /// Transport selection mode (`Auto`, `Quic`, `Ssh3`, `Ssh2Tcp`, `QuicOverUdpMux`).
    pub transport_mode: TransportMode,
    /// Loaded `known_hosts` store.
    pub known_hosts: KnownHostsStore,
    /// Host key verification policy.
    pub host_key_policy: HostKeyPolicy,
    /// Optional path to persist newly accepted host keys (`AcceptNew` / affirmative `Ask`).
    pub known_hosts_write_path: Option<PathBuf>,
    /// Hash newly persisted hostnames in `known_hosts`.
    pub hash_known_hosts: bool,
    /// Interactive prompt callback for QUIC TLS host key verification.
    pub quic_host_key_prompt: Option<HostKeyPromptCallback>,
    /// Interactive prompt callback for SSHv2 host key verification.
    pub ssh2_host_key_prompt: Option<HostKeyPromptFn>,
    /// Unified authentication configuration.
    pub auth: UnifiedAuthConfig,
    /// Optional 0-RTT pre-encrypted authentication specification (`ResumeSession` or `FreshConnect`).
    pub zero_rtt: Option<ZeroRttClientSpec>,
    /// Optional explicit `HandshakeId` override (auto-generated random 128-bit ID if `None`).
    pub handshake_id: Option<HandshakeId>,
    /// Optional pre-sealed 0-RTT envelope override (for replay testing).
    pub prebuilt_zero_rtt_envelope: Option<ZeroRttEnvelope>,
    /// Optional pre-sealed forward-secret challenge-pool 0-RTT envelopes (`attempt_idx = 0..K`,
    /// each <= 768 B, all sharing one `handshake_id` from [`oxssh_crypto::ClientChallengeVault`]).
    pub forward_secret_zero_rtt_envelopes: Option<Vec<Vec<u8>>>,
    /// Adaptive UDP redundancy mode (`Auto` or `Fixed(1..=3)`).
    pub redundancy_mode: RedundancyMode,
    /// Number of parallel TCP links for `QuicOverUdpMux` and SSH2-bastion ProxyJump (default 20).
    pub udpmux_links: usize,
    /// Secret URL path for SSH3 HTTP/3 Extended CONNECT (default `"/ssh3-term"`).
    pub ssh3_url_path: String,
    /// Overall connection & authentication timeout.
    pub connect_timeout: Duration,
    /// Short grace period given to in-flight UDP QUIC handshakes when TCP completes first.
    pub udp_preference_grace: Duration,
    /// Use BBR congestion control on QUIC (default `true`).
    pub enable_bbr: bool,
    /// QUIC idle timeout in seconds (`0` disables).
    pub idle_timeout_secs: u64,
    /// QUIC keepalive interval in seconds (`0` disables).
    pub keepalive_secs: u64,
    /// Advertised `oxssh/1` protocol capabilities.
    pub capabilities: Capabilities,
    /// Require post-quantum KEX on SSHv2 fallback.
    pub require_post_quantum: bool,
    /// Optional local bind address for outbound UDP sockets.
    pub local_bind_addr: Option<SocketAddr>,
}

impl fmt::Debug for ConnectParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectParams")
            .field("host", &self.host)
            .field("connect_host", &self.connect_host)
            .field("alt_targets", &self.alt_targets)
            .field("port", &self.port)
            .field("quic_port", &self.quic_port)
            .field("address_family", &self.address_family)
            .field("multipath_mode", &self.multipath_mode)
            .field("tcp_companion", &self.tcp_companion)
            .field("tcp_companion_links", &self.tcp_companion_links)
            .field("transport_mode", &self.transport_mode)
            .field("host_key_policy", &self.host_key_policy)
            .field("udpmux_links", &self.udpmux_links)
            .field("redundancy_mode", &self.redundancy_mode)
            .field("has_zero_rtt", &self.zero_rtt.is_some())
            .field(
                "forward_secret_zero_rtt_count",
                &self
                    .forward_secret_zero_rtt_envelopes
                    .as_ref()
                    .map_or(0, Vec::len),
            )
            .finish()
    }
}

impl ConnectParams {
    /// Construct default [`ConnectParams`] targeting `(host, port)` with `auth`.
    pub fn new(host: impl Into<String>, port: u16, auth: UnifiedAuthConfig) -> Self {
        Self {
            host: host.into(),
            connect_host: None,
            alt_targets: Vec::new(),
            port,
            quic_port: None,
            address_family: AddressFamily::Any,
            multipath_mode: MultipathMode::Auto,
            tcp_companion: TcpCompanionMode::Auto,
            tcp_companion_links: DEFAULT_TCP_COMPANION_LINKS,
            transport_mode: TransportMode::Auto,
            known_hosts: KnownHostsStore::new(),
            host_key_policy: HostKeyPolicy::Ask,
            known_hosts_write_path: None,
            hash_known_hosts: true,
            quic_host_key_prompt: None,
            ssh2_host_key_prompt: None,
            auth,
            zero_rtt: None,
            handshake_id: None,
            prebuilt_zero_rtt_envelope: None,
            forward_secret_zero_rtt_envelopes: None,
            redundancy_mode: RedundancyMode::Auto,
            udpmux_links: DEFAULT_UDPMUX_LINKS,
            ssh3_url_path: DEFAULT_SSH3_URL_PATH.to_owned(),
            connect_timeout: Duration::from_secs(15),
            udp_preference_grace: DEFAULT_UDP_PREFERENCE_GRACE,
            enable_bbr: true,
            idle_timeout_secs: 300,
            keepalive_secs: 15,
            capabilities: Capabilities::client_default(),
            require_post_quantum: false,
            local_bind_addr: None,
        }
    }

    /// Construct [`ConnectParams`] from a resolved OpenSSH / OxSSH client host config.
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

        let host_key_name = resolved
            .host_key_alias
            .clone()
            .unwrap_or_else(|| resolved.hostname.clone());

        let mut params = Self::new(host_key_name, resolved.port, UnifiedAuthConfig::from_resolved(resolved));
        params.connect_host = Some(resolved.hostname.clone());
        params.alt_targets = resolved.alt_hostnames.clone();
        params.quic_port = resolved.quic_port;
        params.address_family = resolved.address_family;
        params.multipath_mode = resolved.multipath;
        params.tcp_companion = resolved.tcp_companion;
        params.transport_mode = resolved.transport_mode;
        store.set_ssh2_algorithms(&resolved.compat_options);
        params.known_hosts = store;
        params.host_key_policy = host_key_policy_from_config(resolved.strict_host_key_checking);
        params.known_hosts_write_path = write_path;
        params.hash_known_hosts = resolved.hash_known_hosts;
        params.redundancy_mode = resolved.redundancy_mode;
        params.udpmux_links = resolved.udpmux_links.max(1);
        params.ssh3_url_path = resolved.url_path.clone();
        params.connect_timeout = Duration::from_secs(resolved.connect_timeout_secs.unwrap_or(15));
        params.keepalive_secs = if resolved.server_alive_interval_secs > 0 {
            resolved.server_alive_interval_secs
        } else {
            15
        };
        if resolved.server_alive_interval_secs > 0 {
            let alive_window = resolved
                .server_alive_interval_secs
                .saturating_mul(u64::from(resolved.server_alive_count_max.max(1)))
                .saturating_mul(2);
            params.idle_timeout_secs = params.idle_timeout_secs.max(alive_window);
        }
        params.capabilities.screen_diff = resolved.screen_diff != ScreenDiffMode::No;
        params.capabilities.shell_assist = resolved.shell_assist;
        params.capabilities.nested_passthrough = resolved.nested_terminal_passthrough;
        params.capabilities.multipath = resolved.multipath != MultipathMode::Off;
        params.require_post_quantum = resolved.require_post_quantum;
        if let Some(ref bind) = resolved.bind_address
            && let Ok(ip) = bind.parse::<IpAddr>()
        {
            params.local_bind_addr = Some(SocketAddr::new(ip, 0));
        }
        Ok(params)
    }

    pub fn effective_dial_host(&self) -> &str {
        self.connect_host.as_deref().unwrap_or(&self.host)
    }

    pub fn effective_quic_port(&self) -> u16 {
        self.quic_port.unwrap_or(self.port)
    }

    /// Capabilities advertised in `ClientHello`, ensuring `multipath` is disabled when
    /// `multipath_mode == MultipathMode::Off`.
    pub fn effective_capabilities(&self) -> Capabilities {
        let mut caps = self.capabilities;
        if self.multipath_mode == MultipathMode::Off {
            caps.multipath = false;
        }
        caps
    }

    /// Attach a [`SealedSpearheadBatch`] produced by [`oxssh_crypto::ClientChallengeVault`],
    /// binding both `handshake_id` and all distinct per-route forward-secret 0-RTT envelopes.
    pub fn set_forward_secret_zero_rtt(&mut self, batch: &SealedSpearheadBatch) {
        self.handshake_id = Some(batch.handshake_id);
        self.forward_secret_zero_rtt_envelopes = Some(batch.envelopes.clone());
    }

    fn build_ssh2_client_config(&self) -> Ssh2ClientConfig {
        let mut cfg = Ssh2ClientConfig::new(self.host.clone(), self.port);
        cfg.host_key_policy = self.host_key_policy;
        cfg.known_hosts = self.known_hosts.clone();
        let has_ca = cfg.known_hosts.entries().iter()
            .any(|e| e.marker == oxssh_crypto::known_hosts::KnownHostMarker::CertAuthority);
        let base = oxssh_ssh2::preferred_algorithms(self.require_post_quantum, has_ca);
        cfg.preferred = Some(oxssh_ssh2::kex::resolve_compat_overrides(
            base, self.known_hosts.ssh2_algorithms(),
        ).0);
        cfg.known_hosts_write_path = self.known_hosts_write_path.clone();
        cfg.hash_known_hosts = self.hash_known_hosts;
        cfg.host_key_prompt = self.ssh2_host_key_prompt.clone();
        cfg.require_post_quantum = self.require_post_quantum;
        cfg.connect_timeout = self.connect_timeout;
        cfg.nodelay = true;
        cfg
    }

    fn build_ssh3_client_config(&self) -> Result<Ssh3ClientConfig> {
        let auth = self.auth.to_ssh3_client_auth()?;
        let authority = format!("{}:{}", self.host, self.effective_quic_port());
        let mut cfg = Ssh3ClientConfig::new(
            authority,
            self.ssh3_url_path.clone(),
            self.auth.username.clone(),
            auth,
        );
        cfg.connect_timeout = self.connect_timeout;
        Ok(cfg)
    }
}

async fn connect_ssh3_with_fallback(
    conn: quinn::Connection,
    params: &ConnectParams,
) -> Result<Ssh3Client> {
    if let Ok(cfg) = params.build_ssh3_client_config() {
        return Ssh3Client::connect_on_connection(conn, cfg).await;
    }
    // Fall back to ssh-agent JWT signing when no local private key / password / bearer token is set.
    if params.auth.pubkey_auth && params.auth.try_agent {
        let conv_id = oxssh_ssh3::export_ssh3_conversation_id(&conn)?;
        let mut agent = oxssh_ssh2::connect_agent_client(&params.auth.agent).await?;
        let identities = agent
            .request_identities()
            .await
            .map_err(|e| OxError::AuthFailed(format!("ssh-agent list identities failed: {e}")))?;
        let authority = format!("{}:{}", params.host, params.effective_quic_port());
        let mut last_err = OxError::AuthFailed("no ssh-agent keys accepted by SSH3 server".into());
        for identity in identities {
            let pk = identity.public_key();
            let Ok((signing_input, alg, ssh_hash)) =
                oxssh_ssh3::wire::build_ssh3_jwt_signing_input_for_pubkey(
                    &pk,
                    &params.auth.username,
                    &conv_id,
                    oxssh_ssh3::wire::DEFAULT_JWT_TTL_SECS,
                )
            else {
                continue;
            };
            let Ok(sig) = agent
                .sign_request_signature(&pk, ssh_hash, signing_input.as_bytes())
                .await
            else {
                continue;
            };
            let Ok(jwt) =
                oxssh_ssh3::wire::finish_ssh3_jwt_with_ssh_signature(&signing_input, alg, &sig)
            else {
                continue;
            };
            let mut cfg = Ssh3ClientConfig::new(
                authority.clone(),
                params.ssh3_url_path.clone(),
                params.auth.username.clone(),
                Ssh3ClientAuth::BearerToken(jwt),
            );
            cfg.connect_timeout = params.connect_timeout;
            match Ssh3Client::connect_on_connection(conn.clone(), cfg).await {
                Ok(client) => return Ok(client),
                Err(e) => last_err = e,
            }
        }
        return Err(last_err);
    }
    params.build_ssh3_client_config().and_then(|_| unreachable!())
}

/// Connection parameters for dialing a detached `oxsshd --session-holder`'s direct survival
/// endpoint (authenticated strictly against pinned `holder_cert_sha256` and `resume_secret`).
#[derive(Clone)]
pub struct DirectHolderConnectParams {
    pub host: String,
    pub connect_host: Option<String>,
    pub alt_targets: Vec<String>,
    pub address_family: AddressFamily,
    pub direct_udp_port: u16,
    pub direct_tcp_port: u16,
    pub holder_cert_sha256: [u8; 32],
    pub username: String,
    pub session_id: SessionId,
    pub resume_secret: ResumeSecret,
    pub capabilities: Capabilities,
    pub redundancy_mode: RedundancyMode,
    pub tcp_companion_links: usize,
    pub connect_timeout: Duration,
    pub udp_preference_grace: Duration,
    pub enable_bbr: bool,
    pub idle_timeout_secs: u64,
    pub keepalive_secs: u64,
    pub require_post_quantum: bool,
    pub local_bind_addr: Option<SocketAddr>,
}

impl fmt::Debug for DirectHolderConnectParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DirectHolderConnectParams")
            .field("host", &self.host)
            .field("connect_host", &self.connect_host)
            .field("direct_udp_port", &self.direct_udp_port)
            .field("direct_tcp_port", &self.direct_tcp_port)
            .field("session_id", &self.session_id)
            .field("username", &self.username)
            .finish()
    }
}

impl DirectHolderConnectParams {
    /// Derive direct survival holder connection parameters from an existing [`ConnectParams`]
    /// and a server-delivered [`SessionHandoffInfo`].
    pub fn from_connect_params(
        base: &ConnectParams,
        handoff: SessionHandoffInfo,
        resume_secret: ResumeSecret,
    ) -> Self {
        Self {
            host: base.host.clone(),
            connect_host: base.connect_host.clone(),
            alt_targets: base.alt_targets.clone(),
            address_family: base.address_family,
            direct_udp_port: handoff.direct_udp_port,
            direct_tcp_port: handoff.direct_tcp_port,
            holder_cert_sha256: handoff.holder_cert_sha256,
            username: base.auth.username.clone(),
            session_id: handoff.session_id,
            resume_secret,
            capabilities: base.effective_capabilities(),
            redundancy_mode: base.redundancy_mode,
            tcp_companion_links: base.tcp_companion_links.max(1),
            connect_timeout: base.connect_timeout,
            udp_preference_grace: base.udp_preference_grace,
            enable_bbr: base.enable_bbr,
            idle_timeout_secs: base.idle_timeout_secs,
            keepalive_secs: base.keepalive_secs,
            require_post_quantum: base.require_post_quantum,
            local_bind_addr: base.local_bind_addr,
        }
    }

    fn effective_dial_host(&self) -> &str {
        self.connect_host.as_deref().unwrap_or(&self.host)
    }
}

/// Specification for a single `ProxyJump` hop passed to [`HandshakeRacer::connect_with_proxy_jump`].
#[derive(Debug, Clone)]
pub struct JumpConnectSpec {
    /// Explicit opt-in for this bastion only. Never inherited by another hop.
    pub trusted_relay: bool,
    /// Connection parameters for reaching this jump bastion.
    pub params: ConnectParams,
    /// Optional override for the number of parallel `oxssh-udpmux` TCP links opened through
    /// this bastion when it is a plain SSH2 server fronting a QUIC target.
    pub udpmux_links: Option<usize>,
}

impl JumpConnectSpec {
    pub fn with_trusted_relay(mut self, enabled: bool) -> Self {
        self.trusted_relay = enabled;
        self
    }

    pub fn new(params: ConnectParams) -> Self {
        Self {
            params,
            udpmux_links: None,
            trusted_relay: false,
        }
    }

    pub fn with_udpmux_links(mut self, links: usize) -> Self {
        self.udpmux_links = Some(links.max(1));
        self
    }
}

// ============================================================================
// HandshakeRacer
// ============================================================================

/// Unified dual-UDP + TCP handshake racer and 4-topology ProxyJump engine.
pub struct HandshakeRacer;

impl HandshakeRacer {
    /// Establish an authenticated connection to `params` using its configured [`TransportMode`].
    ///
    /// Resolves ALL IPv4 + IPv6 addresses across both the primary target and any `alt_targets`
    /// (`HostNames` / `AltHostName`) simultaneously via [`oxssh_multipath::resolve_all_targets`]:
    /// - Single resolved endpoint -> runs the 2x redundant UDP (`attempt_idx = 0, 1`) + TCP race.
    /// - Multiple distinct endpoints -> races QUIC TLS handshakes across ALL resolved endpoints in
    ///   parallel (plus parallel TCP fallback in `Auto`), authenticates ONCE on the winning primary
    ///   path (zero duplicate 1Password/FIDO2 prompts), and bonds healthy sibling QUIC connections
    ///   in the background via `MultipathGroupRequest` + signed `MultipathJoin`!
    pub async fn connect(params: ConnectParams) -> Result<RacedConnection> {
        let had_fs_zero_rtt = params
            .forward_secret_zero_rtt_envelopes
            .as_ref()
            .is_some_and(|v| !v.is_empty());
        let has_1rtt_fallback = unified_auth_has_1rtt_fallback(&params.auth);

        match Self::connect_inner(params.clone()).await {
            Ok(conn) => Ok(conn),
            Err(err)
                if had_fs_zero_rtt
                    && has_1rtt_fallback
                    && !matches!(
                        err,
                        OxError::ReplayRejected(_)
                            | OxError::HostKeyMismatch(_)
                            | OxError::DuplicateHandshake
                    ) =>
            {
                debug!(
                    error = %err,
                    "forward-secret 0-RTT challenge rejected (host key rotated or vault stale); falling back to 1-RTT"
                );
                let mut fallback = params;
                fallback.forward_secret_zero_rtt_envelopes = None;
                fallback.handshake_id = None;
                Self::connect_inner(fallback).await
            }
            Err(err) => Err(err),
        }
    }

    async fn connect_inner(params: ConnectParams) -> Result<RacedConnection> {
        let tcp_addrs = match resolve_all_connect_addrs(&params, params.port).await {
            Ok(addrs) => addrs,
            Err(e) => {
                debug!(
                    target: "oxssh_diag::d1",
                    "Could not resolve hostname {} port {}: {}",
                    params.effective_dial_host(),
                    params.port,
                    e
                );
                return Err(e);
            }
        };
        let quic_addrs = if params.effective_quic_port() == params.port {
            tcp_addrs.clone()
        } else {
            resolve_all_connect_addrs(&params, params.effective_quic_port()).await?
        };

        let first_ip = tcp_addrs[0].ip();
        debug!(
            target: "oxssh_diag::d1",
            "Connecting to {} [{}] port {} (user={}, transport={}).",
            params.effective_dial_host(),
            first_ip,
            params.port,
            params.auth.username,
            transport_mode_label(params.transport_mode)
        );
        if params.effective_quic_port() != params.port {
            debug!(
                target: "oxssh_diag::d2",
                "QUIC/UDP target port is {} (TCP port is {}).",
                params.effective_quic_port(),
                params.port
            );
        }

        let multi_endpoint = quic_addrs.len() >= 2 || tcp_addrs.len() >= 2;
        match params.transport_mode {
            TransportMode::Auto if !multi_endpoint => {
                Self::race_auto(tcp_addrs[0], quic_addrs[0], params).await
            }
            TransportMode::Auto => {
                Self::race_multi_target(
                    quic_addrs,
                    Some(tcp_addrs),
                    params,
                    vec![ALPN_OXSSH_V1.to_vec(), ALPN_HTTP3.to_vec()],
                    false,
                )
                .await
            }
            TransportMode::Quic if quic_addrs.len() == 1 => {
                Self::race_dual_quic(quic_addrs[0], params).await
            }
            TransportMode::Quic => {
                let enable_early_redundancy =
                    !matches!(params.redundancy_mode, RedundancyMode::Fixed(0));
                Self::race_multi_target(
                    quic_addrs,
                    None,
                    params,
                    vec![ALPN_OXSSH_V1.to_vec()],
                    enable_early_redundancy,
                )
                .await
            }
            TransportMode::Ssh3 if quic_addrs.len() == 1 => {
                Self::dial_ssh3_only(quic_addrs[0], params).await
            }
            TransportMode::Ssh3 => {
                Self::race_multi_target(
                    quic_addrs,
                    None,
                    params,
                    vec![ALPN_HTTP3.to_vec()],
                    false,
                )
                .await
            }
            TransportMode::Ssh2Tcp if tcp_addrs.len() == 1 => {
                let ssh2 = dial_ssh2_tcp(tcp_addrs[0], &params).await?;
                Ok(RacedConnection::Ssh2(ssh2))
            }
            TransportMode::Ssh2Tcp => {
                let (_cancel_tx, cancel_rx) = watch::channel(false);
                let ssh2 = dial_ssh2_multi_tcp(tcp_addrs, params, cancel_rx).await?;
                Ok(RacedConnection::Ssh2(ssh2))
            }
            TransportMode::QuicOverUdpMux if tcp_addrs.len() == 1 => {
                Self::dial_quic_over_direct_udpmux(tcp_addrs[0], params).await
            }
            TransportMode::QuicOverUdpMux => {
                let mut best_err = None;
                for addr in tcp_addrs {
                    match Self::dial_quic_over_direct_udpmux(addr, params.clone()).await {
                        Ok(conn) => return Ok(conn),
                        Err(e) => best_err = merge_race_error(best_err, e),
                    }
                }
                Err(best_err.unwrap_or_else(|| {
                    OxError::Transport("all udpmux target endpoints failed".into())
                }))
            }
        }
    }

    /// Connect through an arbitrary chain of `ProxyJump` bastions to `target`, supporting all 4
    /// mixed QUIC / plain-SSH2 topologies seamlessly.
    pub async fn connect_with_proxy_jump(
        hops: &[JumpConnectSpec],
        target: ConnectParams,
    ) -> Result<RacedConnection> {
        if hops.is_empty() {
            return Self::connect(target).await;
        }

        let total_hops = hops.len();
        debug!(
            target: "oxssh_diag::d1",
            "ProxyJump hop 1/{}: connecting to {}:{} (user={}).",
            total_hops,
            hops[0].params.effective_dial_host(),
            hops[0].params.port,
            hops[0].params.auth.username
        );

        // Establish hop 0 directly.
        let mut current = Self::connect(hops[0].params.clone()).await?;
        let mut current_spec = &hops[0];
        let mut current_is_direct_hop0 = true;

        // Hop sequentially through hops[1..] and finally to `target`.
        for (idx, next_hop) in hops[1..].iter().enumerate() {
            debug!(
                target: "oxssh_diag::d1",
                "ProxyJump hop {}/{}: tunneling to {}:{} (user={}).",
                idx + 2,
                total_hops,
                next_hop.params.effective_dial_host(),
                next_hop.params.port,
                next_hop.params.auth.username
            );
            current = hop_through_bastion(
                current,
                current_spec,
                current_is_direct_hop0,
                next_hop.params.clone(),
            )
            .await?;
            current_spec = next_hop;
            current_is_direct_hop0 = false;
        }

        debug!(
            target: "oxssh_diag::d1",
            "ProxyJump final target: tunneling to {}:{} (user={}).",
            target.effective_dial_host(),
            target.port,
            target.auth.username
        );
        hop_through_bastion(current, current_spec, current_is_direct_hop0, target).await
    }

    /// Connect directly to a detached `oxsshd --session-holder` survival endpoint, racing BOTH
    /// direct UDP QUIC (`direct_udp_port`) AND direct TCP `QMUX` (`direct_tcp_port`), strictly
    /// pinned to `holder_cert_sha256` and authenticated with `(session_id, resume_secret)`.
    pub async fn connect_direct_holder(params: DirectHolderConnectParams) -> Result<OxQuicClient> {
        let handshake_id = random_handshake_id();
        let udp_addrs = if params.direct_udp_port != 0 {
            resolve_direct_holder_addrs(&params, params.direct_udp_port)
                .await
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let tcp_addrs = if params.direct_tcp_port != 0 {
            resolve_direct_holder_addrs(&params, params.direct_tcp_port)
                .await
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        let mut udp_done = udp_addrs.is_empty();
        let mut tcp_done = tcp_addrs.is_empty();
        if udp_done && tcp_done {
            return Err(OxError::Transport(
                "direct session-holder has neither UDP nor TCP survival port".into(),
            ));
        }

        let p_udp = params.clone();
        let mut udp_fut = Box::pin(async move {
            let mut best_err = None;
            for addr in udp_addrs {
                match dial_pinned_udp_holder(addr, &p_udp, handshake_id, 0).await {
                    Ok(c) => return Ok(c),
                    Err(e) => best_err = merge_race_error(best_err, e),
                }
            }
            Err(best_err.unwrap_or_else(|| {
                OxError::Transport("direct holder UDP survival connect failed".into())
            }))
        });

        let p_tcp = params.clone();
        let mut tcp_fut = Box::pin(async move {
            let mut best_err = None;
            for addr in tcp_addrs {
                match dial_pinned_tcp_qmux_holder(addr, &p_tcp, handshake_id, 1).await {
                    Ok(c) => return Ok(c),
                    Err(e) => best_err = merge_race_error(best_err, e),
                }
            }
            Err(best_err.unwrap_or_else(|| {
                OxError::Transport("direct holder TCP QMUX survival connect failed".into())
            }))
        });

        let mut tcp_winner: Option<OxQuicClient> = None;
        let mut grace_sleep: Option<Pin<Box<tokio::time::Sleep>>> = None;
        let mut best_err: Option<OxError> = None;

        loop {
            if udp_done {
                if let Some(c) = tcp_winner.take() {
                    return Ok(c);
                }
                if tcp_done {
                    return Err(best_err.unwrap_or_else(|| {
                        OxError::Transport("all direct holder survival attempts failed".into())
                    }));
                }
            }

            tokio::select! {
                res = &mut udp_fut, if !udp_done => {
                    udp_done = true;
                    match res {
                        Ok(c) => {
                            if let Some(tc) = tcp_winner.take() {
                                tc.close();
                            }
                            return Ok(c);
                        }
                        Err(e) => best_err = merge_race_error(best_err, e),
                    }
                }
                res = &mut tcp_fut, if !tcp_done => {
                    tcp_done = true;
                    match res {
                        Ok(c) => {
                            if udp_done {
                                return Ok(c);
                            }
                            tcp_winner = Some(c);
                            grace_sleep =
                                Some(Box::pin(tokio::time::sleep(params.udp_preference_grace)));
                        }
                        Err(e) => best_err = merge_race_error(best_err, e),
                    }
                }
                _ = async {
                    match grace_sleep.as_mut() {
                        Some(s) => s.await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    grace_sleep = None;
                    if let Some(c) = tcp_winner.take() {
                        return Ok(c);
                    }
                }
            }
        }
    }

    /// Connect directly to a detached `--session-holder`'s ephemeral UDP port only (used for
    /// periodic UDP upgrade probing while running on TCP `QMUX`).
    pub async fn connect_direct_holder_udp_only(
        params: DirectHolderConnectParams,
    ) -> Result<OxQuicClient> {
        if params.direct_udp_port == 0 {
            return Err(OxError::Transport(
                "direct session-holder has no UDP survival port".into(),
            ));
        }
        let addrs = resolve_direct_holder_addrs(&params, params.direct_udp_port).await?;
        let hid = random_handshake_id();
        let mut best_err = None;
        for addr in addrs {
            match dial_pinned_udp_holder(addr, &params, hid, 0).await {
                Ok(c) => return Ok(c),
                Err(e) => best_err = merge_race_error(best_err, e),
            }
        }
        Err(best_err.unwrap_or_else(|| {
            OxError::Transport("direct holder UDP probe failed".into())
        }))
    }

    /// Connect directly to a detached `--session-holder`'s ephemeral TCP `QMUX` port only.
    pub async fn connect_direct_holder_tcp_only(
        params: DirectHolderConnectParams,
    ) -> Result<OxQuicClient> {
        if params.direct_tcp_port == 0 {
            return Err(OxError::Transport(
                "direct session-holder has no TCP QMUX survival port".into(),
            ));
        }
        let addrs = resolve_direct_holder_addrs(&params, params.direct_tcp_port).await?;
        let hid = random_handshake_id();
        let mut best_err = None;
        for addr in addrs {
            match dial_pinned_tcp_qmux_holder(addr, &params, hid, 0).await {
                Ok(c) => return Ok(c),
                Err(e) => best_err = merge_race_error(best_err, e),
            }
        }
        Err(best_err.unwrap_or_else(|| {
            OxError::Transport("direct holder TCP QMUX connect failed".into())
        }))
    }

    /// Spawn a background warm TCP `QMUX` companion path bonded via `OxMultipathHub` onto an
    /// already-authenticated Direct UDP [`OxQuicClient`]. No-op if `tcp_companion == No` or
    /// `multipath` was not negotiated.
    pub fn spawn_tcp_companion(client: OxQuicClient, tcp_addr: SocketAddr, params: ConnectParams) {
        if params.tcp_companion == TcpCompanionMode::No
            || client.is_tcp_qmux()
            || !client.capabilities().multipath
        {
            return;
        }
        spawn_tcp_companion_bonding_task(client, tcp_addr, params, InFlightQmux::DialFresh);
    }

    async fn race_auto(
        tcp_addr: SocketAddr,
        quic_addr: SocketAddr,
        params: ConnectParams,
    ) -> Result<RacedConnection> {
        let race_started = tokio::time::Instant::now();
        let handshake_id = params.handshake_id.unwrap_or_else(random_handshake_id);
        let alpns = vec![ALPN_OXSSH_V1.to_vec(), ALPN_HTTP3.to_vec()];
        let enable_qmux = params.tcp_companion != TcpCompanionMode::No;
        let run_second_udp = params
            .forward_secret_zero_rtt_envelopes
            .as_ref()
            .is_none_or(|v| v.is_empty() || v.len() >= 2);
        debug!(
            target: "oxssh_diag::d2",
            "Racing transports (Auto): UDP/QUIC ({}x -> {}), TCP QMUX ({}), TCP SSHv2 ({}).",
            if run_second_udp { 2 } else { 1 },
            quic_addr,
            if enable_qmux {
                format!("{tcp_addr}, links={}", params.tcp_companion_links.max(1))
            } else {
                "disabled".into()
            },
            tcp_addr
        );

        let mut udp0 = Box::pin(dial_quic_attempt(
            quic_addr,
            params.clone(),
            handshake_id,
            0,
            alpns.clone(),
            false,
        ));
        let mut udp1 = Box::pin(dial_quic_attempt(
            quic_addr,
            params.clone(),
            handshake_id,
            1,
            alpns.clone(),
            false,
        ));

        // Race lightweight TCP `QMUX` TLS probe alongside UDP so UDP-blocked `oxsshd` servers
        // upgrade to native `oxssh/1` over TCP `QMUX` (and healthy UDP servers immediately bond
        // this warm TCP `QMUX` connection as a companion sibling path via `OxMultipathHub`!).
        let mut qmux_task = if enable_qmux {
            let p_qmux = params.clone();
            let qmux_alpns = vec![ALPN_OXSSH_V1.to_vec()];
            Some(tokio::spawn(async move {
                dial_quic_over_mux_tls_only(
                    tcp_addr,
                    p_qmux,
                    qmux_alpns,
                    params.tcp_companion_links.max(1),
                )
                .await
            }))
        } else {
            None
        };

        let params_tcp = params.clone();
        let mut tcp = Box::pin(async move {
            if enable_qmux {
                tokio::time::sleep(AUTO_SSH2_HEADSTART).await;
            }
            dial_ssh2_tcp(tcp_addr, &params_tcp).await
        });

        let mut udp0_done = false;
        let mut udp1_done = !run_second_udp;
        let mut qmux_done = !enable_qmux;
        let mut tcp_done = false;

        let mut qmux_raw_winner: Option<RawMuxQuicHandshake> = None;
        let mut qmux_grace_sleep: Option<Pin<Box<tokio::time::Sleep>>> = None;
        let mut tcp_winner: Option<Ssh2Client> = None;
        let mut ssh2_grace_sleep: Option<Pin<Box<tokio::time::Sleep>>> = None;
        let mut best_err: Option<OxError> = None;

        loop {
            if udp0_done && udp1_done {
                if let Some(raw_mux) = qmux_raw_winner.take() {
                    qmux_grace_sleep = None;
                    match complete_mux_quic_primary(raw_mux, &params, handshake_id).await {
                        Ok(conn) => {
                            if let Some(ssh2) = tcp_winner.take() {
                                ssh2.try_disconnect();
                            }
                            return Ok(conn);
                        }
                        Err(e) => {
                            best_err = merge_race_error(best_err, e);
                        }
                    }
                }
                if qmux_done {
                    if let Some(ssh2) = tcp_winner.take() {
                        return Ok(RacedConnection::Ssh2(ssh2));
                    }
                    if tcp_done {
                        return Err(best_err.unwrap_or_else(|| {
                            OxError::Transport(
                                "all raced UDP, TCP QMUX, and TCP SSH2 handshake attempts failed"
                                    .into(),
                            )
                        }));
                    }
                }
            }

            tokio::select! {
                res = &mut udp0, if !udp0_done => {
                    udp0_done = true;
                    let elapsed_ms = race_started.elapsed().as_secs_f64() * 1000.0;
                    match res {
                        Ok(conn) => {
                            debug!(
                                target: "oxssh_diag::d2",
                                "Race winner: UDP/QUIC #0 ({}) succeeded in {:.1}ms.",
                                quic_addr,
                                elapsed_ms
                            );
                            if let Some(ssh2) = tcp_winner.take() {
                                ssh2.try_disconnect();
                            }
                            attach_auto_tcp_companion(
                                &conn,
                                tcp_addr,
                                &params,
                                qmux_raw_winner.take(),
                                qmux_task.take(),
                            );
                            return Ok(conn);
                        }
                        Err(e) => {
                            debug!(
                                target: "oxssh_diag::d2",
                                "Race attempt UDP/QUIC #0 ({}) failed in {:.1}ms: {}",
                                quic_addr,
                                elapsed_ms,
                                e
                            );
                            best_err = merge_race_error(best_err, e);
                        }
                    }
                }
                res = &mut udp1, if !udp1_done => {
                    udp1_done = true;
                    let elapsed_ms = race_started.elapsed().as_secs_f64() * 1000.0;
                    match res {
                        Ok(conn) => {
                            debug!(
                                target: "oxssh_diag::d2",
                                "Race winner: UDP/QUIC #1 ({}) succeeded in {:.1}ms.",
                                quic_addr,
                                elapsed_ms
                            );
                            if let Some(ssh2) = tcp_winner.take() {
                                ssh2.try_disconnect();
                            }
                            attach_auto_tcp_companion(
                                &conn,
                                tcp_addr,
                                &params,
                                qmux_raw_winner.take(),
                                qmux_task.take(),
                            );
                            return Ok(conn);
                        }
                        Err(e) => {
                            debug!(
                                target: "oxssh_diag::d2",
                                "Race attempt UDP/QUIC #1 ({}) failed in {:.1}ms: {}",
                                quic_addr,
                                elapsed_ms,
                                e
                            );
                            best_err = merge_race_error(best_err, e);
                        }
                    }
                }
                join_res = async {
                    match qmux_task.as_mut() {
                        Some(h) => h.await,
                        None => std::future::pending().await,
                    }
                }, if !qmux_done => {
                    qmux_task = None;
                    qmux_done = true;
                    let elapsed_ms = race_started.elapsed().as_secs_f64() * 1000.0;
                    match join_res {
                        Ok(Ok(raw_mux)) => {
                            if udp0_done && udp1_done {
                                debug!(
                                    target: "oxssh_diag::d2",
                                    "Race attempt TCP QMUX ({}) TLS ready in {:.1}ms (UDP exhausted); promoting to primary.",
                                    tcp_addr,
                                    elapsed_ms
                                );
                                match complete_mux_quic_primary(raw_mux, &params, handshake_id).await {
                                    Ok(conn) => {
                                        if let Some(ssh2) = tcp_winner.take() {
                                            ssh2.try_disconnect();
                                        }
                                        return Ok(conn);
                                    }
                                    Err(e) => {
                                        debug!(
                                            target: "oxssh_diag::d2",
                                            "TCP QMUX primary auth failed: {}",
                                            e
                                        );
                                        best_err = merge_race_error(best_err, e);
                                    }
                                }
                            } else {
                                // `qmux_task` only runs TLS (~2 RTTs) while `udp0`/`udp1` also run
                                // `oxssh/1` Hello + pubkey probe + signed auth (~4-5 RTTs + local
                                // agent signing). Wait up to `2 * elapsed` (capped at 4s) so
                                // healthy high-RTT UDP wins cleanly and reuses `raw_mux` as its
                                // warm companion without promoting TCP QMUX or prompting the agent
                                // twice.
                                let qmux_grace = params
                                    .udp_preference_grace
                                    .max((race_started.elapsed() * 2).min(MAX_QMUX_UDP_GRACE));
                                debug!(
                                    target: "oxssh_diag::d2",
                                    "Race attempt TCP QMUX ({}) TLS ready in {:.1}ms; holding {}ms grace for UDP/QUIC.",
                                    tcp_addr,
                                    elapsed_ms,
                                    qmux_grace.as_millis()
                                );
                                qmux_raw_winner = Some(raw_mux);
                                qmux_grace_sleep = Some(Box::pin(tokio::time::sleep(qmux_grace)));
                                // Cancel SSH2 grace fallback — native `oxssh/1` over TCP QMUX is ready!
                                ssh2_grace_sleep = None;
                            }
                        }
                        Ok(Err(e)) => {
                            debug!(
                                target: "oxssh_diag::d2",
                                "Race attempt TCP QMUX ({}) failed in {:.1}ms: {}",
                                tcp_addr,
                                elapsed_ms,
                                e
                            );
                            best_err = merge_race_error(best_err, e);
                            // If SSH2 already finished waiting on QMUX, tighten its grace to pure UDP grace.
                            if tcp_winner.is_some() {
                                ssh2_grace_sleep = Some(Box::pin(tokio::time::sleep(
                                    params.udp_preference_grace,
                                )));
                            }
                        }
                        Err(_) => {}
                    }
                }
                res = &mut tcp, if !tcp_done => {
                    tcp_done = true;
                    let elapsed_ms = race_started.elapsed().as_secs_f64() * 1000.0;
                    match res {
                        Ok(ssh2) => {
                            if udp0_done && udp1_done && qmux_done && qmux_raw_winner.is_none() {
                                debug!(
                                    target: "oxssh_diag::d2",
                                    "Race winner: TCP SSHv2 ({}) succeeded in {:.1}ms (QUIC/QMUX exhausted).",
                                    tcp_addr,
                                    elapsed_ms
                                );
                                return Ok(RacedConnection::Ssh2(ssh2));
                            }
                            tcp_winner = Some(ssh2);
                            if qmux_raw_winner.is_none() {
                                let grace = if qmux_done {
                                    params.udp_preference_grace
                                } else {
                                    params
                                        .udp_preference_grace
                                        .max(QMUX_PREFERENCE_GRACE_OVER_SSH2)
                                };
                                debug!(
                                    target: "oxssh_diag::d2",
                                    "Race attempt TCP SSHv2 ({}) ready in {:.1}ms; holding {}ms grace for UDP/QMUX.",
                                    tcp_addr,
                                    elapsed_ms,
                                    grace.as_millis()
                                );
                                ssh2_grace_sleep = Some(Box::pin(tokio::time::sleep(grace)));
                            }
                        }
                        Err(e) => {
                            debug!(
                                target: "oxssh_diag::d2",
                                "Race attempt TCP SSHv2 ({}) failed in {:.1}ms: {}",
                                tcp_addr,
                                elapsed_ms,
                                e
                            );
                            best_err = merge_race_error(best_err, e);
                        }
                    }
                }
                _ = async {
                    match qmux_grace_sleep.as_mut() {
                        Some(s) => s.await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    qmux_grace_sleep = None;
                    if let Some(raw_mux) = qmux_raw_winner.take() {
                        debug!(
                            target: "oxssh_diag::d2",
                            "UDP grace elapsed; promoting TCP QMUX ({}) to primary in {:.1}ms.",
                            tcp_addr,
                            race_started.elapsed().as_secs_f64() * 1000.0
                        );
                        match complete_mux_quic_primary(raw_mux, &params, handshake_id).await {
                            Ok(conn) => {
                                if let Some(ssh2) = tcp_winner.take() {
                                    ssh2.try_disconnect();
                                }
                                return Ok(conn);
                            }
                            Err(e) => {
                                best_err = merge_race_error(best_err, e);
                                if tcp_winner.is_some() {
                                    ssh2_grace_sleep = Some(Box::pin(tokio::time::sleep(
                                        params.udp_preference_grace,
                                    )));
                                }
                            }
                        }
                    }
                }
                _ = async {
                    match ssh2_grace_sleep.as_mut() {
                        Some(s) => s.await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    ssh2_grace_sleep = None;
                    if let Some(ssh2) = tcp_winner.take() {
                        debug!(
                            target: "oxssh_diag::d2",
                            "Race winner: TCP SSHv2 ({}) selected after QUIC grace in {:.1}ms.",
                            tcp_addr,
                            race_started.elapsed().as_secs_f64() * 1000.0
                        );
                        if let Some(h) = qmux_task.take() {
                            h.abort();
                        }
                        return Ok(RacedConnection::Ssh2(ssh2));
                    }
                }
            }
        }
    }

    async fn race_dual_quic(quic_addr: SocketAddr, params: ConnectParams) -> Result<RacedConnection> {
        let race_started = Instant::now();
        let handshake_id = params.handshake_id.unwrap_or_else(random_handshake_id);
        let alpns = vec![ALPN_OXSSH_V1.to_vec()];
        let enable_early_redundancy = !matches!(params.redundancy_mode, RedundancyMode::Fixed(0));
        let run_second_udp = params
            .forward_secret_zero_rtt_envelopes
            .as_ref()
            .is_none_or(|v| v.is_empty() || v.len() >= 2);
        debug!(
            target: "oxssh_diag::d2",
            "Racing dual UDP/QUIC ({}x -> {}).",
            if run_second_udp { 2 } else { 1 },
            quic_addr
        );
        let companion_tcp_addr = SocketAddr::new(quic_addr.ip(), params.port);
        let companion_params = params.clone();

        let mut udp0 = Box::pin(dial_quic_attempt(
            quic_addr,
            params.clone(),
            handshake_id,
            0,
            alpns.clone(),
            enable_early_redundancy,
        ));
        let mut udp1 = Box::pin(dial_quic_attempt(
            quic_addr,
            params,
            handshake_id,
            1,
            alpns,
            enable_early_redundancy,
        ));

        let mut udp0_done = false;
        let mut udp1_done = !run_second_udp;
        let mut best_err: Option<OxError> = None;

        while !(udp0_done && udp1_done) {
            tokio::select! {
                res = &mut udp0, if !udp0_done => {
                    udp0_done = true;
                    let ms = race_started.elapsed().as_secs_f64() * 1000.0;
                    match res {
                        Ok(conn) => {
                            debug!(
                                target: "oxssh_diag::d2",
                                "Race winner: UDP/QUIC #0 ({}) succeeded in {:.1}ms.",
                                quic_addr,
                                ms
                            );
                            if let RacedConnection::OxQuic(ref client) = conn {
                                Self::spawn_tcp_companion(
                                    client.clone(),
                                    companion_tcp_addr,
                                    companion_params,
                                );
                            }
                            return Ok(conn);
                        }
                        Err(e) => {
                            debug!(
                                target: "oxssh_diag::d2",
                                "Race attempt UDP/QUIC #0 ({}) failed in {:.1}ms: {}",
                                quic_addr,
                                ms,
                                e
                            );
                            best_err = merge_race_error(best_err, e);
                        }
                    }
                }
                res = &mut udp1, if !udp1_done => {
                    udp1_done = true;
                    let ms = race_started.elapsed().as_secs_f64() * 1000.0;
                    match res {
                        Ok(conn) => {
                            debug!(
                                target: "oxssh_diag::d2",
                                "Race winner: UDP/QUIC #1 ({}) succeeded in {:.1}ms.",
                                quic_addr,
                                ms
                            );
                            if let RacedConnection::OxQuic(ref client) = conn {
                                Self::spawn_tcp_companion(
                                    client.clone(),
                                    companion_tcp_addr,
                                    companion_params,
                                );
                            }
                            return Ok(conn);
                        }
                        Err(e) => {
                            debug!(
                                target: "oxssh_diag::d2",
                                "Race attempt UDP/QUIC #1 ({}) failed in {:.1}ms: {}",
                                quic_addr,
                                ms,
                                e
                            );
                            best_err = merge_race_error(best_err, e);
                        }
                    }
                }
            }
        }

        Err(best_err.unwrap_or_else(|| OxError::Transport("both QUIC attempts failed".into())))
    }

    async fn race_multi_target(
        quic_addrs: Vec<SocketAddr>,
        tcp_addrs: Option<Vec<SocketAddr>>,
        params: ConnectParams,
        alpn_protocols: Vec<Vec<u8>>,
        enable_early_redundancy: bool,
    ) -> Result<RacedConnection> {
        let race_started = tokio::time::Instant::now();
        let handshake_id = params.handshake_id.unwrap_or_else(random_handshake_id);
        let total_quic = quic_addrs.len();
        debug!(
            target: "oxssh_diag::d2",
            "Multi-target race: {} QUIC endpoint(s), {} TCP endpoint(s).",
            total_quic,
            tcp_addrs.as_ref().map_or(0, Vec::len)
        );

        let (quic_tx, mut quic_rx) =
            mpsc::channel::<(SocketAddr, Result<RawQuicHandshake>)>(total_quic.max(4) * 2);
        let (cancel_tls_tx, cancel_tls_rx) = watch::channel(false);

        // Phase 1: Dial QUIC TLS handshakes concurrently across ALL resolved IPv4/IPv6/alt targets.
        // No ClientHello or SSH auth runs here -> ZERO duplicate 1Password / FIDO2 prompts!
        for addr in quic_addrs {
            let tx = quic_tx.clone();
            let p = params.clone();
            let alpns = alpn_protocols.clone();
            let mut cancel_rx = cancel_tls_rx.clone();
            tokio::spawn(async move {
                let res = tokio::select! {
                    biased;
                    changed = cancel_rx.changed() => {
                        if changed.is_err() || *cancel_rx.borrow() {
                            return;
                        }
                        Err(OxError::Transport("QUIC TLS dial cancelled".into()))
                    }
                    r = dial_quic_tls_only(addr, p, alpns, enable_early_redundancy) => r,
                };
                let _ = tx.send((addr, res)).await;
            });
        }
        drop(quic_tx);

        // Optional parallel TCP QMUX + TCP SSH2 fallback racers in `TransportMode::Auto`.
        let enable_qmux = tcp_addrs.is_some() && params.tcp_companion != TcpCompanionMode::No;
        let first_tcp_addr = tcp_addrs.as_ref().and_then(|v| v.first().copied());
        let mut qmux_task = if let Some(addr) = first_tcp_addr
            && enable_qmux
        {
            let p_qmux = params.clone();
            let qmux_alpns = vec![ALPN_OXSSH_V1.to_vec()];
            Some(tokio::spawn(async move {
                dial_quic_over_mux_tls_only(
                    addr,
                    p_qmux,
                    qmux_alpns,
                    params.tcp_companion_links.max(1),
                )
                .await
            }))
        } else {
            None
        };

        let (cancel_tcp_tx, cancel_tcp_rx) = watch::channel(false);
        let mut tcp_done = tcp_addrs.is_none();
        let params_tcp = params.clone();
        let mut tcp_fut = Box::pin(async move {
            match tcp_addrs {
                Some(addrs) => {
                    if enable_qmux {
                        tokio::time::sleep(AUTO_SSH2_HEADSTART).await;
                    }
                    dial_ssh2_multi_tcp(addrs, params_tcp, cancel_tcp_rx).await
                }
                None => std::future::pending().await,
            }
        });

        let mut quic_closed = false;
        let mut qmux_done = !enable_qmux;
        let mut qmux_raw_winner: Option<RawMuxQuicHandshake> = None;
        let mut qmux_grace_sleep: Option<Pin<Box<tokio::time::Sleep>>> = None;
        let mut tcp_winner: Option<Ssh2Client> = None;
        let mut grace_sleep: Option<Pin<Box<tokio::time::Sleep>>> = None;
        let mut best_err: Option<OxError> = None;

        loop {
            if quic_closed {
                if let Some(raw_mux) = qmux_raw_winner.take() {
                    qmux_grace_sleep = None;
                    match complete_mux_quic_primary(raw_mux, &params, handshake_id).await {
                        Ok(conn) => {
                            let _ = cancel_tcp_tx.send(true);
                            let _ = cancel_tls_tx.send(true);
                            if let Some(ssh2) = tcp_winner.take() {
                                ssh2.try_disconnect();
                            }
                            return Ok(conn);
                        }
                        Err(e) => {
                            best_err = merge_race_error(best_err, e);
                        }
                    }
                }
                if qmux_done {
                    if let Some(ssh2) = tcp_winner.take() {
                        let _ = cancel_tls_tx.send(true);
                        return Ok(RacedConnection::Ssh2(ssh2));
                    }
                    if tcp_done {
                        let _ = cancel_tls_tx.send(true);
                        return Err(best_err.unwrap_or_else(|| {
                            OxError::Transport(
                                "all concurrent multi-target handshake attempts failed".into(),
                            )
                        }));
                    }
                }
            }

            tokio::select! {
                maybe_quic = quic_rx.recv(), if !quic_closed => {
                    match maybe_quic {
                        None => {
                            quic_closed = true;
                        }
                        Some((addr, Err(e))) => {
                            debug!(
                                target: "oxssh_diag::d2",
                                "Multi-target QUIC TLS attempt ({}) failed in {:.1}ms: {}",
                                addr,
                                race_started.elapsed().as_secs_f64() * 1000.0,
                                e
                            );
                            best_err = merge_race_error(best_err, e);
                        }
                        Some((primary_addr, Ok(raw_primary))) => {
                            debug!(
                                target: "oxssh_diag::d2",
                                "Multi-target QUIC TLS winner: {} in {:.1}ms; authenticating primary.",
                                primary_addr,
                                race_started.elapsed().as_secs_f64() * 1000.0
                            );
                            match complete_quic_primary(raw_primary, &params, handshake_id).await {
                                Ok(RacedConnection::OxQuic(client)) => {
                                    let _ = cancel_tcp_tx.send(true);
                                    if let Some(ssh2) = tcp_winner.take() {
                                        ssh2.try_disconnect();
                                    }

                                    // If multipath is enabled and negotiated, request a group on
                                    // the authenticated primary and bond any sibling QUIC endpoints
                                    // in a non-blocking background task!
                                    if total_quic >= 2
                                        && params.multipath_mode != MultipathMode::Off
                                        && client.capabilities().multipath
                                    {
                                        match client.request_multipath_group().await {
                                            Ok((group_id, group_secret, primary_path_id)) => {
                                                spawn_sibling_bonding_task(
                                                    client.clone(),
                                                    primary_addr,
                                                    group_id,
                                                    group_secret,
                                                    primary_path_id,
                                                    params.redundancy_mode,
                                                    params
                                                        .connect_timeout
                                                        .min(DEFAULT_SIBLING_BOND_WINDOW),
                                                    quic_rx,
                                                    cancel_tls_tx,
                                                );
                                            }
                                            Err(e) => {
                                                debug!(
                                                    error = %e,
                                                    "multipath group grant skipped; continuing single-path"
                                                );
                                                let _ = cancel_tls_tx.send(true);
                                            }
                                        }
                                    } else {
                                        let _ = cancel_tls_tx.send(true);
                                    }

                                    // Also bond warm TCP QMUX companion when enabled.
                                    let companion_addr = first_tcp_addr
                                        .unwrap_or_else(|| SocketAddr::new(primary_addr.ip(), params.port));
                                    attach_auto_tcp_companion(
                                        &RacedConnection::OxQuic(client.clone()),
                                        companion_addr,
                                        &params,
                                        qmux_raw_winner.take(),
                                        qmux_task.take(),
                                    );

                                    return Ok(RacedConnection::OxQuic(client));
                                }
                                Ok(other_quic) => {
                                    let _ = cancel_tcp_tx.send(true);
                                    let _ = cancel_tls_tx.send(true);
                                    if let Some(h) = qmux_task.take() {
                                        h.abort();
                                    }
                                    if let Some(ssh2) = tcp_winner.take() {
                                        ssh2.try_disconnect();
                                    }
                                    return Ok(other_quic);
                                }
                                Err(e) => {
                                    let fatal_host_key = matches!(e, OxError::HostKeyMismatch(_));
                                    best_err = merge_race_error(best_err, e);
                                    if fatal_host_key {
                                        let _ = cancel_tcp_tx.send(true);
                                        let _ = cancel_tls_tx.send(true);
                                        if let Some(h) = qmux_task.take() {
                                            h.abort();
                                        }
                                        if let Some(ssh2) = tcp_winner.take() {
                                            ssh2.try_disconnect();
                                        }
                                        return Err(best_err.unwrap());
                                    }
                                }
                            }
                        }
                    }
                }
                join_res = async {
                    match qmux_task.as_mut() {
                        Some(h) => h.await,
                        None => std::future::pending().await,
                    }
                }, if !qmux_done => {
                    qmux_task = None;
                    qmux_done = true;
                    match join_res {
                        Ok(Ok(raw_mux)) => {
                            if quic_closed {
                                match complete_mux_quic_primary(raw_mux, &params, handshake_id).await {
                                    Ok(conn) => {
                                        let _ = cancel_tcp_tx.send(true);
                                        let _ = cancel_tls_tx.send(true);
                                        if let Some(ssh2) = tcp_winner.take() {
                                            ssh2.try_disconnect();
                                        }
                                        return Ok(conn);
                                    }
                                    Err(e) => {
                                        best_err = merge_race_error(best_err, e);
                                    }
                                }
                            } else {
                                let qmux_grace = params
                                    .udp_preference_grace
                                    .max(race_started.elapsed().min(MAX_QMUX_UDP_GRACE));
                                qmux_raw_winner = Some(raw_mux);
                                qmux_grace_sleep = Some(Box::pin(tokio::time::sleep(qmux_grace)));
                                grace_sleep = None;
                            }
                        }
                        Ok(Err(e)) => {
                            best_err = merge_race_error(best_err, e);
                            if tcp_winner.is_some() {
                                grace_sleep = Some(Box::pin(tokio::time::sleep(
                                    params.udp_preference_grace,
                                )));
                            }
                        }
                        Err(_) => {}
                    }
                }
                res = &mut tcp_fut, if !tcp_done => {
                    tcp_done = true;
                    match res {
                        Ok(ssh2) => {
                            if quic_closed && qmux_done && qmux_raw_winner.is_none() {
                                let _ = cancel_tls_tx.send(true);
                                return Ok(RacedConnection::Ssh2(ssh2));
                            }
                            tcp_winner = Some(ssh2);
                            if qmux_raw_winner.is_none() {
                                let grace = if qmux_done {
                                    params.udp_preference_grace
                                } else {
                                    params
                                        .udp_preference_grace
                                        .max(QMUX_PREFERENCE_GRACE_OVER_SSH2)
                                };
                                grace_sleep = Some(Box::pin(tokio::time::sleep(grace)));
                            }
                        }
                        Err(e) => {
                            best_err = merge_race_error(best_err, e);
                        }
                    }
                }
                _ = async {
                    match qmux_grace_sleep.as_mut() {
                        Some(s) => s.await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    qmux_grace_sleep = None;
                    if let Some(raw_mux) = qmux_raw_winner.take() {
                        match complete_mux_quic_primary(raw_mux, &params, handshake_id).await {
                            Ok(conn) => {
                                let _ = cancel_tcp_tx.send(true);
                                let _ = cancel_tls_tx.send(true);
                                if let Some(ssh2) = tcp_winner.take() {
                                    ssh2.try_disconnect();
                                }
                                return Ok(conn);
                            }
                            Err(e) => {
                                best_err = merge_race_error(best_err, e);
                                if tcp_winner.is_some() {
                                    grace_sleep = Some(Box::pin(tokio::time::sleep(
                                        params.udp_preference_grace,
                                    )));
                                }
                            }
                        }
                    }
                }
                _ = async {
                    match grace_sleep.as_mut() {
                        Some(s) => s.await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    grace_sleep = None;
                    if let Some(ssh2) = tcp_winner.take() {
                        let _ = cancel_tls_tx.send(true);
                        if let Some(h) = qmux_task.take() {
                            h.abort();
                        }
                        return Ok(RacedConnection::Ssh2(ssh2));
                    }
                }
            }
        }
    }

    async fn dial_ssh3_only(quic_addr: SocketAddr, params: ConnectParams) -> Result<RacedConnection> {
        let handshake_id = params.handshake_id.unwrap_or_else(random_handshake_id);
        dial_quic_attempt(
            quic_addr,
            params,
            handshake_id,
            0,
            vec![ALPN_HTTP3.to_vec()],
            false,
        )
        .await
    }

    async fn dial_quic_over_direct_udpmux(
        tcp_addr: SocketAddr,
        params: ConnectParams,
    ) -> Result<RacedConnection> {
        let num_links = params.udpmux_links.max(1);
        let token = random_session_token();
        let (pool, inbound_rx) = MuxPool::spawn(MuxPoolConfig {
            num_links,
            ..MuxPoolConfig::default()
        })?;
        let connector = Arc::new(
            TcpLinkConnector::new(tcp_addr, token, num_links as u16)
                .with_connect_timeout(params.connect_timeout),
        );
        let sup_cfg = SupervisorConfig {
            max_concurrent_connects: Some(8),
            ..SupervisorConfig::default()
        };
        let supervisors =
            spawn_link_supervisors_with_config(pool.clone(), connector, num_links, sup_cfg);

        let up = pool
            .wait_for_links(1, params.connect_timeout)
            .await;
        if up == 0 {
            supervisors.shutdown().await;
            let _ = pool.shutdown().await;
            return Err(OxError::Transport(format!(
                "failed to establish any QMUX TCP links to {tcp_addr}"
            )));
        }

        let res = connect_quic_over_mux_pool(pool.clone(), inbound_rx, tcp_addr, &params, num_links).await;
        match res {
            Ok(conn) => {
                let guard = Arc::new(UdpMuxGuard {
                    pool,
                    supervisors,
                    _upstream: None,
                });
                attach_guard_to_raced(&conn, guard).await;
                Ok(conn)
            }
            Err(e) => {
                supervisors.shutdown().await;
                let _ = pool.shutdown().await;
                Err(e)
            }
        }
    }
}

// ============================================================================
// Single QUIC Attempt & Raw TLS Handshake Helpers
// ============================================================================

struct RawQuicHandshake {
    conn: quinn::Connection,
    endpoint: quinn::Endpoint,
    sock: Arc<AdaptiveRedundancySocket>,
    host_key_status: Option<String>,
}

/// Complete UDP socket binding, QUIC TLS 1.3 handshake, and SSH host-key verification to
/// `quic_addr`, stopping BEFORE sending `ClientHello` or invoking any user auth prompts.
async fn dial_quic_tls_only(
    quic_addr: SocketAddr,
    params: ConnectParams,
    alpn_protocols: Vec<Vec<u8>>,
    enable_early_redundancy: bool,
) -> Result<RawQuicHandshake> {
    let local_bind = match params.local_bind_addr {
        Some(bind) if bind.is_ipv6() == quic_addr.is_ipv6() => bind,
        _ if quic_addr.is_ipv6() => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        _ => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
    };

    let mut red_cfg = if enable_early_redundancy {
        RedundancyConfig::client()
    } else {
        RedundancyConfig::disabled()
    };
    if let RedundancyMode::Fixed(n) = params.redundancy_mode
        && n >= 1
    {
        red_cfg.initial_factor = n;
    }

    let sock = AdaptiveRedundancySocket::bind(local_bind, red_cfg)?;
    let (client_tls, mut verified_rx) = build_client_tls_config_with_pq(
        ClientTlsOptions {
            target_host: params.host.clone(),
            target_port: params.effective_quic_port(),
            known_hosts: params.known_hosts.clone(),
            policy: params.host_key_policy,
            prompt_callback: params.quic_host_key_prompt.clone(),
            alpn_protocols,
            enable_zero_rtt: true,
        },
        params.require_post_quantum,
    )?;

    let transport = Arc::new(flaky_transport_config(
        params.enable_bbr,
        params.idle_timeout_secs,
        params.keepalive_secs,
    ));
    tracing::trace!(
        target: "oxssh_diag::d3",
        "QUIC transport config ({}): bbr={}, idle_timeout={}s, keepalive={}s, redundancy={:?}, require_pq={}",
        quic_addr,
        params.enable_bbr,
        params.idle_timeout_secs,
        params.keepalive_secs,
        params.redundancy_mode,
        params.require_post_quantum
    );
    let quic_client_cfg = build_client_config(client_tls, transport)?;

    let mut endpoint = quinn::Endpoint::new_with_abstract_socket(
        flaky_endpoint_config(),
        None,
        Arc::clone(&sock) as Arc<dyn quinn::AsyncUdpSocket>,
        Arc::new(quinn::TokioRuntime),
    )?;
    endpoint.set_default_client_config(quic_client_cfg);

    let sni = if params.host.is_empty() {
        "localhost"
    } else {
        params.host.as_str()
    };

    let connecting = endpoint
        .connect(quic_addr, sni)
        .map_err(|e| OxError::Transport(format!("QUIC connect setup failed: {e}")))?;

    let conn = tokio::time::timeout(params.connect_timeout, connecting)
        .await
        .map_err(|_| OxError::Timeout(format!("QUIC handshake to {quic_addr} timed out")))?
        .map_err(map_quinn_connect_err)?;

    let host_key_status = persist_verified_host_if_needed(&mut verified_rx, &params);

    Ok(RawQuicHandshake {
        conn,
        endpoint,
        sock,
        host_key_status,
    })
}

async fn complete_quic_primary(
    raw: RawQuicHandshake,
    params: &ConnectParams,
    handshake_id: HandshakeId,
) -> Result<RacedConnection> {
    let RawQuicHandshake {
        conn,
        endpoint,
        sock,
        host_key_status,
    } = raw;
    let alpn = negotiated_alpn(&conn);
    match alpn.as_deref() {
        Some(a) if a == ALPN_OXSSH_V1 => {
            apply_redundancy_mode(&sock, params.redundancy_mode);
            let opts = OxHandshakeOptions {
                handshake_id,
                attempt_idx: 0,
                capabilities: params.effective_capabilities(),
                multipath_policy: split_policy_from_multipath_mode(params.multipath_mode),
                auth: params.auth.to_ox_auth_config(),
                zero_rtt: params.zero_rtt.clone(),
                prebuilt_zero_rtt_envelope: params.prebuilt_zero_rtt_envelope.clone(),
                forward_secret_zero_rtt_envelopes: params.forward_secret_zero_rtt_envelopes.clone(),
                timeout: params.connect_timeout,
            };
            let mut client =
                OxQuicClient::handshake_and_auth(conn, Some(endpoint), Some(sock), opts).await?;
            if let Some(status) = host_key_status {
                client = client.with_host_key_status(status);
            }
            Ok(RacedConnection::OxQuic(client))
        }
        Some(a) if a == ALPN_HTTP3 => {
            if matches!(params.redundancy_mode, RedundancyMode::Auto) {
                sock.set_enabled(false);
            } else {
                apply_redundancy_mode(&sock, params.redundancy_mode);
            }
            let ssh3 = connect_ssh3_with_fallback(conn.clone(), params).await?;
            keep_alive_until_quic_closed(conn, Arc::new((endpoint, sock)));
            Ok(RacedConnection::Ssh3(ssh3))
        }
        other => {
            conn.close(0u32.into(), b"unexpected ALPN");
            Err(OxError::Protocol(format!(
                "server negotiated unsupported ALPN: {:?}",
                other.map(|b| String::from_utf8_lossy(b).into_owned())
            )))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_sibling_bonding_task(
    client: OxQuicClient,
    primary_addr: SocketAddr,
    group_id: oxssh_multipath::MultipathGroupId,
    group_secret: [u8; 32],
    primary_path_id: PathId,
    redundancy_mode: RedundancyMode,
    bond_window: Duration,
    mut quic_rx: mpsc::Receiver<(SocketAddr, Result<RawQuicHandshake>)>,
    cancel_tls_tx: watch::Sender<bool>,
) {
    tokio::spawn(async move {
        let _ = primary_path_id;
        let mut attempt_counter: u8 = 1;
        let mut seen_addrs = HashSet::new();
        seen_addrs.insert(primary_addr);
        let mut shutdown_rx = client.shutdown_rx();
        let deadline = tokio::time::Instant::now() + bond_window;

        loop {
            tokio::select! {
                biased;
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = tokio::time::sleep_until(deadline) => {
                    break;
                }
                maybe_sib = quic_rx.recv() => {
                    let Some((sib_addr, sib_res)) = maybe_sib else {
                        break;
                    };
                    let Ok(sib) = sib_res else {
                        continue;
                    };
                    if !seen_addrs.insert(sib_addr) {
                        sib.conn.close(0u32.into(), b"duplicate multipath remote addr");
                        continue;
                    }
                    if negotiated_alpn(&sib.conn).as_deref() != Some(ALPN_OXSSH_V1) {
                        sib.conn.close(0u32.into(), b"non-oxssh sibling");
                        continue;
                    }
                    apply_redundancy_mode(&sib.sock, redundancy_mode);
                    let pid = client.allocate_sibling_path_id();
                    let attempt_idx = attempt_counter;
                    attempt_counter = attempt_counter.saturating_add(1);

                    match client
                        .attach_sibling_path(
                            sib.conn,
                            Some(sib.endpoint),
                            Some(sib.sock),
                            pid,
                            group_id,
                            group_secret,
                            attempt_idx,
                        )
                        .await
                    {
                        Ok(active_paths) => {
                            debug!(
                                target: "oxssh_diag::d1",
                                "Bonded sibling multipath QUIC endpoint ({}, active_paths={}).",
                                sib_addr,
                                active_paths
                            );
                        }
                        Err(e) => {
                            debug!(
                                target: "oxssh_diag::d2",
                                "Sibling multipath QUIC bonding skipped ({}): {}",
                                sib_addr,
                                e
                            );
                        }
                    }
                }
            }
        }
        let _ = cancel_tls_tx.send(true);
    });
}

async fn dial_quic_attempt(
    quic_addr: SocketAddr,
    params: ConnectParams,
    handshake_id: HandshakeId,
    attempt_idx: u8,
    alpn_protocols: Vec<Vec<u8>>,
    enable_early_redundancy: bool,
) -> Result<RacedConnection> {
    let RawQuicHandshake {
        conn,
        endpoint,
        sock,
        host_key_status,
    } = dial_quic_tls_only(
        quic_addr,
        params.clone(),
        alpn_protocols,
        enable_early_redundancy,
    )
    .await?;

    let alpn = negotiated_alpn(&conn);
    match alpn.as_deref() {
        Some(a) if a == ALPN_OXSSH_V1 => {
            apply_redundancy_mode(&sock, params.redundancy_mode);
            let opts = OxHandshakeOptions {
                handshake_id,
                attempt_idx,
                capabilities: params.effective_capabilities(),
                multipath_policy: split_policy_from_multipath_mode(params.multipath_mode),
                auth: params.auth.to_ox_auth_config(),
                zero_rtt: params.zero_rtt.clone(),
                prebuilt_zero_rtt_envelope: params.prebuilt_zero_rtt_envelope.clone(),
                forward_secret_zero_rtt_envelopes: params.forward_secret_zero_rtt_envelopes.clone(),
                timeout: params.connect_timeout,
            };
            let mut client =
                OxQuicClient::handshake_and_auth(conn, Some(endpoint), Some(sock), opts).await?;
            if let Some(status) = host_key_status {
                client = client.with_host_key_status(status);
            }
            Ok(RacedConnection::OxQuic(client))
        }
        Some(a) if a == ALPN_HTTP3 => {
            // Keep vanilla QUIC framing for HTTP/3 / SSH3 servers unless Fixed redundancy requested.
            if matches!(params.redundancy_mode, RedundancyMode::Auto) {
                sock.set_enabled(false);
            } else {
                apply_redundancy_mode(&sock, params.redundancy_mode);
            }
            let ssh3 = connect_ssh3_with_fallback(conn.clone(), &params).await?;
            keep_alive_until_quic_closed(conn, Arc::new((endpoint, sock)));
            Ok(RacedConnection::Ssh3(ssh3))
        }
        other => {
            conn.close(0u32.into(), b"unexpected ALPN");
            Err(OxError::Protocol(format!(
                "server negotiated unsupported ALPN: {:?}",
                other.map(|b| String::from_utf8_lossy(b).into_owned())
            )))
        }
    }
}

async fn dial_ssh2_tcp(tcp_addr: SocketAddr, params: &ConnectParams) -> Result<Ssh2Client> {
    let ssh2_cfg = params.build_ssh2_client_config();
    let ssh2_auth = params.auth.to_ssh2_auth_config();
    let (client, _summary) =
        Ssh2Client::connect_tcp_and_authenticate(tcp_addr, ssh2_cfg, &ssh2_auth).await?;
    Ok(client)
}

/// Race raw TCP connects across ALL resolved `tcp_addrs` in parallel, then authenticate SSHv2
/// ONLY once on the first reachable TCP socket (avoiding duplicate agent / FIDO2 prompts).
async fn dial_ssh2_multi_tcp(
    tcp_addrs: Vec<SocketAddr>,
    params: ConnectParams,
    mut cancel_rx: watch::Receiver<bool>,
) -> Result<Ssh2Client> {
    let (tx, mut rx) = mpsc::channel::<Result<TcpStream>>(tcp_addrs.len().max(4));
    let (stop_connects_tx, stop_connects_rx) = watch::channel(false);

    for addr in tcp_addrs {
        let tx_c = tx.clone();
        let timeout = params.connect_timeout;
        let mut stop_rx = stop_connects_rx.clone();
        let mut outer_cancel = cancel_rx.clone();
        tokio::spawn(async move {
            let res = tokio::select! {
                biased;
                _ = stop_rx.changed() => return,
                _ = outer_cancel.changed() => return,
                r = tokio::time::timeout(timeout, TcpStream::connect(addr)) => {
                    match r {
                        Ok(Ok(stream)) => Ok(stream),
                        Ok(Err(e)) => Err(OxError::Io(e)),
                        Err(_) => Err(OxError::Timeout(format!("TCP connect to {addr} timed out"))),
                    }
                }
            };
            let _ = tx_c.send(res).await;
        });
    }
    drop(tx);

    let mut best_err: Option<OxError> = None;
    loop {
        let maybe_stream = tokio::select! {
            biased;
            changed = cancel_rx.changed() => {
                if changed.is_err() || *cancel_rx.borrow() {
                    let _ = stop_connects_tx.send(true);
                    return Err(OxError::Transport("TCP SSH2 race cancelled".into()));
                }
                continue;
            }
            s = rx.recv() => s,
        };
        let Some(stream_res) = maybe_stream else {
            let _ = stop_connects_tx.send(true);
            return Err(best_err.unwrap_or_else(|| {
                OxError::Transport("all multi-target TCP SSH2 connects failed".into())
            }));
        };
        match stream_res {
            Ok(stream) => {
                let peer_addr = stream.peer_addr().ok();
                let _ = stream.set_nodelay(true);
                match Ssh2Client::connect_stream_and_authenticate(
                    stream,
                    params.build_ssh2_client_config(),
                    &params.auth.to_ssh2_auth_config(),
                )
                .await
                {
                    Ok((mut client, _)) => {
                        if let Some(peer) = peer_addr {
                            client = client.with_peer_addr(peer);
                        }
                        let _ = stop_connects_tx.send(true);
                        return Ok(client);
                    }
                    Err(e) => {
                        let fatal = matches!(e, OxError::HostKeyMismatch(_));
                        best_err = merge_race_error(best_err, e);
                        if fatal {
                            let _ = stop_connects_tx.send(true);
                            return Err(best_err.unwrap());
                        }
                    }
                }
            }
            Err(e) => {
                best_err = merge_race_error(best_err, e);
            }
        }
    }
}

async fn connect_quic_over_mux_pool(
    pool: MuxPoolHandle,
    inbound_rx: tokio::sync::mpsc::Receiver<oxssh_udpmux::Frame>,
    logical_remote: SocketAddr,
    params: &ConnectParams,
    num_links: usize,
) -> Result<RacedConnection> {
    let alpns = match params.transport_mode {
        TransportMode::Ssh3 => vec![ALPN_HTTP3.to_vec()],
        TransportMode::Quic | TransportMode::QuicOverUdpMux => vec![ALPN_OXSSH_V1.to_vec()],
        _ => vec![ALPN_OXSSH_V1.to_vec(), ALPN_HTTP3.to_vec()],
    };

    let (client_tls, mut verified_rx) = build_client_tls_config_with_pq(
        ClientTlsOptions {
            target_host: params.host.clone(),
            target_port: params.effective_quic_port(),
            known_hosts: params.known_hosts.clone(),
            policy: params.host_key_policy,
            prompt_callback: params.quic_host_key_prompt.clone(),
            alpn_protocols: alpns,
            enable_zero_rtt: true,
        },
        params.require_post_quantum,
    )?;

    let transport = Arc::new(flaky_transport_config(
        params.enable_bbr,
        params.idle_timeout_secs,
        params.keepalive_secs,
    ));
    tracing::trace!(
        target: "oxssh_diag::d3",
        "QUIC transport config (udpmux {}): bbr={}, idle_timeout={}s, keepalive={}s, redundancy={:?}, require_pq={}",
        logical_remote,
        params.enable_bbr,
        params.idle_timeout_secs,
        params.keepalive_secs,
        params.redundancy_mode,
        params.require_post_quantum
    );
    let quic_client_cfg = build_client_config(client_tls, transport)?;

    let v_udp = Arc::new(VirtualUdpSocket::new(pool, inbound_rx, logical_remote).await?);
    let mut endpoint = v_udp.into_quinn_endpoint(flaky_endpoint_config(), None)?;
    endpoint.set_default_client_config(quic_client_cfg);

    let sni = if params.host.is_empty() {
        "localhost"
    } else {
        params.host.as_str()
    };

    let connecting = endpoint
        .connect(logical_remote, sni)
        .map_err(|e| OxError::Transport(format!("virtual UDP QUIC connect setup failed: {e}")))?;

    let conn = tokio::time::timeout(params.connect_timeout, connecting)
        .await
        .map_err(|_| OxError::Timeout("QUIC handshake over udpmux timed out".into()))?
        .map_err(map_quinn_connect_err)?;

    let host_key_status = persist_verified_host_if_needed(&mut verified_rx, params);

    let handshake_id = params.handshake_id.unwrap_or_else(random_handshake_id);
    let alpn = negotiated_alpn(&conn);
    match alpn.as_deref() {
        Some(a) if a == ALPN_OXSSH_V1 => {
            let opts = OxHandshakeOptions {
                handshake_id,
                attempt_idx: 0,
                capabilities: params.effective_capabilities(),
                multipath_policy: split_policy_from_multipath_mode(params.multipath_mode),
                auth: params.auth.to_ox_auth_config(),
                zero_rtt: params.zero_rtt.clone(),
                prebuilt_zero_rtt_envelope: params.prebuilt_zero_rtt_envelope.clone(),
                forward_secret_zero_rtt_envelopes: params.forward_secret_zero_rtt_envelopes.clone(),
                timeout: params.connect_timeout,
            };
            let mut client =
                OxQuicClient::handshake_and_auth(conn, Some(endpoint), None, opts)
                    .await?
                    .with_qmux_links(num_links);
            if let Some(status) = host_key_status {
                client = client.with_host_key_status(status);
            }
            Ok(RacedConnection::OxQuic(client))
        }
        Some(a) if a == ALPN_HTTP3 => {
            let ssh3_cfg = params.build_ssh3_client_config()?;
            let ssh3 = Ssh3Client::connect_on_connection(conn.clone(), ssh3_cfg).await?;
            keep_alive_until_quic_closed(conn, Arc::new(endpoint));
            Ok(RacedConnection::Ssh3(ssh3))
        }
        other => {
            conn.close(0u32.into(), b"unexpected ALPN");
            Err(OxError::Protocol(format!(
                "udpmux target negotiated unsupported ALPN: {:?}",
                other.map(|b| String::from_utf8_lossy(b).into_owned())
            )))
        }
    }
}

// ============================================================================
// 4-Topology ProxyJump Engine
// ============================================================================

async fn hop_through_bastion(
    bastion: RacedConnection,
    bastion_spec: &JumpConnectSpec,
    bastion_is_direct_hop0: bool,
    target: ConnectParams,
) -> Result<RacedConnection> {
    match bastion {
        // ---- Topologies 1 & 2: QUIC (OxQuic) Bastion ----
        RacedConnection::OxQuic(bastion_quic) => {
            let route = bastion_spec.trusted_relay.then(|| {
                let mux = target.transport_mode == TransportMode::QuicOverUdpMux;
                crate::trusted_relay::Route {
                    bastion: bastion_quic.clone(),
                    host: target.effective_dial_host().to_owned(),
                    port: if mux { target.port } else { target.effective_quic_port() },
                    links: if mux { target.udpmux_links.clamp(1, 20) as u8 } else { 0 },
                }
            });
            let mut session = hop_through_ox_quic(bastion_quic, target).await?;
            if let RacedConnection::OxQuic(ref mut client) = session {
                client.trusted_route = route.map(Arc::new);
            }
            Ok(session)
        }

        // ---- SSH3 Bastion (also supports both UDP relay and direct TCP!) ----
        RacedConnection::Ssh3(bastion_ssh3) => hop_through_ssh3(bastion_ssh3, target).await,

        // ---- Topologies 3 & 4: Plain SSH2 Bastion ----
        RacedConnection::Ssh2(bastion_ssh2) => {
            hop_through_ssh2(bastion_ssh2, bastion_spec, bastion_is_direct_hop0, target).await
        }
    }
}

/// Topologies 1 & 2 through an [`OxQuicClient`] bastion:
/// - Topology 1: `bastion.open_proxy_jump_udp` -> end-to-end QUIC/SSH3 through local UDP relay
/// - Topology 2: `bastion.open_direct_tcp` -> end-to-end SSH2 via `Ssh2Client::connect_stream`
/// - `Auto`: races Topology 1 and Topology 2 simultaneously with UDP preference grace!
async fn hop_through_ox_quic(
    bastion: OxQuicClient,
    target: ConnectParams,
) -> Result<RacedConnection> {
    let target_host = target.effective_dial_host().to_owned();
    let target_tcp_port = target.port;
    let target_quic_port = target.effective_quic_port();

    match target.transport_mode {
        // Topology 2: QUIC bastion -> plain SSH2 target.
        TransportMode::Ssh2Tcp => {
            let stream = bastion
                .open_direct_tcp(&target_host, target_tcp_port, "127.0.0.1", 0)
                .await?;
            let guarded = GuardedStream::new(stream, bastion);
            let (ssh2, _) = Ssh2Client::connect_stream_and_authenticate(
                guarded,
                target.build_ssh2_client_config(),
                &target.auth.to_ssh2_auth_config(),
            )
            .await?;
            Ok(RacedConnection::Ssh2(ssh2))
        }

        // Topology 1: QUIC bastion -> QUIC / SSH3 target via UDP relay.
        TransportMode::Quic | TransportMode::Ssh3 => {
            let relay = bastion
                .open_proxy_jump_udp(&target_host, target_quic_port)
                .await?;
            let relay_addr = relay.local_addr();
            let alpns = if target.transport_mode == TransportMode::Ssh3 {
                vec![ALPN_HTTP3.to_vec()]
            } else {
                vec![ALPN_OXSSH_V1.to_vec()]
            };
            let hid = target.handshake_id.unwrap_or_else(random_handshake_id);
            let conn = dial_quic_attempt(relay_addr, target, hid, 0, alpns, false).await?;
            let guard: Arc<dyn Any + Send + Sync> = Arc::new((bastion, relay));
            attach_guard_to_raced(&conn, guard).await;
            Ok(conn)
        }

        // QUIC over udpmux streams through QUIC bastion.
        TransportMode::QuicOverUdpMux => {
            let num_links = target.udpmux_links.max(1);
            let token = random_session_token();
            let (pool, inbound_rx) = MuxPool::spawn(MuxPoolConfig {
                num_links,
                ..MuxPoolConfig::default()
            })?;
            let connector = Arc::new(OxQuicDirectTcpMuxConnector {
                bastion: bastion.clone(),
                target_host: target_host.clone(),
                target_port: target_tcp_port,
                session_token: token,
                total_slots: num_links as u16,
            });
            let supervisors = spawn_link_supervisors_with_config(
                pool.clone(),
                connector,
                num_links,
                SupervisorConfig {
                    max_concurrent_connects: Some(8),
                    ..SupervisorConfig::default()
                },
            );
            if pool.wait_for_links(1, target.connect_timeout).await == 0 {
                supervisors.shutdown().await;
                let _ = pool.shutdown().await;
                return Err(OxError::Transport(
                    "failed to establish udpmux links over QUIC bastion".into(),
                ));
            }
            let logical_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), target_tcp_port);
            match connect_quic_over_mux_pool(pool.clone(), inbound_rx, logical_peer, &target, num_links).await {
                Ok(conn) => {
                    let guard = Arc::new(UdpMuxGuard {
                        pool,
                        supervisors,
                        _upstream: Some(Arc::new(bastion)),
                    });
                    attach_guard_to_raced(&conn, guard).await;
                    Ok(conn)
                }
                Err(e) => {
                    supervisors.shutdown().await;
                    let _ = pool.shutdown().await;
                    Err(e)
                }
            }
        }

        // Auto: Race Topology 1 (QUIC over UDP relay) and Topology 2 (SSH2 over direct TCP)!
        TransportMode::Auto => {
            let hid = target.handshake_id.unwrap_or_else(random_handshake_id);
            let b_udp = bastion.clone();
            let t_udp = target.clone();
            let host_udp = target_host.clone();
            let mut udp_fut = Box::pin(async move {
                let relay = b_udp
                    .open_proxy_jump_udp(&host_udp, target_quic_port)
                    .await?;
                let relay_addr = relay.local_addr();
                let conn = dial_quic_attempt(
                    relay_addr,
                    t_udp,
                    hid,
                    0,
                    vec![ALPN_OXSSH_V1.to_vec(), ALPN_HTTP3.to_vec()],
                    false,
                )
                .await?;
                let guard: Arc<dyn Any + Send + Sync> = Arc::new((b_udp, relay));
                attach_guard_to_raced(&conn, guard).await;
                Ok::<RacedConnection, OxError>(conn)
            });

            let b_tcp = bastion.clone();
            let t_tcp = target.clone();
            let host_tcp = target_host;
            let mut tcp_fut = Box::pin(async move {
                let stream = b_tcp
                    .open_direct_tcp(&host_tcp, target_tcp_port, "127.0.0.1", 0)
                    .await?;
                let guarded = GuardedStream::new(stream, b_tcp);
                let (ssh2, _) = Ssh2Client::connect_stream_and_authenticate(
                    guarded,
                    t_tcp.build_ssh2_client_config(),
                    &t_tcp.auth.to_ssh2_auth_config(),
                )
                .await?;
                Ok::<Ssh2Client, OxError>(ssh2)
            });

            let mut udp_done = false;
            let mut tcp_done = false;
            let mut tcp_winner: Option<Ssh2Client> = None;
            let mut grace_sleep: Option<Pin<Box<tokio::time::Sleep>>> = None;
            let mut best_err: Option<OxError> = None;

            loop {
                if udp_done {
                    if let Some(ssh2) = tcp_winner.take() {
                        return Ok(RacedConnection::Ssh2(ssh2));
                    }
                    if tcp_done {
                        return Err(best_err.unwrap_or_else(|| {
                            OxError::Transport("ProxyJump over QUIC bastion failed".into())
                        }));
                    }
                }

                tokio::select! {
                    res = &mut udp_fut, if !udp_done => {
                        udp_done = true;
                        match res {
                            Ok(conn) => {
                                if let Some(ssh2) = tcp_winner.take() {
                                    ssh2.try_disconnect();
                                }
                                return Ok(conn);
                            }
                            Err(e) => best_err = merge_race_error(best_err, e),
                        }
                    }
                    res = &mut tcp_fut, if !tcp_done => {
                        tcp_done = true;
                        match res {
                            Ok(ssh2) => {
                                if udp_done {
                                    return Ok(RacedConnection::Ssh2(ssh2));
                                }
                                tcp_winner = Some(ssh2);
                                // Give QUIC-in-QUIC slightly more room than loopback raw UDP.
                                let grace = target.udp_preference_grace.max(Duration::from_millis(120));
                                grace_sleep = Some(Box::pin(tokio::time::sleep(grace)));
                            }
                            Err(e) => best_err = merge_race_error(best_err, e),
                        }
                    }
                    _ = async {
                        match grace_sleep.as_mut() {
                            Some(s) => s.await,
                            None => std::future::pending::<()>().await,
                        }
                    } => {
                        grace_sleep = None;
                        if let Some(ssh2) = tcp_winner.take() {
                            return Ok(RacedConnection::Ssh2(ssh2));
                        }
                    }
                }
            }
        }
    }
}

/// ProxyJump through an [`Ssh3Client`] bastion (UDP relay for QUIC/SSH3 or direct TCP for SSH2).
async fn hop_through_ssh3(bastion: Ssh3Client, target: ConnectParams) -> Result<RacedConnection> {
    let target_host = target.effective_dial_host().to_owned();
    let target_tcp_port = target.port;
    let target_quic_port = target.effective_quic_port();

    if target.transport_mode == TransportMode::Ssh2Tcp {
        let stream = bastion.open_direct_tcp(&target_host, target_tcp_port).await?;
        let duplex = bridge_ssh3_tcp_to_duplex(stream);
        let guarded = GuardedStream::new(duplex, bastion);
        let (ssh2, _) = Ssh2Client::connect_stream_and_authenticate(
            guarded,
            target.build_ssh2_client_config(),
            &target.auth.to_ssh2_auth_config(),
        )
        .await?;
        return Ok(RacedConnection::Ssh2(ssh2));
    }

    let relay = bastion
        .proxy_jump_udp(&target_host, target_quic_port)
        .await?;
    let relay_addr = relay.local_addr();
    let alpns = match target.transport_mode {
        TransportMode::Ssh3 => vec![ALPN_HTTP3.to_vec()],
        TransportMode::Quic => vec![ALPN_OXSSH_V1.to_vec()],
        _ => vec![ALPN_OXSSH_V1.to_vec(), ALPN_HTTP3.to_vec()],
    };
    let hid = target.handshake_id.unwrap_or_else(random_handshake_id);
    match dial_quic_attempt(relay_addr, target.clone(), hid, 0, alpns, false).await {
        Ok(conn) => {
            let guard: Arc<dyn Any + Send + Sync> = Arc::new((bastion, relay));
            attach_guard_to_raced(&conn, guard).await;
            Ok(conn)
        }
        Err(udp_err) if target.transport_mode == TransportMode::Auto => {
            drop(relay);
            let stream = bastion.open_direct_tcp(&target_host, target_tcp_port).await?;
            let duplex = bridge_ssh3_tcp_to_duplex(stream);
            let guarded = GuardedStream::new(duplex, bastion);
            let (ssh2, _) = Ssh2Client::connect_stream_and_authenticate(
                guarded,
                target.build_ssh2_client_config(),
                &target.auth.to_ssh2_auth_config(),
            )
            .await
            .map_err(|_| udp_err)?;
            Ok(RacedConnection::Ssh2(ssh2))
        }
        Err(e) => Err(e),
    }
}

/// Topologies 3 & 4 through a plain [`Ssh2Client`] bastion:
/// - Topology 3: opens `N` (default 20) independent TCP SSH2 connections via
///   [`Ssh2ParallelTcpConnector`] carrying `"QMUX"` `Hello` -> [`VirtualUdpSocket`] -> full
///   end-to-end [`OxQuicClient`]!
/// - Topology 4: standard single-stream `bastion.open_direct_tcpip` -> [`Ssh2Client::connect_stream`]
///   (used directly for `Ssh2Tcp` or automatically as clean fallback when target refuses `"QMUX"`).
async fn hop_through_ssh2(
    bastion: Ssh2Client,
    bastion_spec: &JumpConnectSpec,
    bastion_is_direct_hop0: bool,
    target: ConnectParams,
) -> Result<RacedConnection> {
    let target_host = target.effective_dial_host().to_owned();
    let target_port = target.port;

    // Topology 4 directly if caller requested plain SSH2.
    if target.transport_mode == TransportMode::Ssh2Tcp {
        return dial_ssh2_over_ssh2_bastion(bastion, &target_host, target_port, &target).await;
    }

    // Topology 3: N parallel independent TCP SSH2 connections -> QMUX -> VirtualUdpSocket -> QUIC!
    let num_links = bastion_spec
        .udpmux_links
        .unwrap_or(target.udpmux_links)
        .max(1);
    let session_token = random_session_token();
    let (ssh2_banner_tx, mut ssh2_banner_rx) = watch::channel(false);

    let (pool, inbound_rx) = MuxPool::spawn(MuxPoolConfig {
        num_links,
        ..MuxPoolConfig::default()
    })?;

    let supervisors = if bastion_is_direct_hop0 {
        let bastion_addr = format!(
            "{}:{}",
            bastion_spec.params.effective_dial_host(),
            bastion_spec.params.port
        );
        let parallel = Ssh2ParallelTcpConnector::new(
            bastion_addr,
            bastion_spec.params.build_ssh2_client_config(),
            bastion_spec.params.auth.to_ssh2_auth_config(),
            target_host.clone(),
            target_port,
        )
        .with_qmux_hello(session_token, num_links as u16);

        let sniffing = Arc::new(QmuxBannerSniffingConnector {
            inner: parallel,
            ssh2_banner_tx: ssh2_banner_tx.clone(),
        });
        spawn_link_supervisors_with_config(
            pool.clone(),
            sniffing,
            num_links,
            SupervisorConfig {
                max_concurrent_connects: Some(8),
                ..SupervisorConfig::default()
            },
        )
    } else {
        // Multi-hop SSH2 bastion (hop > 0): open parallel direct-tcpip channels over `bastion`.
        let nested = Arc::new(NestedSsh2MuxConnector {
            bastion: bastion.clone(),
            target_host: target_host.clone(),
            target_port,
            session_token,
            total_slots: num_links as u16,
            ssh2_banner_tx: ssh2_banner_tx.clone(),
        });
        spawn_link_supervisors_with_config(
            pool.clone(),
            nested,
            num_links,
            SupervisorConfig {
                max_concurrent_connects: Some(8),
                ..SupervisorConfig::default()
            },
        )
    };

    // Wait for at least 1 link up (or immediate detection that target speaks vanilla SSH2).
    let link_ready = tokio::select! {
        biased;
        _ = ssh2_banner_rx.changed() => false,
        up = pool.wait_for_links(1, target.connect_timeout) => up >= 1,
    };

    let quic_res = if !link_ready || *ssh2_banner_rx.borrow() {
        Err(OxError::Protocol(
            "target behind SSH2 bastion rejected QMUX (spoke SSH- banner)".into(),
        ))
    } else {
        let logical_peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), target_port);
        let mut quic_fut = Box::pin(connect_quic_over_mux_pool(
            pool.clone(),
            inbound_rx,
            logical_peer,
            &target,
            num_links,
        ));
        tokio::select! {
            biased;
            res = &mut quic_fut => res,
            _ = async {
                loop {
                    if *ssh2_banner_rx.borrow() {
                        return;
                    }
                    if ssh2_banner_rx.changed().await.is_err() {
                        std::future::pending::<()>().await;
                    }
                }
            } => {
                Err(OxError::Protocol(
                    "target behind SSH2 bastion responded with SSH2 banner instead of QMUX".into(),
                ))
            }
        }
    };

    match quic_res {
        Ok(conn) => {
            let upstream_guard: Option<Arc<dyn Any + Send + Sync>> = if bastion_is_direct_hop0 {
                // Parallel connector opened its own independent TCP SSH2 connections; disconnect
                // the initial probe bastion handle cleanly.
                bastion.try_disconnect();
                None
            } else {
                Some(Arc::new(bastion))
            };
            let guard = Arc::new(UdpMuxGuard {
                pool,
                supervisors,
                _upstream: upstream_guard,
            });
            attach_guard_to_raced(&conn, guard).await;
            Ok(conn)
        }
        Err(quic_err) => {
            supervisors.shutdown().await;
            let _ = pool.shutdown().await;
            if target.transport_mode == TransportMode::Auto {
                debug!(
                    error = %quic_err,
                    "target behind plain SSH2 bastion does not speak QMUX/QUIC; falling back to standard SSH2 ProxyJump"
                );
                dial_ssh2_over_ssh2_bastion(bastion, &target_host, target_port, &target).await
            } else {
                Err(quic_err)
            }
        }
    }
}

async fn dial_ssh2_over_ssh2_bastion(
    bastion: Ssh2Client,
    target_host: &str,
    target_port: u16,
    target: &ConnectParams,
) -> Result<RacedConnection> {
    let stream = bastion
        .open_direct_tcpip(target_host, target_port, "127.0.0.1", 0)
        .await?;
    let guarded = GuardedStream::new(stream, bastion);
    let (ssh2, _) = Ssh2Client::connect_stream_and_authenticate(
        guarded,
        target.build_ssh2_client_config(),
        &target.auth.to_ssh2_auth_config(),
    )
    .await?;
    Ok(RacedConnection::Ssh2(ssh2))
}

// ============================================================================
// Internal Stream Guards, Sniffers, and Link Connectors (100% Lock-Free)
// ============================================================================

/// Async stream wrapper keeping an upstream bastion handle alive until the stream drops.
struct GuardedStream<S, G> {
    inner: S,
    _guard: G,
}

impl<S, G> GuardedStream<S, G> {
    fn new(inner: S, guard: G) -> Self {
        Self {
            inner,
            _guard: guard,
        }
    }
}

impl<S: AsyncRead + Unpin, G: Unpin> AsyncRead for GuardedStream<S, G> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin, G: Unpin> AsyncWrite for GuardedStream<S, G> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Lifetime guard keeping an `oxssh-udpmux` pool, its link supervisors, and optional upstream
/// bastion alive until the owning QUIC connection closes.
struct UdpMuxGuard {
    pool: MuxPoolHandle,
    supervisors: SupervisorGroup,
    _upstream: Option<Arc<dyn Any + Send + Sync>>,
}

impl Drop for UdpMuxGuard {
    fn drop(&mut self) {
        self.supervisors.stop();
        let pool = self.pool.clone();
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            rt.spawn(async move {
                let _ = pool.shutdown().await;
            });
        }
    }
}

/// Wraps a `BoxRead` to inspect the first 4 bytes from the remote server: if the peer emits
/// `b"SSH-"` (vanilla SSH2 banner instead of `oxssh-udpmux` frames), signals `ssh2_banner_tx`
/// immediately so Topology 3 falls back to Topology 4 in 1 RTT.
struct BannerSniffingRead {
    inner: BoxRead,
    checked: bool,
    buf: [u8; 4],
    filled: usize,
    replay_pos: usize,
    ssh2_banner_tx: watch::Sender<bool>,
}

impl BannerSniffingRead {
    fn new(inner: BoxRead, ssh2_banner_tx: watch::Sender<bool>) -> Self {
        Self {
            inner,
            checked: false,
            buf: [0u8; 4],
            filled: 0,
            replay_pos: 0,
            ssh2_banner_tx,
        }
    }
}

impl AsyncRead for BannerSniffingRead {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.checked {
            while this.filled < 4 {
                let filled = this.filled;
                let mut tmp = ReadBuf::new(&mut this.buf[filled..4]);
                match Pin::new(&mut this.inner).poll_read(cx, &mut tmp) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let n = tmp.filled().len();
                        if n == 0 {
                            this.checked = true;
                            break;
                        }
                        this.filled += n;
                    }
                }
            }
            this.checked = true;
            if this.filled == 4 && &this.buf == TCP_MAGIC_SSH2 {
                this.ssh2_banner_tx.send_replace(true);
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "peer responded with SSH2 banner instead of QMUX",
                )));
            }
        }

        if this.replay_pos < this.filled {
            let avail = this.filled - this.replay_pos;
            let to_copy = avail.min(out.remaining());
            out.put_slice(&this.buf[this.replay_pos..this.replay_pos + to_copy]);
            this.replay_pos += to_copy;
            return Poll::Ready(Ok(()));
        }

        Pin::new(&mut this.inner).poll_read(cx, out)
    }
}

/// Bridge an [`Ssh3TcpStream`] (`SSH3_CHANNEL_DATA` framed) onto a lock-free `DuplexStream`
/// suitable for `Ssh2Client::connect_stream`.
fn bridge_ssh3_tcp_to_duplex(stream: Ssh3TcpStream) -> tokio::io::DuplexStream {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (local, remote) = tokio::io::duplex(64 * 1024);
    let (mut remote_rd, mut remote_wr) = tokio::io::split(remote);
    let (mut ssh3_wr, mut ssh3_rd) = stream.split();

    tokio::spawn(async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match remote_rd.read(&mut buf).await {
                Ok(0) | Err(_) => {
                    let _ = ssh3_wr.finish();
                    break;
                }
                Ok(n) => {
                    if ssh3_wr
                        .send(bytes::Bytes::copy_from_slice(&buf[..n]))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            }
        }
    });

    tokio::spawn(async move {
        loop {
            match ssh3_rd.recv().await {
                Ok(Some(chunk)) => {
                    if remote_wr.write_all(&chunk).await.is_err() {
                        break;
                    }
                }
                Ok(None) | Err(_) => {
                    let _ = remote_wr.shutdown().await;
                    break;
                }
            }
        }
    });

    local
}

struct QmuxBannerSniffingConnector {
    inner: Ssh2ParallelTcpConnector,
    ssh2_banner_tx: watch::Sender<bool>,
}

impl LinkConnector for QmuxBannerSniffingConnector {
    async fn connect_slot(&self, slot_idx: usize) -> Result<(BoxRead, BoxWrite)> {
        let (rd, wr) = self.inner.connect_slot(slot_idx).await?;
        Ok((
            Box::new(BannerSniffingRead::new(rd, self.ssh2_banner_tx.clone())),
            wr,
        ))
    }
}

struct NestedSsh2MuxConnector {
    bastion: Ssh2Client,
    target_host: String,
    target_port: u16,
    session_token: [u8; SESSION_TOKEN_LEN],
    total_slots: u16,
    ssh2_banner_tx: watch::Sender<bool>,
}

impl LinkConnector for NestedSsh2MuxConnector {
    async fn connect_slot(&self, slot_idx: usize) -> Result<(BoxRead, BoxWrite)> {
        let ch = self
            .bastion
            .open_direct_tcpip_channel(&self.target_host, self.target_port, "127.0.0.1", 0)
            .await?;
        let (rd, mut wr) = split_channel_boxed(ch, self.bastion.clone());
        let hello = Hello::new(self.session_token, slot_idx as u16, self.total_slots)?;
        write_hello(&mut wr, &hello).await?;
        Ok((
            Box::new(BannerSniffingRead::new(rd, self.ssh2_banner_tx.clone())),
            wr,
        ))
    }
}

struct OxQuicDirectTcpMuxConnector {
    bastion: OxQuicClient,
    target_host: String,
    target_port: u16,
    session_token: [u8; SESSION_TOKEN_LEN],
    total_slots: u16,
}

impl LinkConnector for OxQuicDirectTcpMuxConnector {
    async fn connect_slot(&self, slot_idx: usize) -> Result<(BoxRead, BoxWrite)> {
        let stream = self
            .bastion
            .open_direct_tcp(&self.target_host, self.target_port, "127.0.0.1", 0)
            .await?;
        let (mut send, recv) = stream.split();
        let hello = Hello::new(self.session_token, slot_idx as u16, self.total_slots)?;
        write_hello(&mut send, &hello).await?;
        Ok((Box::new(recv), Box::new(send)))
    }
}

// ============================================================================
// Helpers
// ============================================================================

fn unified_auth_has_1rtt_fallback(auth: &UnifiedAuthConfig) -> bool {
    (auth.pubkey_auth
        && (!auth.in_memory_keys.is_empty() || !auth.identity_files.is_empty() || auth.try_agent))
        || (auth.password_auth && (auth.password.is_some() || auth.password_provider.is_some()))
        || (auth.kbd_interactive_auth && auth.kbd_interactive_handler.is_some())
        || auth.session_resume.is_some()
}

fn random_handshake_id() -> HandshakeId {
    let mut id = [0u8; 16];
    rand::rng().fill_bytes(&mut id);
    HandshakeId(id)
}

fn address_family_filter(family: AddressFamily) -> AddressFamilyFilter {
    match family {
        AddressFamily::Any => AddressFamilyFilter::Any,
        AddressFamily::Inet => AddressFamilyFilter::V4Only,
        AddressFamily::Inet6 => AddressFamilyFilter::V6Only,
    }
}

fn transport_mode_label(mode: TransportMode) -> &'static str {
    match mode {
        TransportMode::Auto => "auto",
        TransportMode::Quic => "quic",
        TransportMode::Ssh3 => "ssh3",
        TransportMode::Ssh2Tcp => "ssh2",
        TransportMode::QuicOverUdpMux => "udpmux",
    }
}

/// Convert a client [`MultipathMode`] config value into the multipath scheduler's [`SplitPolicy`].
pub fn split_policy_from_multipath_mode(mode: MultipathMode) -> SplitPolicy {
    match mode {
        MultipathMode::Auto => SplitPolicy::Auto,
        MultipathMode::Off | MultipathMode::FastestOnly => SplitPolicy::FastestOnly,
        MultipathMode::EqualSplit => SplitPolicy::EqualSplit,
    }
}

async fn resolve_all_connect_addrs(
    params: &ConnectParams,
    default_port: u16,
) -> Result<Vec<SocketAddr>> {
    let mut specs = Vec::with_capacity(1 + params.alt_targets.len());
    specs.push(parse_target_spec(params.effective_dial_host(), default_port)?);
    for raw in &params.alt_targets {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        match parse_target_spec(trimmed, default_port) {
            Ok(spec) => specs.push(spec),
            Err(e) => {
                warn!(
                    target = trimmed,
                    error = %e,
                    "ignoring invalid alternate target specification"
                );
            }
        }
    }

    let dns_started = Instant::now();
    let family = address_family_filter(params.address_family);
    let resolved = resolve_all_targets(&specs, default_port, family).await?;

    let mut addrs = Vec::with_capacity(resolved.len().min(MAX_CONCURRENT_DIAL_ENDPOINTS));
    for item in resolved {
        if !addrs.contains(&item.addr) {
            addrs.push(item.addr);
            if addrs.len() >= MAX_CONCURRENT_DIAL_ENDPOINTS {
                break;
            }
        }
    }
    if addrs.is_empty() {
        return Err(OxError::Transport(format!(
            "DNS lookup returned no addresses for {}:{default_port}",
            params.effective_dial_host()
        )));
    }
    let addr_list: Vec<String> = addrs.iter().map(ToString::to_string).collect();
    debug!(
        target: "oxssh_diag::d2",
        "DNS resolved {} port {} in {:.1}ms: [{}]",
        params.effective_dial_host(),
        default_port,
        dns_started.elapsed().as_secs_f64() * 1000.0,
        addr_list.join(", ")
    );
    Ok(addrs)
}

fn apply_redundancy_mode(sock: &AdaptiveRedundancySocket, mode: RedundancyMode) {
    match mode {
        RedundancyMode::Auto => {
            sock.set_enabled(true);
        }
        RedundancyMode::Fixed(0) => {
            sock.set_enabled(false);
        }
        RedundancyMode::Fixed(n) => {
            sock.set_enabled(true);
            sock.set_redundancy_factor(n);
        }
    }
}

fn persist_verified_host_if_needed(
    verified_rx: &mut tokio::sync::mpsc::UnboundedReceiver<VerifiedServerHost>,
    params: &ConnectParams,
) -> Option<String> {
    let mut last_status = None;
    while let Ok(verified) = verified_rx.try_recv() {
        let alg = verified.presented_key.algorithm().to_string();
        let mut persisted_note = String::new();
        if verified.should_persist
            && let Some(ref path) = params.known_hosts_write_path
        {
            match append_known_host(
                path,
                &verified.host,
                verified.port,
                &verified.presented_key,
                params.hash_known_hosts,
            ) {
                Ok(()) => {
                    persisted_note = format!(" and added to {}", path.display());
                }
                Err(e) => {
                    warn!(path = %path.display(), error = %e, "failed to persist known_hosts entry");
                }
            }
        }
        let status = match verified.verify_result {
            HostVerifyResult::Trusted => format!("known and matches the {alg} host key"),
            HostVerifyResult::Unknown => format!(
                "accepted (StrictHostKeyChecking={:?}){persisted_note}",
                params.host_key_policy
            ),
            _ => format!("verified under policy {:?}{persisted_note}", params.host_key_policy),
        };
        debug!(
            target: "oxssh_diag::d2",
            "QUIC server host key verified: {} {} ({})",
            alg,
            verified.fingerprint_sha256,
            status
        );
        last_status = Some(status);
    }
    last_status
}

fn map_quinn_connect_err(e: quinn::ConnectionError) -> OxError {
    let text = e.to_string();
    let lower = text.to_ascii_lowercase();
    if lower.contains("certificate")
        || lower.contains("host key")
        || lower.contains("revoked")
        || lower.contains("identification has changed")
    {
        debug!(
            target: "oxssh_diag::d1",
            "QUIC host key verification failed: {}",
            text
        );
        return OxError::HostKeyMismatch(text);
    }
    if matches!(e, quinn::ConnectionError::TimedOut) {
        return OxError::Timeout(text);
    }
    OxError::Transport(format!("QUIC handshake failed: {e}"))
}

fn error_priority(err: &OxError) -> u8 {
    match err {
        OxError::HostKeyMismatch(_) => 5,
        OxError::ReplayRejected(_) => 4,
        OxError::AuthFailed(_) => 3,
        OxError::RateLimited(_) => 2,
        OxError::DuplicateHandshake => 0,
        _ => 1,
    }
}

fn merge_race_error(existing: Option<OxError>, candidate: OxError) -> Option<OxError> {
    match existing {
        None => Some(candidate),
        Some(prev) => {
            if error_priority(&candidate) > error_priority(&prev) {
                Some(candidate)
            } else {
                Some(prev)
            }
        }
    }
}

async fn attach_guard_to_raced(conn: &RacedConnection, guard: Arc<dyn Any + Send + Sync>) {
    match conn {
        RacedConnection::OxQuic(c) => c.attach_keep_alive(guard).await,
        RacedConnection::Ssh3(c) => keep_alive_until_quic_closed(c.connection().clone(), guard),
        RacedConnection::Ssh2(_) => {}
    }
}

fn keep_alive_until_quic_closed(conn: quinn::Connection, guard: Arc<dyn Any + Send + Sync>) {
    tokio::spawn(async move {
        let _ = conn.closed().await;
        drop(guard);
    });
}

// ============================================================================
// TCP QMUX Auto-Probe, Warm TCP Companion Bonding & Direct Holder Dialers
// ============================================================================

struct RawMuxQuicHandshake {
    conn: quinn::Connection,
    endpoint: quinn::Endpoint,
    guard: Arc<UdpMuxGuard>,
    host_key_status: Option<String>,
    qmux_links: usize,
}

enum InFlightQmux {
    Ready(RawMuxQuicHandshake),
    Pending(tokio::task::JoinHandle<Result<RawMuxQuicHandshake>>),
    DialFresh,
}

fn attach_auto_tcp_companion(
    winner: &RacedConnection,
    tcp_addr: SocketAddr,
    params: &ConnectParams,
    ready_qmux: Option<RawMuxQuicHandshake>,
    pending_qmux: Option<tokio::task::JoinHandle<Result<RawMuxQuicHandshake>>>,
) {
    let RacedConnection::OxQuic(client) = winner else {
        if let Some(h) = pending_qmux {
            h.abort();
        }
        return;
    };
    if params.tcp_companion == TcpCompanionMode::No
        || client.is_tcp_qmux()
        || !client.capabilities().multipath
    {
        if let Some(h) = pending_qmux {
            h.abort();
        }
        return;
    }

    let source = if let Some(raw) = ready_qmux {
        InFlightQmux::Ready(raw)
    } else if let Some(handle) = pending_qmux {
        InFlightQmux::Pending(handle)
    } else {
        InFlightQmux::DialFresh
    };
    spawn_tcp_companion_bonding_task(client.clone(), tcp_addr, params.clone(), source);
}

fn spawn_tcp_companion_bonding_task(
    client: OxQuicClient,
    tcp_addr: SocketAddr,
    params: ConnectParams,
    source: InFlightQmux,
) {
    tokio::spawn(async move {
        let mut shutdown_rx = client.shutdown_rx();
        if *shutdown_rx.borrow() {
            return;
        }

        let raw_opt = match source {
            InFlightQmux::Ready(raw) => Some(raw),
            InFlightQmux::Pending(mut handle) => {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        handle.abort();
                        None
                    }
                    res = &mut handle => res.ok().and_then(Result::ok),
                }
            }
            InFlightQmux::DialFresh => {
                let p = params.clone();
                let links = params.tcp_companion_links.max(1);
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => None,
                    res = dial_quic_over_mux_tls_only(
                        tcp_addr,
                        p,
                        vec![ALPN_OXSSH_V1.to_vec()],
                        links,
                    ) => res.ok(),
                }
            }
        };

        let Some(raw) = raw_opt else {
            return;
        };
        if *shutdown_rx.borrow() {
            raw.conn.close(0u32.into(), b"primary closed");
            return;
        }
        if negotiated_alpn(&raw.conn).as_deref() != Some(ALPN_OXSSH_V1) {
            raw.conn.close(0u32.into(), b"non-oxssh tcp companion");
            return;
        }

        let Ok((group_id, group_secret, _primary_pid)) = client.request_multipath_group().await
        else {
            raw.conn.close(0u32.into(), b"multipath group unavailable");
            return;
        };
        let pid = client.allocate_sibling_path_id();
        let guard_any: Arc<dyn Any + Send + Sync> = raw.guard;

        match client
            .attach_sibling_path_with_meta(
                raw.conn,
                Some(raw.endpoint),
                None,
                pid,
                group_id,
                group_secret,
                100,
                Some(guard_any),
                true,
                Some(raw.qmux_links),
            )
            .await
        {
            Ok(active_paths) => {
                debug!(
                    target: "oxssh_diag::d1",
                    "Bonded warm TCP QMUX companion ({}, active_paths={}).",
                    tcp_addr,
                    active_paths
                );
            }
            Err(e) => {
                debug!(
                    target: "oxssh_diag::d2",
                    "Warm TCP QMUX companion bonding skipped ({}): {}",
                    tcp_addr,
                    e
                );
            }
        }
    });
}

async fn complete_mux_quic_primary(
    raw: RawMuxQuicHandshake,
    params: &ConnectParams,
    handshake_id: HandshakeId,
) -> Result<RacedConnection> {
    let RawMuxQuicHandshake {
        conn,
        endpoint,
        guard,
        host_key_status,
        qmux_links,
    } = raw;
    let alpn = negotiated_alpn(&conn);
    match alpn.as_deref() {
        Some(a) if a == ALPN_OXSSH_V1 => {
            let attempt_idx = match params.forward_secret_zero_rtt_envelopes.as_ref() {
                Some(v) if !v.is_empty() && v.len() <= 2 => 0,
                _ => 2,
            };
            let opts = OxHandshakeOptions {
                handshake_id,
                attempt_idx,
                capabilities: params.effective_capabilities(),
                multipath_policy: split_policy_from_multipath_mode(params.multipath_mode),
                auth: params.auth.to_ox_auth_config(),
                zero_rtt: params.zero_rtt.clone(),
                prebuilt_zero_rtt_envelope: params.prebuilt_zero_rtt_envelope.clone(),
                forward_secret_zero_rtt_envelopes: params.forward_secret_zero_rtt_envelopes.clone(),
                timeout: params.connect_timeout,
            };
            let mut client =
                OxQuicClient::handshake_and_auth(conn, Some(endpoint), None, opts)
                    .await?
                    .with_qmux_links(qmux_links);
            if let Some(status) = host_key_status {
                client = client.with_host_key_status(status);
            }
            let guard_any: Arc<dyn Any + Send + Sync> = guard;
            client.attach_keep_alive(guard_any).await;
            Ok(RacedConnection::OxQuic(client))
        }
        other => {
            conn.close(0u32.into(), b"unexpected ALPN over QMUX");
            Err(OxError::Protocol(format!(
                "QMUX server negotiated unsupported ALPN: {:?}",
                other.map(|b| String::from_utf8_lossy(b).into_owned())
            )))
        }
    }
}

/// Probe-gated `AsyncRead` wrapper for direct TCP `"QMUX"` links: detects EITHER an `"SSH-"`
/// banner (plain OpenSSH) OR an immediate clean EOF (e.g. `oxsshd --tcp-only`) before any valid
/// `QMUX` frame arrives, signaling `qmux_rejected_tx` in 1 RTT.
struct QmuxProbeRead {
    inner: BoxRead,
    checked: bool,
    buf: [u8; 4],
    filled: usize,
    replay_pos: usize,
    qmux_rejected_tx: watch::Sender<bool>,
}

impl QmuxProbeRead {
    fn new(inner: BoxRead, qmux_rejected_tx: watch::Sender<bool>) -> Self {
        Self {
            inner,
            checked: false,
            buf: [0u8; 4],
            filled: 0,
            replay_pos: 0,
            qmux_rejected_tx,
        }
    }
}

impl AsyncRead for QmuxProbeRead {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.checked {
            while this.filled < 4 {
                let filled = this.filled;
                let mut tmp = ReadBuf::new(&mut this.buf[filled..4]);
                match Pin::new(&mut this.inner).poll_read(cx, &mut tmp) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => {
                        this.checked = true;
                        this.qmux_rejected_tx.send_replace(true);
                        return Poll::Ready(Err(e));
                    }
                    Poll::Ready(Ok(())) => {
                        let n = tmp.filled().len();
                        if n == 0 {
                            this.checked = true;
                            this.qmux_rejected_tx.send_replace(true);
                            return Poll::Ready(Ok(()));
                        }
                        this.filled += n;
                    }
                }
            }
            this.checked = true;
            if &this.buf == TCP_MAGIC_SSH2 {
                this.qmux_rejected_tx.send_replace(true);
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "peer responded with SSH2 banner instead of QMUX",
                )));
            }
        }

        if this.replay_pos < this.filled {
            let avail = this.filled - this.replay_pos;
            let to_copy = avail.min(out.remaining());
            out.put_slice(&this.buf[this.replay_pos..this.replay_pos + to_copy]);
            this.replay_pos += to_copy;
            return Poll::Ready(Ok(()));
        }

        Pin::new(&mut this.inner).poll_read(cx, out)
    }
}

/// Slot-0-first TCP `"QMUX"` connector: only opens slot 0 until `probe_confirmed_rx` flips to
/// `true` (after QUIC TLS succeeds), preventing connection storms against plain OpenSSH or
/// `--tcp-only` servers while ramping up to `num_links` parallel TCP links as soon as `QMUX` is
/// verified.
struct ProbeGatedTcpMuxConnector {
    addr: SocketAddr,
    session_token: [u8; SESSION_TOKEN_LEN],
    total_slots: u16,
    connect_timeout: Duration,
    probe_confirmed_rx: watch::Receiver<bool>,
    qmux_rejected_tx: watch::Sender<bool>,
}

impl LinkConnector for ProbeGatedTcpMuxConnector {
    async fn connect_slot(&self, slot_idx: usize) -> Result<(BoxRead, BoxWrite)> {
        let mut rejected_rx = self.qmux_rejected_tx.subscribe();
        if *rejected_rx.borrow() {
            return Err(OxError::Protocol("QMUX rejected by peer".into()));
        }

        if slot_idx > 0 {
            let mut confirmed_rx = self.probe_confirmed_rx.clone();
            while !*confirmed_rx.borrow() {
                tokio::select! {
                    biased;
                    res = rejected_rx.changed() => {
                        if res.is_err() || *rejected_rx.borrow() {
                            return Err(OxError::Protocol("QMUX rejected by peer".into()));
                        }
                    }
                    res = confirmed_rx.changed() => {
                        if res.is_err() {
                            return Err(OxError::Protocol("QMUX probe cancelled".into()));
                        }
                    }
                }
            }
        }

        let stream = tokio::time::timeout(self.connect_timeout, TcpStream::connect(self.addr))
            .await
            .map_err(|_| OxError::Timeout(format!("QMUX TCP connect to {} timed out", self.addr)))?
            .map_err(OxError::Io)?;
        let _ = stream.set_nodelay(true);
        let (rd, mut wr) = stream.into_split();
        let hello = Hello::new(self.session_token, slot_idx as u16, self.total_slots)?;
        write_hello(&mut wr, &hello).await?;

        if slot_idx == 0 {
            Ok((
                Box::new(QmuxProbeRead::new(
                    Box::new(rd),
                    self.qmux_rejected_tx.clone(),
                )),
                Box::new(wr),
            ))
        } else {
            Ok((Box::new(rd), Box::new(wr)))
        }
    }
}

async fn dial_quic_over_mux_tls_only(
    tcp_addr: SocketAddr,
    params: ConnectParams,
    alpn_protocols: Vec<Vec<u8>>,
    num_links: usize,
) -> Result<RawMuxQuicHandshake> {
    let num_links = num_links.max(1);
    let token = random_session_token();
    let (pool, inbound_rx) = MuxPool::spawn(MuxPoolConfig {
        num_links,
        ..MuxPoolConfig::default()
    })?;

    let (probe_confirmed_tx, probe_confirmed_rx) = watch::channel(false);
    let (qmux_rejected_tx, mut qmux_rejected_rx) = watch::channel(false);

    let connector = Arc::new(ProbeGatedTcpMuxConnector {
        addr: tcp_addr,
        session_token: token,
        total_slots: num_links as u16,
        connect_timeout: params.connect_timeout,
        probe_confirmed_rx,
        qmux_rejected_tx,
    });
    let supervisors = spawn_link_supervisors_with_config(
        pool.clone(),
        connector,
        num_links,
        SupervisorConfig {
            max_concurrent_connects: Some(8),
            ..SupervisorConfig::default()
        },
    );

    let link_ready = tokio::select! {
        biased;
        res = qmux_rejected_rx.changed() => {
            if res.is_ok() && *qmux_rejected_rx.borrow() {
                false
            } else {
                pool.wait_for_links(1, params.connect_timeout).await >= 1
            }
        }
        up = pool.wait_for_links(1, params.connect_timeout) => up >= 1,
    };
    if !link_ready || *qmux_rejected_rx.borrow() {
        supervisors.shutdown().await;
        let _ = pool.shutdown().await;
        return Err(OxError::Protocol(format!(
            "peer at {tcp_addr} did not accept QMUX"
        )));
    }

    let tls_res: Result<(quinn::Connection, quinn::Endpoint, Option<String>)> = async {
        let (client_tls, mut verified_rx) = build_client_tls_config_with_pq(
            ClientTlsOptions {
                target_host: params.host.clone(),
                target_port: params.effective_quic_port(),
                known_hosts: params.known_hosts.clone(),
                policy: params.host_key_policy,
                prompt_callback: params.quic_host_key_prompt.clone(),
                alpn_protocols,
                enable_zero_rtt: true,
            },
            params.require_post_quantum,
        )?;

        let transport = Arc::new(flaky_transport_config(
            params.enable_bbr,
            params.idle_timeout_secs,
            params.keepalive_secs,
        ));
        let quic_client_cfg = build_client_config(client_tls, transport)?;

        let v_udp = Arc::new(VirtualUdpSocket::new(pool.clone(), inbound_rx, tcp_addr).await?);
        let mut endpoint = v_udp.into_quinn_endpoint(flaky_endpoint_config(), None)?;
        endpoint.set_default_client_config(quic_client_cfg);

        let sni = if params.host.is_empty() {
            "localhost"
        } else {
            params.host.as_str()
        };
        let connecting = endpoint
            .connect(tcp_addr, sni)
            .map_err(|e| OxError::Transport(format!("QMUX QUIC connect setup failed: {e}")))?;

        let conn = tokio::select! {
            biased;
            () = async {
                loop {
                    if *qmux_rejected_rx.borrow() {
                        return;
                    }
                    if qmux_rejected_rx.changed().await.is_err() {
                        std::future::pending::<()>().await;
                    }
                }
            } => {
                return Err(OxError::Protocol(format!(
                    "peer at {tcp_addr} rejected QMUX during QUIC handshake"
                )));
            }
            r = tokio::time::timeout(params.connect_timeout, connecting) => {
                r.map_err(|_| OxError::Timeout(format!("QMUX QUIC handshake to {tcp_addr} timed out")))?
                    .map_err(map_quinn_connect_err)?
            }
        };

        let host_key_status = persist_verified_host_if_needed(&mut verified_rx, &params);
        Ok((conn, endpoint, host_key_status))
    }
    .await;

    match tls_res {
        Ok((conn, endpoint, host_key_status)) => {
            // Slot 0 proved server speaks QMUX + valid oxssh TLS -> unleash slots 1..N!
            probe_confirmed_tx.send_replace(true);
            let guard = Arc::new(UdpMuxGuard {
                pool,
                supervisors,
                _upstream: Some(Arc::new(probe_confirmed_tx)),
            });
            Ok(RawMuxQuicHandshake {
                conn,
                endpoint,
                guard,
                host_key_status,
                qmux_links: num_links,
            })
        }
        Err(e) => {
            supervisors.shutdown().await;
            let _ = pool.shutdown().await;
            Err(e)
        }
    }
}

async fn resolve_direct_holder_addrs(
    params: &DirectHolderConnectParams,
    port: u16,
) -> Result<Vec<SocketAddr>> {
    let mut specs = Vec::with_capacity(1 + params.alt_targets.len());
    specs.push(parse_target_spec(params.effective_dial_host(), port)?);
    for raw in &params.alt_targets {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(mut spec) = parse_target_spec(trimmed, port) {
            // Direct survival ports live on the holder's ephemeral high port, not alt_target's SSH port.
            spec.port = Some(port);
            specs.push(spec);
        }
    }
    let family = address_family_filter(params.address_family);
    let resolved = resolve_all_targets(&specs, port, family).await?;
    let mut addrs = Vec::with_capacity(resolved.len().min(MAX_CONCURRENT_DIAL_ENDPOINTS));
    for item in resolved {
        if !addrs.contains(&item.addr) {
            addrs.push(item.addr);
            if addrs.len() >= MAX_CONCURRENT_DIAL_ENDPOINTS {
                break;
            }
        }
    }
    if addrs.is_empty() {
        return Err(OxError::Transport(format!(
            "DNS lookup returned no addresses for direct holder {}:{port}",
            params.effective_dial_host()
        )));
    }
    Ok(addrs)
}

fn direct_holder_auth_config(params: &DirectHolderConnectParams) -> OxAuthConfig {
    let mut auth = OxAuthConfig::new(params.username.clone());
    auth.pubkey_auth = false;
    auth.password_auth = false;
    auth.kbd_interactive_auth = false;
    auth.session_resume = Some((params.session_id, params.resume_secret.clone()));
    auth
}

async fn dial_pinned_udp_holder(
    udp_addr: SocketAddr,
    params: &DirectHolderConnectParams,
    handshake_id: HandshakeId,
    attempt_idx: u8,
) -> Result<OxQuicClient> {
    let local_bind = match params.local_bind_addr {
        Some(bind) if bind.is_ipv6() == udp_addr.is_ipv6() => bind,
        _ if udp_addr.is_ipv6() => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        _ => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
    };
    let mut red_cfg = RedundancyConfig::client();
    if let RedundancyMode::Fixed(n) = params.redundancy_mode
        && n >= 1
    {
        red_cfg.initial_factor = n;
    }
    let sock = AdaptiveRedundancySocket::bind(local_bind, red_cfg)?;
    apply_redundancy_mode(&sock, params.redundancy_mode);

    let client_tls = build_pinned_client_tls_config_with_pq(
        params.holder_cert_sha256,
        vec![ALPN_OXSSH_V1.to_vec()],
        params.require_post_quantum,
    )?;
    let transport = Arc::new(flaky_transport_config(
        params.enable_bbr,
        params.idle_timeout_secs,
        params.keepalive_secs,
    ));
    let quic_client_cfg = build_client_config(client_tls, transport)?;

    let mut endpoint = quinn::Endpoint::new_with_abstract_socket(
        flaky_endpoint_config(),
        None,
        Arc::clone(&sock) as Arc<dyn quinn::AsyncUdpSocket>,
        Arc::new(quinn::TokioRuntime),
    )?;
    endpoint.set_default_client_config(quic_client_cfg);

    let sni = if params.host.is_empty() {
        "localhost"
    } else {
        params.host.as_str()
    };
    let connecting = endpoint
        .connect(udp_addr, sni)
        .map_err(|e| OxError::Transport(format!("direct holder UDP connect setup failed: {e}")))?;

    let conn = tokio::time::timeout(params.connect_timeout, connecting)
        .await
        .map_err(|_| OxError::Timeout(format!("direct holder UDP handshake to {udp_addr} timed out")))?
        .map_err(map_quinn_connect_err)?;

    let opts = OxHandshakeOptions {
        handshake_id,
        attempt_idx,
        capabilities: params.capabilities,
        multipath_policy: SplitPolicy::Auto,
        auth: direct_holder_auth_config(params),
        zero_rtt: None,
        prebuilt_zero_rtt_envelope: None,
        forward_secret_zero_rtt_envelopes: None,
        timeout: params.connect_timeout,
    };
    OxQuicClient::handshake_and_auth(conn, Some(endpoint), Some(sock), opts).await
}

async fn dial_pinned_tcp_qmux_holder(
    tcp_addr: SocketAddr,
    params: &DirectHolderConnectParams,
    handshake_id: HandshakeId,
    attempt_idx: u8,
) -> Result<OxQuicClient> {
    let num_links = params.tcp_companion_links.max(1);
    let token = random_session_token();
    let (pool, inbound_rx) = MuxPool::spawn(MuxPoolConfig {
        num_links,
        ..MuxPoolConfig::default()
    })?;
    let connector = Arc::new(
        TcpLinkConnector::new(tcp_addr, token, num_links as u16)
            .with_connect_timeout(params.connect_timeout),
    );
    let supervisors = spawn_link_supervisors_with_config(
        pool.clone(),
        connector,
        num_links,
        SupervisorConfig {
            max_concurrent_connects: Some(8),
            ..SupervisorConfig::default()
        },
    );

    if pool.wait_for_links(1, params.connect_timeout).await == 0 {
        supervisors.shutdown().await;
        let _ = pool.shutdown().await;
        return Err(OxError::Transport(format!(
            "failed establishing QMUX TCP links to direct holder {tcp_addr}"
        )));
    }

    let connect_res: Result<OxQuicClient> = async {
        let client_tls = build_pinned_client_tls_config_with_pq(
            params.holder_cert_sha256,
            vec![ALPN_OXSSH_V1.to_vec()],
            params.require_post_quantum,
        )?;
        let transport = Arc::new(flaky_transport_config(
            params.enable_bbr,
            params.idle_timeout_secs,
            params.keepalive_secs,
        ));
        let quic_client_cfg = build_client_config(client_tls, transport)?;

        let v_udp = Arc::new(VirtualUdpSocket::new(pool.clone(), inbound_rx, tcp_addr).await?);
        let mut endpoint = v_udp.into_quinn_endpoint(flaky_endpoint_config(), None)?;
        endpoint.set_default_client_config(quic_client_cfg);

        let sni = if params.host.is_empty() {
            "localhost"
        } else {
            params.host.as_str()
        };
        let connecting = endpoint.connect(tcp_addr, sni).map_err(|e| {
            OxError::Transport(format!("direct holder QMUX connect setup failed: {e}"))
        })?;
        let conn = tokio::time::timeout(params.connect_timeout, connecting)
            .await
            .map_err(|_| {
                OxError::Timeout(format!(
                    "direct holder QMUX handshake to {tcp_addr} timed out"
                ))
            })?
            .map_err(map_quinn_connect_err)?;

        let opts = OxHandshakeOptions {
            handshake_id,
            attempt_idx,
            capabilities: params.capabilities,
            multipath_policy: SplitPolicy::Auto,
            auth: direct_holder_auth_config(params),
            zero_rtt: None,
            prebuilt_zero_rtt_envelope: None,
            forward_secret_zero_rtt_envelopes: None,
            timeout: params.connect_timeout,
        };
        OxQuicClient::handshake_and_auth(conn, Some(endpoint), None, opts).await
    }
    .await;

    match connect_res {
        Ok(client) => {
            let guard: Arc<dyn Any + Send + Sync> = Arc::new(UdpMuxGuard {
                pool,
                supervisors,
                _upstream: None,
            });
            client.attach_keep_alive(guard).await;
            Ok(client)
        }
        Err(e) => {
            supervisors.shutdown().await;
            let _ = pool.shutdown().await;
            Err(e)
        }
    }
}
