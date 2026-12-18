use super::*;

/// Default SSH server identification string sent during protocol version exchange.
pub const DEFAULT_SERVER_ID: &str = concat!("SSH-2.0-OxSSH_", env!("CARGO_PKG_VERSION"));

/// Additional rejection headroom granted to `russh`'s internal `max_auth_attempts` counter so
/// unsigned `PublicKeyOffer` probes (e.g. multi-key agents like 1Password with 15+ keys) and the
/// initial `"none"` method-discovery probe have separate headroom. The handler
/// applies an explicit max-pk-ok limit. Failed authentication attempts (`auth_publickey`,
/// `auth_openssh_certificate`, `auth_password`, `auth_keyboard_interactive`) are strictly enforced
/// by [`Ssh2ServerHandler`] against [`Ssh2ServerConfig::max_auth_attempts`] (and any per-user
/// `EffectiveServerConfig::max_auth_tries`).
const RUSSH_UNSIGNED_OFFER_SLACK: usize = 256;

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
    /// Optional per-connection authentication state. The factory supplies
    /// password and keyboard verifiers and owns any account/session guards.
    pub auth_factory: Option<ConnectionAuthFactory>,
    /// Optional `oxssh_config::ServerConfig` policy evaluated per login.
    pub server_policy: Option<Arc<ServerConfig>>,
    /// Capture per-connection policy from this watcher, and reject a login
    /// that straddles a reload. Overrides the static policy when supplied.
    pub live_server_policy: Option<watch::Receiver<Arc<ServerConfig>>>,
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
            window_size: 8 * 1024 * 1024,
            maximum_packet_size: 32 * 1024,
            channel_buffer_size: 512,
            event_buffer_size: 256,
            backend_queue_depth: 512,
            auth,
            auth_factory: None,
            server_policy: None,
            live_server_policy: None,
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

    pub(super) fn build_russh_config(&self) -> Result<Arc<server::Config>> {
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
            // The handler enforces timing and failure accounting, including
            // rejected probes beyond an explicit PubkeyAuthOptions max-pk-ok limit.
            auth_rejection_time: Duration::ZERO,
            auth_rejection_time_initial: Some(Duration::ZERO),
            keys: self.host_keys.clone(),
            certificates: self.host_certificates.clone(),
            window_size: self.window_size,
            maximum_packet_size: self.maximum_packet_size,
            channel_buffer_size: self.channel_buffer_size,
            event_buffer_size: self.event_buffer_size,
            // RFC 8308 advertises capabilities, not the result of a per-user
            // authorization check. This must not depend on the daemon host key.
            user_signature_algorithms: Some(crate::kex::user_signature_algorithms()),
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
