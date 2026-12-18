use super::*;

/// Default SSH client identification string sent during protocol version exchange.
pub const DEFAULT_CLIENT_ID: &str = concat!("SSH-2.0-OxSSH_", env!("CARGO_PKG_VERSION"));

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
    /// Accept server-opened `x11` channels and deliver them via [`Ssh2Client::register_x11_receiver`].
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

        store.set_ssh2_algorithms(&resolved.compat_options);
        store.set_host_trust_options(
            &resolved.compat_options,
            resolved.known_hosts_command_args()?,
        )?;
        store.prepare_host_key_order(
            resolved
                .host_key_alias
                .as_deref()
                .unwrap_or(&resolved.hostname),
            resolved.port,
        )?;
        let has_ca = store.advertises_host_certificates();
        let mut base_pref = preferred_algorithms(resolved.require_post_quantum, has_ca);
        store.order_host_keys(base_pref.key.to_mut());
        let (preferred, warnings, errors) =
            crate::kex::resolve_compat_overrides(base_pref, &resolved.compat_options);
        for message in warnings {
            tracing::warn!(%message, "SSH2 configuration");
        }
        for message in errors {
            tracing::error!(%message, "SSH2 configuration");
        }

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

    pub(super) fn to_russh_config(&self) -> Result<Arc<client::Config>> {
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
