use super::*;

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
    pub transport_mode: TransportMode,
    pub tcp_companion: TcpCompanionMode,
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
        let allow_tcp = base.transport_mode != TransportMode::Quic
            && base.tcp_companion != TcpCompanionMode::No;
        Self {
            host: base.host.clone(),
            connect_host: base.connect_host.clone(),
            alt_targets: base.alt_targets.clone(),
            address_family: base.address_family,
            direct_udp_port: handoff.direct_udp_port,
            direct_tcp_port: if allow_tcp {
                handoff.direct_tcp_port
            } else {
                0
            },
            holder_cert_sha256: handoff.holder_cert_sha256,
            username: base.auth.username.clone(),
            session_id: handoff.session_id,
            resume_secret,
            capabilities: base.effective_capabilities(),
            transport_mode: base.transport_mode,
            tcp_companion: base.tcp_companion,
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

    pub(super) fn effective_dial_host(&self) -> &str {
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
