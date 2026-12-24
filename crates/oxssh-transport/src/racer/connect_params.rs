use super::*;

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
    /// Optional deferred post-TLS builder for live TLS-exporter-bound `ChallengeScope::GeneralLogin`
    /// forward-secret 0-RTT envelopes (invoked ONCE after QUIC TLS completes).
    pub forward_secret_zero_rtt_builder: Option<ForwardSecretZeroRttBuilder>,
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
    /// Optional SSH agent forwarding spec (`-A` / `ForwardAgent`) for SSHv2 handler acceptance.
    pub forward_agent: Option<oxssh_ssh2::AgentConnectSpec>,
    /// Whether X11 forwarding (`-X` / `-Y`) is permitted on SSHv2 fallback.
    pub allow_x11_forwarding: bool,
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
            .field(
                "has_forward_secret_zero_rtt_builder",
                &self.forward_secret_zero_rtt_builder.is_some(),
            )
            .finish()
    }
}
