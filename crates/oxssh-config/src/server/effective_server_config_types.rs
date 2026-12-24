use super::*;

/// Login-resolved effective server configuration returned by
/// [`ServerConfig::resolve_for_login`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EffectiveServerConfig {
    pub listen_addrs: Vec<SocketAddr>,
    pub udp_enabled: bool,
    pub tcp_enabled: bool,
    pub host_keys: Vec<PathBuf>,
    pub host_certificates: Vec<PathBuf>,
    pub trusted_user_ca_keys: Option<PathBuf>,
    pub revoked_keys: Option<PathBuf>,
    pub authorized_keys_files: Vec<String>,
    pub authorized_keys_command: Option<String>,
    pub authorized_keys_command_user: Option<String>,
    pub allow_users: Vec<String>,
    pub deny_users: Vec<String>,
    pub allow_groups: Vec<String>,
    pub deny_groups: Vec<String>,
    pub permit_root_login: PermitRootLogin,
    pub password_authentication: bool,
    pub pubkey_authentication: bool,
    pub kbd_interactive_authentication: bool,
    pub use_pam: bool,
    #[serde(default)]
    pub refuse_connection: bool,
    #[serde(default = "auth_policy::default_methods")]
    pub authentication_methods: Vec<String>,
    #[serde(default)]
    pub key_policy: ServerKeyPolicy,
    pub allow_tcp_forwarding: AllowForwarding,
    pub allow_udp_forwarding: AllowForwarding,
    pub allow_stream_local_forwarding: AllowForwarding,
    pub allow_agent_forwarding: bool,
    pub gateway_ports: ServerGatewayPorts,
    pub x11_forwarding: bool,
    pub x11_display_offset: u32,
    pub x11_use_localhost: bool,
    pub permit_tunnel: PermitTunnel,
    pub permit_tty: bool,
    pub permit_open: Vec<String>,
    pub permit_listen: Vec<String>,
    /// Additional `PermitOpen` allowlists intersected with `permit_open` (e.g. from a snapshotted
    /// `ForwardGrant` policy). Every non-empty list must permit the target endpoint.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_permit_open: Vec<Vec<String>>,
    /// Additional `PermitListen` allowlists intersected with `permit_listen` (e.g. from a
    /// snapshotted `ForwardGrant` policy). Every non-empty list must permit the listen endpoint.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extra_permit_listen: Vec<Vec<String>>,
    pub disable_forwarding: bool,
    pub force_command: Option<String>,
    pub chroot_directory: Option<PathBuf>,
    pub banner: Option<PathBuf>,
    pub print_motd: bool,
    pub accept_env: Vec<String>,
    pub max_startups: MaxStartups,
    pub max_startups_per_ip: usize,
    pub max_connections: usize,
    pub max_sessions: usize,
    pub max_auth_tries: usize,
    pub login_grace_time_secs: u64,
    pub per_source_penalty_exempt_list: Vec<String>,
    pub session_timeout_secs: u64,
    pub zero_rtt_sibling_window_ms: u64,
    pub zero_rtt_challenge_pool_size: usize,
    pub permit_bulk_relay: bool,
    pub relay_custody_ram_mb: u32,
    pub permit_rich_transport: bool,
    pub require_post_quantum: bool,
    pub ssh3_enabled: bool,
    pub ssh3_url_path: String,
    pub privsep_user: String,
    /// Whether this login is permitted by `DenyUsers`, `AllowUsers`, `DenyGroups`,
    /// `AllowGroups`, and `PermitRootLogin`.
    pub login_allowed: bool,
    /// Reason when `login_allowed == false`.
    pub deny_reason: Option<String>,
    // Table fields last for TOML serialization compatibility.
    pub set_env: BTreeMap<String, String>,
    pub subsystems: BTreeMap<String, String>,
    pub per_source_penalties: PenaltyConfig,
}

/// Parses an OpenSSH `-C user=alice,addr=10.0.0.5,group=wheel` connection context string.
pub fn parse_sshd_connection_spec(spec: &str) -> Result<LoginContext> {
    let mut user = None;
    let mut addr = None;
    let mut groups = Vec::new();

    for part in spec.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        // OpenSSH's standalone invalid-user marker suppresses account/group
        // lookup. Matching unsupported criteria is rejected by the parser.
        if trimmed.eq_ignore_ascii_case("invalid-user") {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            return Err(OxError::Config(format!(
                "invalid -C criterion '{trimmed}': expected key=value"
            )));
        };
        match k.trim().to_ascii_lowercase().as_str() {
            "user" => user = Some(v.trim().to_string()),
            "addr" | "address" => {
                addr = Some(
                    v.trim()
                        .parse::<IpAddr>()
                        .map_err(|_| OxError::Config(format!("invalid IP address '{v}' in -C")))?,
                );
            }
            "group" => groups.push(v.trim().to_string()),
            "lport" => {
                v.trim()
                    .parse::<u16>()
                    .map_err(|_| OxError::Config(format!("invalid local port '{v}' in -C")))?;
            }
            "host" | "laddr" | "rdomain" => {}
            other => {
                return Err(OxError::Config(format!(
                    "unsupported -C criterion '{other}'"
                )));
            }
        }
    }

    Ok(LoginContext {
        user: user.unwrap_or_default(),
        groups,
        addr: addr.unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    })
}
