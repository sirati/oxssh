use super::*;

/// Overflow behavior when the penalty tracker reaches its IP table capacity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PenaltyOverflowMode {
    #[default]
    Deny,
    Permissive,
}

impl fmt::Display for PenaltyOverflowMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Deny => "deny",
            Self::Permissive => "permissive",
        })
    }
}

/// Per-source DoS penalty settings (`PerSourcePenalties`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PenaltyConfig {
    pub enabled: bool,
    pub crash_secs: u64,
    pub authfail_secs: u64,
    pub noauth_secs: u64,
    pub grace_timeout_secs: u64,
    pub max_secs: u64,
    pub min_secs: u64,
    pub max_sources4: usize,
    pub max_sources6: usize,
    pub overflow_mode: PenaltyOverflowMode,
}

impl Default for PenaltyConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            crash_secs: 90,
            authfail_secs: 5,
            noauth_secs: 1,
            grace_timeout_secs: 20,
            max_secs: 600,
            min_secs: 15,
            max_sources4: 65_536,
            max_sources6: 65_536,
            overflow_mode: PenaltyOverflowMode::Deny,
        }
    }
}

impl PenaltyConfig {
    /// Parses OpenSSH `PerSourcePenalties` directive tokens.
    pub fn parse_sshd_tokens(tokens: &[String]) -> Result<Self> {
        if tokens.is_empty() {
            return Err(OxError::Config(
                "PerSourcePenalties requires an argument".into(),
            ));
        }
        if tokens.len() == 1 {
            match tokens[0].to_ascii_lowercase().as_str() {
                "no" => {
                    return Ok(Self {
                        enabled: false,
                        ..Self::default()
                    });
                }
                "yes" => return Ok(Self::default()),
                _ => {}
            }
        }
        let mut cfg = Self::default();
        for tok in tokens {
            let Some((k, v)) = tok.split_once(':') else {
                return Err(OxError::Config(format!(
                    "invalid PerSourcePenalties token '{tok}'"
                )));
            };
            match k.to_ascii_lowercase().as_str() {
                "crash" => cfg.crash_secs = parse_ssh_duration(v)?,
                "authfail" => cfg.authfail_secs = parse_ssh_duration(v)?,
                "noauth" => cfg.noauth_secs = parse_ssh_duration(v)?,
                "refuseconnection" => cfg.grace_timeout_secs = parse_ssh_duration(v)?,
                "max" => cfg.max_secs = parse_ssh_duration(v)?,
                "min" => cfg.min_secs = parse_ssh_duration(v)?,
                "maxsources4" => {
                    cfg.max_sources4 = v
                        .parse()
                        .map_err(|_| OxError::Config(format!("invalid maxsources4 '{v}'")))?;
                }
                "maxsources6" => {
                    cfg.max_sources6 = v
                        .parse()
                        .map_err(|_| OxError::Config(format!("invalid maxsources6 '{v}'")))?;
                }
                "overflow" => {
                    cfg.overflow_mode = match v.to_ascii_lowercase().as_str() {
                        "deny-all" | "deny" => PenaltyOverflowMode::Deny,
                        "permissive" => PenaltyOverflowMode::Permissive,
                        _ => {
                            return Err(OxError::Config(format!(
                                "invalid PerSourcePenalties overflow mode '{v}'"
                            )));
                        }
                    };
                }
                other => {
                    return Err(OxError::Config(format!(
                        "unknown PerSourcePenalties field '{other}'"
                    )));
                }
            }
        }
        Ok(cfg)
    }

    pub fn format_sshd(&self) -> String {
        if !self.enabled {
            return "no".into();
        }
        format!(
            "crash:{} authfail:{} noauth:{} min:{} max:{} maxsources4:{} maxsources6:{} overflow:{}",
            self.crash_secs,
            self.authfail_secs,
            self.noauth_secs,
            self.min_secs,
            self.max_secs,
            self.max_sources4,
            self.max_sources6,
            self.overflow_mode
        )
    }
}

/// Conditional `[[match]]` block evaluated per login `(user, groups, addr)`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerMatchBlock {
    /// Match unconditionally when `true` (`Match All`).
    pub all: bool,
    /// Match username patterns (glob `*`/`?` and `!` negation).
    #[serde(deserialize_with = "deserialize_opt_string_or_list")]
    pub user: Option<Vec<String>>,
    /// Match Unix group patterns (glob `*`/`?` and `!` negation).
    #[serde(deserialize_with = "deserialize_opt_string_or_list")]
    pub group: Option<Vec<String>>,
    /// Match client IP/CIDR patterns (`10.0.0.0/8`, `fe80::/10`, `!` negation).
    #[serde(deserialize_with = "deserialize_opt_string_or_list")]
    pub address: Option<Vec<String>>,

    // Per-login overrides
    pub authentication_methods: Option<Vec<String>>,
    pub refuse_connection: Option<bool>,
    pub key_policy: ServerKeyPolicy,
    pub trusted_user_ca_keys: Option<PathBuf>,
    pub revoked_keys: Option<PathBuf>,
    pub authorized_keys_files: Option<Vec<String>>,
    pub authorized_keys_command: Option<String>,
    pub authorized_keys_command_user: Option<String>,
    pub allow_users: Option<Vec<String>>,
    pub deny_users: Option<Vec<String>>,
    pub allow_groups: Option<Vec<String>>,
    pub deny_groups: Option<Vec<String>>,
    pub permit_root_login: Option<PermitRootLogin>,
    pub password_authentication: Option<bool>,
    pub pubkey_authentication: Option<bool>,
    pub kbd_interactive_authentication: Option<bool>,
    pub allow_tcp_forwarding: Option<AllowForwarding>,
    pub allow_udp_forwarding: Option<AllowForwarding>,
    pub allow_stream_local_forwarding: Option<AllowForwarding>,
    pub allow_agent_forwarding: Option<bool>,
    pub gateway_ports: Option<ServerGatewayPorts>,
    pub x11_forwarding: Option<bool>,
    pub x11_display_offset: Option<u32>,
    pub x11_use_localhost: Option<bool>,
    pub permit_tunnel: Option<PermitTunnel>,
    pub permit_tty: Option<bool>,
    pub permit_open: Option<Vec<String>>,
    pub permit_listen: Option<Vec<String>>,
    pub disable_forwarding: Option<bool>,
    pub force_command: Option<String>,
    pub chroot_directory: Option<PathBuf>,
    pub banner: Option<PathBuf>,
    pub print_motd: Option<bool>,
    pub accept_env: Option<Vec<String>>,
    pub max_sessions: Option<usize>,
    pub max_auth_tries: Option<usize>,
    pub session_timeout_secs: Option<u64>,
    pub require_post_quantum: Option<bool>,
    pub permit_bulk_relay: Option<bool>,
    pub relay_custody_ram_mb: Option<u32>,
    pub permit_rich_transport: Option<bool>,
    // Table fields last for TOML serialization compatibility.
    pub set_env: Option<BTreeMap<String, String>>,
    pub subsystems: Option<BTreeMap<String, String>>,
}
