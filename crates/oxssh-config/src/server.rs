//! OxSSH server configuration (`oxsshd.toml` and OpenSSH `sshd_config` compatibility),
//! `[[match]]` block resolution, access control evaluation, validation (`oxsshd -t`),
//! and effective configuration dumping (`oxsshd -T -C ...`).

mod openssh;

use crate::client::MAX_INCLUDE_DEPTH;
use crate::pattern::{
    match_address_entry, match_address_list, match_pattern_list_allow_neg_only, match_wildcard,
    parse_bool_option, parse_ssh_duration, split_config_tokens, split_keyword_and_rest,
    unquote_single_value, validate_address_pattern,
};
use oxssh_core::{
    DEFAULT_MAX_STARTUPS, DEFAULT_MAX_STARTUPS_PER_IP, DEFAULT_OXSSH_PORT,
    DEFAULT_RELAY_CUSTODY_RAM_MB, DEFAULT_SESSION_TIMEOUT_SECS, OxError, Result, paths,
};
use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

/// Default SSH3 HTTP/3 server endpoint path.
pub const DEFAULT_SERVER_SSH3_URL_PATH: &str = "/ssh3-term";

/// Default 0-RTT sibling-route grace window in milliseconds (2 seconds).
pub const DEFAULT_ZERO_RTT_SIBLING_WINDOW_MS: u64 = 2_000;

/// Minimum allowed 0-RTT sibling-route grace window in milliseconds.
pub const MIN_ZERO_RTT_SIBLING_WINDOW_MS: u64 = 100;

/// Maximum allowed 0-RTT sibling-route grace window in milliseconds.
pub const MAX_ZERO_RTT_SIBLING_WINDOW_MS: u64 = 10_000;

/// Default number of single-use forward-secret 0-RTT challenges issued per client pool.
pub const DEFAULT_ZERO_RTT_CHALLENGE_POOL_SIZE: usize = 16;

/// Minimum allowed 0-RTT challenge pool size.
pub const MIN_ZERO_RTT_CHALLENGE_POOL_SIZE: usize = 1;

/// Maximum allowed 0-RTT challenge pool size.
pub const MAX_ZERO_RTT_CHALLENGE_POOL_SIZE: usize = 64;

/// `PermitRootLogin` setting (`yes|no|prohibit-password|forced-commands-only`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PermitRootLogin {
    Yes,
    No,
    #[default]
    ProhibitPassword,
    ForcedCommandsOnly,
}

impl PermitRootLogin {
    pub fn parse_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "yes" | "true" => Ok(Self::Yes),
            "no" | "false" => Ok(Self::No),
            "prohibit-password" | "without-password" => Ok(Self::ProhibitPassword),
            "forced-commands-only" => Ok(Self::ForcedCommandsOnly),
            other => Err(OxError::Config(format!(
                "invalid PermitRootLogin '{other}'"
            ))),
        }
    }
}

impl fmt::Display for PermitRootLogin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Yes => "yes",
            Self::No => "no",
            Self::ProhibitPassword => "prohibit-password",
            Self::ForcedCommandsOnly => "forced-commands-only",
        })
    }
}

impl Serialize for PermitRootLogin {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for PermitRootLogin {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct PermitRootVisitor;
        impl Visitor<'_> for PermitRootVisitor {
            type Value = PermitRootLogin;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("bool or 'yes'|'no'|'prohibit-password'|'forced-commands-only'")
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> std::result::Result<Self::Value, E> {
                Ok(if v {
                    PermitRootLogin::Yes
                } else {
                    PermitRootLogin::No
                })
            }
            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
                PermitRootLogin::parse_str(v).map_err(E::custom)
            }
        }
        d.deserialize_any(PermitRootVisitor)
    }
}

/// Forwarding permission (`yes|no|local|remote`, also accepting `all` and TOML booleans).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AllowForwarding {
    #[default]
    Yes,
    No,
    Local,
    Remote,
}

impl AllowForwarding {
    pub fn parse_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "yes" | "all" | "true" => Ok(Self::Yes),
            "no" | "false" => Ok(Self::No),
            "local" => Ok(Self::Local),
            "remote" => Ok(Self::Remote),
            other => Err(OxError::Config(format!(
                "invalid forwarding policy '{other}': expected yes|no|local|remote"
            ))),
        }
    }

    pub const fn allows_local(self) -> bool {
        matches!(self, Self::Yes | Self::Local)
    }

    pub const fn allows_remote(self) -> bool {
        matches!(self, Self::Yes | Self::Remote)
    }

    pub const fn is_enabled(self) -> bool {
        !matches!(self, Self::No)
    }
}

impl fmt::Display for AllowForwarding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Yes => "yes",
            Self::No => "no",
            Self::Local => "local",
            Self::Remote => "remote",
        })
    }
}

impl Serialize for AllowForwarding {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for AllowForwarding {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct AllowFwdVisitor;
        impl Visitor<'_> for AllowFwdVisitor {
            type Value = AllowForwarding;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("bool or 'yes'|'no'|'local'|'remote'")
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> std::result::Result<Self::Value, E> {
                Ok(if v {
                    AllowForwarding::Yes
                } else {
                    AllowForwarding::No
                })
            }
            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
                AllowForwarding::parse_str(v).map_err(E::custom)
            }
        }
        d.deserialize_any(AllowFwdVisitor)
    }
}

/// Server `GatewayPorts` setting (`no|yes|clientspecified`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ServerGatewayPorts {
    #[default]
    No,
    Yes,
    ClientSpecified,
}

impl ServerGatewayPorts {
    pub fn parse_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "no" | "false" => Ok(Self::No),
            "yes" | "true" => Ok(Self::Yes),
            "clientspecified" => Ok(Self::ClientSpecified),
            other => Err(OxError::Config(format!(
                "invalid GatewayPorts '{other}': expected no|yes|clientspecified"
            ))),
        }
    }
}

impl fmt::Display for ServerGatewayPorts {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::No => "no",
            Self::Yes => "yes",
            Self::ClientSpecified => "clientspecified",
        })
    }
}

impl Serialize for ServerGatewayPorts {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for ServerGatewayPorts {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct GatewayVisitor;
        impl Visitor<'_> for GatewayVisitor {
            type Value = ServerGatewayPorts;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("bool or 'no'|'yes'|'clientspecified'")
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> std::result::Result<Self::Value, E> {
                Ok(if v {
                    ServerGatewayPorts::Yes
                } else {
                    ServerGatewayPorts::No
                })
            }
            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
                ServerGatewayPorts::parse_str(v).map_err(E::custom)
            }
        }
        d.deserialize_any(GatewayVisitor)
    }
}

/// Server `PermitTunnel` setting (`no|yes|point-to-point|ethernet`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PermitTunnel {
    #[default]
    No,
    Yes,
    PointToPoint,
    Ethernet,
}

impl PermitTunnel {
    pub fn parse_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "no" | "false" => Ok(Self::No),
            "yes" | "true" => Ok(Self::Yes),
            "point-to-point" => Ok(Self::PointToPoint),
            "ethernet" => Ok(Self::Ethernet),
            other => Err(OxError::Config(format!(
                "invalid PermitTunnel '{other}': expected no|yes|point-to-point|ethernet"
            ))),
        }
    }
}

impl fmt::Display for PermitTunnel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::No => "no",
            Self::Yes => "yes",
            Self::PointToPoint => "point-to-point",
            Self::Ethernet => "ethernet",
        })
    }
}

impl Serialize for PermitTunnel {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for PermitTunnel {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct TunnelVisitor;
        impl Visitor<'_> for TunnelVisitor {
            type Value = PermitTunnel;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("bool or 'no'|'yes'|'point-to-point'|'ethernet'")
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> std::result::Result<Self::Value, E> {
                Ok(if v {
                    PermitTunnel::Yes
                } else {
                    PermitTunnel::No
                })
            }
            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
                PermitTunnel::parse_str(v).map_err(E::custom)
            }
        }
        d.deserialize_any(TunnelVisitor)
    }
}

/// OpenSSH `MaxStartups` random early drop specification (`start:rate:full`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MaxStartups {
    /// Unauthenticated connection threshold at which early dropping starts.
    pub start: usize,
    /// Initial drop probability percentage (`0..=100`) at `start`.
    pub rate: u8,
    /// Hard cap where 100% of new unauthenticated connections are refused.
    pub full: usize,
}

impl Default for MaxStartups {
    fn default() -> Self {
        Self {
            start: DEFAULT_MAX_STARTUPS,
            rate: 30,
            full: DEFAULT_MAX_STARTUPS * 2,
        }
    }
}

impl MaxStartups {
    /// Parses either `"start:rate:full"` (e.g. `"10:30:100"`) or a single integer `"64"`.
    pub fn parse_str(s: &str) -> Result<Self> {
        let trimmed = s.trim();
        let parts: Vec<&str> = trimmed.split(':').collect();
        match parts.as_slice() {
            [only] => {
                let n: usize = only
                    .parse()
                    .map_err(|_| OxError::Config(format!("invalid MaxStartups '{s}'")))?;
                Ok(Self {
                    start: n,
                    rate: 100,
                    full: n,
                })
            }
            [a, b, c] => {
                let start: usize = a
                    .parse()
                    .map_err(|_| OxError::Config(format!("invalid MaxStartups start in '{s}'")))?;
                let rate: u8 = b
                    .parse()
                    .map_err(|_| OxError::Config(format!("invalid MaxStartups rate in '{s}'")))?;
                let full: usize = c
                    .parse()
                    .map_err(|_| OxError::Config(format!("invalid MaxStartups full in '{s}'")))?;
                Ok(Self { start, rate, full })
            }
            _ => Err(OxError::Config(format!(
                "invalid MaxStartups '{s}': expected 'N' or 'start:rate:full'"
            ))),
        }
    }
}

impl fmt::Display for MaxStartups {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}:{}", self.start, self.rate, self.full)
    }
}

impl Serialize for MaxStartups {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for MaxStartups {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct MaxStartupsVisitor;
        impl<'de> Visitor<'de> for MaxStartupsVisitor {
            type Value = MaxStartups;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("integer, 'start:rate:full' string, or { start, rate, full } table")
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
                let n = usize::try_from(v).map_err(E::custom)?;
                Ok(MaxStartups {
                    start: n,
                    rate: 100,
                    full: n,
                })
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
                let n = usize::try_from(v).map_err(E::custom)?;
                Ok(MaxStartups {
                    start: n,
                    rate: 100,
                    full: n,
                })
            }
            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
                MaxStartups::parse_str(v).map_err(E::custom)
            }
            fn visit_map<M: MapAccess<'de>>(
                self,
                mut map: M,
            ) -> std::result::Result<Self::Value, M::Error> {
                let mut start = None;
                let mut rate = None;
                let mut full = None;
                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "start" => start = Some(map.next_value()?),
                        "rate" => rate = Some(map.next_value()?),
                        "full" => full = Some(map.next_value()?),
                        other => return Err(de::Error::unknown_field(other, &["start", "rate", "full"])),
                    }
                }
                let def = MaxStartups::default();
                let start = start.unwrap_or(def.start);
                Ok(MaxStartups {
                    start,
                    rate: rate.unwrap_or(def.rate),
                    full: full.unwrap_or(start.max(def.full)),
                })
            }
        }
        d.deserialize_any(MaxStartupsVisitor)
    }
}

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
            return Err(OxError::Config("PerSourcePenalties requires an argument".into()));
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

impl ServerMatchBlock {
    /// Returns `true` if this block specifies at least one criterion (`all`, `user`, `group`, or `address`).
    pub fn has_criteria(&self) -> bool {
        self.all || self.user.is_some() || self.group.is_some() || self.address.is_some()
    }

    /// Evaluates whether this block matches the given `(user, groups, addr)` login context.
    pub fn matches(&self, user: &str, groups: &[&str], addr: IpAddr) -> bool {
        if !self.has_criteria() {
            return false;
        }
        if let Some(ref user_pats) = self.user
            && !match_pattern_list_allow_neg_only(user, user_pats, false)
        {
            return false;
        }
        if let Some(ref group_pats) = self.group
            && !match_groups_list(groups, group_pats)
        {
            return false;
        }
        if let Some(ref addr_pats) = self.address
            && !match_address_list(addr, addr_pats, true)
        {
            return false;
        }
        true
    }
}

/// Complete `oxsshd` server configuration loaded from TOML or OpenSSH `sshd_config`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ServerConfig {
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
    // Table / array-of-tables fields last for TOML serialization compatibility.
    pub set_env: BTreeMap<String, String>,
    pub subsystems: BTreeMap<String, String>,
    pub per_source_penalties: PenaltyConfig,
    #[serde(rename = "match", default)]
    pub match_blocks: Vec<ServerMatchBlock>,
}

impl Default for ServerConfig {
    fn default() -> Self {
        let mut subsystems = BTreeMap::new();
        subsystems.insert("sftp".to_string(), "internal-sftp".to_string());

        Self {
            listen_addrs: vec![
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), DEFAULT_OXSSH_PORT),
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), DEFAULT_OXSSH_PORT),
            ],
            udp_enabled: true,
            tcp_enabled: true,
            host_keys: vec![paths::system_server_dir().join("ssh_host_ed25519_key")],
            host_certificates: Vec::new(),
            trusted_user_ca_keys: None,
            revoked_keys: None,
            authorized_keys_files: vec![
                ".ssh/authorized_keys".into(),
                ".ssh/authorized_keys2".into(),
            ],
            authorized_keys_command: None,
            authorized_keys_command_user: None,
            allow_users: Vec::new(),
            deny_users: Vec::new(),
            allow_groups: Vec::new(),
            deny_groups: Vec::new(),
            permit_root_login: PermitRootLogin::ProhibitPassword,
            password_authentication: false,
            pubkey_authentication: true,
            kbd_interactive_authentication: false,
            use_pam: false,
            allow_tcp_forwarding: AllowForwarding::Yes,
            allow_udp_forwarding: AllowForwarding::Yes,
            allow_stream_local_forwarding: AllowForwarding::Yes,
            allow_agent_forwarding: true,
            gateway_ports: ServerGatewayPorts::No,
            x11_forwarding: false,
            x11_display_offset: 10,
            x11_use_localhost: true,
            permit_tunnel: PermitTunnel::No,
            permit_tty: true,
            permit_open: vec!["any".into()],
            permit_listen: vec!["any".into()],
            disable_forwarding: false,
            force_command: None,
            chroot_directory: None,
            banner: None,
            print_motd: true,
            accept_env: Vec::new(),
            set_env: BTreeMap::new(),
            subsystems,
            max_startups: MaxStartups::default(),
            max_startups_per_ip: DEFAULT_MAX_STARTUPS_PER_IP,
            max_connections: 1024,
            max_sessions: 10,
            max_auth_tries: 6,
            login_grace_time_secs: 120,
            per_source_penalties: PenaltyConfig::default(),
            per_source_penalty_exempt_list: Vec::new(),
            session_timeout_secs: DEFAULT_SESSION_TIMEOUT_SECS,
            zero_rtt_sibling_window_ms: DEFAULT_ZERO_RTT_SIBLING_WINDOW_MS,
            zero_rtt_challenge_pool_size: DEFAULT_ZERO_RTT_CHALLENGE_POOL_SIZE,
            permit_bulk_relay: false,
            relay_custody_ram_mb: DEFAULT_RELAY_CUSTODY_RAM_MB,
            permit_rich_transport: true,
            require_post_quantum: false,
            ssh3_enabled: false,
            ssh3_url_path: DEFAULT_SERVER_SSH3_URL_PATH.into(),
            privsep_user: "_oxssh".into(),
            match_blocks: Vec::new(),
        }
    }
}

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

/// Parsed `-C user=...,addr=...,group=...` connection context for `oxsshd -T -C`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginContext {
    pub user: String,
    pub groups: Vec<String>,
    pub addr: IpAddr,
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
            "host" | "laddr" | "lport" | "rdomain" => {}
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

impl ServerConfig {
    /// Loads server configuration from default locations in precedence order:
    /// 1. `/etc/oxssh/oxsshd.toml` (or `%ProgramData%\oxssh\oxsshd.toml`)
    /// 2. `~/.config/oxssh/oxsshd.toml`
    /// 3. `/etc/ssh/sshd_config` (Unix)
    /// 4. Built-in defaults if none of those files exist.
    pub fn load_default() -> Result<Self> {
        Self::load_default_with_algorithms().map(|(cfg, _)| cfg)
    }

    /// Load the default configuration, retaining SSH2 negotiation directives separately.
    pub fn load_default_with_algorithms() -> Result<(Self, BTreeMap<String, String>)> {
        let system_toml = paths::system_server_dir().join("oxsshd.toml");
        if system_toml.is_file() {
            return Self::load_file_with_algorithms(&system_toml);
        }
        let user_toml = paths::config_dir().join("oxsshd.toml");
        if user_toml.is_file() {
            return Self::load_file_with_algorithms(&user_toml);
        }
        #[cfg(unix)]
        {
            let sshd_cfg = Path::new("/etc/ssh/sshd_config");
            if sshd_cfg.is_file() {
                return Self::load_file_with_algorithms(sshd_cfg);
            }
        }
        Ok((Self::default(), BTreeMap::new()))
    }

    /// Loads either a TOML file (`.toml`) or an OpenSSH `sshd_config` file.
    pub fn load_file(path: &Path) -> Result<Self> {
        Self::load_file_with_algorithms(path).map(|(cfg, _)| cfg)
    }

    /// Parse once so the transport policy and login settings see the same Include files.
    pub fn load_file_with_algorithms(path: &Path) -> Result<(Self, BTreeMap<String, String>)> {
        let is_toml = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("toml"));
        if is_toml {
            Ok((Self::from_toml_file(path)?, BTreeMap::new()))
        } else {
            Self::from_sshd_config_file_with_algorithms(path)
        }
    }

    /// Loads `ServerConfig` from a TOML file.
    pub fn from_toml_file(path: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path).map_err(|e| {
            OxError::Config(format!(
                "failed to read server TOML config '{}': {e}",
                path.display()
            ))
        })?;
        Self::from_toml_str(&content)
    }

    /// Parses `ServerConfig` from a TOML string.
    pub fn from_toml_str(s: &str) -> Result<Self> {
        toml::from_str(s)
            .map_err(|e| OxError::Config(format!("failed to parse oxsshd TOML config: {e}")))
    }

    /// Loads `ServerConfig` from an OpenSSH `sshd_config` file (including `Include` files).
    pub fn from_sshd_config_file(path: &Path) -> Result<Self> {
        Self::from_sshd_config_file_with_algorithms(path).map(|(cfg, _)| cfg)
    }

    /// Load OpenSSH server settings and the SSH2 transport policy, including drop-ins.
    pub fn from_sshd_config_file_with_algorithms(
        path: &Path,
    ) -> Result<(Self, BTreeMap<String, String>)> {
        let mut parser = SshdConfigParser::default();
        let mut include_stack = Vec::new();
        parser.parse_file(path, &mut include_stack, 0)?;
        parser.finish()
    }

    /// Parses `ServerConfig` from an OpenSSH `sshd_config` string.
    pub fn from_sshd_config_str(s: &str) -> Result<Self> {
        Self::from_sshd_config_str_with_algorithms(s).map(|(cfg, _)| cfg)
    }

    /// Parse OpenSSH server settings and the SSH2 transport policy.
    pub fn from_sshd_config_str_with_algorithms(
        s: &str,
    ) -> Result<(Self, BTreeMap<String, String>)> {
        let mut parser = SshdConfigParser::default();
        let mut include_stack = Vec::new();
        parser.parse_text(s, None, &mut include_stack, 0)?;
        parser.finish()
    }

    /// Resolves effective server settings and access control for a specific login attempt.
    ///
    /// Matching `[[match]]` blocks override global settings; among multiple matching
    /// `[[match]]` blocks, the first block to specify a given setting wins (matching
    /// OpenSSH `sshd_config(5)` semantics).
    pub fn resolve_for_login(
        &self,
        user: &str,
        groups: &[&str],
        addr: IpAddr,
    ) -> EffectiveServerConfig {
        let mut eff = self.base_effective();

        // Track which fields were already set by an earlier matching Match block (first-match-wins).
        let mut set = MatchedFields::default();

        for block in &self.match_blocks {
            if !block.matches(user, groups, addr) {
                continue;
            }
            if !set.trusted_user_ca_keys
                && let Some(ref v) = block.trusted_user_ca_keys
            {
                eff.trusted_user_ca_keys = normalize_none_path(v);
                set.trusted_user_ca_keys = true;
            }
            if !set.revoked_keys
                && let Some(ref v) = block.revoked_keys
            {
                eff.revoked_keys = normalize_none_path(v);
                set.revoked_keys = true;
            }
            if !set.authorized_keys_files
                && let Some(ref v) = block.authorized_keys_files
            {
                eff.authorized_keys_files = v.clone();
                set.authorized_keys_files = true;
            }
            if !set.authorized_keys_command
                && let Some(ref v) = block.authorized_keys_command
            {
                eff.authorized_keys_command = normalize_none_string(v);
                set.authorized_keys_command = true;
            }
            if !set.authorized_keys_command_user
                && let Some(ref v) = block.authorized_keys_command_user
            {
                eff.authorized_keys_command_user = normalize_none_string(v);
                set.authorized_keys_command_user = true;
            }
            if !set.allow_users
                && let Some(ref v) = block.allow_users
            {
                eff.allow_users = v.clone();
                set.allow_users = true;
            }
            if !set.deny_users
                && let Some(ref v) = block.deny_users
            {
                eff.deny_users = v.clone();
                set.deny_users = true;
            }
            if !set.allow_groups
                && let Some(ref v) = block.allow_groups
            {
                eff.allow_groups = v.clone();
                set.allow_groups = true;
            }
            if !set.deny_groups
                && let Some(ref v) = block.deny_groups
            {
                eff.deny_groups = v.clone();
                set.deny_groups = true;
            }
            if !set.permit_root_login
                && let Some(v) = block.permit_root_login
            {
                eff.permit_root_login = v;
                set.permit_root_login = true;
            }
            if !set.password_authentication
                && let Some(v) = block.password_authentication
            {
                eff.password_authentication = v;
                set.password_authentication = true;
            }
            if !set.pubkey_authentication
                && let Some(v) = block.pubkey_authentication
            {
                eff.pubkey_authentication = v;
                set.pubkey_authentication = true;
            }
            if !set.kbd_interactive_authentication
                && let Some(v) = block.kbd_interactive_authentication
            {
                eff.kbd_interactive_authentication = v;
                set.kbd_interactive_authentication = true;
            }
            if !set.allow_tcp_forwarding
                && let Some(v) = block.allow_tcp_forwarding
            {
                eff.allow_tcp_forwarding = v;
                set.allow_tcp_forwarding = true;
            }
            if !set.allow_udp_forwarding
                && let Some(v) = block.allow_udp_forwarding
            {
                eff.allow_udp_forwarding = v;
                set.allow_udp_forwarding = true;
            }
            if !set.allow_stream_local_forwarding
                && let Some(v) = block.allow_stream_local_forwarding
            {
                eff.allow_stream_local_forwarding = v;
                set.allow_stream_local_forwarding = true;
            }
            if !set.allow_agent_forwarding
                && let Some(v) = block.allow_agent_forwarding
            {
                eff.allow_agent_forwarding = v;
                set.allow_agent_forwarding = true;
            }
            if !set.gateway_ports
                && let Some(v) = block.gateway_ports
            {
                eff.gateway_ports = v;
                set.gateway_ports = true;
            }
            if !set.x11_forwarding
                && let Some(v) = block.x11_forwarding
            {
                eff.x11_forwarding = v;
                set.x11_forwarding = true;
            }
            if !set.x11_display_offset
                && let Some(v) = block.x11_display_offset
            {
                eff.x11_display_offset = v;
                set.x11_display_offset = true;
            }
            if !set.x11_use_localhost
                && let Some(v) = block.x11_use_localhost
            {
                eff.x11_use_localhost = v;
                set.x11_use_localhost = true;
            }
            if !set.permit_tunnel
                && let Some(v) = block.permit_tunnel
            {
                eff.permit_tunnel = v;
                set.permit_tunnel = true;
            }
            if !set.permit_tty
                && let Some(v) = block.permit_tty
            {
                eff.permit_tty = v;
                set.permit_tty = true;
            }
            if !set.permit_open
                && let Some(ref v) = block.permit_open
            {
                eff.permit_open = v.clone();
                set.permit_open = true;
            }
            if !set.permit_listen
                && let Some(ref v) = block.permit_listen
            {
                eff.permit_listen = v.clone();
                set.permit_listen = true;
            }
            if !set.disable_forwarding
                && let Some(v) = block.disable_forwarding
            {
                eff.disable_forwarding = v;
                set.disable_forwarding = true;
            }
            if !set.force_command
                && let Some(ref v) = block.force_command
            {
                eff.force_command = normalize_none_string(v);
                set.force_command = true;
            }
            if !set.chroot_directory
                && let Some(ref v) = block.chroot_directory
            {
                eff.chroot_directory = normalize_none_path(v);
                set.chroot_directory = true;
            }
            if !set.banner
                && let Some(ref v) = block.banner
            {
                eff.banner = normalize_none_path(v);
                set.banner = true;
            }
            if !set.print_motd
                && let Some(v) = block.print_motd
            {
                eff.print_motd = v;
                set.print_motd = true;
            }
            if !set.accept_env
                && let Some(ref v) = block.accept_env
            {
                eff.accept_env = v.clone();
                set.accept_env = true;
            }
            if !set.set_env
                && let Some(ref v) = block.set_env
            {
                eff.set_env = v.clone();
                set.set_env = true;
            }
            if !set.subsystems
                && let Some(ref v) = block.subsystems
            {
                eff.subsystems = v.clone();
                set.subsystems = true;
            }
            if !set.max_sessions
                && let Some(v) = block.max_sessions
            {
                eff.max_sessions = v;
                set.max_sessions = true;
            }
            if !set.max_auth_tries
                && let Some(v) = block.max_auth_tries
            {
                eff.max_auth_tries = v;
                set.max_auth_tries = true;
            }
            if !set.session_timeout_secs
                && let Some(v) = block.session_timeout_secs
            {
                eff.session_timeout_secs = v;
                set.session_timeout_secs = true;
            }
            if !set.require_post_quantum
                && let Some(v) = block.require_post_quantum
            {
                eff.require_post_quantum = v;
                set.require_post_quantum = true;
            }
            if !set.permit_bulk_relay
                && let Some(v) = block.permit_bulk_relay
            {
                eff.permit_bulk_relay = v;
                set.permit_bulk_relay = true;
            }
            if !set.relay_custody_ram_mb
                && let Some(v) = block.relay_custody_ram_mb
            {
                eff.relay_custody_ram_mb = v;
                set.relay_custody_ram_mb = true;
            }
            if !set.permit_rich_transport
                && let Some(v) = block.permit_rich_transport
            {
                eff.permit_rich_transport = v;
                set.permit_rich_transport = true;
            }
        }

        // `DisableForwarding yes` overrides all individual forwarding toggles.
        if eff.disable_forwarding {
            eff.allow_tcp_forwarding = AllowForwarding::No;
            eff.allow_udp_forwarding = AllowForwarding::No;
            eff.allow_stream_local_forwarding = AllowForwarding::No;
            eff.allow_agent_forwarding = false;
            eff.x11_forwarding = false;
            eff.permit_tunnel = PermitTunnel::No;
        }

        // Evaluate OpenSSH access control lists in strict order:
        // DenyUsers -> AllowUsers -> DenyGroups -> AllowGroups -> PermitRootLogin.
        let (allowed, reason) = evaluate_login_access(&eff, user, groups, addr);
        eff.login_allowed = allowed;
        eff.deny_reason = reason;
        eff
    }

    /// Validates configuration invariants (used by `oxsshd -t`).
    pub fn validate(&self) -> Result<()> {
        if !(1..=4096).contains(&self.relay_custody_ram_mb)
            || self.match_blocks.iter().filter_map(|m| m.relay_custody_ram_mb)
                .any(|mb| !(1..=4096).contains(&mb))
        {
            return Err(OxError::Config("RelayCustodyRamMb must be in 1..=4096".into()));
        }
        if !self.udp_enabled && !self.tcp_enabled {
            return Err(OxError::Config(
                "at least one of udp_enabled or tcp_enabled must be true".into(),
            ));
        }
        if self.listen_addrs.is_empty() {
            return Err(OxError::Config(
                "listen_addrs must contain at least one socket address".into(),
            ));
        }
        if self.max_startups.start == 0 {
            return Err(OxError::Config("max_startups.start must be >= 1".into()));
        }
        if self.max_startups.rate > 100 {
            return Err(OxError::Config("max_startups.rate must be 0..=100".into()));
        }
        if self.max_startups.full < self.max_startups.start {
            return Err(OxError::Config(
                "max_startups.full must be >= max_startups.start".into(),
            ));
        }
        if self.max_startups_per_ip == 0 {
            return Err(OxError::Config("max_startups_per_ip must be >= 1".into()));
        }
        if self.max_connections == 0 {
            return Err(OxError::Config("max_connections must be >= 1".into()));
        }
        if self.max_auth_tries == 0 {
            return Err(OxError::Config("max_auth_tries must be >= 1".into()));
        }
        if let Some(ref cmd) = self.authorized_keys_command {
            let trimmed = cmd.trim();
            if !trimmed.eq_ignore_ascii_case("none") {
                if !Path::new(trimmed).is_absolute() {
                    return Err(OxError::Config(format!(
                        "authorized_keys_command '{trimmed}' must be an absolute path"
                    )));
                }
                if self
                    .authorized_keys_command_user
                    .as_deref()
                    .is_none_or(|u| u.trim().is_empty())
                {
                    return Err(OxError::Config(
                        "authorized_keys_command requires authorized_keys_command_user".into(),
                    ));
                }
            }
        }
        if let Some(ref chroot) = self.chroot_directory {
            let s = chroot.to_string_lossy();
            if !s.eq_ignore_ascii_case("none") && !chroot.is_absolute() {
                return Err(OxError::Config(format!(
                    "chroot_directory '{}' must be an absolute path",
                    chroot.display()
                )));
            }
        }
        if !self.ssh3_url_path.starts_with('/') {
            return Err(OxError::Config(format!(
                "ssh3_url_path '{}' must start with '/'",
                self.ssh3_url_path
            )));
        }
        if self.privsep_user.trim().is_empty() {
            return Err(OxError::Config("privsep_user must not be empty".into()));
        }
        if !(MIN_ZERO_RTT_SIBLING_WINDOW_MS..=MAX_ZERO_RTT_SIBLING_WINDOW_MS)
            .contains(&self.zero_rtt_sibling_window_ms)
        {
            return Err(OxError::Config(format!(
                "zero_rtt_sibling_window_ms {} must be in {}..={}",
                self.zero_rtt_sibling_window_ms,
                MIN_ZERO_RTT_SIBLING_WINDOW_MS,
                MAX_ZERO_RTT_SIBLING_WINDOW_MS
            )));
        }
        if !(MIN_ZERO_RTT_CHALLENGE_POOL_SIZE..=MAX_ZERO_RTT_CHALLENGE_POOL_SIZE)
            .contains(&self.zero_rtt_challenge_pool_size)
        {
            return Err(OxError::Config(format!(
                "zero_rtt_challenge_pool_size {} must be in {}..={}",
                self.zero_rtt_challenge_pool_size,
                MIN_ZERO_RTT_CHALLENGE_POOL_SIZE,
                MAX_ZERO_RTT_CHALLENGE_POOL_SIZE
            )));
        }
        if !(1..=4096).contains(&self.relay_custody_ram_mb) {
            return Err(OxError::Config(format!(
                "relay_custody_ram_mb {} must be in 1..=4096",
                self.relay_custody_ram_mb
            )));
        }
        if self.x11_display_offset > 60_000 {
            return Err(OxError::Config(format!(
                "x11_display_offset {} is out of range",
                self.x11_display_offset
            )));
        }
        if self.per_source_penalties.enabled
            && self.per_source_penalties.max_secs < self.per_source_penalties.min_secs
        {
            return Err(OxError::Config(
                "per_source_penalties.max_secs must be >= min_secs".into(),
            ));
        }
        for entry in &self.per_source_penalty_exempt_list {
            validate_address_pattern(entry)?;
        }
        validate_permit_open_list(&self.permit_open)?;
        validate_permit_listen_list(&self.permit_listen)?;

        for (idx, block) in self.match_blocks.iter().enumerate() {
            if !block.has_criteria() {
                return Err(OxError::Config(format!(
                    "match block #{idx} must specify at least one of all, user, group, or address"
                )));
            }
            if let Some(ref addrs) = block.address {
                for a in addrs {
                    validate_address_pattern(a)?;
                }
            }
            if let Some(ref po) = block.permit_open {
                validate_permit_open_list(po)?;
            }
            if let Some(ref pl) = block.permit_listen {
                validate_permit_listen_list(pl)?;
            }
            if let Some(ref cmd) = block.authorized_keys_command {
                let trimmed = cmd.trim();
                if !trimmed.eq_ignore_ascii_case("none") && !Path::new(trimmed).is_absolute() {
                    return Err(OxError::Config(format!(
                        "match block #{idx} authorized_keys_command '{trimmed}' must be an absolute path"
                    )));
                }
            }
            if let Some(ref chroot) = block.chroot_directory {
                let s = chroot.to_string_lossy();
                if !s.eq_ignore_ascii_case("none") && !chroot.is_absolute() {
                    return Err(OxError::Config(format!(
                        "match block #{idx} chroot_directory '{}' must be an absolute path",
                        chroot.display()
                    )));
                }
            }
        }

        Ok(())
    }

    /// Dumps the global effective server configuration in `sshd -T` format.
    pub fn dump_effective(&self) -> String {
        let mut eff = self.base_effective();
        if eff.disable_forwarding {
            eff.allow_tcp_forwarding = AllowForwarding::No;
            eff.allow_udp_forwarding = AllowForwarding::No;
            eff.allow_stream_local_forwarding = AllowForwarding::No;
            eff.allow_agent_forwarding = false;
            eff.x11_forwarding = false;
            eff.permit_tunnel = PermitTunnel::No;
        }
        eff.dump_effective()
    }

    fn base_effective(&self) -> EffectiveServerConfig {
        EffectiveServerConfig {
            listen_addrs: self.listen_addrs.clone(),
            udp_enabled: self.udp_enabled,
            tcp_enabled: self.tcp_enabled,
            host_keys: self.host_keys.clone(),
            host_certificates: self.host_certificates.clone(),
            trusted_user_ca_keys: self.trusted_user_ca_keys.clone(),
            revoked_keys: self.revoked_keys.clone(),
            authorized_keys_files: self.authorized_keys_files.clone(),
            authorized_keys_command: self.authorized_keys_command.clone(),
            authorized_keys_command_user: self.authorized_keys_command_user.clone(),
            allow_users: self.allow_users.clone(),
            deny_users: self.deny_users.clone(),
            allow_groups: self.allow_groups.clone(),
            deny_groups: self.deny_groups.clone(),
            permit_root_login: self.permit_root_login,
            password_authentication: self.password_authentication,
            pubkey_authentication: self.pubkey_authentication,
            kbd_interactive_authentication: self.kbd_interactive_authentication,
            use_pam: self.use_pam,
            allow_tcp_forwarding: self.allow_tcp_forwarding,
            allow_udp_forwarding: self.allow_udp_forwarding,
            allow_stream_local_forwarding: self.allow_stream_local_forwarding,
            allow_agent_forwarding: self.allow_agent_forwarding,
            gateway_ports: self.gateway_ports,
            x11_forwarding: self.x11_forwarding,
            x11_display_offset: self.x11_display_offset,
            x11_use_localhost: self.x11_use_localhost,
            permit_tunnel: self.permit_tunnel,
            permit_tty: self.permit_tty,
            permit_open: self.permit_open.clone(),
            permit_listen: self.permit_listen.clone(),
            disable_forwarding: self.disable_forwarding,
            force_command: self.force_command.clone(),
            chroot_directory: self.chroot_directory.clone(),
            banner: self.banner.clone(),
            print_motd: self.print_motd,
            accept_env: self.accept_env.clone(),
            set_env: self.set_env.clone(),
            subsystems: self.subsystems.clone(),
            max_startups: self.max_startups,
            max_startups_per_ip: self.max_startups_per_ip,
            max_connections: self.max_connections,
            max_sessions: self.max_sessions,
            max_auth_tries: self.max_auth_tries,
            login_grace_time_secs: self.login_grace_time_secs,
            per_source_penalties: self.per_source_penalties.clone(),
            per_source_penalty_exempt_list: self.per_source_penalty_exempt_list.clone(),
            session_timeout_secs: self.session_timeout_secs,
            zero_rtt_sibling_window_ms: self.zero_rtt_sibling_window_ms,
            zero_rtt_challenge_pool_size: self.zero_rtt_challenge_pool_size,
            permit_bulk_relay: self.permit_bulk_relay,
            relay_custody_ram_mb: self.relay_custody_ram_mb,
            permit_rich_transport: self.permit_rich_transport,
            require_post_quantum: self.require_post_quantum,
            ssh3_enabled: self.ssh3_enabled,
            ssh3_url_path: self.ssh3_url_path.clone(),
            privsep_user: self.privsep_user.clone(),
            login_allowed: true,
            deny_reason: None,
        }
    }
}

impl EffectiveServerConfig {
    /// Returns `true` if password/keyboard-interactive login is permitted for `user`.
    pub fn allows_password_for(&self, user: &str) -> bool {
        if !self.password_authentication {
            return false;
        }
        if user == "root" {
            return matches!(self.permit_root_login, PermitRootLogin::Yes);
        }
        true
    }

    /// Returns `true` if forwarding to `(host, port)` is permitted by `PermitOpen`.
    pub fn is_open_permitted(&self, host: &str, port: u16) -> bool {
        if self
            .permit_open
            .iter()
            .any(|p| p.eq_ignore_ascii_case("none"))
        {
            return false;
        }
        if self.permit_open.is_empty()
            || self
                .permit_open
                .iter()
                .any(|p| p.eq_ignore_ascii_case("any"))
        {
            return true;
        }
        for entry in &self.permit_open {
            if let Some((pat_host, pat_port)) = split_host_port_pattern(entry) {
                let host_ok = match_wildcard(host, &pat_host, true);
                let port_ok = pat_port == "*" || pat_port.parse::<u16>().ok() == Some(port);
                if host_ok && port_ok {
                    return true;
                }
            }
        }
        false
    }

    /// Returns `true` if remote bind forwarding on `(host, port)` is permitted by `PermitListen`.
    pub fn is_listen_permitted(&self, host: Option<&str>, port: u16) -> bool {
        if self
            .permit_listen
            .iter()
            .any(|p| p.eq_ignore_ascii_case("none"))
        {
            return false;
        }
        if self.permit_listen.is_empty()
            || self
                .permit_listen
                .iter()
                .any(|p| p.eq_ignore_ascii_case("any"))
        {
            return true;
        }
        for entry in &self.permit_listen {
            if let Some((pat_host, pat_port)) = split_host_port_pattern(entry) {
                let host_ok = match host {
                    Some(h) => match_wildcard(h, &pat_host, true),
                    None => pat_host == "*",
                };
                let port_ok = pat_port == "*" || pat_port.parse::<u16>().ok() == Some(port);
                if host_ok && port_ok {
                    return true;
                }
            } else {
                let port_ok = entry == "*" || entry.parse::<u16>().ok() == Some(port);
                if port_ok {
                    return true;
                }
            }
        }
        false
    }

    /// Returns `true` if client environment variable `name` matches `AcceptEnv`.
    pub fn is_env_accepted(&self, name: &str) -> bool {
        self.accept_env
            .iter()
            .any(|pat| match_wildcard(name, pat, false))
    }

    /// Returns `true` if peer `addr` is exempt from `PerSourcePenalties`.
    pub fn is_penalty_exempt(&self, addr: IpAddr) -> bool {
        match_address_list(addr, &self.per_source_penalty_exempt_list, false)
    }

    /// Dumps effective settings in OpenSSH `sshd -T` lowercase `key value\n` format.
    pub fn dump_effective(&self) -> String {
        let mut out = String::with_capacity(2048);
        let yn = |b: bool| if b { "yes" } else { "no" };

        for addr in &self.listen_addrs {
            out.push_str(&format!("listenaddress {addr}\n"));
        }
        out.push_str(&format!("udpenabled {}\n", yn(self.udp_enabled)));
        out.push_str(&format!("tcpenabled {}\n", yn(self.tcp_enabled)));
        for key in &self.host_keys {
            out.push_str(&format!("hostkey {}\n", key.display()));
        }
        for cert in &self.host_certificates {
            out.push_str(&format!("hostcertificate {}\n", cert.display()));
        }
        out.push_str(&format!(
            "trustedusercakeys {}\n",
            self.trusted_user_ca_keys
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "none".into())
        ));
        out.push_str(&format!(
            "revokedkeys {}\n",
            self.revoked_keys
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "none".into())
        ));
        out.push_str(&format!(
            "authorizedkeysfile {}\n",
            self.authorized_keys_files.join(" ")
        ));
        out.push_str(&format!(
            "authorizedkeyscommand {}\n",
            self.authorized_keys_command.as_deref().unwrap_or("none")
        ));
        out.push_str(&format!(
            "authorizedkeyscommanduser {}\n",
            self.authorized_keys_command_user
                .as_deref()
                .unwrap_or("none")
        ));
        if !self.allow_users.is_empty() {
            out.push_str(&format!("allowusers {}\n", self.allow_users.join(" ")));
        }
        if !self.deny_users.is_empty() {
            out.push_str(&format!("denyusers {}\n", self.deny_users.join(" ")));
        }
        if !self.allow_groups.is_empty() {
            out.push_str(&format!("allowgroups {}\n", self.allow_groups.join(" ")));
        }
        if !self.deny_groups.is_empty() {
            out.push_str(&format!("denygroups {}\n", self.deny_groups.join(" ")));
        }
        out.push_str(&format!("permitrootlogin {}\n", self.permit_root_login));
        out.push_str(&format!(
            "passwordauthentication {}\n",
            yn(self.password_authentication)
        ));
        out.push_str(&format!(
            "pubkeyauthentication {}\n",
            yn(self.pubkey_authentication)
        ));
        out.push_str(&format!(
            "kbdinteractiveauthentication {}\n",
            yn(self.kbd_interactive_authentication)
        ));
        out.push_str(&format!("usepam {}\n", yn(self.use_pam)));
        out.push_str(&format!(
            "allowtcpforwarding {}\n",
            self.allow_tcp_forwarding
        ));
        out.push_str(&format!(
            "allowudpforwarding {}\n",
            self.allow_udp_forwarding
        ));
        out.push_str(&format!(
            "allowstreamlocalforwarding {}\n",
            self.allow_stream_local_forwarding
        ));
        out.push_str(&format!(
            "allowagentforwarding {}\n",
            yn(self.allow_agent_forwarding)
        ));
        out.push_str(&format!("gatewayports {}\n", self.gateway_ports));
        out.push_str(&format!("x11forwarding {}\n", yn(self.x11_forwarding)));
        out.push_str(&format!("x11displayoffset {}\n", self.x11_display_offset));
        out.push_str(&format!("x11uselocalhost {}\n", yn(self.x11_use_localhost)));
        out.push_str(&format!("permittunnel {}\n", self.permit_tunnel));
        out.push_str(&format!("permittty {}\n", yn(self.permit_tty)));
        out.push_str(&format!("permitopen {}\n", self.permit_open.join(" ")));
        out.push_str(&format!("permitlisten {}\n", self.permit_listen.join(" ")));
        out.push_str(&format!(
            "disableforwarding {}\n",
            yn(self.disable_forwarding)
        ));
        if let Some(ref fc) = self.force_command {
            out.push_str(&format!("forcecommand {fc}\n"));
        }
        out.push_str(&format!(
            "chrootdirectory {}\n",
            self.chroot_directory
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "none".into())
        ));
        out.push_str(&format!(
            "banner {}\n",
            self.banner
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "none".into())
        ));
        out.push_str(&format!("printmotd {}\n", yn(self.print_motd)));
        for env in &self.accept_env {
            out.push_str(&format!("acceptenv {env}\n"));
        }
        if !self.set_env.is_empty() {
            let pairs: Vec<String> = self
                .set_env
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect();
            out.push_str(&format!("setenv {}\n", pairs.join(" ")));
        }
        for (name, cmd) in &self.subsystems {
            out.push_str(&format!("subsystem {name} {cmd}\n"));
        }
        out.push_str(&format!("maxstartups {}\n", self.max_startups));
        out.push_str(&format!(
            "persourcemaxstartups {}\n",
            self.max_startups_per_ip
        ));
        out.push_str(&format!("maxconnections {}\n", self.max_connections));
        out.push_str(&format!("maxsessions {}\n", self.max_sessions));
        out.push_str(&format!("maxauthtries {}\n", self.max_auth_tries));
        out.push_str(&format!("logingracetime {}\n", self.login_grace_time_secs));
        out.push_str(&format!(
            "persourcepenalties {}\n",
            self.per_source_penalties.format_sshd()
        ));
        out.push_str(&format!(
            "persourcepenaltyexemptlist {}\n",
            if self.per_source_penalty_exempt_list.is_empty() {
                "none".to_string()
            } else {
                self.per_source_penalty_exempt_list.join(",")
            }
        ));
        out.push_str(&format!("sessiontimeout {}\n", self.session_timeout_secs));
        out.push_str(&format!(
            "zerorttsiblingwindowms {}\n",
            self.zero_rtt_sibling_window_ms
        ));
        out.push_str(&format!(
            "zerorttchallengepoolsize {}\n",
            self.zero_rtt_challenge_pool_size
        ));
        out.push_str(&format!(
            "permitbulkrelay {}\n",
            yn(self.permit_bulk_relay)
        ));
        out.push_str(&format!(
            "relaycustodyrammb {}\n",
            self.relay_custody_ram_mb
        ));
        out.push_str(&format!(
            "permitrichtransport {}\n",
            yn(self.permit_rich_transport)
        ));
        out.push_str(&format!(
            "requirepostquantum {}\n",
            yn(self.require_post_quantum)
        ));
        out.push_str(&format!("ssh3enabled {}\n", yn(self.ssh3_enabled)));
        out.push_str(&format!("ssh3urlpath {}\n", self.ssh3_url_path));
        out.push_str(&format!("privsepuser {}\n", self.privsep_user));

        out
    }
}

#[derive(Default)]
struct MatchedFields {
    trusted_user_ca_keys: bool,
    revoked_keys: bool,
    authorized_keys_files: bool,
    authorized_keys_command: bool,
    authorized_keys_command_user: bool,
    allow_users: bool,
    deny_users: bool,
    allow_groups: bool,
    deny_groups: bool,
    permit_root_login: bool,
    password_authentication: bool,
    pubkey_authentication: bool,
    kbd_interactive_authentication: bool,
    allow_tcp_forwarding: bool,
    allow_udp_forwarding: bool,
    allow_stream_local_forwarding: bool,
    allow_agent_forwarding: bool,
    gateway_ports: bool,
    x11_forwarding: bool,
    x11_display_offset: bool,
    x11_use_localhost: bool,
    permit_tunnel: bool,
    permit_tty: bool,
    permit_open: bool,
    permit_listen: bool,
    disable_forwarding: bool,
    force_command: bool,
    chroot_directory: bool,
    banner: bool,
    print_motd: bool,
    accept_env: bool,
    set_env: bool,
    subsystems: bool,
    max_sessions: bool,
    max_auth_tries: bool,
    session_timeout_secs: bool,
    require_post_quantum: bool,
    permit_bulk_relay: bool,
    relay_custody_ram_mb: bool,
    permit_rich_transport: bool,
}

fn normalize_none_string(s: &str) -> Option<String> {
    if s.trim().eq_ignore_ascii_case("none") {
        None
    } else {
        Some(s.to_string())
    }
}

fn normalize_none_path(p: &Path) -> Option<PathBuf> {
    if p.to_string_lossy().trim().eq_ignore_ascii_case("none") {
        None
    } else {
        Some(p.to_path_buf())
    }
}

fn match_user_entry(user: &str, addr: IpAddr, pattern: &str) -> bool {
    if let Some((user_pat, host_pat)) = pattern.split_once('@') {
        match_wildcard(user, user_pat, false) && match_address_entry(addr, host_pat)
    } else {
        match_wildcard(user, pattern, false)
    }
}

fn match_groups_list(groups: &[&str], patterns: &[String]) -> bool {
    if patterns.is_empty() {
        return false;
    }
    let has_positive = patterns.iter().any(|p| !p.starts_with('!'));
    // If any of the user's groups matches a negated pattern, reject.
    for pat in patterns {
        if let Some(neg) = pat.strip_prefix('!')
            && groups.iter().any(|g| match_wildcard(g, neg, false))
        {
            return false;
        }
    }
    if !has_positive {
        return true;
    }
    for pat in patterns {
        if !pat.starts_with('!') && groups.iter().any(|g| match_wildcard(g, pat, false)) {
            return true;
        }
    }
    false
}

fn evaluate_login_access(
    eff: &EffectiveServerConfig,
    user: &str,
    groups: &[&str],
    addr: IpAddr,
) -> (bool, Option<String>) {
    if eff
        .deny_users
        .iter()
        .any(|pat| match_user_entry(user, addr, pat))
    {
        return (false, Some(format!("user '{user}' matched DenyUsers")));
    }
    if !eff.allow_users.is_empty()
        && !eff
            .allow_users
            .iter()
            .any(|pat| match_user_entry(user, addr, pat))
    {
        return (false, Some(format!("user '{user}' not in AllowUsers")));
    }
    if !eff.deny_groups.is_empty()
        && eff
            .deny_groups
            .iter()
            .any(|pat| groups.iter().any(|g| match_wildcard(g, pat, false)))
    {
        return (
            false,
            Some(format!("user '{user}' belongs to a group in DenyGroups")),
        );
    }
    if !eff.allow_groups.is_empty()
        && !eff
            .allow_groups
            .iter()
            .any(|pat| groups.iter().any(|g| match_wildcard(g, pat, false)))
    {
        return (
            false,
            Some(format!("user '{user}' not in any AllowGroups")),
        );
    }
    if user == "root" && eff.permit_root_login == PermitRootLogin::No {
        return (false, Some("root login prohibited by PermitRootLogin".into()));
    }
    (true, None)
}

fn split_host_port_pattern(entry: &str) -> Option<(String, String)> {
    let s = entry.trim();
    if let Some(rest) = s.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = after.strip_prefix(':')?;
        Some((host.to_string(), port.to_string()))
    } else {
        let (host, port) = s.rsplit_once(':')?;
        if host.is_empty() || port.is_empty() {
            return None;
        }
        Some((host.to_string(), port.to_string()))
    }
}

fn validate_permit_open_list(list: &[String]) -> Result<()> {
    for entry in list {
        let trimmed = entry.trim();
        if trimmed.eq_ignore_ascii_case("any") || trimmed.eq_ignore_ascii_case("none") {
            continue;
        }
        let Some((host, port)) = split_host_port_pattern(trimmed) else {
            return Err(OxError::Config(format!(
                "invalid PermitOpen entry '{trimmed}': expected host:port, host:*, any, or none"
            )));
        };
        if host.is_empty() || (port != "*" && port.parse::<u16>().is_err()) {
            return Err(OxError::Config(format!(
                "invalid PermitOpen entry '{trimmed}'"
            )));
        }
    }
    Ok(())
}

fn validate_permit_listen_list(list: &[String]) -> Result<()> {
    for entry in list {
        let trimmed = entry.trim();
        if trimmed.eq_ignore_ascii_case("any")
            || trimmed.eq_ignore_ascii_case("none")
            || trimmed == "*"
            || trimmed.parse::<u16>().is_ok()
        {
            continue;
        }
        let Some((host, port)) = split_host_port_pattern(trimmed) else {
            return Err(OxError::Config(format!(
                "invalid PermitListen entry '{trimmed}'"
            )));
        };
        if host.is_empty() || (port != "*" && port.parse::<u16>().is_err()) {
            return Err(OxError::Config(format!(
                "invalid PermitListen entry '{trimmed}'"
            )));
        }
    }
    Ok(())
}

/// Custom deserializer accepting either `"a,b"` / `"a"` or `["a", "b"]` for `[[match]]` criteria.
fn deserialize_opt_string_or_list<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<Vec<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    struct StringOrListVisitor;
    impl<'de> Visitor<'de> for StringOrListVisitor {
        type Value = Option<Vec<String>>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a string or list of strings")
        }

        fn visit_none<E: de::Error>(self) -> std::result::Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E: de::Error>(self) -> std::result::Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D2: Deserializer<'de>>(
            self,
            d: D2,
        ) -> std::result::Result<Self::Value, D2::Error> {
            d.deserialize_any(InnerVisitor).map(Some)
        }

        fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
            Ok(Some(split_criteria_str(v)))
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<Self::Value, A::Error> {
            let mut out = Vec::new();
            while let Some(item) = seq.next_element::<String>()? {
                out.extend(split_criteria_str(&item));
            }
            Ok(Some(out))
        }
    }

    struct InnerVisitor;
    impl<'de> Visitor<'de> for InnerVisitor {
        type Value = Vec<String>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a string or list of strings")
        }
        fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
            Ok(split_criteria_str(v))
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<Self::Value, A::Error> {
            let mut out = Vec::new();
            while let Some(item) = seq.next_element::<String>()? {
                out.extend(split_criteria_str(&item));
            }
            Ok(out)
        }
    }

    deserializer.deserialize_option(StringOrListVisitor)
}

fn split_criteria_str(s: &str) -> Vec<String> {
    s.split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(ToString::to_string)
        .collect()
}

// ---------------------------------------------------------------------------
// OpenSSH `/etc/ssh/sshd_config` parser
// ---------------------------------------------------------------------------

#[derive(Default)]
struct SshdConfigParser {
    algorithms: BTreeMap<String, String>,
    ports: Vec<u16>,
    listen_specs: Vec<ListenSpec>,
    address_family: Option<SshdAddrFamily>,
    host_keys: Vec<PathBuf>,
    host_certificates: Vec<PathBuf>,
    cfg: ServerConfig,
    global_set: GlobalSetFlags,
    current_match: Option<ServerMatchBlock>,
    subsystems_seen: bool,
}

#[derive(Clone, Copy)]
enum SshdAddrFamily {
    Any,
    Inet,
    Inet6,
}

enum ListenSpec {
    IpOnly(IpAddr),
    Socket(SocketAddr),
}

#[derive(Default)]
struct GlobalSetFlags {
    udp_enabled: bool,
    tcp_enabled: bool,
    trusted_user_ca_keys: bool,
    revoked_keys: bool,
    authorized_keys_files: bool,
    authorized_keys_command: bool,
    authorized_keys_command_user: bool,
    permit_root_login: bool,
    password_authentication: bool,
    pubkey_authentication: bool,
    kbd_interactive_authentication: bool,
    use_pam: bool,
    allow_tcp_forwarding: bool,
    allow_udp_forwarding: bool,
    allow_stream_local_forwarding: bool,
    allow_agent_forwarding: bool,
    gateway_ports: bool,
    x11_forwarding: bool,
    x11_display_offset: bool,
    x11_use_localhost: bool,
    permit_tunnel: bool,
    permit_tty: bool,
    permit_open: bool,
    permit_listen: bool,
    disable_forwarding: bool,
    force_command: bool,
    chroot_directory: bool,
    banner: bool,
    print_motd: bool,
    max_startups: bool,
    max_startups_per_ip: bool,
    max_connections: bool,
    max_sessions: bool,
    max_auth_tries: bool,
    login_grace_time_secs: bool,
    per_source_penalties: bool,
    per_source_penalty_exempt_list: bool,
    session_timeout_secs: bool,
    zero_rtt_sibling_window_ms: bool,
    zero_rtt_challenge_pool_size: bool,
    permit_bulk_relay: bool,
    relay_custody_ram_mb: bool,
    permit_rich_transport: bool,
    require_post_quantum: bool,
    ssh3_enabled: bool,
    ssh3_url_path: bool,
    privsep_user: bool,
}

impl SshdConfigParser {
    fn parse_file(
        &mut self,
        path: &Path,
        include_stack: &mut Vec<PathBuf>,
        depth: usize,
    ) -> Result<()> {
        if depth > MAX_INCLUDE_DEPTH {
            return Err(OxError::Config(format!(
                "sshd_config Include depth limit ({MAX_INCLUDE_DEPTH}) exceeded at '{}'",
                path.display()
            )));
        }
        let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        if include_stack.contains(&canonical) {
            return Err(OxError::Config(format!(
                "sshd_config Include cycle detected involving '{}'",
                path.display()
            )));
        }
        let content = std::fs::read_to_string(path).map_err(|e| {
            OxError::Config(format!(
                "failed to read sshd_config '{}': {e}",
                path.display()
            ))
        })?;
        include_stack.push(canonical);
        let res = self.parse_text(&content, path.parent(), include_stack, depth)
            .map_err(|e| OxError::Config(format!("{}: {e}", path.display())));
        include_stack.pop();
        res
    }

    fn parse_text(
        &mut self,
        content: &str,
        base_dir: Option<&Path>,
        include_stack: &mut Vec<PathBuf>,
        depth: usize,
    ) -> Result<()> {
        for raw_line in content.lines() {
            let Some((keyword, rest)) = split_keyword_and_rest(openssh::without_comment(raw_line)) else {
                continue;
            };
            let lower = keyword.to_ascii_lowercase();
            // An empty AllowUsers or ForceCommand must not remove a restriction.
            if rest.is_empty() && !openssh::is_algorithm(&lower) {
                return Err(OxError::Config(format!("missing argument for '{keyword}'")));
            }

            if lower == "include" {
                let patterns = split_config_tokens(&rest)?;
                if patterns.is_empty() || patterns.iter().any(String::is_empty) {
                    return Err(OxError::Config("Include requires a path".into()));
                }
                for pat in patterns {
                    let p = Path::new(&pat);
                    let resolved = if p.is_absolute() {
                        p.to_path_buf()
                    } else if let Some(dir) = base_dir {
                        dir.join(p)
                    } else {
                        PathBuf::from("/etc/ssh").join(p)
                    };
                    let pat_str = resolved.to_string_lossy().into_owned();
                    let has_glob =
                        pat_str.contains('*') || pat_str.contains('?') || pat_str.contains('[');
                    if has_glob {
                        let mut matches: Vec<PathBuf> = match glob::glob(&pat_str) {
                            Ok(it) => it.collect::<std::result::Result<_, _>>().map_err(|err| {
                                OxError::Config(format!("cannot expand Include '{pat}': {err}"))
                            })?,
                            Err(e) => {
                                return Err(OxError::Config(format!(
                                    "invalid sshd_config Include glob '{pat}': {e}"
                                )));
                            }
                        };
                        matches.sort();
                        for file in matches {
                            if file.is_file() {
                                self.parse_file(&file, include_stack, depth + 1)?;
                            }
                        }
                    } else if resolved.is_file() {
                        self.parse_file(&resolved, include_stack, depth + 1)?;
                    }
                }
                continue;
            }

            if lower == "match" {
                if let Some(prev) = self.current_match.take() {
                    self.cfg.match_blocks.push(prev);
                }
                self.current_match = Some(parse_sshd_match_header(&rest)?);
                continue;
            }

            if openssh::is_algorithm(&lower) {
                if self.current_match.is_some() {
                    return Err(OxError::Config(format!(
                        "{keyword} is not permitted in a Match block"
                    )));
                }
                let values = split_config_tokens(&rest)?;
                if values.len() > 1 {
                    return Err(OxError::Config(format!("{keyword} requires one algorithm list")));
                }
                // Preserve an empty list for the transport preflight to diagnose.
                self.algorithms.entry(lower).or_insert_with(|| values.into_iter().next().unwrap_or_default());
                continue;
            }

            if self.current_match.is_some() {
                self.apply_match_directive(&lower, &rest)?;
            } else {
                self.apply_global_directive(&lower, &rest)?;
            }
        }
        Ok(())
    }

    fn apply_global_directive(&mut self, lower: &str, rest: &str) -> Result<()> {
        let tokens = || split_config_tokens(rest);
        let first = || -> Result<String> {
            let toks = tokens()?;
            toks.into_iter()
                .next()
                .ok_or_else(|| OxError::Config(format!("missing argument for '{lower}'")))
        };

        match lower {
            "port" => {
                let p: u16 = first()?
                    .parse()
                    .map_err(|_| OxError::Config(format!("invalid Port '{rest}'")))?;
                if p == 0 {
                    return Err(OxError::Config("Port must be 1..=65535".into()));
                }
                self.ports.push(p);
            }
            "listenaddress" => {
                let spec = parse_sshd_listen_address(&first()?)?;
                self.listen_specs.push(spec);
            }
            "addressfamily" => {
                if self.address_family.is_none() {
                    self.address_family = Some(match first()?.to_ascii_lowercase().as_str() {
                        "any" => SshdAddrFamily::Any,
                        "inet" => SshdAddrFamily::Inet,
                        "inet6" => SshdAddrFamily::Inet6,
                        other => {
                            return Err(OxError::Config(format!(
                                "invalid AddressFamily '{other}'"
                            )));
                        }
                    });
                }
            }
            "udpenabled" => {
                if !self.global_set.udp_enabled {
                    self.cfg.udp_enabled = parse_bool_option(&first()?)?;
                    self.global_set.udp_enabled = true;
                }
            }
            "tcpenabled" => {
                if !self.global_set.tcp_enabled {
                    self.cfg.tcp_enabled = parse_bool_option(&first()?)?;
                    self.global_set.tcp_enabled = true;
                }
            }
            "hostkey" => {
                self.host_keys.push(PathBuf::from(first()?));
            }
            "hostcertificate" => {
                self.host_certificates.push(PathBuf::from(first()?));
            }
            "trustedusercakeys" => {
                if !self.global_set.trusted_user_ca_keys {
                    self.cfg.trusted_user_ca_keys = normalize_none_path(Path::new(&first()?));
                    self.global_set.trusted_user_ca_keys = true;
                }
            }
            "revokedkeys" => {
                if !self.global_set.revoked_keys {
                    self.cfg.revoked_keys = normalize_none_path(Path::new(&first()?));
                    self.global_set.revoked_keys = true;
                }
            }
            "authorizedkeysfile" => {
                if !self.global_set.authorized_keys_files {
                    let toks = tokens()?;
                    if toks.len() == 1 && toks[0].eq_ignore_ascii_case("none") {
                        self.cfg.authorized_keys_files.clear();
                    } else {
                        self.cfg.authorized_keys_files = toks;
                    }
                    self.global_set.authorized_keys_files = true;
                }
            }
            "authorizedkeyscommand" => {
                if !self.global_set.authorized_keys_command {
                    let v = unquote_single_value(rest);
                    self.cfg.authorized_keys_command = normalize_none_string(&v);
                    self.global_set.authorized_keys_command = true;
                }
            }
            "authorizedkeyscommanduser" => {
                if !self.global_set.authorized_keys_command_user {
                    self.cfg.authorized_keys_command_user = normalize_none_string(&first()?);
                    self.global_set.authorized_keys_command_user = true;
                }
            }
            "allowusers" => self.cfg.allow_users.extend(tokens()?),
            "denyusers" => self.cfg.deny_users.extend(tokens()?),
            "allowgroups" => self.cfg.allow_groups.extend(tokens()?),
            "denygroups" => self.cfg.deny_groups.extend(tokens()?),
            "permitrootlogin" => {
                if !self.global_set.permit_root_login {
                    self.cfg.permit_root_login = PermitRootLogin::parse_str(&first()?)?;
                    self.global_set.permit_root_login = true;
                }
            }
            "passwordauthentication" => {
                if !self.global_set.password_authentication {
                    self.cfg.password_authentication = parse_bool_option(&first()?)?;
                    self.global_set.password_authentication = true;
                }
            }
            "pubkeyauthentication" => {
                if !self.global_set.pubkey_authentication {
                    self.cfg.pubkey_authentication = parse_bool_option(&first()?)?;
                    self.global_set.pubkey_authentication = true;
                }
            }
            "kbdinteractiveauthentication" | "challengeresponseauthentication" => {
                if !self.global_set.kbd_interactive_authentication {
                    self.cfg.kbd_interactive_authentication = parse_bool_option(&first()?)?;
                    self.global_set.kbd_interactive_authentication = true;
                }
            }
            "usepam" => {
                if !self.global_set.use_pam {
                    self.cfg.use_pam = parse_bool_option(&first()?)?;
                    self.global_set.use_pam = true;
                }
            }
            "allowtcpforwarding" => {
                if !self.global_set.allow_tcp_forwarding {
                    self.cfg.allow_tcp_forwarding = AllowForwarding::parse_str(&first()?)?;
                    self.global_set.allow_tcp_forwarding = true;
                }
            }
            "allowudpforwarding" => {
                if !self.global_set.allow_udp_forwarding {
                    self.cfg.allow_udp_forwarding = AllowForwarding::parse_str(&first()?)?;
                    self.global_set.allow_udp_forwarding = true;
                }
            }
            "allowstreamlocalforwarding" => {
                if !self.global_set.allow_stream_local_forwarding {
                    self.cfg.allow_stream_local_forwarding =
                        AllowForwarding::parse_str(&first()?)?;
                    self.global_set.allow_stream_local_forwarding = true;
                }
            }
            "allowagentforwarding" => {
                if !self.global_set.allow_agent_forwarding {
                    self.cfg.allow_agent_forwarding = parse_bool_option(&first()?)?;
                    self.global_set.allow_agent_forwarding = true;
                }
            }
            "gatewayports" => {
                if !self.global_set.gateway_ports {
                    self.cfg.gateway_ports = ServerGatewayPorts::parse_str(&first()?)?;
                    self.global_set.gateway_ports = true;
                }
            }
            "x11forwarding" => {
                if !self.global_set.x11_forwarding {
                    self.cfg.x11_forwarding = parse_bool_option(&first()?)?;
                    self.global_set.x11_forwarding = true;
                }
            }
            "x11displayoffset" => {
                if !self.global_set.x11_display_offset {
                    self.cfg.x11_display_offset = first()?
                        .parse()
                        .map_err(|_| OxError::Config(format!("invalid X11DisplayOffset '{rest}'")))?;
                    self.global_set.x11_display_offset = true;
                }
            }
            "x11uselocalhost" => {
                if !self.global_set.x11_use_localhost {
                    self.cfg.x11_use_localhost = parse_bool_option(&first()?)?;
                    self.global_set.x11_use_localhost = true;
                }
            }
            "permittunnel" => {
                if !self.global_set.permit_tunnel {
                    self.cfg.permit_tunnel = PermitTunnel::parse_str(&first()?)?;
                    self.global_set.permit_tunnel = true;
                }
            }
            "permittty" => {
                if !self.global_set.permit_tty {
                    self.cfg.permit_tty = parse_bool_option(&first()?)?;
                    self.global_set.permit_tty = true;
                }
            }
            "permitopen" => {
                if !self.global_set.permit_open {
                    self.cfg.permit_open = tokens()?;
                    self.global_set.permit_open = true;
                }
            }
            "permitlisten" => {
                if !self.global_set.permit_listen {
                    self.cfg.permit_listen = tokens()?;
                    self.global_set.permit_listen = true;
                }
            }
            "disableforwarding" => {
                if !self.global_set.disable_forwarding {
                    self.cfg.disable_forwarding = parse_bool_option(&first()?)?;
                    self.global_set.disable_forwarding = true;
                }
            }
            "forcecommand" => {
                if !self.global_set.force_command {
                    let v = unquote_single_value(rest);
                    self.cfg.force_command = normalize_none_string(&v);
                    self.global_set.force_command = true;
                }
            }
            "chrootdirectory" => {
                if !self.global_set.chroot_directory {
                    self.cfg.chroot_directory = normalize_none_path(Path::new(&first()?));
                    self.global_set.chroot_directory = true;
                }
            }
            "banner" => {
                if !self.global_set.banner {
                    self.cfg.banner = normalize_none_path(Path::new(&first()?));
                    self.global_set.banner = true;
                }
            }
            "printmotd" => {
                if !self.global_set.print_motd {
                    self.cfg.print_motd = parse_bool_option(&first()?)?;
                    self.global_set.print_motd = true;
                }
            }
            "acceptenv" => {
                let toks = tokens()?;
                if toks.len() == 1 && toks[0].eq_ignore_ascii_case("none") {
                    self.cfg.accept_env.clear();
                } else {
                    self.cfg.accept_env.extend(toks);
                }
            }
            "setenv" => {
                for tok in tokens()? {
                    if tok.eq_ignore_ascii_case("none") {
                        self.cfg.set_env.clear();
                        continue;
                    }
                    let Some((k, v)) = tok.split_once('=') else {
                        return Err(OxError::Config(format!(
                            "invalid SetEnv '{tok}': expected NAME=VALUE"
                        )));
                    };
                    self.cfg
                        .set_env
                        .entry(k.to_string())
                        .or_insert_with(|| v.to_string());
                }
            }
            "subsystem" => {
                let mut parts = rest.trim().splitn(2, char::is_whitespace);
                let name = parts
                    .next()
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| OxError::Config("Subsystem missing name".into()))?;
                let cmd = parts
                    .next()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| OxError::Config("Subsystem missing command".into()))?;
                if !self.subsystems_seen {
                    self.cfg.subsystems.clear();
                    self.subsystems_seen = true;
                }
                self.cfg
                    .subsystems
                    .entry(name.to_string())
                    .or_insert_with(|| cmd.to_string());
            }
            "maxstartups" => {
                if !self.global_set.max_startups {
                    self.cfg.max_startups = MaxStartups::parse_str(&first()?)?;
                    self.global_set.max_startups = true;
                }
            }
            "persourcemaxstartups" => {
                if !self.global_set.max_startups_per_ip {
                    let v = first()?;
                    if !v.eq_ignore_ascii_case("none") {
                        self.cfg.max_startups_per_ip = v.parse().map_err(|_| {
                            OxError::Config(format!("invalid PerSourceMaxStartups '{v}'"))
                        })?;
                    }
                    self.global_set.max_startups_per_ip = true;
                }
            }
            "maxconnections" => {
                if !self.global_set.max_connections {
                    self.cfg.max_connections = first()?
                        .parse()
                        .map_err(|_| OxError::Config(format!("invalid MaxConnections '{rest}'")))?;
                    self.global_set.max_connections = true;
                }
            }
            "maxsessions" => {
                if !self.global_set.max_sessions {
                    self.cfg.max_sessions = first()?
                        .parse()
                        .map_err(|_| OxError::Config(format!("invalid MaxSessions '{rest}'")))?;
                    self.global_set.max_sessions = true;
                }
            }
            "maxauthtries" => {
                if !self.global_set.max_auth_tries {
                    self.cfg.max_auth_tries = first()?
                        .parse()
                        .map_err(|_| OxError::Config(format!("invalid MaxAuthTries '{rest}'")))?;
                    self.global_set.max_auth_tries = true;
                }
            }
            "logingracetime" => {
                if !self.global_set.login_grace_time_secs {
                    self.cfg.login_grace_time_secs = parse_ssh_duration(&first()?)?;
                    self.global_set.login_grace_time_secs = true;
                }
            }
            "persourcepenalties" => {
                if !self.global_set.per_source_penalties {
                    self.cfg.per_source_penalties = PenaltyConfig::parse_sshd_tokens(&tokens()?)?;
                    self.global_set.per_source_penalties = true;
                }
            }
            "persourcepenaltyexemptlist" => {
                if !self.global_set.per_source_penalty_exempt_list {
                    let raw = first()?;
                    if raw.eq_ignore_ascii_case("none") {
                        self.cfg.per_source_penalty_exempt_list.clear();
                    } else {
                        self.cfg.per_source_penalty_exempt_list = split_criteria_str(&raw);
                    }
                    self.global_set.per_source_penalty_exempt_list = true;
                }
            }
            "sessiontimeout" => {
                if !self.global_set.session_timeout_secs {
                    self.cfg.session_timeout_secs = parse_ssh_duration(&first()?)?;
                    self.global_set.session_timeout_secs = true;
                }
            }
            "zerorttsiblingwindowms" => {
                if !self.global_set.zero_rtt_sibling_window_ms {
                    self.cfg.zero_rtt_sibling_window_ms = first()?.parse().map_err(|_| {
                        OxError::Config(format!("invalid ZeroRttSiblingWindowMs '{rest}'"))
                    })?;
                    self.global_set.zero_rtt_sibling_window_ms = true;
                }
            }
            "zerorttchallengepoolsize" => {
                if !self.global_set.zero_rtt_challenge_pool_size {
                    self.cfg.zero_rtt_challenge_pool_size = first()?.parse().map_err(|_| {
                        OxError::Config(format!("invalid ZeroRttChallengePoolSize '{rest}'"))
                    })?;
                    self.global_set.zero_rtt_challenge_pool_size = true;
                }
            }
            "permitbulkrelay" => {
                if !self.global_set.permit_bulk_relay {
                    self.cfg.permit_bulk_relay = parse_bool_option(&first()?)?;
                    self.global_set.permit_bulk_relay = true;
                }
            }
            "relaycustodyrammb" => {
                if !self.global_set.relay_custody_ram_mb {
                    self.cfg.relay_custody_ram_mb = first()?.parse().map_err(|_| {
                        OxError::Config(format!("invalid RelayCustodyRamMb '{rest}'"))
                    })?;
                    self.global_set.relay_custody_ram_mb = true;
                }
            }
            "permitrichtransport" => {
                if !self.global_set.permit_rich_transport {
                    self.cfg.permit_rich_transport = parse_bool_option(&first()?)?;
                    self.global_set.permit_rich_transport = true;
                }
            }
            "requirepostquantum" => {
                if !self.global_set.require_post_quantum {
                    self.cfg.require_post_quantum = parse_bool_option(&first()?)?;
                    self.global_set.require_post_quantum = true;
                }
            }
            "ssh3enabled" => {
                if !self.global_set.ssh3_enabled {
                    self.cfg.ssh3_enabled = parse_bool_option(&first()?)?;
                    self.global_set.ssh3_enabled = true;
                }
            }
            "ssh3urlpath" => {
                if !self.global_set.ssh3_url_path {
                    self.cfg.ssh3_url_path = first()?;
                    self.global_set.ssh3_url_path = true;
                }
            }
            "privsepuser" => {
                if !self.global_set.privsep_user {
                    self.cfg.privsep_user = first()?;
                    self.global_set.privsep_user = true;
                }
            }
            other => openssh::unsupported(other, rest)?,
        }
        Ok(())
    }

    fn apply_match_directive(&mut self, lower: &str, rest: &str) -> Result<()> {
        let block = self
            .current_match
            .as_mut()
            .expect("apply_match_directive called with active Match block");
        let tokens = || split_config_tokens(rest);
        let first = || -> Result<String> {
            let toks = tokens()?;
            toks.into_iter()
                .next()
                .ok_or_else(|| OxError::Config(format!("missing argument for '{lower}'")))
        };

        match lower {
            "trustedusercakeys" => {
                block.trusted_user_ca_keys.get_or_insert(PathBuf::from(first()?));
            }
            "revokedkeys" => {
                block.revoked_keys.get_or_insert(PathBuf::from(first()?));
            }
            "authorizedkeysfile" => {
                if block.authorized_keys_files.is_none() {
                    let toks = tokens()?;
                    if toks.len() == 1 && toks[0].eq_ignore_ascii_case("none") {
                        block.authorized_keys_files = Some(Vec::new());
                    } else {
                        block.authorized_keys_files = Some(toks);
                    }
                }
            }
            "authorizedkeyscommand" => {
                block
                    .authorized_keys_command
                    .get_or_insert_with(|| unquote_single_value(rest));
            }
            "authorizedkeyscommanduser" => {
                block.authorized_keys_command_user.get_or_insert(first()?);
            }
            "allowusers" => {
                block
                    .allow_users
                    .get_or_insert_with(Vec::new)
                    .extend(tokens()?);
            }
            "denyusers" => {
                block
                    .deny_users
                    .get_or_insert_with(Vec::new)
                    .extend(tokens()?);
            }
            "allowgroups" => {
                block
                    .allow_groups
                    .get_or_insert_with(Vec::new)
                    .extend(tokens()?);
            }
            "denygroups" => {
                block
                    .deny_groups
                    .get_or_insert_with(Vec::new)
                    .extend(tokens()?);
            }
            "permitrootlogin" => {
                if block.permit_root_login.is_none() {
                    block.permit_root_login = Some(PermitRootLogin::parse_str(&first()?)?);
                }
            }
            "passwordauthentication" => {
                if block.password_authentication.is_none() {
                    block.password_authentication = Some(parse_bool_option(&first()?)?);
                }
            }
            "pubkeyauthentication" => {
                if block.pubkey_authentication.is_none() {
                    block.pubkey_authentication = Some(parse_bool_option(&first()?)?);
                }
            }
            "kbdinteractiveauthentication" | "challengeresponseauthentication" => {
                if block.kbd_interactive_authentication.is_none() {
                    block.kbd_interactive_authentication = Some(parse_bool_option(&first()?)?);
                }
            }
            "allowtcpforwarding" => {
                if block.allow_tcp_forwarding.is_none() {
                    block.allow_tcp_forwarding = Some(AllowForwarding::parse_str(&first()?)?);
                }
            }
            "allowudpforwarding" => {
                if block.allow_udp_forwarding.is_none() {
                    block.allow_udp_forwarding = Some(AllowForwarding::parse_str(&first()?)?);
                }
            }
            "allowstreamlocalforwarding" => {
                if block.allow_stream_local_forwarding.is_none() {
                    block.allow_stream_local_forwarding =
                        Some(AllowForwarding::parse_str(&first()?)?);
                }
            }
            "allowagentforwarding" => {
                if block.allow_agent_forwarding.is_none() {
                    block.allow_agent_forwarding = Some(parse_bool_option(&first()?)?);
                }
            }
            "gatewayports" => {
                if block.gateway_ports.is_none() {
                    block.gateway_ports = Some(ServerGatewayPorts::parse_str(&first()?)?);
                }
            }
            "x11forwarding" => {
                if block.x11_forwarding.is_none() {
                    block.x11_forwarding = Some(parse_bool_option(&first()?)?);
                }
            }
            "x11displayoffset" => {
                if block.x11_display_offset.is_none() {
                    block.x11_display_offset = Some(first()?.parse().map_err(|_| {
                        OxError::Config(format!("invalid X11DisplayOffset '{rest}'"))
                    })?);
                }
            }
            "x11uselocalhost" => {
                if block.x11_use_localhost.is_none() {
                    block.x11_use_localhost = Some(parse_bool_option(&first()?)?);
                }
            }
            "permittunnel" => {
                if block.permit_tunnel.is_none() {
                    block.permit_tunnel = Some(PermitTunnel::parse_str(&first()?)?);
                }
            }
            "permittty" => {
                if block.permit_tty.is_none() {
                    block.permit_tty = Some(parse_bool_option(&first()?)?);
                }
            }
            "permitopen" => {
                if block.permit_open.is_none() {
                    block.permit_open = Some(tokens()?);
                }
            }
            "permitlisten" => {
                if block.permit_listen.is_none() {
                    block.permit_listen = Some(tokens()?);
                }
            }
            "disableforwarding" => {
                if block.disable_forwarding.is_none() {
                    block.disable_forwarding = Some(parse_bool_option(&first()?)?);
                }
            }
            "forcecommand" => {
                block
                    .force_command
                    .get_or_insert_with(|| unquote_single_value(rest));
            }
            "chrootdirectory" => {
                block.chroot_directory.get_or_insert(PathBuf::from(first()?));
            }
            "banner" => {
                block.banner.get_or_insert(PathBuf::from(first()?));
            }
            "printmotd" => {
                if block.print_motd.is_none() {
                    block.print_motd = Some(parse_bool_option(&first()?)?);
                }
            }
            "acceptenv" => {
                let toks = tokens()?;
                let list = block.accept_env.get_or_insert_with(Vec::new);
                if toks.len() == 1 && toks[0].eq_ignore_ascii_case("none") {
                    list.clear();
                } else {
                    list.extend(toks);
                }
            }
            "setenv" => {
                let map = block.set_env.get_or_insert_with(BTreeMap::new);
                for tok in tokens()? {
                    if tok.eq_ignore_ascii_case("none") {
                        map.clear();
                        continue;
                    }
                    let Some((k, v)) = tok.split_once('=') else {
                        return Err(OxError::Config(format!("invalid SetEnv '{tok}'")));
                    };
                    map.entry(k.to_string()).or_insert_with(|| v.to_string());
                }
            }
            "maxsessions" => {
                if block.max_sessions.is_none() {
                    block.max_sessions = Some(
                        first()?
                            .parse()
                            .map_err(|_| OxError::Config(format!("invalid MaxSessions '{rest}'")))?,
                    );
                }
            }
            "maxauthtries" => {
                if block.max_auth_tries.is_none() {
                    block.max_auth_tries = Some(
                        first()?
                            .parse()
                            .map_err(|_| OxError::Config(format!("invalid MaxAuthTries '{rest}'")))?,
                    );
                }
            }
            "sessiontimeout" => {
                if block.session_timeout_secs.is_none() {
                    block.session_timeout_secs = Some(parse_ssh_duration(&first()?)?);
                }
            }
            "requirepostquantum" => {
                if block.require_post_quantum.is_none() {
                    block.require_post_quantum = Some(parse_bool_option(&first()?)?);
                }
            }
            "permitbulkrelay" => {
                if block.permit_bulk_relay.is_none() {
                    block.permit_bulk_relay = Some(parse_bool_option(&first()?)?);
                }
            }
            "relaycustodyrammb" => {
                if block.relay_custody_ram_mb.is_none() {
                    block.relay_custody_ram_mb = Some(first()?.parse().map_err(|_| {
                        OxError::Config(format!("invalid RelayCustodyRamMb '{rest}'"))
                    })?);
                }
            }
            "permitrichtransport" => {
                if block.permit_rich_transport.is_none() {
                    block.permit_rich_transport = Some(parse_bool_option(&first()?)?);
                }
            }
            other => openssh::unsupported(other, rest)?,
        }
        Ok(())
    }

    fn finish(mut self) -> Result<(ServerConfig, BTreeMap<String, String>)> {
        if let Some(last) = self.current_match.take() {
            self.cfg.match_blocks.push(last);
        }

        let ports = if self.ports.is_empty() {
            vec![DEFAULT_OXSSH_PORT]
        } else {
            self.ports
        };

        let family = self.address_family.unwrap_or(SshdAddrFamily::Any);
        if self.listen_specs.is_empty() {
            let mut addrs = Vec::new();
            for port in ports {
                if matches!(family, SshdAddrFamily::Any | SshdAddrFamily::Inet) {
                    addrs.push(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port));
                }
                if matches!(family, SshdAddrFamily::Any | SshdAddrFamily::Inet6) {
                    addrs.push(SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port));
                }
            }
            self.cfg.listen_addrs = addrs;
        } else {
            let mut addrs = Vec::new();
            for spec in self.listen_specs {
                match spec {
                    ListenSpec::Socket(sa) => addrs.push(sa),
                    ListenSpec::IpOnly(ip) => {
                        for &port in &ports {
                            addrs.push(SocketAddr::new(ip, port));
                        }
                    }
                }
            }
            self.cfg.listen_addrs = addrs;
        }

        if !self.host_keys.is_empty() {
            self.cfg.host_keys = self.host_keys;
        } else {
            // OpenSSH's compiled-in host key paths differ from the OxSSH TOML defaults.
            #[cfg(unix)]
            {
                self.cfg.host_keys = ["ed25519", "ecdsa", "rsa"]
                    .map(|name| PathBuf::from(format!("/etc/ssh/ssh_host_{name}_key")))
                    .into();
            }
        }
        if !self.host_certificates.is_empty() {
            self.cfg.host_certificates = self.host_certificates;
        }

        Ok((self.cfg, self.algorithms))
    }
}

fn parse_sshd_listen_address(raw: &str) -> Result<ListenSpec> {
    let s = raw.trim();
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return Ok(ListenSpec::Socket(sa));
    }
    if let Some(stripped) = s.strip_prefix('[').and_then(|r| r.strip_suffix(']'))
        && let Ok(ip) = stripped.parse::<IpAddr>()
    {
        return Ok(ListenSpec::IpOnly(ip));
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Ok(ListenSpec::IpOnly(ip));
    }
    Err(OxError::Config(format!("invalid ListenAddress '{raw}'")))
}

fn parse_sshd_match_header(clause: &str) -> Result<ServerMatchBlock> {
    let raw_tokens = split_config_tokens(clause)?;
    if raw_tokens.is_empty() {
        return Err(OxError::Config("sshd_config Match requires criteria".into()));
    }

    let mut tokens = Vec::with_capacity(raw_tokens.len());
    for tok in raw_tokens {
        if let Some((k, v)) = tok.split_once('=') {
            tokens.push(k.to_string());
            tokens.push(v.to_string());
        } else {
            tokens.push(tok);
        }
    }

    let mut block = ServerMatchBlock::default();
    let mut i = 0usize;
    while i < tokens.len() {
        let raw_key = &tokens[i];
        let (negated, key_str) = match raw_key.strip_prefix('!') {
            Some(s) => (true, s),
            None => (false, raw_key.as_str()),
        };
        let key = key_str.to_ascii_lowercase();
        i += 1;

        match key.as_str() {
            "all" => {
                if negated || tokens.len() != 1 {
                    return Err(OxError::Config("Match All must appear alone".into()));
                }
                block.all = true;
            }
            "user" | "group" | "address" => {
                let arg = tokens.get(i).ok_or_else(|| {
                    OxError::Config(format!("Match criterion '{raw_key}' missing argument"))
                })?;
                i += 1;
                let mut entries = split_criteria_str(arg);
                if entries.is_empty() {
                    return Err(OxError::Config(format!("empty Match {raw_key} criterion")));
                }
                if negated {
                    entries = entries
                        .into_iter()
                        .map(|e| {
                            if let Some(stripped) = e.strip_prefix('!') {
                                stripped.to_string()
                            } else {
                                format!("!{e}")
                            }
                        })
                        .collect();
                }
                match key.as_str() {
                    "user" => block.user.get_or_insert_with(Vec::new).extend(entries),
                    "group" => block.group.get_or_insert_with(Vec::new).extend(entries),
                    "address" => block.address.get_or_insert_with(Vec::new).extend(entries),
                    _ => unreachable!(),
                }
            }
            other => {
                // Dropping one criterion can turn a narrow exception into a global grant.
                return Err(OxError::Config(format!(
                    "unsupported sshd_config Match criterion '{other}'"
                )));
            }
        }
    }

    Ok(block)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn make_temp_dir(label: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "oxssh-config-server-test-{}-{}-{n}",
            std::process::id(),
            label
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn toml_server_config_match_resolution_and_access_control() {
        let toml_cfg = r#"
listen_addrs = ["0.0.0.0:2222", "[::]:2222"]
udp_enabled = true
tcp_enabled = true
host_keys = ["/etc/oxssh/ssh_host_ed25519_key"]
host_certificates = ["/etc/oxssh/ssh_host_ed25519_key-cert.pub"]
trusted_user_ca_keys = "/etc/oxssh/user_ca.pub"
revoked_keys = "/etc/oxssh/revoked_keys"
authorized_keys_files = [".ssh/authorized_keys"]
authorized_keys_command = "/usr/libexec/oxssh-keys"
authorized_keys_command_user = "nobody"
allow_users = ["alice", "bob@10.0.0.0/8", "sftpuser", "root"]
deny_users = ["mallory"]
allow_groups = ["sshusers", "sftp", "wheel"]
deny_groups = ["banned"]
permit_root_login = "prohibit-password"
password_authentication = false
pubkey_authentication = true
kbd_interactive_authentication = false
use_pam = false
allow_tcp_forwarding = "yes"
allow_udp_forwarding = "local"
allow_stream_local_forwarding = true
allow_agent_forwarding = true
gateway_ports = "clientspecified"
x11_forwarding = true
x11_display_offset = 10
x11_use_localhost = true
permit_tunnel = "point-to-point"
permit_tty = true
permit_open = ["127.0.0.1:8080", "10.0.0.*:*"]
permit_listen = ["8000", "127.0.0.1:9000"]
disable_forwarding = false
print_motd = false
accept_env = ["LANG", "LC_*"]
max_startups = "10:30:100"
max_startups_per_ip = 8
max_connections = 500
max_sessions = 10
max_auth_tries = 4
login_grace_time_secs = 60
per_source_penalty_exempt_list = ["127.0.0.1/32", "10.0.0.0/8"]
session_timeout_secs = 7200
require_post_quantum = true
ssh3_url_path = "/ssh3-term"
privsep_user = "_oxssh"

[set_env]
OXSSH_ROLE = "default"

[subsystems]
sftp = "internal-sftp"

[per_source_penalties]
enabled = true
crash_secs = 90
authfail_secs = 5
noauth_secs = 1
min_secs = 15
max_secs = 600

[[match]]
group = "sftp"
chroot_directory = "/srv/sftp/%u"
force_command = "internal-sftp"
disable_forwarding = true
permit_tty = false

[[match]]
user = ["alice"]
address = ["10.0.0.0/8", "!10.0.0.99"]
password_authentication = true
allow_udp_forwarding = "yes"
max_sessions = 20

[[match]]
user = ["!root"]
max_sessions = 5
"#;

        let cfg = ServerConfig::from_toml_str(toml_cfg).unwrap();
        cfg.validate().unwrap();
        assert_eq!(
            cfg.max_startups,
            MaxStartups {
                start: 10,
                rate: 30,
                full: 100
            }
        );

        // 1. SFTP user matches group="sftp": DisableForwarding zeroes ALL forwarding types!
        let sftp_eff = cfg.resolve_for_login("sftpuser", &["sftp"], "203.0.113.5".parse().unwrap());
        assert!(sftp_eff.login_allowed);
        assert_eq!(sftp_eff.force_command.as_deref(), Some("internal-sftp"));
        assert_eq!(
            sftp_eff.chroot_directory,
            Some(PathBuf::from("/srv/sftp/%u"))
        );
        assert!(!sftp_eff.permit_tty);
        assert_eq!(sftp_eff.allow_tcp_forwarding, AllowForwarding::No);
        assert_eq!(sftp_eff.allow_udp_forwarding, AllowForwarding::No);
        assert_eq!(sftp_eff.allow_stream_local_forwarding, AllowForwarding::No);
        assert!(!sftp_eff.allow_agent_forwarding);
        assert!(!sftp_eff.x11_forwarding);
        assert_eq!(sftp_eff.permit_tunnel, PermitTunnel::No);
        // Also matched later [[match]] user=["!root"] for max_sessions (first-match-wins didn't set it in sftp block)
        assert_eq!(sftp_eff.max_sessions, 5);

        // 2. Alice from 10.0.0.5 matches block #2 (max_sessions = 20 beats block #3's max_sessions = 5!)
        let alice_lan = cfg.resolve_for_login("alice", &["sshusers"], "10.0.0.5".parse().unwrap());
        assert!(alice_lan.login_allowed);
        assert!(alice_lan.password_authentication);
        assert_eq!(alice_lan.allow_udp_forwarding, AllowForwarding::Yes);
        assert_eq!(alice_lan.max_sessions, 20);
        assert!(alice_lan.is_penalty_exempt("10.0.0.5".parse().unwrap()));
        assert!(!alice_lan.is_penalty_exempt("198.51.100.1".parse().unwrap()));
        assert!(alice_lan.is_open_permitted("127.0.0.1", 8080));
        assert!(alice_lan.is_open_permitted("10.0.0.42", 443));
        assert!(!alice_lan.is_open_permitted("192.168.1.1", 80));
        assert!(alice_lan.is_listen_permitted(None, 8000));
        assert!(alice_lan.is_listen_permitted(Some("127.0.0.1"), 9000));
        assert!(!alice_lan.is_listen_permitted(Some("0.0.0.0"), 9000));
        assert!(alice_lan.is_env_accepted("LC_CTYPE"));
        assert!(!alice_lan.is_env_accepted("PATH"));

        // 3. Alice from negated IP 10.0.0.99 skips block #2, hits block #3 (!root -> max_sessions = 5)
        let alice_neg = cfg.resolve_for_login("alice", &["sshusers"], "10.0.0.99".parse().unwrap());
        assert!(alice_neg.login_allowed);
        assert!(!alice_neg.password_authentication);
        assert_eq!(alice_neg.allow_udp_forwarding, AllowForwarding::Local);
        assert_eq!(alice_neg.max_sessions, 5);

        // 4. Bob from 10.1.2.3 allowed via bob@10.0.0.0/8, Bob from 198.51.100.1 denied!
        assert!(
            cfg.resolve_for_login("bob", &["sshusers"], "10.1.2.3".parse().unwrap())
                .login_allowed
        );
        assert!(
            !cfg.resolve_for_login("bob", &["sshusers"], "198.51.100.1".parse().unwrap())
                .login_allowed
        );

        // 5. DenyUsers and DenyGroups beat AllowUsers/AllowGroups
        assert!(
            !cfg.resolve_for_login("mallory", &["sshusers"], "10.0.0.5".parse().unwrap())
                .login_allowed
        );
        assert!(
            !cfg.resolve_for_login("alice", &["sshusers", "banned"], "10.0.0.5".parse().unwrap())
                .login_allowed
        );

        // 6. Root login check
        let root_eff = cfg.resolve_for_login("root", &["wheel"], "10.0.0.5".parse().unwrap());
        assert!(root_eff.login_allowed); // prohibit-password permits pubkey login
        assert!(!root_eff.allows_password_for("root"));
        assert_eq!(root_eff.max_sessions, 10); // did NOT match `!root`

        // 7. Dump effective output
        let dump = alice_lan.dump_effective();
        assert!(dump.contains("listenaddress 0.0.0.0:2222\n"));
        assert!(dump.contains("maxstartups 10:30:100\n"));
        assert!(dump.contains("requirepostquantum yes\n"));
        assert!(dump.contains("subsystem sftp internal-sftp\n"));
    }

    #[test]
    fn parses_openssh_sshd_config_with_match_and_include() {
        let dir = make_temp_dir("sshd");
        let dropin_dir = dir.join("sshd_config.d");
        std::fs::create_dir_all(&dropin_dir).unwrap();

        std::fs::write(
            dropin_dir.join("10-hardening.conf"),
            r#"
PermitRootLogin no
PasswordAuthentication no
PubkeyAuthentication yes
MaxAuthTries 3
"#,
        )
        .unwrap();

        let main_path = dir.join("sshd_config");
        std::fs::write(
            &main_path,
            r#"
Include sshd_config.d/*.conf
Port 2222
ListenAddress 127.0.0.1
ListenAddress [::1]:2223
HostKey /etc/ssh/ssh_host_ed25519_key
AuthorizedKeysFile .ssh/authorized_keys
AllowTcpForwarding local
AllowAgentForwarding no
GatewayPorts clientspecified
X11Forwarding yes
X11DisplayOffset 12
PermitTunnel ethernet
MaxStartups 15:40:80
PerSourceMaxStartups 6
LoginGraceTime 1m30s
PerSourcePenalties crash:120 authfail:10 min:20 max:300 overflow:permissive
PerSourcePenaltyExemptList 127.0.0.1/32,::1/128
Subsystem sftp internal-sftp
AllowUsers ops admin root

Match Group admins Address 10.0.0.0/8,!10.0.0.1
    AllowTcpForwarding yes
    AllowAgentForwarding yes

Match !User admin
    PermitTTY no
"#,
        )
        .unwrap();

        let cfg = ServerConfig::from_sshd_config_file(&main_path).unwrap();
        cfg.validate().unwrap();

        assert_eq!(
            cfg.listen_addrs,
            vec![
                "127.0.0.1:2222".parse::<SocketAddr>().unwrap(),
                "[::1]:2223".parse::<SocketAddr>().unwrap(),
            ]
        );
        assert_eq!(cfg.permit_root_login, PermitRootLogin::No);
        assert!(!cfg.password_authentication);
        assert_eq!(cfg.max_auth_tries, 3);
        assert_eq!(cfg.login_grace_time_secs, 90);
        assert_eq!(cfg.max_startups_per_ip, 6);
        assert_eq!(cfg.per_source_penalties.crash_secs, 120);
        assert_eq!(cfg.per_source_penalties.authfail_secs, 10);
        assert_eq!(
            cfg.per_source_penalties.overflow_mode,
            PenaltyOverflowMode::Permissive
        );

        let admin_eff = cfg.resolve_for_login("admin", &["admins"], "10.0.0.5".parse().unwrap());
        assert!(admin_eff.login_allowed);
        assert_eq!(admin_eff.allow_tcp_forwarding, AllowForwarding::Yes);
        assert!(admin_eff.allow_agent_forwarding);
        assert!(admin_eff.permit_tty);

        let ops_eff = cfg.resolve_for_login("ops", &["users"], "10.0.0.5".parse().unwrap());
        assert!(ops_eff.login_allowed);
        assert_eq!(ops_eff.allow_tcp_forwarding, AllowForwarding::Local);
        assert!(!ops_eff.permit_tty); // matched `Match !User admin`

        let root_eff = cfg.resolve_for_login("root", &["wheel"], "10.0.0.5".parse().unwrap());
        assert!(!root_eff.login_allowed); // PermitRootLogin no

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn validation_catches_invalid_server_configs() {
        let cfg = ServerConfig {
            udp_enabled: false,
            tcp_enabled: false,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());

        let cfg = ServerConfig {
            authorized_keys_command: Some("/usr/bin/fetch-keys".into()),
            authorized_keys_command_user: None,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());

        let cfg = ServerConfig {
            per_source_penalty_exempt_list: vec!["10.0.0.0/99".into()],
            ..Default::default()
        };
        assert!(cfg.validate().is_err());

        let cfg = ServerConfig {
            ssh3_url_path: "no-leading-slash".into(),
            ..Default::default()
        };
        assert!(cfg.validate().is_err());

        let mut cfg = ServerConfig::default();
        cfg.match_blocks.push(ServerMatchBlock::default());
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn parses_sshd_t_c_connection_spec() {
        let ctx = parse_sshd_connection_spec("user=alice,addr=10.2.3.4,group=wheel,group=ops").unwrap();
        assert_eq!(ctx.user, "alice");
        assert_eq!(ctx.addr, "10.2.3.4".parse::<IpAddr>().unwrap());
        assert_eq!(ctx.groups, vec!["wheel", "ops"]);
    }

    #[test]
    fn toml_roundtrip_ipv6_cidr_and_none_clearing_in_match() {
        let default_cfg = ServerConfig::default();
        default_cfg.validate().unwrap();
        let serialized = toml::to_string(&default_cfg).unwrap();
        let reparsed = ServerConfig::from_toml_str(&serialized).unwrap();
        assert_eq!(default_cfg, reparsed);

        let global_dump = default_cfg.dump_effective();
        assert!(global_dump.contains("permitrootlogin prohibit-password\n"));
        assert!(global_dump.contains("ssh3urlpath /ssh3-term\n"));

        let toml_cfg = r#"
force_command = "/usr/bin/restricted"
chroot_directory = "/srv/jail"
banner = "/etc/issue.net"
permit_root_login = "forced-commands-only"
per_source_penalty_exempt_list = ["2001:db8::/32", "10.0.0.0/8"]

[max_startups]
start = 12
rate = 25
full = 80

[[match]]
group = ["admins"]
address = ["2001:db8::/32", "!2001:db8::bad"]
force_command = "none"
chroot_directory = "none"
banner = "none"
"#;
        let cfg = ServerConfig::from_toml_str(toml_cfg).unwrap();
        cfg.validate().unwrap();
        assert_eq!(cfg.permit_root_login, PermitRootLogin::ForcedCommandsOnly);
        assert_eq!(
            cfg.max_startups,
            MaxStartups {
                start: 12,
                rate: 25,
                full: 80
            }
        );

        let admin_v6 = cfg.resolve_for_login("ops", &["admins"], "2001:db8::1".parse().unwrap());
        assert!(admin_v6.force_command.is_none());
        assert!(admin_v6.chroot_directory.is_none());
        assert!(admin_v6.banner.is_none());
        assert!(admin_v6.is_penalty_exempt("2001:db8::1".parse().unwrap()));
        // IPv4-mapped IPv6 matches IPv4 exempt CIDR!
        assert!(admin_v6.is_penalty_exempt("::ffff:10.1.2.3".parse().unwrap()));

        let admin_bad_v6 =
            cfg.resolve_for_login("ops", &["admins"], "2001:db8::bad".parse().unwrap());
        assert_eq!(
            admin_bad_v6.force_command.as_deref(),
            Some("/usr/bin/restricted")
        );
        assert_eq!(
            admin_bad_v6.chroot_directory,
            Some(PathBuf::from("/srv/jail"))
        );
        assert_eq!(admin_bad_v6.banner, Some(PathBuf::from("/etc/issue.net")));

        // Integer MaxStartups shorthand in TOML
        let int_ms = ServerConfig::from_toml_str("max_startups = 48\n").unwrap();
        assert_eq!(
            int_ms.max_startups,
            MaxStartups {
                start: 48,
                rate: 100,
                full: 48
            }
        );
    }

    #[test]
    fn zero_rtt_challenge_pool_config_toml_sshd_and_validation() {
        let def = ServerConfig::default();
        assert_eq!(def.zero_rtt_sibling_window_ms, 2_000);
        assert_eq!(def.zero_rtt_challenge_pool_size, 16);
        def.validate().unwrap();
        let dump = def.dump_effective();
        assert!(dump.contains("zerorttsiblingwindowms 2000\n"));
        assert!(dump.contains("zerorttchallengepoolsize 16\n"));

        // TOML overrides
        let toml_cfg = ServerConfig::from_toml_str(
            "zero_rtt_sibling_window_ms = 3500\nzero_rtt_challenge_pool_size = 32\n",
        )
        .unwrap();
        toml_cfg.validate().unwrap();
        assert_eq!(toml_cfg.zero_rtt_sibling_window_ms, 3_500);
        assert_eq!(toml_cfg.zero_rtt_challenge_pool_size, 32);
        let eff = toml_cfg.resolve_for_login("alice", &[], "127.0.0.1".parse().unwrap());
        assert_eq!(eff.zero_rtt_sibling_window_ms, 3_500);
        assert_eq!(eff.zero_rtt_challenge_pool_size, 32);

        // OpenSSH sshd_config directives (first-match-wins)
        let sshd_cfg = ServerConfig::from_sshd_config_str(
            "ZeroRttSiblingWindowMs 750\nZeroRttSiblingWindowMs 5000\nZeroRttChallengePoolSize 24\n",
        )
        .unwrap();
        sshd_cfg.validate().unwrap();
        assert_eq!(sshd_cfg.zero_rtt_sibling_window_ms, 750);
        assert_eq!(sshd_cfg.zero_rtt_challenge_pool_size, 24);

        // Bounds validation: sibling window 100..=10_000, pool size 1..=64
        let bad = ServerConfig {
            zero_rtt_sibling_window_ms: 99,
            ..Default::default()
        };
        assert!(bad.validate().is_err());

        let bad = ServerConfig {
            zero_rtt_sibling_window_ms: 10_001,
            ..Default::default()
        };
        assert!(bad.validate().is_err());

        let bad = ServerConfig {
            zero_rtt_challenge_pool_size: 0,
            ..Default::default()
        };
        assert!(bad.validate().is_err());

        let bad = ServerConfig {
            zero_rtt_challenge_pool_size: 65,
            ..Default::default()
        };
        assert!(bad.validate().is_err());
    }

    #[test]
    fn relay_and_rich_transport_obey_match_policy() {
        let cfg = ServerConfig::from_sshd_config_str(
            "PermitRichTransport no\nMatch User alice\n PermitBulkRelay yes\n RelayCustodyRamMb 4\n PermitRichTransport yes\n",
        ).unwrap();
        let ip = "127.0.0.1".parse().unwrap();
        let alice = cfg.resolve_for_login("alice", &[], ip);
        let bob = cfg.resolve_for_login("bob", &[], ip);
        assert!(alice.permit_bulk_relay && alice.permit_rich_transport);
        assert_eq!(alice.relay_custody_ram_mb, 4);
        assert!(!bob.permit_bulk_relay && !bob.permit_rich_transport);
        assert!(ServerConfig::from_sshd_config_str("RelayCustodyRamMb 0").unwrap().validate().is_err());
    }
}
