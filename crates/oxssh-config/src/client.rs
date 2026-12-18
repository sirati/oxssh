//! OpenSSH-compatible client configuration parser and resolver (`ssh_config`)
//! with full OxSSH transport/session/UDP extensions.
//!
//! Resolution follows OpenSSH first-match-wins precedence:
//! CLI flags > `-o` options > `-F <file>` (or `~/.config/oxssh/config` >
//! `~/.ssh/config` > `/etc/ssh/ssh_config`) > defaults.

mod openssh;
#[cfg(test)]
mod openssh_tests;
pub use openssh::unsupported_options;
use openssh::{ALGORITHMS, check_trust_options, split_config_tokens};

pub use crate::forward::{
    ForwardFlag, format_forward_endpoint, format_forward_spec, parse_config_forward,
    parse_dynamic_forward, parse_forward_flag, parse_forward_spec, parse_stdio_forward,
    parse_tunnel_device,
};
use crate::forward::parse_forward_spec_with_meta;
use crate::pattern::{
    match_pattern_list, match_wildcard, parse_bool_option, parse_ssh_duration,
    split_keyword_and_rest, unquote_single_value,
};
pub use crate::tokens::{TokenContext, expand_path_tokens, expand_tilde, expand_tokens};
use crate::tokens::{
    detect_local_hostname, detect_local_uid, detect_local_user, expand_hostname_tokens,
};
use oxssh_core::{
    DEFAULT_BULK_RAM_MB, DEFAULT_OXSSH_PORT, DEFAULT_UDPMUX_LINKS, ForwardEndpoint, ForwardSpec,
    MAX_REDUNDANCY_FACTOR, OxError, Result, TransportMode, paths,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};

/// Maximum recursive `Include` nesting depth (cycle + depth DoS protection).
pub const MAX_INCLUDE_DEPTH: usize = 16;

/// Default SSH3 HTTP/3 endpoint URL path.
pub const DEFAULT_SSH3_URL_PATH: &str = "/ssh3-term";

/// `CanonicalizeHostname` setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum CanonicalizeHostname {
    #[default]
    No,
    Yes,
    Always,
}

impl fmt::Display for CanonicalizeHostname {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::No => "no",
            Self::Yes => "yes",
            Self::Always => "always",
        })
    }
}

/// `IdentityAgent` setting.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum IdentityAgent {
    #[default]
    Default,
    Disabled,
    SshAuthSock,
    Path(PathBuf),
}

impl fmt::Display for IdentityAgent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Default => f.write_str("default"),
            Self::Disabled => f.write_str("none"),
            Self::SshAuthSock => f.write_str("SSH_AUTH_SOCK"),
            Self::Path(p) => write!(f, "{}", p.display()),
        }
    }
}

/// `ForwardAgent` setting (`no`, `yes`, socket path, or `$ENV`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ForwardAgent {
    #[default]
    No,
    Yes,
    Path(PathBuf),
    EnvVar(String),
}

impl fmt::Display for ForwardAgent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::No => f.write_str("no"),
            Self::Yes => f.write_str("yes"),
            Self::Path(p) => write!(f, "{}", p.display()),
            Self::EnvVar(v) => write!(f, "${v}"),
        }
    }
}

/// `RequestTTY` setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum RequestTty {
    No,
    Yes,
    Force,
    #[default]
    Auto,
}

impl fmt::Display for RequestTty {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::No => "no",
            Self::Yes => "yes",
            Self::Force => "force",
            Self::Auto => "auto",
        })
    }
}

/// `StrictHostKeyChecking` setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum StrictHostKeyChecking {
    Yes,
    No,
    #[default]
    Ask,
    AcceptNew,
    Off,
}

impl fmt::Display for StrictHostKeyChecking {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Yes => "yes",
            Self::No => "no",
            Self::Ask => "ask",
            Self::AcceptNew => "accept-new",
            Self::Off => "off",
        })
    }
}

/// `ControlMaster` setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ControlMaster {
    #[default]
    No,
    Yes,
    Ask,
    Auto,
    AutoAsk,
}

impl fmt::Display for ControlMaster {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::No => "no",
            Self::Yes => "yes",
            Self::Ask => "ask",
            Self::Auto => "auto",
            Self::AutoAsk => "autoask",
        })
    }
}

/// `ControlPersist` setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ControlPersist {
    #[default]
    No,
    Yes,
    Seconds(u64),
}

impl fmt::Display for ControlPersist {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::No => f.write_str("no"),
            Self::Yes => f.write_str("yes"),
            Self::Seconds(s) => write!(f, "{s}"),
        }
    }
}

/// `EscapeChar` setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EscapeChar {
    None,
    Char(u8),
}

impl Default for EscapeChar {
    fn default() -> Self {
        Self::Char(b'~')
    }
}

impl fmt::Display for EscapeChar {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("none"),
            Self::Char(b) if *b < 0x20 => write!(f, "^{}", (*b + 64) as char),
            Self::Char(b) => write!(f, "{}", *b as char),
        }
    }
}

/// `AddressFamily` setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum AddressFamily {
    #[default]
    Any,
    Inet,
    Inet6,
}

impl fmt::Display for AddressFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Any => "any",
            Self::Inet => "inet",
            Self::Inet6 => "inet6",
        })
    }
}

/// `PubkeyAuthentication` setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum PubkeyAuthentication {
    No,
    #[default]
    Yes,
    Unbound,
    HostBound,
}

impl fmt::Display for PubkeyAuthentication {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::No => "no",
            Self::Yes => "yes",
            Self::Unbound => "unbound",
            Self::HostBound => "host-bound",
        })
    }
}

/// `Tunnel` client option.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum TunnelOption {
    #[default]
    No,
    Yes,
    PointToPoint,
    Ethernet,
}

impl fmt::Display for TunnelOption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::No => "no",
            Self::Yes => "yes",
            Self::PointToPoint => "point-to-point",
            Self::Ethernet => "ethernet",
        })
    }
}

/// `TunnelDevice` specification (`local:remote`, where `None` means `any`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TunnelDeviceSpec {
    pub local: Option<u32>,
    pub remote: Option<u32>,
}

impl fmt::Display for TunnelDeviceSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let fmt_unit = |u: Option<u32>| match u {
            Some(n) => n.to_string(),
            None => "any".to_string(),
        };
        write!(f, "{}:{}", fmt_unit(self.local), fmt_unit(self.remote))
    }
}

/// `ObscureKeystrokeTiming` setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ObscureKeystrokeTiming {
    No,
    #[default]
    Yes,
    IntervalMs(u32),
}

impl fmt::Display for ObscureKeystrokeTiming {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::No => f.write_str("no"),
            Self::Yes => f.write_str("yes"),
            Self::IntervalMs(ms) => write!(f, "interval:{ms}"),
        }
    }
}

/// `SessionType` setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum SessionType {
    None,
    Subsystem,
    #[default]
    Default,
}

impl fmt::Display for SessionType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::None => "none",
            Self::Subsystem => "subsystem",
            Self::Default => "default",
        })
    }
}

/// `LogLevel` setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum LogLevel {
    Quiet,
    Fatal,
    Error,
    #[default]
    Info,
    Verbose,
    Debug,
    Debug1,
    Debug2,
    Debug3,
}

impl fmt::Display for LogLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Quiet => "QUIET",
            Self::Fatal => "FATAL",
            Self::Error => "ERROR",
            Self::Info => "INFO",
            Self::Verbose => "VERBOSE",
            Self::Debug => "DEBUG",
            Self::Debug1 => "DEBUG1",
            Self::Debug2 => "DEBUG2",
            Self::Debug3 => "DEBUG3",
        })
    }
}

/// `AddKeysToAgent` setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum AddKeysToAgent {
    #[default]
    No,
    Yes,
    Ask,
    Confirm,
    ConfirmTimeout(u64),
    Timeout(u64),
}

impl fmt::Display for AddKeysToAgent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::No => f.write_str("no"),
            Self::Yes => f.write_str("yes"),
            Self::Ask => f.write_str("ask"),
            Self::Confirm => f.write_str("confirm"),
            Self::ConfirmTimeout(s) => write!(f, "confirm {s}"),
            Self::Timeout(s) => write!(f, "{s}"),
        }
    }
}

/// OxSSH adaptive packet duplication mode (`RedundancyMode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum RedundancyMode {
    #[default]
    Auto,
    Fixed(u8),
}

impl fmt::Display for RedundancyMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => f.write_str("auto"),
            Self::Fixed(n) => write!(f, "{n}"),
        }
    }
}

/// Default `ShellAssistMaxHistory` cap (1,000 recent commands).
pub const DEFAULT_SHELL_ASSIST_MAX_HISTORY: usize = 1000;
/// Default `PredictThresholdMs` RTT threshold for `PredictiveEcho auto`.
pub const DEFAULT_PREDICT_THRESHOLD_MS: u32 = 30;

/// Opt-in double-sided virtual terminal screen diff mode (`ScreenDiff`).
/// Defaults strictly to `No` on the client; server always supports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ScreenDiffMode {
    #[default]
    No,
    Auto,
    Yes,
}

impl fmt::Display for ScreenDiffMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::No => f.write_str("no"),
            Self::Auto => f.write_str("auto"),
            Self::Yes => f.write_str("yes"),
        }
    }
}

/// Opt-in client speculative local echo prediction mode (`PredictiveEcho`).
/// Defaults strictly to `No` on the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum PredictiveEchoConfigMode {
    #[default]
    No,
    Auto,
    Yes,
}

impl fmt::Display for PredictiveEchoConfigMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::No => f.write_str("no"),
            Self::Auto => f.write_str("auto"),
            Self::Yes => f.write_str("yes"),
        }
    }
}

/// Multipath split-tunneling & dual-stack / multi-target bonding policy (`Multipath`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum MultipathMode {
    /// Race IPv4 + IPv6 + all configured targets; bond responding sibling paths; prefer fastest
    /// when one dominates and split proportionally (e.g. 50/50) when paths are balanced.
    #[default]
    Auto,
    /// Single winning path only (still races IPv4 + IPv6 + targets, closes losers).
    Off,
    /// Bond sibling paths for instant failover, route traffic strictly on fastest healthy path.
    FastestOnly,
    /// Split traffic evenly across all healthy bonded paths.
    EqualSplit,
}

impl fmt::Display for MultipathMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => f.write_str("auto"),
            Self::Off => f.write_str("no"),
            Self::FastestOnly => f.write_str("fastest"),
            Self::EqualSplit => f.write_str("split"),
        }
    }
}

/// Dual UDP + TCP (`QMUX`) companion & automatic UDP-blocked failover mode (`TcpCompanion`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum TcpCompanionMode {
    /// Automatically race TCP `QMUX` on UDP-blocked networks and maintain a warm companion
    /// TCP `QMUX` path alongside active UDP QUIC sessions when the server's TCP port is reachable.
    #[default]
    Auto,
    /// Always enable TCP `QMUX` racing & companion path alongside UDP QUIC.
    Yes,
    /// Disable TCP `QMUX` companion path and `Auto` TCP `QMUX` fallback.
    No,
}

impl fmt::Display for TcpCompanionMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => f.write_str("auto"),
            Self::Yes => f.write_str("yes"),
            Self::No => f.write_str("no"),
        }
    }
}

/// Single jump hop parsed from `ProxyJump` / `-J`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JumpHost {
    pub user: Option<String>,
    pub host: String,
    pub port: Option<u16>,
}

impl fmt::Display for JumpHost {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(u) = &self.user {
            write!(f, "{u}@")?;
        }
        if self.host.contains(':') && !self.host.starts_with('[') {
            write!(f, "[{}]", self.host)?;
        } else {
            f.write_str(&self.host)?;
        }
        if let Some(p) = self.port {
            write!(f, ":{p}")?;
        }
        Ok(())
    }
}

/// Parses a `ProxyJump` comma-separated list of `[user@]host[:port]` entries (or `"none"`).
pub fn parse_jump_hosts(raw: &str) -> Result<Vec<JumpHost>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
        return Ok(Vec::new());
    }
    let mut jumps = Vec::new();
    for entry in trimmed.split(',') {
        let item = entry.trim();
        if item.is_empty() {
            return Err(OxError::Config(format!("empty jump host in '{raw}'")));
        }
        let item = item.strip_prefix("ssh://").unwrap_or(item);
        let (user, host_port) = if let Some((u, rest)) = item.split_once('@') {
            if u.is_empty() {
                return Err(OxError::Config(format!("empty user in jump host '{item}'")));
            }
            (Some(u.to_string()), rest)
        } else {
            (None, item)
        };

        let (host, port) = if let Some(after_open) = host_port.strip_prefix('[') {
            let Some((h, rest)) = after_open.split_once(']') else {
                return Err(OxError::Config(format!(
                    "unclosed bracket in jump host '{item}'"
                )));
            };
            let port = if let Some(p_str) = rest.strip_prefix(':') {
                Some(
                    p_str
                        .parse::<u16>()
                        .map_err(|_| OxError::Config(format!("invalid port in jump host '{item}'")))?,
                )
            } else if rest.is_empty() {
                None
            } else {
                return Err(OxError::Config(format!("invalid jump host '{item}'")));
            };
            (h.to_string(), port)
        } else if let Some((h, p_str)) = host_port.rsplit_once(':') {
            let p = p_str
                .parse::<u16>()
                .map_err(|_| OxError::Config(format!("invalid port in jump host '{item}'")))?;
            (h.to_string(), Some(p))
        } else {
            (host_port.to_string(), None)
        };

        if host.is_empty() {
            return Err(OxError::Config(format!("missing host in jump host '{item}'")));
        }
        jumps.push(JumpHost { user, host, port });
    }
    Ok(jumps)
}

/// DNS resolver abstraction used by `CanonicalizeHostname`.
pub trait HostnameResolver {
    /// Returns `true` if `hostname` resolves to at least one address.
    fn resolves(&self, hostname: &str) -> bool;
}

/// Default resolver backed by the operating system resolver (`ToSocketAddrs`).
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemHostnameResolver;

impl HostnameResolver for SystemHostnameResolver {
    fn resolves(&self, hostname: &str) -> bool {
        (hostname, 0u16)
            .to_socket_addrs()
            .map(|mut it| it.next().is_some())
            .unwrap_or(false)
    }
}

/// Dedicated CLI flag overrides that take highest precedence (above `-o` and config files).
#[derive(Debug, Clone, Default)]
pub struct CliOverrides {
    pub user: Option<String>,
    pub port: Option<u16>,
    pub identity_files: Vec<String>,
    pub local_forwards: Vec<ForwardSpec>,
    pub remote_forwards: Vec<ForwardSpec>,
    pub dynamic_forwards: Vec<ForwardSpec>,
    pub stdio_forward: Option<ForwardSpec>,
    pub proxy_jump: Option<Vec<JumpHost>>,
    pub forward_agent: Option<ForwardAgent>,
    pub forward_x11: Option<bool>,
    pub forward_x11_trusted: Option<bool>,
    pub request_tty: Option<RequestTty>,
    pub address_family: Option<AddressFamily>,
    pub bind_address: Option<String>,
    pub bind_interface: Option<String>,
    pub compression: Option<bool>,
    pub escape_char: Option<EscapeChar>,
    pub control_master: Option<ControlMaster>,
    pub control_path: Option<Option<String>>,
    pub fork_after_authentication: Option<bool>,
    pub stdin_null: Option<bool>,
    pub session_type: Option<SessionType>,
    pub gateway_ports: Option<bool>,
    pub log_level: Option<LogLevel>,
    pub tunnel: Option<TunnelOption>,
    pub tunnel_device: Option<TunnelDeviceSpec>,
    pub batch_mode: Option<bool>,
    pub transport_mode: Option<TransportMode>,
    pub quic_port: Option<u16>,
    pub udpmux_links: Option<usize>,
    pub redundancy_mode: Option<RedundancyMode>,
    pub persist_session: Option<bool>,
    pub restore_session: Option<Option<String>>,
    pub zero_rtt: Option<bool>,
    pub url_path: Option<String>,
    pub screen_diff: Option<ScreenDiffMode>,
    pub predictive_echo: Option<PredictiveEchoConfigMode>,
    pub predict_underline: Option<bool>,
    pub predict_threshold_ms: Option<u32>,
    pub shell_assist: Option<bool>,
    pub shell_assist_max_history: Option<usize>,
    pub nested_terminal_passthrough: Option<bool>,
    pub alt_hostnames: Vec<String>,
    pub multipath: Option<MultipathMode>,
    pub require_post_quantum: Option<bool>,
    pub tcp_companion: Option<TcpCompanionMode>,
    pub rich_transport_fd: Option<i32>,
    pub bulk_ram_mb: Option<u32>,
}

/// Fully resolved client configuration for a single target host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedHostConfig {
    /// Original target host argument passed by the caller (`%n`).
    pub original_host: String,
    /// Resolved remote hostname (`%h`).
    pub hostname: String,
    /// Resolved remote username (`%r`).
    pub user: String,
    /// Resolved remote port (`%p`).
    pub port: u16,
    /// Expanded identity file paths.
    pub identity_files: Vec<PathBuf>,
    /// Expanded certificate file paths.
    pub certificate_files: Vec<PathBuf>,
    /// Identity agent configuration.
    pub identity_agent: IdentityAgent,
    /// Use only explicitly configured identities.
    pub identities_only: bool,
    /// Agent forwarding setting.
    pub forward_agent: ForwardAgent,
    /// Local port/UDP/Unix forwards (`-L`, `LocalForward`, `UdpLocalForward`).
    pub local_forwards: Vec<ForwardSpec>,
    /// Remote port/UDP/Unix/reverse-SOCKS forwards (`-R`, `RemoteForward`, `UdpRemoteForward`).
    pub remote_forwards: Vec<ForwardSpec>,
    /// Dynamic SOCKS5 forwards (`-D`, `DynamicForward`).
    pub dynamic_forwards: Vec<ForwardSpec>,
    /// Stdio forward (`-W`) if provided via CLI.
    pub stdio_forward: Option<ForwardSpec>,
    /// `ClearAllForwardings`.
    pub clear_all_forwardings: bool,
    /// `GatewayPorts`.
    pub gateway_ports: bool,
    /// `ExitOnForwardFailure`.
    pub exit_on_forward_failure: bool,
    /// `ProxyJump` hop chain.
    pub proxy_jump: Vec<JumpHost>,
    /// `ProxyCommand` (token-expanded).
    pub proxy_command: Option<String>,
    /// `RequestTTY`.
    pub request_tty: RequestTty,
    /// `RemoteCommand` (token-expanded).
    pub remote_command: Option<String>,
    /// `LocalCommand` (token-expanded).
    pub local_command: Option<String>,
    /// `PermitLocalCommand`.
    pub permit_local_command: bool,
    /// `SendEnv` variable name patterns.
    pub send_env: Vec<String>,
    /// `SetEnv` key=value pairs.
    pub set_env: Vec<(String, String)>,
    /// `StrictHostKeyChecking`.
    pub strict_host_key_checking: StrictHostKeyChecking,
    /// `UserKnownHostsFile` expanded paths.
    pub user_known_hosts_files: Vec<PathBuf>,
    /// `GlobalKnownHostsFile` expanded paths.
    pub global_known_hosts_files: Vec<PathBuf>,
    /// `HashKnownHosts`.
    pub hash_known_hosts: bool,
    /// `HostKeyAlias`.
    pub host_key_alias: Option<String>,
    /// `ControlMaster`.
    pub control_master: ControlMaster,
    /// `ControlPath` (token- and tilde-expanded).
    pub control_path: Option<PathBuf>,
    /// `ControlPersist`.
    pub control_persist: ControlPersist,
    /// `EscapeChar`.
    pub escape_char: EscapeChar,
    /// `AddressFamily`.
    pub address_family: AddressFamily,
    /// `BindAddress`.
    pub bind_address: Option<String>,
    /// `BindInterface`.
    pub bind_interface: Option<String>,
    /// `ConnectTimeout` in seconds.
    pub connect_timeout_secs: Option<u64>,
    /// `ConnectionAttempts`.
    pub connection_attempts: u32,
    /// `ServerAliveInterval` in seconds (`0` disables).
    pub server_alive_interval_secs: u64,
    /// `ServerAliveCountMax`.
    pub server_alive_count_max: u32,
    /// `BatchMode`.
    pub batch_mode: bool,
    /// `PasswordAuthentication`.
    pub password_authentication: bool,
    /// `PubkeyAuthentication`.
    pub pubkey_authentication: PubkeyAuthentication,
    /// `KbdInteractiveAuthentication`.
    pub kbd_interactive_authentication: bool,
    /// `ForwardX11`.
    pub forward_x11: bool,
    /// `ForwardX11Trusted`.
    pub forward_x11_trusted: bool,
    /// `ForwardX11Timeout` in seconds.
    pub forward_x11_timeout_secs: u64,
    /// `XAuthLocation`.
    pub xauth_location: PathBuf,
    /// `Tunnel`.
    pub tunnel: TunnelOption,
    /// `TunnelDevice`.
    pub tunnel_device: TunnelDeviceSpec,
    /// `Compression`.
    pub compression: bool,
    /// `ObscureKeystrokeTiming`.
    pub obscure_keystroke_timing: ObscureKeystrokeTiming,
    /// `StreamLocalBindMask` (octal umask, default `0o0177`).
    pub stream_local_bind_mask: u32,
    /// `StreamLocalBindUnlink`.
    pub stream_local_bind_unlink: bool,
    /// `ForkAfterAuthentication`.
    pub fork_after_authentication: bool,
    /// `StdinNull`.
    pub stdin_null: bool,
    /// `SessionType`.
    pub session_type: SessionType,
    /// `Tag`.
    pub tag: Option<String>,
    /// `LogLevel`.
    pub log_level: LogLevel,
    /// `IgnoreUnknown` patterns.
    pub ignore_unknown: Vec<String>,
    /// `RefuseConnection`.
    pub refuse_connection: bool,
    /// `AddKeysToAgent`.
    pub add_keys_to_agent: AddKeysToAgent,
    /// `CanonicalizeHostname`.
    pub canonicalize_hostname: CanonicalizeHostname,
    /// `CanonicalDomains`.
    pub canonical_domains: Vec<String>,
    /// `CanonicalizeMaxDots`.
    pub canonicalize_max_dots: u32,
    /// `CanonicalizeFallbackLocal`.
    pub canonicalize_fallback_local: bool,
    /// OxSSH `TransportMode`.
    pub transport_mode: TransportMode,
    /// OxSSH `QuicPort` (defaults to `port` when `None`).
    pub quic_port: Option<u16>,
    /// OxSSH `UdpMuxLinks` (default 20).
    pub udpmux_links: usize,
    /// OxSSH `RedundancyMode` (`auto|1|2|3`).
    pub redundancy_mode: RedundancyMode,
    /// OxSSH `PersistSession`.
    pub persist_session: bool,
    /// `true` when `PersistSession` was explicitly configured (via config, `-o`, or CLI).
    pub persist_session_explicit: bool,
    /// OxSSH `RestoreSession` (session ID, name, or `"auto"`).
    pub restore_session: Option<String>,
    /// OxSSH `ZeroRtt`.
    pub zero_rtt: bool,
    /// `true` when `ZeroRtt` was explicitly configured (via config, `-o`, or `--no-zero-rtt`).
    pub zero_rtt_explicit: bool,
    /// OxSSH `UrlPath` (SSH3 HTTP/3 endpoint path).
    pub url_path: String,
    /// OxSSH opt-in `ScreenDiff` (`no` default | `auto` | `yes`).
    pub screen_diff: ScreenDiffMode,
    /// OxSSH opt-in `PredictiveEcho` (`no` default | `auto` | `yes`).
    pub predictive_echo: PredictiveEchoConfigMode,
    /// OxSSH `PredictUnderline` (`yes` default).
    pub predict_underline: bool,
    /// OxSSH `PredictThresholdMs` (default `30` ms).
    pub predict_threshold_ms: u32,
    /// OxSSH opt-in `ShellAssist` (`no` default).
    pub shell_assist: bool,
    /// OxSSH `ShellAssistMaxHistory` (default `1000`).
    pub shell_assist_max_history: usize,
    /// OxSSH opt-in `NestedTerminalPassthrough` (`no` default; requires both outer & inner opt-in).
    pub nested_terminal_passthrough: bool,
    /// OxSSH multi-target alias `HostNames` / `AltHostName` extra endpoints dialed in parallel.
    pub alt_hostnames: Vec<String>,
    /// OxSSH `Multipath` (`auto` default | `no` | `fastest` | `split`).
    pub multipath: MultipathMode,
    /// OxSSH `RequirePostQuantum` (`no` default; enforces PQ-only TLS 1.3 and SSHv2 KEX).
    pub require_post_quantum: bool,
    /// OxSSH `TcpCompanion` (`auto` default | `yes` | `no`).
    pub tcp_companion: TcpCompanionMode,
    /// OxSSH opt-in `TrustedProxyJump <pattern> yes|no` rules (strictly OFF by default).
    pub trusted_proxy_jump: Vec<(String, bool)>,
    /// OxSSH `-oRichTransportFd=N` inherited Unix socket fd (`>= 3`) for `OxAppTransport v1`.
    pub rich_transport_fd: Option<i32>,
    /// OxSSH `BulkRamMb` per-transfer receive RAM budget in MiB (default `16`).
    pub bulk_ram_mb: u32,
    pub sftp_bulk: bool,
    pub sftp_bulk_auto: bool,
    /// Additional standard OpenSSH compatibility directives (e.g. `ciphers`, `kexalgorithms`).
    pub compat_options: BTreeMap<String, String>,
}

impl ResolvedHostConfig {
    /// Effective QUIC/UDP port (`quic_port` if set, otherwise `port`).
    pub fn effective_quic_port(&self) -> u16 {
        self.quic_port.unwrap_or(self.port)
    }

    /// Returns `true` only when an explicit `TrustedProxyJump` rule grants
    /// opt-in custody bulk relay trust to `jump_host` (first-match-wins; OFF by default).
    pub fn is_trusted_proxy_jump(&self, jump_host: &str) -> bool {
        for (pattern, trusted) in &self.trusted_proxy_jump {
            if match_wildcard(jump_host, pattern, true) {
                return *trusted;
            }
        }
        false
    }

    /// All target endpoints for this alias: primary `hostname` followed by any deduplicated
    /// `HostNames` / `AltHostName` entries.
    pub fn all_target_specs(&self) -> Vec<String> {
        let mut out = Vec::with_capacity(1 + self.alt_hostnames.len());
        out.push(self.hostname.clone());
        for alt in &self.alt_hostnames {
            if !alt.is_empty() && !out.iter().any(|existing| existing == alt) {
                out.push(alt.clone());
            }
        }
        out
    }
}

/// Builder and loader for resolving OpenSSH + OxSSH client configuration.
#[derive(Debug, Clone)]
pub struct ClientConfigLoader {
    config_file: Option<PathBuf>,
    oxssh_config_path: Option<PathBuf>,
    user_config_path: Option<PathBuf>,
    system_config_path: Option<PathBuf>,
    inline_configs: Vec<(PathBuf, String)>,
    cli_options: Vec<String>,
    cli_overrides: CliOverrides,
    local_user: Option<String>,
    local_uid: Option<u32>,
    local_hostname: Option<String>,
    home_dir: Option<PathBuf>,
    allow_match_exec: bool,
}

impl Default for ClientConfigLoader {
    fn default() -> Self {
        Self::new()
    }
}

impl ClientConfigLoader {
    /// Creates a loader using standard OxSSH and OpenSSH file locations:
    /// `~/.config/oxssh/config`, `~/.ssh/config`, and `/etc/ssh/ssh_config`.
    pub fn new() -> Self {
        Self {
            config_file: None,
            oxssh_config_path: Some(paths::config_dir().join("config")),
            user_config_path: Some(paths::ssh_dir().join("config")),
            system_config_path: Some(default_system_ssh_config_path()),
            inline_configs: Vec::new(),
            cli_options: Vec::new(),
            cli_overrides: CliOverrides::default(),
            local_user: None,
            local_uid: None,
            local_hostname: None,
            home_dir: None,
            allow_match_exec: true,
        }
    }

    /// Creates a loader with no default disk config files (useful for in-memory parsing/tests).
    pub fn empty() -> Self {
        Self {
            config_file: None,
            oxssh_config_path: None,
            user_config_path: None,
            system_config_path: None,
            inline_configs: Vec::new(),
            cli_options: Vec::new(),
            cli_overrides: CliOverrides::default(),
            local_user: None,
            local_uid: None,
            local_hostname: None,
            home_dir: None,
            allow_match_exec: true,
        }
    }

    /// Sets `-F <file>` (causes default oxssh/user/system config files to be skipped;
    /// `-F none` skips all config files).
    pub fn with_config_file(mut self, path: impl Into<PathBuf>) -> Self {
        self.config_file = Some(path.into());
        self
    }

    /// Overrides `~/.config/oxssh/config` path (or disables it with `None`).
    pub fn with_oxssh_config(mut self, path: Option<PathBuf>) -> Self {
        self.oxssh_config_path = path;
        self
    }

    /// Overrides `~/.ssh/config` path (or disables it with `None`).
    pub fn with_user_config(mut self, path: Option<PathBuf>) -> Self {
        self.user_config_path = path;
        self
    }

    /// Overrides `/etc/ssh/ssh_config` path (or disables it with `None`).
    pub fn with_system_config(mut self, path: Option<PathBuf>) -> Self {
        self.system_config_path = path;
        self
    }

    /// Appends an in-memory configuration text with an associated base directory for `Include`.
    pub fn with_inline_config(
        mut self,
        base_dir: impl Into<PathBuf>,
        content: impl Into<String>,
    ) -> Self {
        self.inline_configs.push((base_dir.into(), content.into()));
        self
    }

    /// Adds `-o Key=Value` option strings (evaluated in order before config files).
    pub fn with_cli_options<I, S>(mut self, opts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.cli_options.extend(opts.into_iter().map(Into::into));
        self
    }

    /// Sets dedicated CLI flag overrides (highest precedence).
    pub fn with_cli_overrides(mut self, overrides: CliOverrides) -> Self {
        self.cli_overrides = overrides;
        self
    }

    /// Overrides local username (`%u` / `Match localuser`).
    pub fn with_local_user(mut self, user: impl Into<String>) -> Self {
        self.local_user = Some(user.into());
        self
    }

    /// Overrides local UID (`%i`).
    pub fn with_local_uid(mut self, uid: u32) -> Self {
        self.local_uid = Some(uid);
        self
    }

    /// Overrides local hostname (`%l` / `%L`).
    pub fn with_local_hostname(mut self, host: impl Into<String>) -> Self {
        self.local_hostname = Some(host.into());
        self
    }

    /// Overrides home directory (`%d` / `~`).
    pub fn with_home_dir(mut self, home: impl Into<PathBuf>) -> Self {
        self.home_dir = Some(home.into());
        self
    }

    /// Enables or disables `Match exec` command execution.
    pub fn with_allow_match_exec(mut self, allow: bool) -> Self {
        self.allow_match_exec = allow;
        self
    }

    /// Resolves configuration for `target_host` using the system DNS resolver.
    pub fn resolve(&self, target_host: &str) -> Result<ResolvedHostConfig> {
        self.resolve_with_resolver(target_host, &SystemHostnameResolver)
    }

    /// Resolves configuration for `target_host` using a custom [`HostnameResolver`].
    pub fn resolve_with_resolver(
        &self,
        target_host: &str,
        resolver: &dyn HostnameResolver,
    ) -> Result<ResolvedHostConfig> {
        let env = EvalEnv {
            local_user: self.local_user.clone().unwrap_or_else(detect_local_user),
            local_uid: self.local_uid.unwrap_or_else(detect_local_uid),
            local_hostname: self
                .local_hostname
                .clone()
                .unwrap_or_else(detect_local_hostname),
            home_dir: self
                .home_dir
                .clone()
                .or_else(dirs::home_dir)
                .unwrap_or_else(|| PathBuf::from(".")),
            allow_match_exec: self.allow_match_exec,
        };

        let sources = self.collect_sources(&env.home_dir)?;

        // Build base state from CLI overrides and `-o` options (highest precedence).
        let mut base = PartialClientConfig::default();
        base.apply_cli_overrides(&self.cli_overrides);
        for opt_line in &self.cli_options {
            let mut dummy_flags = PassFlags::default();
            apply_directive_line(
                opt_line,
                &mut base,
                true,
                &PassContext {
                    original_host: target_host,
                    match_host: target_host,
                    is_final: false,
                    env: &env,
                },
                &mut dummy_flags,
                None,
                &mut Vec::new(),
                0,
            )?;
        }

        // Pass 1: initial resolution.
        let mut pass1_flags = PassFlags::default();
        let pass1 = evaluate_sources(
            &base,
            &sources,
            &PassContext {
                original_host: target_host,
                match_host: target_host,
                is_final: false,
                env: &env,
            },
            &mut pass1_flags,
        )?;

        // Canonicalization check between Pass 1 and Pass 2.
        let canon_mode = pass1.canonicalize_hostname.unwrap_or_default();
        let has_proxy = pass1
            .proxy_jump
            .as_ref()
            .is_some_and(|j| !j.is_empty())
            || pass1
                .proxy_command
                .as_ref()
                .is_some_and(|c| c.is_some());

        let should_canonicalize = match canon_mode {
            CanonicalizeHostname::No => false,
            CanonicalizeHostname::Yes => !has_proxy,
            CanonicalizeHostname::Always => true,
        };

        let mut match_host = target_host.to_string();
        if let Some(template) = &pass1.hostname {
            match_host = expand_hostname_tokens(template, target_host)?;
        }

        if should_canonicalize {
            let candidate = match_host.clone();
            let max_dots = pass1.canonicalize_max_dots.unwrap_or(1);
            let domains = pass1.canonical_domains.as_deref().unwrap_or(&[]);
            let fallback_local = pass1.canonicalize_fallback_local.unwrap_or(true);

            let is_ip = candidate.parse::<IpAddr>().is_ok();
            let dot_count = candidate.matches('.').count() as u32;

            if !is_ip && !candidate.ends_with('.') && dot_count <= max_dots && !domains.is_empty() {
                let mut found = None;
                for domain in domains {
                    let clean_domain = domain.trim_start_matches('.');
                    if clean_domain.is_empty() {
                        continue;
                    }
                    let fqdn = format!("{candidate}.{clean_domain}");
                    if resolver.resolves(&fqdn) {
                        found = Some(fqdn);
                        break;
                    }
                }
                if let Some(fqdn) = found {
                    match_host = fqdn;
                } else if !fallback_local {
                    return Err(OxError::Config(format!(
                        "could not resolve hostname '{candidate}' in CanonicalDomains"
                    )));
                }
            }
        }

        // A final pass only fills unset options. Clearing the first pass would
        // discard Host-alias restrictions and let earlier Match final clauses
        // replace policy already selected on the initial pass.
        let mut current = pass1;
        // Freeze the expanded HostName so a template such as %h.example
        // cannot be expanded twice, and re-match Host against the result.
        current.hostname = Some("%h".into());
        if should_canonicalize || pass1_flags.saw_final_match {
            current = evaluate_sources(
                &current,
                &sources,
                &PassContext {
                    original_host: target_host,
                    match_host: &match_host,
                    is_final: true,
                    env: &env,
                },
                &mut PassFlags::default(),
            )?;
        }
        check_trust_options(&current.compat_options)?;
        current.finalize(target_host, &match_host, &env)
    }

    fn collect_sources(&self, home_dir: &Path) -> Result<Vec<ConfigSource>> {
        let mut sources = Vec::new();

        for (base_dir, text) in &self.inline_configs {
            sources.push(ConfigSource::Inline {
                base_dir: base_dir.clone(),
                content: text.clone(),
            });
        }

        if let Some(ref custom) = self.config_file {
            if custom == Path::new("none") {
                return Ok(sources);
            }
            let expanded = expand_tilde(&custom.to_string_lossy(), home_dir);
            if !expanded.exists() {
                return Err(OxError::Config(format!(
                    "configuration file '{}' does not exist",
                    expanded.display()
                )));
            }
            sources.push(ConfigSource::File(expanded));
            return Ok(sources);
        }

        for path in [
            &self.oxssh_config_path,
            &self.user_config_path,
            &self.system_config_path,
        ]
        .into_iter()
        .flatten()
        {
            let expanded = expand_tilde(&path.to_string_lossy(), home_dir);
            if expanded.is_file() {
                sources.push(ConfigSource::File(expanded));
            }
        }

        Ok(sources)
    }
}

/// Convenience function resolving `target_host` from standard config locations.
pub fn resolve_host_config(target_host: &str) -> Result<ResolvedHostConfig> {
    ClientConfigLoader::new().resolve(target_host)
}

/// Convenience function resolving `target_host` purely from an in-memory `ssh_config` string.
pub fn resolve_from_str(config_str: &str, target_host: &str) -> Result<ResolvedHostConfig> {
    ClientConfigLoader::empty()
        .with_inline_config(PathBuf::from("."), config_str)
        .resolve(target_host)
}

/// Formats a [`ResolvedHostConfig`] in `ssh -G` lowercase `option value` format.
#[allow(non_snake_case)]
pub fn format_ssh_G(cfg: &ResolvedHostConfig) -> String {
    let mut out = String::with_capacity(2048);
    let yn = |b: bool| if b { "yes" } else { "no" };

    out.push_str(&format!("hostname {}\n", cfg.hostname));
    out.push_str(&format!("user {}\n", cfg.user));
    out.push_str(&format!("port {}\n", cfg.port));
    out.push_str(&format!("addressfamily {}\n", cfg.address_family));
    out.push_str(&format!("batchmode {}\n", yn(cfg.batch_mode)));
    out.push_str(&format!("canonicalizehostname {}\n", cfg.canonicalize_hostname));
    out.push_str(&format!("canonicalizemaxdots {}\n", cfg.canonicalize_max_dots));
    out.push_str(&format!(
        "canonicalizefallbacklocal {}\n",
        yn(cfg.canonicalize_fallback_local)
    ));
    if !cfg.canonical_domains.is_empty() {
        out.push_str(&format!(
            "canonicaldomains {}\n",
            cfg.canonical_domains.join(" ")
        ));
    }
    out.push_str(&format!(
        "clearallforwardings {}\n",
        yn(cfg.clear_all_forwardings)
    ));
    out.push_str(&format!("compression {}\n", yn(cfg.compression)));
    out.push_str(&format!("connectionattempts {}\n", cfg.connection_attempts));
    if let Some(t) = cfg.connect_timeout_secs {
        out.push_str(&format!("connecttimeout {t}\n"));
    }
    out.push_str(&format!("controlmaster {}\n", cfg.control_master));
    out.push_str(&format!(
        "controlpath {}\n",
        cfg.control_path
            .as_ref()
            .map(|p| p.display().to_string())
            .unwrap_or_else(|| "none".into())
    ));
    out.push_str(&format!("controlpersist {}\n", cfg.control_persist));
    out.push_str(&format!("escapechar {}\n", cfg.escape_char));
    out.push_str(&format!(
        "exitonforwardfailure {}\n",
        yn(cfg.exit_on_forward_failure)
    ));
    out.push_str(&format!(
        "forkafterauthentication {}\n",
        yn(cfg.fork_after_authentication)
    ));
    out.push_str(&format!("forwardagent {}\n", cfg.forward_agent));
    out.push_str(&format!("forwardx11 {}\n", yn(cfg.forward_x11)));
    out.push_str(&format!("forwardx11trusted {}\n", yn(cfg.forward_x11_trusted)));
    out.push_str(&format!(
        "forwardx11timeout {}\n",
        cfg.forward_x11_timeout_secs
    ));
    out.push_str(&format!("gatewayports {}\n", yn(cfg.gateway_ports)));
    out.push_str(&format!("hashknownhosts {}\n", yn(cfg.hash_known_hosts)));
    if let Some(ref alias) = cfg.host_key_alias {
        out.push_str(&format!("hostkeyalias {alias}\n"));
    }
    out.push_str(&format!("identitiesonly {}\n", yn(cfg.identities_only)));
    out.push_str(&format!("identityagent {}\n", cfg.identity_agent));
    out.push_str(&format!(
        "kbdinteractiveauthentication {}\n",
        yn(cfg.kbd_interactive_authentication)
    ));
    out.push_str(&format!("loglevel {}\n", cfg.log_level));
    out.push_str(&format!(
        "obscurekeystroketiming {}\n",
        cfg.obscure_keystroke_timing
    ));
    out.push_str(&format!(
        "passwordauthentication {}\n",
        yn(cfg.password_authentication)
    ));
    out.push_str(&format!(
        "permitlocalcommand {}\n",
        yn(cfg.permit_local_command)
    ));
    out.push_str(&format!("pubkeyauthentication {}\n", cfg.pubkey_authentication));
    out.push_str(&format!("refuseconnection {}\n", yn(cfg.refuse_connection)));
    out.push_str(&format!("requesttty {}\n", cfg.request_tty));
    out.push_str(&format!(
        "serveraliveinterval {}\n",
        cfg.server_alive_interval_secs
    ));
    out.push_str(&format!(
        "serveralivecountmax {}\n",
        cfg.server_alive_count_max
    ));
    out.push_str(&format!("sessiontype {}\n", cfg.session_type));
    out.push_str(&format!("stdinnull {}\n", yn(cfg.stdin_null)));
    out.push_str(&format!(
        "streamlocalbindmask {:04o}\n",
        cfg.stream_local_bind_mask
    ));
    out.push_str(&format!(
        "streamlocalbindunlink {}\n",
        yn(cfg.stream_local_bind_unlink)
    ));
    out.push_str(&format!(
        "stricthostkeychecking {}\n",
        cfg.strict_host_key_checking
    ));
    out.push_str(&format!("tunnel {}\n", cfg.tunnel));
    out.push_str(&format!("tunneldevice {}\n", cfg.tunnel_device));
    out.push_str(&format!("xauthlocation {}\n", cfg.xauth_location.display()));
    out.push_str(&format!("addkeystoagent {}\n", cfg.add_keys_to_agent));

    if let Some(ref b) = cfg.bind_address {
        out.push_str(&format!("bindaddress {b}\n"));
    }
    if let Some(ref b) = cfg.bind_interface {
        out.push_str(&format!("bindinterface {b}\n"));
    }
    if let Some(ref tag) = cfg.tag {
        out.push_str(&format!("tag {tag}\n"));
    }
    if !cfg.proxy_jump.is_empty() {
        let joined: Vec<String> = cfg.proxy_jump.iter().map(ToString::to_string).collect();
        out.push_str(&format!("proxyjump {}\n", joined.join(",")));
    }
    if let Some(ref pc) = cfg.proxy_command {
        out.push_str(&format!("proxycommand {pc}\n"));
    }
    if let Some(ref rc) = cfg.remote_command {
        out.push_str(&format!("remotecommand {rc}\n"));
    }
    if let Some(ref lc) = cfg.local_command {
        out.push_str(&format!("localcommand {lc}\n"));
    }
    for id in &cfg.identity_files {
        out.push_str(&format!("identityfile {}\n", id.display()));
    }
    for cert in &cfg.certificate_files {
        out.push_str(&format!("certificatefile {}\n", cert.display()));
    }
    if !cfg.user_known_hosts_files.is_empty() {
        let joined: Vec<String> = cfg
            .user_known_hosts_files
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        out.push_str(&format!("userknownhostsfile {}\n", joined.join(" ")));
    } else {
        out.push_str("userknownhostsfile none\n");
    }
    if !cfg.global_known_hosts_files.is_empty() {
        let joined: Vec<String> = cfg
            .global_known_hosts_files
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        out.push_str(&format!("globalknownhostsfile {}\n", joined.join(" ")));
    } else {
        out.push_str("globalknownhostsfile none\n");
    }
    for f in &cfg.local_forwards {
        out.push_str(&format!("localforward {}\n", format_forward_spec(f)));
    }
    for f in &cfg.remote_forwards {
        out.push_str(&format!("remoteforward {}\n", format_forward_spec(f)));
    }
    for f in &cfg.dynamic_forwards {
        out.push_str(&format!("dynamicforward {}\n", format_forward_spec(f)));
    }
    for pat in &cfg.send_env {
        out.push_str(&format!("sendenv {pat}\n"));
    }
    for (k, v) in &cfg.set_env {
        out.push_str(&format!("setenv {k}={v}\n"));
    }
    if !cfg.ignore_unknown.is_empty() {
        out.push_str(&format!("ignoreunknown {}\n", cfg.ignore_unknown.join(",")));
    }

    for key in ALGORITHMS {
        if let Some(value) = cfg.compat_options.get(key) {
            out.push_str(&format!("{key} {value}\n"));
        }
    }

    // OxSSH extensions
    out.push_str(&format!(
        "transportmode {}\n",
        format_transport_mode(cfg.transport_mode)
    ));
    if let Some(qp) = cfg.quic_port {
        out.push_str(&format!("quicport {qp}\n"));
    }
    out.push_str(&format!("udpmuxlinks {}\n", cfg.udpmux_links));
    out.push_str(&format!("redundancymode {}\n", cfg.redundancy_mode));
    out.push_str(&format!("persistsession {}\n", yn(cfg.persist_session)));
    if let Some(ref rs) = cfg.restore_session {
        out.push_str(&format!("restoresession {rs}\n"));
    }
    out.push_str(&format!("zerortt {}\n", yn(cfg.zero_rtt)));
    out.push_str(&format!("urlpath {}\n", cfg.url_path));
    out.push_str(&format!("screendiff {}\n", cfg.screen_diff));
    out.push_str(&format!("predictiveecho {}\n", cfg.predictive_echo));
    out.push_str(&format!("predictunderline {}\n", yn(cfg.predict_underline)));
    out.push_str(&format!("predictthresholdms {}\n", cfg.predict_threshold_ms));
    out.push_str(&format!("shellassist {}\n", yn(cfg.shell_assist)));
    out.push_str(&format!(
        "shellassistmaxhistory {}\n",
        cfg.shell_assist_max_history
    ));
    out.push_str(&format!(
        "nestedterminalpassthrough {}\n",
        yn(cfg.nested_terminal_passthrough)
    ));
    if !cfg.alt_hostnames.is_empty() {
        out.push_str(&format!("hostnames {}\n", cfg.alt_hostnames.join(",")));
    }
    out.push_str(&format!("multipath {}\n", cfg.multipath));
    out.push_str(&format!(
        "requirepostquantum {}\n",
        yn(cfg.require_post_quantum)
    ));
    out.push_str(&format!("tcpcompanion {}\n", cfg.tcp_companion));
    out.push_str(&format!("sftpbulk {}\n", if cfg.sftp_bulk_auto { "auto" } else { yn(cfg.sftp_bulk) }));
    out.push_str(&format!("bulkrammb {}\n", cfg.bulk_ram_mb));
    if let Some(fd) = cfg.rich_transport_fd {
        out.push_str(&format!("richtransportfd {fd}\n"));
    }
    for (pat, trusted) in &cfg.trusted_proxy_jump {
        out.push_str(&format!("trustedproxyjump {pat} {}\n", yn(*trusted)));
    }

    out
}

fn format_transport_mode(mode: TransportMode) -> &'static str {
    match mode {
        TransportMode::Auto => "auto",
        TransportMode::Quic => "quic",
        TransportMode::Ssh3 => "ssh3",
        TransportMode::Ssh2Tcp => "ssh2",
        TransportMode::QuicOverUdpMux => "udpmux",
    }
}

fn default_system_ssh_config_path() -> PathBuf {
    #[cfg(unix)]
    {
        PathBuf::from("/etc/ssh/ssh_config")
    }
    #[cfg(windows)]
    {
        std::env::var("PROGRAMDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from(r"C:\ProgramData"))
            .join("ssh")
            .join("ssh_config")
    }
}

#[derive(Debug, Clone)]
enum ConfigSource {
    File(PathBuf),
    Inline { base_dir: PathBuf, content: String },
}

#[derive(Debug, Clone)]
struct EvalEnv {
    local_user: String,
    local_uid: u32,
    local_hostname: String,
    home_dir: PathBuf,
    allow_match_exec: bool,
}

struct PassContext<'a> {
    original_host: &'a str,
    match_host: &'a str,
    is_final: bool,
    env: &'a EvalEnv,
}

#[derive(Debug, Default)]
struct PassFlags {
    saw_final_match: bool,
}

#[derive(Debug, Clone)]
struct PendingForward {
    spec: ForwardSpec,
    bind_implicit: bool,
}

#[derive(Debug, Clone, Default)]
struct PartialClientConfig {
    hostname: Option<String>,
    user: Option<String>,
    port: Option<u16>,
    identity_files: Vec<String>,
    identity_files_explicit_none: bool,
    certificate_files: Vec<String>,
    identity_agent: Option<IdentityAgentRaw>,
    identities_only: Option<bool>,
    forward_agent: Option<ForwardAgentRaw>,
    local_forwards: Vec<PendingForward>,
    remote_forwards: Vec<PendingForward>,
    dynamic_forwards: Vec<PendingForward>,
    stdio_forward: Option<ForwardSpec>,
    clear_all_forwardings: Option<bool>,
    gateway_ports: Option<bool>,
    exit_on_forward_failure: Option<bool>,
    proxy_jump: Option<Vec<JumpHost>>,
    proxy_command: Option<Option<String>>,
    request_tty: Option<RequestTty>,
    remote_command: Option<Option<String>>,
    local_command: Option<Option<String>>,
    permit_local_command: Option<bool>,
    send_env: Vec<String>,
    set_env: Vec<(String, String)>,
    strict_host_key_checking: Option<StrictHostKeyChecking>,
    user_known_hosts_files: Option<Vec<String>>,
    global_known_hosts_files: Option<Vec<String>>,
    hash_known_hosts: Option<bool>,
    host_key_alias: Option<String>,
    control_master: Option<ControlMaster>,
    control_path: Option<Option<String>>,
    control_persist: Option<ControlPersist>,
    escape_char: Option<EscapeChar>,
    address_family: Option<AddressFamily>,
    bind_address: Option<Option<String>>,
    bind_interface: Option<Option<String>>,
    connect_timeout_secs: Option<Option<u64>>,
    connection_attempts: Option<u32>,
    server_alive_interval_secs: Option<u64>,
    server_alive_count_max: Option<u32>,
    batch_mode: Option<bool>,
    password_authentication: Option<bool>,
    pubkey_authentication: Option<PubkeyAuthentication>,
    kbd_interactive_authentication: Option<bool>,
    forward_x11: Option<bool>,
    forward_x11_trusted: Option<bool>,
    forward_x11_timeout_secs: Option<u64>,
    xauth_location: Option<PathBuf>,
    tunnel: Option<TunnelOption>,
    tunnel_device: Option<TunnelDeviceSpec>,
    compression: Option<bool>,
    obscure_keystroke_timing: Option<ObscureKeystrokeTiming>,
    stream_local_bind_mask: Option<u32>,
    stream_local_bind_unlink: Option<bool>,
    fork_after_authentication: Option<bool>,
    stdin_null: Option<bool>,
    session_type: Option<SessionType>,
    tag: Option<String>,
    log_level: Option<LogLevel>,
    ignore_unknown: Vec<String>,
    refuse_connection: Option<bool>,
    add_keys_to_agent: Option<AddKeysToAgent>,
    canonicalize_hostname: Option<CanonicalizeHostname>,
    canonical_domains: Option<Vec<String>>,
    canonicalize_max_dots: Option<u32>,
    canonicalize_fallback_local: Option<bool>,
    transport_mode: Option<TransportMode>,
    quic_port: Option<u16>,
    udpmux_links: Option<usize>,
    redundancy_mode: Option<RedundancyMode>,
    persist_session: Option<bool>,
    restore_session: Option<Option<String>>,
    zero_rtt: Option<bool>,
    url_path: Option<String>,
    screen_diff: Option<ScreenDiffMode>,
    predictive_echo: Option<PredictiveEchoConfigMode>,
    predict_underline: Option<bool>,
    predict_threshold_ms: Option<u32>,
    shell_assist: Option<bool>,
    shell_assist_max_history: Option<usize>,
    nested_terminal_passthrough: Option<bool>,
    alt_hostnames: Vec<String>,
    multipath: Option<MultipathMode>,
    require_post_quantum: Option<bool>,
    tcp_companion: Option<TcpCompanionMode>,
    trusted_proxy_jump: Vec<(String, bool)>,
    rich_transport_fd: Option<Option<i32>>,
    bulk_ram_mb: Option<u32>,
    sftp_bulk: Option<Option<bool>>,
    compat_options: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
enum IdentityAgentRaw {
    Disabled,
    SshAuthSock,
    Path(String),
}

#[derive(Debug, Clone)]
enum ForwardAgentRaw {
    No,
    Yes,
    Path(String),
    EnvVar(String),
}

impl PartialClientConfig {
    fn apply_cli_overrides(&mut self, cli: &CliOverrides) {
        if let Some(ref u) = cli.user {
            self.user = Some(u.clone());
        }
        if let Some(p) = cli.port {
            self.port = Some(p);
        }
        for id in &cli.identity_files {
            self.identity_files.push(id.clone());
        }
        for f in &cli.local_forwards {
            self.local_forwards.push(PendingForward {
                spec: f.clone(),
                bind_implicit: false,
            });
        }
        for f in &cli.remote_forwards {
            self.remote_forwards.push(PendingForward {
                spec: f.clone(),
                bind_implicit: false,
            });
        }
        for f in &cli.dynamic_forwards {
            self.dynamic_forwards.push(PendingForward {
                spec: f.clone(),
                bind_implicit: false,
            });
        }
        if let Some(ref s) = cli.stdio_forward {
            self.stdio_forward = Some(s.clone());
        }
        if let Some(ref pj) = cli.proxy_jump {
            self.proxy_jump = Some(pj.clone());
        }
        if let Some(ref fa) = cli.forward_agent {
            self.forward_agent = Some(match fa {
                ForwardAgent::No => ForwardAgentRaw::No,
                ForwardAgent::Yes => ForwardAgentRaw::Yes,
                ForwardAgent::Path(p) => ForwardAgentRaw::Path(p.to_string_lossy().into_owned()),
                ForwardAgent::EnvVar(v) => ForwardAgentRaw::EnvVar(v.clone()),
            });
        }
        if let Some(x) = cli.forward_x11 {
            self.forward_x11 = Some(x);
        }
        if let Some(xt) = cli.forward_x11_trusted {
            self.forward_x11_trusted = Some(xt);
        }
        if let Some(tty) = cli.request_tty {
            self.request_tty = Some(tty);
        }
        if let Some(af) = cli.address_family {
            self.address_family = Some(af);
        }
        if let Some(ref ba) = cli.bind_address {
            self.bind_address = Some(Some(ba.clone()));
        }
        if let Some(ref bi) = cli.bind_interface {
            self.bind_interface = Some(Some(bi.clone()));
        }
        if let Some(c) = cli.compression {
            self.compression = Some(c);
        }
        if let Some(ec) = cli.escape_char {
            self.escape_char = Some(ec);
        }
        if let Some(cm) = cli.control_master {
            self.control_master = Some(cm);
        }
        if let Some(ref cp) = cli.control_path {
            self.control_path = Some(cp.clone());
        }
        if let Some(f) = cli.fork_after_authentication {
            self.fork_after_authentication = Some(f);
        }
        if let Some(s) = cli.stdin_null {
            self.stdin_null = Some(s);
        }
        if let Some(st) = cli.session_type {
            self.session_type = Some(st);
        }
        if let Some(gp) = cli.gateway_ports {
            self.gateway_ports = Some(gp);
        }
        if let Some(ll) = cli.log_level {
            self.log_level = Some(ll);
        }
        if let Some(t) = cli.tunnel {
            self.tunnel = Some(t);
        }
        if let Some(td) = cli.tunnel_device {
            self.tunnel_device = Some(td);
        }
        if let Some(bm) = cli.batch_mode {
            self.batch_mode = Some(bm);
        }
        if let Some(tm) = cli.transport_mode {
            self.transport_mode = Some(tm);
        }
        if let Some(qp) = cli.quic_port {
            self.quic_port = Some(qp);
        }
        if let Some(ul) = cli.udpmux_links {
            self.udpmux_links = Some(ul);
        }
        if let Some(rm) = cli.redundancy_mode {
            self.redundancy_mode = Some(rm);
        }
        if let Some(ps) = cli.persist_session {
            self.persist_session = Some(ps);
        }
        if let Some(ref rs) = cli.restore_session {
            self.restore_session = Some(rs.clone());
        }
        if let Some(zr) = cli.zero_rtt {
            self.zero_rtt = Some(zr);
        }
        if let Some(ref up) = cli.url_path {
            self.url_path = Some(up.clone());
        }
        if let Some(sd) = cli.screen_diff {
            self.screen_diff = Some(sd);
        }
        if let Some(pe) = cli.predictive_echo {
            self.predictive_echo = Some(pe);
        }
        if let Some(pu) = cli.predict_underline {
            self.predict_underline = Some(pu);
        }
        if let Some(pt) = cli.predict_threshold_ms {
            self.predict_threshold_ms = Some(pt);
        }
        if let Some(sa) = cli.shell_assist {
            self.shell_assist = Some(sa);
        }
        if let Some(mh) = cli.shell_assist_max_history {
            self.shell_assist_max_history = Some(mh);
        }
        if let Some(np) = cli.nested_terminal_passthrough {
            self.nested_terminal_passthrough = Some(np);
        }
        for alt in &cli.alt_hostnames {
            if !alt.is_empty() && !self.alt_hostnames.contains(alt) {
                self.alt_hostnames.push(alt.clone());
            }
        }
        if let Some(mp) = cli.multipath {
            self.multipath = Some(mp);
        }
        if let Some(pq) = cli.require_post_quantum {
            self.require_post_quantum = Some(pq);
        }
        if let Some(tc) = cli.tcp_companion {
            self.tcp_companion = Some(tc);
        }
        if let Some(fd) = cli.rich_transport_fd {
            self.rich_transport_fd = Some(Some(fd));
        }
        if let Some(mb) = cli.bulk_ram_mb {
            self.bulk_ram_mb = Some(mb);
        }
    }

    fn current_hostname(&self, ctx: &PassContext<'_>) -> String {
        self.hostname.as_ref().map_or_else(
            || ctx.match_host.to_string(),
            |h| expand_hostname_tokens(h, ctx.match_host).unwrap_or_else(|_| h.clone()),
        )
    }

    fn current_user(&self, ctx: &PassContext<'_>) -> String {
        self.user.clone().unwrap_or_else(|| ctx.env.local_user.clone())
    }

    fn current_token_ctx(&self, ctx: &PassContext<'_>) -> TokenContext {
        let remote_host = self.current_hostname(ctx);
        let remote_user = self.current_user(ctx);
        let remote_port = self.port.unwrap_or(DEFAULT_OXSSH_PORT);
        let jump_host = self
            .proxy_jump
            .as_ref()
            .filter(|j| !j.is_empty())
            .map(|j| j.iter().map(ToString::to_string).collect::<Vec<_>>().join(","));
        TokenContext {
            remote_host,
            original_host: ctx.original_host.to_string(),
            remote_port,
            remote_user,
            local_user: ctx.env.local_user.clone(),
            local_uid: ctx.env.local_uid,
            local_hostname: ctx.env.local_hostname.clone(),
            home_dir: ctx.env.home_dir.clone(),
            host_key_alias: self.host_key_alias.clone(),
            jump_host,
            tunnel_device: self
                .tunnel_device
                .and_then(|td| td.local.map(|n| format!("tun{n}"))),
        }
    }

    fn finalize(
        self,
        original_host: &str,
        match_host: &str,
        env: &EvalEnv,
    ) -> Result<ResolvedHostConfig> {
        let hostname = match self.hostname {
            Some(ref template) => expand_hostname_tokens(template, match_host)?,
            None => match_host.to_string(),
        };
        let user = self.user.unwrap_or_else(|| env.local_user.clone());
        let port = self.port.unwrap_or(DEFAULT_OXSSH_PORT);
        let proxy_jump = self.proxy_jump.unwrap_or_default();
        let jump_host = if proxy_jump.is_empty() {
            None
        } else {
            Some(
                proxy_jump
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
            )
        };
        let tunnel_device = self.tunnel_device.unwrap_or_default();

        let token_ctx = TokenContext {
            remote_host: hostname.clone(),
            original_host: original_host.to_string(),
            remote_port: port,
            remote_user: user.clone(),
            local_user: env.local_user.clone(),
            local_uid: env.local_uid,
            local_hostname: env.local_hostname.clone(),
            home_dir: env.home_dir.clone(),
            host_key_alias: self.host_key_alias.clone(),
            jump_host,
            tunnel_device: tunnel_device.local.map(|n| format!("tun{n}")),
        };

        let identity_files = if self.identity_files.is_empty() && !self.identity_files_explicit_none
        {
            vec![
                env.home_dir.join(".ssh").join("id_ed25519"),
                env.home_dir.join(".ssh").join("id_ecdsa"),
                env.home_dir.join(".ssh").join("id_rsa"),
            ]
        } else {
            self.identity_files
                .iter()
                .map(|p| expand_path_tokens(p, &token_ctx))
                .collect::<Result<Vec<_>>>()?
        };

        let certificate_files = self
            .certificate_files
            .iter()
            .map(|p| expand_path_tokens(p, &token_ctx))
            .collect::<Result<Vec<_>>>()?;

        let identity_agent = match self.identity_agent {
            None => IdentityAgent::Default,
            Some(IdentityAgentRaw::Disabled) => IdentityAgent::Disabled,
            Some(IdentityAgentRaw::SshAuthSock) => IdentityAgent::SshAuthSock,
            Some(IdentityAgentRaw::Path(p)) => {
                IdentityAgent::Path(expand_path_tokens(&p, &token_ctx)?)
            }
        };

        let forward_agent = match self.forward_agent {
            None | Some(ForwardAgentRaw::No) => ForwardAgent::No,
            Some(ForwardAgentRaw::Yes) => ForwardAgent::Yes,
            Some(ForwardAgentRaw::EnvVar(v)) => ForwardAgent::EnvVar(v),
            Some(ForwardAgentRaw::Path(p)) => {
                ForwardAgent::Path(expand_path_tokens(&p, &token_ctx)?)
            }
        };

        let gateway_ports = self.gateway_ports.unwrap_or(false);
        let clear_all_forwardings = self.clear_all_forwardings.unwrap_or(false);

        let expand_forwards = |list: Vec<PendingForward>| -> Result<Vec<ForwardSpec>> {
            if clear_all_forwardings {
                return Ok(Vec::new());
            }
            let mut out = Vec::with_capacity(list.len());
            for item in list {
                let spec = finalize_forward_spec(item.spec, item.bind_implicit && gateway_ports, &token_ctx)?;
                if !out.contains(&spec) {
                    out.push(spec);
                }
            }
            Ok(out)
        };

        let local_forwards = expand_forwards(self.local_forwards)?;
        let remote_forwards = expand_forwards(self.remote_forwards)?;
        let dynamic_forwards = expand_forwards(self.dynamic_forwards)?;

        let proxy_command = match self.proxy_command.flatten() {
            Some(cmd) => Some(crate::tokens::expand_command(&cmd, &token_ctx)?),
            None => None,
        };
        let remote_command = match self.remote_command.flatten() {
            Some(cmd) => Some(crate::tokens::expand_command(&cmd, &token_ctx)?),
            None => None,
        };
        let local_command = match self.local_command.flatten() {
            Some(cmd) => Some(crate::tokens::expand_command(&cmd, &token_ctx)?),
            None => None,
        };
        let control_path = match self.control_path.flatten() {
            Some(raw) => Some(expand_path_tokens(&raw, &token_ctx)?),
            None => None,
        };

        let user_known_hosts_files = match self.user_known_hosts_files {
            Some(paths) => paths
                .iter()
                .map(|p| expand_path_tokens(p, &token_ctx))
                .collect::<Result<Vec<_>>>()?,
            None => vec![
                env.home_dir.join(".ssh").join("known_hosts"),
                env.home_dir.join(".ssh").join("known_hosts2"),
            ],
        };

        let global_known_hosts_files = match self.global_known_hosts_files {
            Some(paths) => paths
                .iter()
                .map(|p| expand_path_tokens(p, &token_ctx))
                .collect::<Result<Vec<_>>>()?,
            None => vec![
                PathBuf::from("/etc/ssh/ssh_known_hosts"),
                PathBuf::from("/etc/ssh/ssh_known_hosts2"),
            ],
        };

        Ok(ResolvedHostConfig {
            original_host: original_host.to_string(),
            hostname,
            user,
            port,
            identity_files,
            certificate_files,
            identity_agent,
            identities_only: self.identities_only.unwrap_or(false),
            forward_agent,
            local_forwards,
            remote_forwards,
            dynamic_forwards,
            stdio_forward: self.stdio_forward,
            clear_all_forwardings,
            gateway_ports,
            exit_on_forward_failure: self.exit_on_forward_failure.unwrap_or(false),
            proxy_jump,
            proxy_command,
            request_tty: self.request_tty.unwrap_or_default(),
            remote_command,
            local_command,
            permit_local_command: self.permit_local_command.unwrap_or(false),
            send_env: self.send_env,
            set_env: self.set_env,
            strict_host_key_checking: self.strict_host_key_checking.unwrap_or_default(),
            user_known_hosts_files,
            global_known_hosts_files,
            hash_known_hosts: self.hash_known_hosts.unwrap_or(false),
            host_key_alias: self.host_key_alias,
            control_master: self.control_master.unwrap_or_default(),
            control_path,
            control_persist: self.control_persist.unwrap_or_default(),
            escape_char: self.escape_char.unwrap_or_default(),
            address_family: self.address_family.unwrap_or_default(),
            bind_address: self.bind_address.flatten(),
            bind_interface: self.bind_interface.flatten(),
            connect_timeout_secs: self.connect_timeout_secs.flatten(),
            connection_attempts: self.connection_attempts.unwrap_or(1),
            server_alive_interval_secs: self.server_alive_interval_secs.unwrap_or(0),
            server_alive_count_max: self.server_alive_count_max.unwrap_or(3),
            batch_mode: self.batch_mode.unwrap_or(false),
            password_authentication: self.password_authentication.unwrap_or(true),
            pubkey_authentication: self.pubkey_authentication.unwrap_or_default(),
            kbd_interactive_authentication: self.kbd_interactive_authentication.unwrap_or(true),
            forward_x11: self.forward_x11.unwrap_or(false),
            forward_x11_trusted: self.forward_x11_trusted.unwrap_or(false),
            forward_x11_timeout_secs: self.forward_x11_timeout_secs.unwrap_or(1200),
            xauth_location: self
                .xauth_location
                .unwrap_or_else(|| PathBuf::from("/usr/bin/xauth")),
            tunnel: self.tunnel.unwrap_or_default(),
            tunnel_device,
            compression: self.compression.unwrap_or(false),
            obscure_keystroke_timing: self.obscure_keystroke_timing.unwrap_or_default(),
            stream_local_bind_mask: self.stream_local_bind_mask.unwrap_or(0o0177),
            stream_local_bind_unlink: self.stream_local_bind_unlink.unwrap_or(false),
            fork_after_authentication: self.fork_after_authentication.unwrap_or(false),
            stdin_null: self.stdin_null.unwrap_or(false),
            session_type: self.session_type.unwrap_or_default(),
            tag: self.tag,
            log_level: self.log_level.unwrap_or_default(),
            ignore_unknown: self.ignore_unknown,
            refuse_connection: self.refuse_connection.unwrap_or(false),
            add_keys_to_agent: self.add_keys_to_agent.unwrap_or_default(),
            canonicalize_hostname: self.canonicalize_hostname.unwrap_or_default(),
            canonical_domains: self.canonical_domains.unwrap_or_default(),
            canonicalize_max_dots: self.canonicalize_max_dots.unwrap_or(1),
            canonicalize_fallback_local: self.canonicalize_fallback_local.unwrap_or(true),
            transport_mode: self.transport_mode.unwrap_or_default(),
            quic_port: self.quic_port,
            udpmux_links: self.udpmux_links.unwrap_or(DEFAULT_UDPMUX_LINKS),
            redundancy_mode: self.redundancy_mode.unwrap_or_default(),
            persist_session_explicit: self.persist_session.is_some(),
            persist_session: self.persist_session.unwrap_or(false),
            restore_session: self.restore_session.flatten(),
            zero_rtt_explicit: self.zero_rtt.is_some(),
            zero_rtt: self.zero_rtt.unwrap_or(false),
            url_path: self
                .url_path
                .unwrap_or_else(|| DEFAULT_SSH3_URL_PATH.to_string()),
            screen_diff: self.screen_diff.unwrap_or_default(),
            predictive_echo: self.predictive_echo.unwrap_or_default(),
            predict_underline: self.predict_underline.unwrap_or(true),
            predict_threshold_ms: self
                .predict_threshold_ms
                .unwrap_or(DEFAULT_PREDICT_THRESHOLD_MS),
            shell_assist: self.shell_assist.unwrap_or(false),
            shell_assist_max_history: self
                .shell_assist_max_history
                .unwrap_or(DEFAULT_SHELL_ASSIST_MAX_HISTORY),
            nested_terminal_passthrough: self.nested_terminal_passthrough.unwrap_or(false),
            alt_hostnames: self.alt_hostnames,
            multipath: self.multipath.unwrap_or_default(),
            require_post_quantum: self.require_post_quantum.unwrap_or(false),
            tcp_companion: self.tcp_companion.unwrap_or_default(),
            trusted_proxy_jump: self.trusted_proxy_jump,
            rich_transport_fd: self.rich_transport_fd.flatten(),
            bulk_ram_mb: self.bulk_ram_mb.unwrap_or(DEFAULT_BULK_RAM_MB),
            sftp_bulk: self.sftp_bulk.flatten().unwrap_or(false),
            sftp_bulk_auto: self.sftp_bulk.flatten().is_none(),
            compat_options: self.compat_options,
        })
    }
}

fn finalize_forward_spec(
    spec: ForwardSpec,
    promote_gateway: bool,
    ctx: &TokenContext,
) -> Result<ForwardSpec> {
    let expand_ep = |ep: ForwardEndpoint, is_bind: bool| -> Result<ForwardEndpoint> {
        match ep {
            ForwardEndpoint::Tcp { mut host, port } => {
                if is_bind && promote_gateway {
                    host = "*".into();
                }
                Ok(ForwardEndpoint::Tcp { host, port })
            }
            ForwardEndpoint::Udp { mut host, port } => {
                if is_bind && promote_gateway {
                    host = "*".into();
                }
                Ok(ForwardEndpoint::Udp { host, port })
            }
            ForwardEndpoint::Unix(p) => {
                let expanded = expand_path_tokens(&p.to_string_lossy(), ctx)?;
                Ok(ForwardEndpoint::Unix(expanded))
            }
        }
    };

    match spec {
        ForwardSpec::Local { bind, target } => Ok(ForwardSpec::Local {
            bind: expand_ep(bind, true)?,
            target: expand_ep(target, false)?,
        }),
        ForwardSpec::Remote { bind, target } => Ok(ForwardSpec::Remote {
            bind: expand_ep(bind, true)?,
            target: expand_ep(target, false)?,
        }),
        ForwardSpec::DynamicSocks {
            mut bind_host,
            bind_port,
        } => {
            if promote_gateway {
                bind_host = "*".into();
            }
            Ok(ForwardSpec::DynamicSocks {
                bind_host,
                bind_port,
            })
        }
        ForwardSpec::ReverseDynamicSocks {
            mut bind_host,
            bind_port,
        } => {
            if promote_gateway {
                bind_host = "*".into();
            }
            Ok(ForwardSpec::ReverseDynamicSocks {
                bind_host,
                bind_port,
            })
        }
        ForwardSpec::Stdio {
            target_host,
            target_port,
        } => Ok(ForwardSpec::Stdio {
            target_host,
            target_port,
        }),
    }
}

fn evaluate_sources(
    base: &PartialClientConfig,
    sources: &[ConfigSource],
    ctx: &PassContext<'_>,
    flags: &mut PassFlags,
) -> Result<PartialClientConfig> {
    let mut state = base.clone();
    let mut include_stack = Vec::new();

    for source in sources {
        match source {
            ConfigSource::File(path) => {
                evaluate_file(path, &mut state, ctx, flags, &mut include_stack, 0, path.parent())?;
            }
            ConfigSource::Inline { base_dir, content } => {
                evaluate_text(
                    content,
                    Some(base_dir.as_path()),
                    &mut state,
                    ctx,
                    flags,
                    &mut include_stack,
                    0,
                )?;
            }
        }
    }

    Ok(state)
}

fn evaluate_file(
    path: &Path,
    state: &mut PartialClientConfig,
    ctx: &PassContext<'_>,
    flags: &mut PassFlags,
    include_stack: &mut Vec<PathBuf>,
    depth: usize,
    base_dir: Option<&Path>,
) -> Result<()> {
    if depth > MAX_INCLUDE_DEPTH {
        return Err(OxError::Config(format!(
            "Include depth limit ({MAX_INCLUDE_DEPTH}) exceeded at '{}'",
            path.display()
        )));
    }
    let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if include_stack.contains(&canonical) {
        return Err(OxError::Config(format!(
            "Include cycle detected involving '{}'",
            path.display()
        )));
    }

    let content = std::fs::read_to_string(path).map_err(|e| {
        OxError::Config(format!(
            "failed to read ssh config '{}': {e}",
            path.display()
        ))
    })?;

    include_stack.push(canonical);
    let res = evaluate_text(&content, base_dir, state, ctx, flags, include_stack, depth);
    include_stack.pop();
    res
}

#[allow(clippy::too_many_arguments)]
fn evaluate_text(
    content: &str,
    base_dir: Option<&Path>,
    state: &mut PartialClientConfig,
    ctx: &PassContext<'_>,
    flags: &mut PassFlags,
    include_stack: &mut Vec<PathBuf>,
    depth: usize,
) -> Result<()> {
    let mut active = true;

    for (index, raw_line) in content.lines().enumerate() {
        let Some((keyword, rest)) = split_keyword_and_rest(raw_line) else {
            continue;
        };
        let result = match keyword.to_ascii_lowercase().as_str() {
            "host" => split_config_tokens(&rest).and_then(|patterns| {
                if patterns.is_empty() {
                    return Err(OxError::Config("Host directive requires at least one pattern".into()));
                }
                active = match_pattern_list(ctx.match_host, &patterns, true);
                Ok(())
            }),
            "match" => evaluate_match_clause(&rest, state, ctx, flags).map(|m| active = m),
            _ => apply_directive_line(
                raw_line, state, active, ctx, flags, base_dir, include_stack, depth,
            ),
        };
        result.map_err(|err| {
            let path = include_stack.last().map_or_else(
                || "<inline>".to_string(),
                |path| path.display().to_string(),
            );
            OxError::Config(format!("{path}:{}: {err}", index + 1))
        })?;
    }

    Ok(())
}

fn evaluate_match_clause(
    clause: &str,
    state: &PartialClientConfig,
    ctx: &PassContext<'_>,
    flags: &mut PassFlags,
) -> Result<bool> {
    let raw_tokens = split_config_tokens(clause)?;
    if raw_tokens.is_empty() {
        return Err(OxError::Config("Match directive requires criteria".into()));
    }

    // Expand `key=value` tokens into separate `key` and `value` items while preserving quoted commands.
    let mut tokens: Vec<String> = Vec::with_capacity(raw_tokens.len());
    for tok in raw_tokens {
        if let Some((k, v)) = tok.split_once('=') {
            let kl = k.to_ascii_lowercase();
            let k_stripped = kl.strip_prefix('!').unwrap_or(&kl);
            if matches!(
                k_stripped,
                "host" | "originalhost" | "user" | "localuser" | "exec" | "tagged"
            ) {
                tokens.push(k.to_string());
                tokens.push(v.to_string());
                continue;
            }
        }
        tokens.push(tok);
    }

    // First scan criteria to record `canonical`/`final` pass requirements even if short-circuited.
    let mut parsed_criteria = Vec::new();
    let mut i = 0usize;
    while i < tokens.len() {
        let raw_key = &tokens[i];
        let (negated, key_str) = match raw_key.strip_prefix('!') {
            Some(stripped) => (true, stripped),
            None => (false, raw_key.as_str()),
        };
        let key = key_str.to_ascii_lowercase();
        i += 1;

        match key.as_str() {
            "all" => {
                if negated || i != tokens.len() || parsed_criteria.len() > 1 {
                    return Err(OxError::Config("invalid use of 'Match all'".into()));
                }
                parsed_criteria.push(MatchCriterion::All);
            }
            "canonical" => {
                parsed_criteria.push(MatchCriterion::Canonical { negated });
            }
            "final" => {
                flags.saw_final_match = true;
                parsed_criteria.push(MatchCriterion::Final { negated });
            }
            "host" | "originalhost" | "user" | "localuser" | "tagged" | "exec" => {
                let arg = tokens.get(i).ok_or_else(|| {
                    OxError::Config(format!("Match criterion '{raw_key}' missing argument"))
                })?;
                i += 1;
                parsed_criteria.push(match key.as_str() {
                    "host" => MatchCriterion::Host {
                        negated,
                        patterns: split_comma_patterns(arg),
                    },
                    "originalhost" => MatchCriterion::OriginalHost {
                        negated,
                        patterns: split_comma_patterns(arg),
                    },
                    "user" => MatchCriterion::User {
                        negated,
                        patterns: split_comma_patterns(arg),
                    },
                    "localuser" => MatchCriterion::LocalUser {
                        negated,
                        patterns: split_comma_patterns(arg),
                    },
                    "tagged" => MatchCriterion::Tagged {
                        negated,
                        patterns: split_comma_patterns(arg),
                    },
                    "exec" => MatchCriterion::Exec {
                        negated,
                        command: arg.clone(),
                    },
                    _ => unreachable!(),
                });
            }
            other => {
                return Err(OxError::Config(format!(
                    "unsupported Match criterion '{other}'"
                )));
            }
        }
    }

    // Evaluate criteria left-to-right with short-circuiting so `exec` is not run unnecessarily.
    for criterion in parsed_criteria {
        let matched = match criterion {
            MatchCriterion::All => true,
            MatchCriterion::Canonical { negated } => ctx.is_final ^ negated,
            MatchCriterion::Final { negated } => ctx.is_final ^ negated,
            MatchCriterion::Host { negated, patterns } => {
                let host = state.current_hostname(ctx);
                match_pattern_list(&host, &patterns, true) ^ negated
            }
            MatchCriterion::OriginalHost { negated, patterns } => {
                match_pattern_list(ctx.original_host, &patterns, true) ^ negated
            }
            MatchCriterion::User { negated, patterns } => {
                let user = state.current_user(ctx);
                match_pattern_list(&user, &patterns, false) ^ negated
            }
            MatchCriterion::LocalUser { negated, patterns } => {
                match_pattern_list(&ctx.env.local_user, &patterns, false) ^ negated
            }
            MatchCriterion::Tagged { negated, patterns } => {
                let m = match state.tag.as_deref() {
                    Some(tag) => match_pattern_list(tag, &patterns, false),
                    None => false,
                };
                m ^ negated
            }
            MatchCriterion::Exec { negated, command } => {
                if !ctx.env.allow_match_exec {
                    return Err(OxError::Config("Match exec is disabled".into()));
                } else {
                    let token_ctx = state.current_token_ctx(ctx);
                    let expanded = crate::tokens::expand_command(&command, &token_ctx)?;
                    run_match_exec(&expanded)? ^ negated
                }
            }
        };
        if !matched {
            return Ok(false);
        }
    }

    Ok(true)
}

#[derive(Debug)]
enum MatchCriterion {
    All,
    Canonical { negated: bool },
    Final { negated: bool },
    Host { negated: bool, patterns: Vec<String> },
    OriginalHost { negated: bool, patterns: Vec<String> },
    User { negated: bool, patterns: Vec<String> },
    LocalUser { negated: bool, patterns: Vec<String> },
    Tagged { negated: bool, patterns: Vec<String> },
    Exec { negated: bool, command: String },
}

fn split_comma_patterns(arg: &str) -> Vec<String> {
    arg.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

fn run_match_exec(command: &str) -> Result<bool> {
    #[cfg(unix)]
    let status = std::process::Command::new("/bin/sh")
        .arg("-c")
        .arg(command)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map_err(|e| OxError::Config(format!("Match exec failed to run '{command}': {e}")))?;

    #[cfg(windows)]
    let status = std::process::Command::new("cmd")
        .arg("/C")
        .arg(command)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map_err(|e| OxError::Config(format!("Match exec failed to run '{command}': {e}")))?;

    Ok(status.success())
}

#[allow(clippy::too_many_arguments)]
fn apply_directive_line(
    raw_line: &str,
    state: &mut PartialClientConfig,
    active: bool,
    ctx: &PassContext<'_>,
    flags: &mut PassFlags,
    base_dir: Option<&Path>,
    include_stack: &mut Vec<PathBuf>,
    depth: usize,
) -> Result<()> {
    let Some((keyword, rest)) = split_keyword_and_rest(raw_line) else {
        return Ok(());
    };
    let lower = keyword.to_ascii_lowercase();

    if lower == "include" {
        if !active {
            return Ok(());
        }
        let patterns = split_config_tokens(&rest)?;
        if patterns.is_empty() {
            return Err(OxError::Config("Include requires at least one path pattern".into()));
        }
        for pat in patterns {
            let expanded = expand_tilde(&pat, &ctx.env.home_dir);
            let resolved_pattern = if expanded.is_absolute() {
                expanded
            } else if let Some(dir) = base_dir {
                dir.join(expanded)
            } else {
                ctx.env.home_dir.join(".ssh").join(expanded)
            };

            let pat_str = resolved_pattern.to_string_lossy().into_owned();
            let has_glob = pat_str.contains('*') || pat_str.contains('?') || pat_str.contains('[');
            if has_glob {
                let mut matches: Vec<PathBuf> = match glob::glob(&pat_str) {
                    Ok(paths) => paths.collect::<std::result::Result<_, _>>()
                        .map_err(|e| OxError::Config(format!("cannot expand Include: {e}")))?,
                    Err(e) => {
                        return Err(OxError::Config(format!(
                            "invalid Include glob pattern '{pat}': {e}"
                        )));
                    }
                };
                matches.sort();
                for path in matches {
                    if path.is_file() {
                        evaluate_file(
                            &path,
                            state,
                            ctx,
                            flags,
                            include_stack,
                            depth + 1,
                            base_dir,
                        )?;
                    }
                }
            } else if resolved_pattern.is_file() {
                evaluate_file(
                    &resolved_pattern,
                    state,
                    ctx,
                    flags,
                    include_stack,
                    depth + 1,
                    base_dir,
                )?;
            }
        }
        return Ok(());
    }

    // `IgnoreUnknown` must be recorded whenever active so subsequent unknown options are ignored.
    if lower == "ignoreunknown" {
        if active {
            let tokens = split_config_tokens(&rest)?;
            for tok in tokens {
                for pat in tok.split(',') {
                    let trimmed = pat.trim();
                    if !trimmed.is_empty() && !state.ignore_unknown.iter().any(|s| s == trimmed) {
                        state.ignore_unknown.push(trimmed.to_string());
                    }
                }
            }
        }
        return Ok(());
    }

    // Validate inactive blocks too, without applying settings or running commands.
    let mut inactive;
    let state = if active {
        state
    } else {
        if !is_known_client_keyword(&lower) && is_ignored_unknown(&lower, &state.ignore_unknown) {
            return Ok(());
        }
        inactive = PartialClientConfig::default();
        &mut inactive
    };
    let single_val = || -> Result<String> {
        let tokens = split_config_tokens(&rest)?;
        match tokens.as_slice() {
            [value] if !value.is_empty() => Ok(value.clone()),
            [] | [_] => Err(OxError::Config(format!("missing argument for option '{keyword}'"))),
            _ => Err(OxError::Config(format!("extra arguments for option '{keyword}'"))),
        }
    };

    match lower.as_str() {
        "hostname" => {
            let v = single_val()?;
            if state.hostname.is_none() {
                state.hostname = Some(v);
            }
        }
        "user" => {
            let v = single_val()?;
            if state.user.is_none() {
                state.user = Some(v);
            }
        }
        "port" => {
            let v = single_val()?;
            let p: u16 = v
                .parse()
                .map_err(|_| OxError::Config(format!("invalid Port '{v}'")))?;
            if p == 0 {
                return Err(OxError::Config("Port must be in range 1..=65535".into()));
            }
            if state.port.is_none() {
                state.port = Some(p);
            }
        }
        "identityfile" => {
            let v = single_val()?;
            if v.eq_ignore_ascii_case("none") {
                if state.identity_files.is_empty() {
                    state.identity_files_explicit_none = true;
                }
            } else if !state.identity_files.contains(&v) {
                state.identity_files.push(v);
            }
        }
        "certificatefile" => {
            let v = single_val()?;
            if !v.eq_ignore_ascii_case("none") && !state.certificate_files.contains(&v) {
                state.certificate_files.push(v);
            }
        }
        "identityagent" => {
            let v = single_val()?;
            if state.identity_agent.is_none() {
                state.identity_agent = Some(if v.eq_ignore_ascii_case("none") {
                    IdentityAgentRaw::Disabled
                } else if v == "SSH_AUTH_SOCK" {
                    IdentityAgentRaw::SshAuthSock
                } else {
                    IdentityAgentRaw::Path(v)
                });
            }
        }
        "identitiesonly" => {
            let b = parse_bool_option(&single_val()?)?;
            state.identities_only.get_or_insert(b);
        }
        "forwardagent" => {
            let v = single_val()?;
            if state.forward_agent.is_none() {
                state.forward_agent = Some(parse_forward_agent(&v));
            }
        }
        "localforward" => {
            let tokens = split_config_tokens(&rest)?;
            let (spec, bind_implicit) = match tokens.as_slice() {
                [single] => parse_forward_spec_with_meta(single, false, false)?,
                [bind, target] => parse_config_forward(bind, Some(target), false, false)?,
                _ => {
                    return Err(OxError::Config(format!(
                        "invalid LocalForward '{rest}'"
                    )));
                }
            };
            state.local_forwards.push(PendingForward {
                spec,
                bind_implicit,
            });
        }
        "remoteforward" => {
            let tokens = split_config_tokens(&rest)?;
            let (spec, bind_implicit) = match tokens.as_slice() {
                [bind] => {
                    if bind.contains(':') && bind.matches(':').count() >= 2 {
                        parse_forward_spec_with_meta(bind, true, false)?
                    } else {
                        parse_config_forward(bind, None, true, false)?
                    }
                }
                [bind, target] => parse_config_forward(bind, Some(target), true, false)?,
                _ => {
                    return Err(OxError::Config(format!(
                        "invalid RemoteForward '{rest}'"
                    )));
                }
            };
            state.remote_forwards.push(PendingForward {
                spec,
                bind_implicit,
            });
        }
        "udplocalforward" => {
            let tokens = split_config_tokens(&rest)?;
            let (spec, bind_implicit) = match tokens.as_slice() {
                [bind, target] => parse_config_forward(bind, Some(target), false, true)?,
                [single] => parse_forward_spec_with_meta(single, false, true)?,
                _ => {
                    return Err(OxError::Config(format!(
                        "invalid UdpLocalForward '{rest}'"
                    )));
                }
            };
            state.local_forwards.push(PendingForward {
                spec,
                bind_implicit,
            });
        }
        "udpremoteforward" => {
            let tokens = split_config_tokens(&rest)?;
            let (spec, bind_implicit) = match tokens.as_slice() {
                [bind, target] => parse_config_forward(bind, Some(target), true, true)?,
                [single] => parse_forward_spec_with_meta(single, true, true)?,
                _ => {
                    return Err(OxError::Config(format!(
                        "invalid UdpRemoteForward '{rest}'"
                    )));
                }
            };
            state.remote_forwards.push(PendingForward {
                spec,
                bind_implicit,
            });
        }
        "dynamicforward" => {
            let v = single_val()?;
            let bind_implicit = !v.contains(':');
            let spec = parse_dynamic_forward(&v)?;
            state.dynamic_forwards.push(PendingForward {
                spec,
                bind_implicit,
            });
        }
        "clearallforwardings" => {
            let b = parse_bool_option(&single_val()?)?;
            state.clear_all_forwardings.get_or_insert(b);
        }
        "gatewayports" => {
            let b = parse_bool_option(&single_val()?)?;
            state.gateway_ports.get_or_insert(b);
        }
        "exitonforwardfailure" => {
            let b = parse_bool_option(&single_val()?)?;
            state.exit_on_forward_failure.get_or_insert(b);
        }
        "proxyjump" => {
            let jumps = parse_jump_hosts(&single_val()?)?;
            if state.proxy_jump.is_none() && state.proxy_command.is_none() {
                state.proxy_jump = Some(jumps);
            }
        }
        "proxycommand" => {
            let v = unquote_single_value(&rest);
            if state.proxy_command.is_none() && state.proxy_jump.as_ref().is_none_or(Vec::is_empty) {
                if v.eq_ignore_ascii_case("none") {
                    state.proxy_command = Some(None);
                } else {
                    state.proxy_command = Some(Some(v));
                }
            }
        }
        "requesttty" => {
            let v = single_val()?;
            let parsed = match v.to_ascii_lowercase().as_str() {
                "no" => RequestTty::No,
                "yes" => RequestTty::Yes,
                "force" => RequestTty::Force,
                "auto" => RequestTty::Auto,
                _ => return Err(OxError::Config(format!("invalid RequestTTY '{v}'"))),
            };
            state.request_tty.get_or_insert(parsed);
        }
        "remotecommand" => {
            let v = unquote_single_value(&rest);
            if state.remote_command.is_none() {
                if v.eq_ignore_ascii_case("none") {
                    state.remote_command = Some(None);
                } else {
                    state.remote_command = Some(Some(v));
                }
            }
        }
        "localcommand" => {
            let v = unquote_single_value(&rest);
            if state.local_command.is_none() {
                if v.eq_ignore_ascii_case("none") {
                    state.local_command = Some(None);
                } else {
                    state.local_command = Some(Some(v));
                }
            }
        }
        "permitlocalcommand" => {
            let b = parse_bool_option(&single_val()?)?;
            state.permit_local_command.get_or_insert(b);
        }
        "sendenv" => {
            let tokens = split_config_tokens(&rest)?;
            for tok in tokens {
                if let Some(neg) = tok.strip_prefix('-') {
                    state.send_env.retain(|p| !match_wildcard(p, neg, false));
                } else if !state.send_env.contains(&tok) {
                    state.send_env.push(tok);
                }
            }
        }
        "setenv" => {
            let tokens = split_config_tokens(&rest)?;
            for tok in tokens {
                if tok.eq_ignore_ascii_case("none") {
                    continue;
                }
                let Some((k, v)) = tok.split_once('=') else {
                    return Err(OxError::Config(format!(
                        "invalid SetEnv '{tok}': expected NAME=VALUE"
                    )));
                };
                if !state.set_env.iter().any(|(existing, _)| existing == k) {
                    state.set_env.push((k.to_string(), v.to_string()));
                }
            }
        }
        "stricthostkeychecking" => {
            let v = single_val()?;
            let parsed = match v.to_ascii_lowercase().as_str() {
                "yes" => StrictHostKeyChecking::Yes,
                "no" => StrictHostKeyChecking::No,
                "ask" => StrictHostKeyChecking::Ask,
                "accept-new" => StrictHostKeyChecking::AcceptNew,
                "off" => StrictHostKeyChecking::Off,
                _ => {
                    return Err(OxError::Config(format!(
                        "invalid StrictHostKeyChecking '{v}'"
                    )));
                }
            };
            state.strict_host_key_checking.get_or_insert(parsed);
        }
        "userknownhostsfile" => {
            let tokens = split_config_tokens(&rest)?;
            if state.user_known_hosts_files.is_none() {
                if tokens.len() == 1 && tokens[0].eq_ignore_ascii_case("none") {
                    state.user_known_hosts_files = Some(Vec::new());
                } else {
                    state.user_known_hosts_files = Some(tokens);
                }
            }
        }
        "globalknownhostsfile" => {
            let tokens = split_config_tokens(&rest)?;
            if state.global_known_hosts_files.is_none() {
                if tokens.len() == 1 && tokens[0].eq_ignore_ascii_case("none") {
                    state.global_known_hosts_files = Some(Vec::new());
                } else {
                    state.global_known_hosts_files = Some(tokens);
                }
            }
        }
        "hashknownhosts" => {
            let b = parse_bool_option(&single_val()?)?;
            state.hash_known_hosts.get_or_insert(b);
        }
        "hostkeyalias" => {
            let v = single_val()?;
            if state.host_key_alias.is_none() {
                state.host_key_alias = Some(v);
            }
        }
        "controlmaster" => {
            let v = single_val()?;
            let parsed = match v.to_ascii_lowercase().as_str() {
                "no" | "false" => ControlMaster::No,
                "yes" | "true" => ControlMaster::Yes,
                "ask" => ControlMaster::Ask,
                "auto" => ControlMaster::Auto,
                "autoask" => ControlMaster::AutoAsk,
                _ => return Err(OxError::Config(format!("invalid ControlMaster '{v}'"))),
            };
            state.control_master.get_or_insert(parsed);
        }
        "controlpath" => {
            let v = single_val()?;
            if state.control_path.is_none() {
                if v.eq_ignore_ascii_case("none") {
                    state.control_path = Some(None);
                } else {
                    state.control_path = Some(Some(v));
                }
            }
        }
        "controlpersist" => {
            let v = single_val()?;
            let parsed = match v.to_ascii_lowercase().as_str() {
                "no" | "false" => ControlPersist::No,
                "yes" | "true" => ControlPersist::Yes,
                _ => {
                    let secs = parse_ssh_duration(&v)?;
                    if secs == 0 {
                        ControlPersist::Yes
                    } else {
                        ControlPersist::Seconds(secs)
                    }
                }
            };
            state.control_persist.get_or_insert(parsed);
        }
        "escapechar" => {
            let v = single_val()?;
            let parsed = parse_escape_char(&v)?;
            state.escape_char.get_or_insert(parsed);
        }
        "addressfamily" => {
            let v = single_val()?;
            let parsed = match v.to_ascii_lowercase().as_str() {
                "any" => AddressFamily::Any,
                "inet" => AddressFamily::Inet,
                "inet6" => AddressFamily::Inet6,
                _ => return Err(OxError::Config(format!("invalid AddressFamily '{v}'"))),
            };
            state.address_family.get_or_insert(parsed);
        }
        "bindaddress" => {
            let v = single_val()?;
            if state.bind_address.is_none() {
                if v.eq_ignore_ascii_case("none") {
                    state.bind_address = Some(None);
                } else {
                    state.bind_address = Some(Some(v));
                }
            }
        }
        "bindinterface" => {
            let v = single_val()?;
            if state.bind_interface.is_none() {
                if v.eq_ignore_ascii_case("none") {
                    state.bind_interface = Some(None);
                } else {
                    state.bind_interface = Some(Some(v));
                }
            }
        }
        "connecttimeout" => {
            let v = single_val()?;
            if state.connect_timeout_secs.is_none() {
                if v.eq_ignore_ascii_case("none") {
                    state.connect_timeout_secs = Some(None);
                } else {
                    let secs = parse_ssh_duration(&v)?;
                    state.connect_timeout_secs = Some(Some(secs));
                }
            }
        }
        "connectionattempts" => {
            let v = single_val()?;
            let n: u32 = v
                .parse()
                .map_err(|_| OxError::Config(format!("invalid ConnectionAttempts '{v}'")))?;
            if n == 0 {
                return Err(OxError::Config("ConnectionAttempts must be >= 1".into()));
            }
            state.connection_attempts.get_or_insert(n);
        }
        "serveraliveinterval" => {
            let v = single_val()?;
            let secs = parse_ssh_duration(&v)?;
            state.server_alive_interval_secs.get_or_insert(secs);
        }
        "serveralivecountmax" => {
            let v = single_val()?;
            let n: u32 = v
                .parse()
                .map_err(|_| OxError::Config(format!("invalid ServerAliveCountMax '{v}'")))?;
            state.server_alive_count_max.get_or_insert(n);
        }
        "batchmode" => {
            let b = parse_bool_option(&single_val()?)?;
            state.batch_mode.get_or_insert(b);
        }
        "passwordauthentication" => {
            let b = parse_bool_option(&single_val()?)?;
            state.password_authentication.get_or_insert(b);
        }
        "pubkeyauthentication" => {
            let v = single_val()?;
            let parsed = match v.to_ascii_lowercase().as_str() {
                "no" | "false" => PubkeyAuthentication::No,
                "yes" | "true" => PubkeyAuthentication::Yes,
                "unbound" => PubkeyAuthentication::Unbound,
                "host-bound" => PubkeyAuthentication::HostBound,
                _ => {
                    return Err(OxError::Config(format!(
                        "invalid PubkeyAuthentication '{v}'"
                    )));
                }
            };
            state.pubkey_authentication.get_or_insert(parsed);
        }
        "kbdinteractiveauthentication" | "challengeresponseauthentication" => {
            let b = parse_bool_option(&single_val()?)?;
            state.kbd_interactive_authentication.get_or_insert(b);
        }
        "forwardx11" => {
            let b = parse_bool_option(&single_val()?)?;
            state.forward_x11.get_or_insert(b);
        }
        "forwardx11trusted" => {
            let b = parse_bool_option(&single_val()?)?;
            state.forward_x11_trusted.get_or_insert(b);
        }
        "forwardx11timeout" => {
            let v = single_val()?;
            let secs = parse_ssh_duration(&v)?;
            state.forward_x11_timeout_secs.get_or_insert(secs);
        }
        "xauthlocation" => {
            let v = single_val()?;
            if state.xauth_location.is_none() {
                state.xauth_location = Some(PathBuf::from(v));
            }
        }
        "tunnel" => {
            let v = single_val()?;
            let parsed = match v.to_ascii_lowercase().as_str() {
                "no" | "false" => TunnelOption::No,
                "yes" | "true" => TunnelOption::Yes,
                "point-to-point" => TunnelOption::PointToPoint,
                "ethernet" => TunnelOption::Ethernet,
                _ => return Err(OxError::Config(format!("invalid Tunnel '{v}'"))),
            };
            state.tunnel.get_or_insert(parsed);
        }
        "tunneldevice" => {
            let v = single_val()?;
            let (local, remote) = parse_tunnel_device(&v)?;
            state
                .tunnel_device
                .get_or_insert(TunnelDeviceSpec { local, remote });
        }
        "compression" => {
            let b = parse_bool_option(&single_val()?)?;
            state.compression.get_or_insert(b);
        }
        "obscurekeystroketiming" => {
            let v = single_val()?;
            let parsed = parse_obscure_keystroke_timing(&v)?;
            state.obscure_keystroke_timing.get_or_insert(parsed);
        }
        "streamlocalbindmask" => {
            let v = single_val()?;
            let stripped = v.trim_start_matches("0o").trim_start_matches("0O");
            let mask = u32::from_str_radix(stripped, 8)
                .map_err(|_| OxError::Config(format!("invalid octal StreamLocalBindMask '{v}'")))?;
            state.stream_local_bind_mask.get_or_insert(mask);
        }
        "streamlocalbindunlink" => {
            let b = parse_bool_option(&single_val()?)?;
            state.stream_local_bind_unlink.get_or_insert(b);
        }
        "forkafterauthentication" => {
            let b = parse_bool_option(&single_val()?)?;
            state.fork_after_authentication.get_or_insert(b);
        }
        "stdinnull" => {
            let b = parse_bool_option(&single_val()?)?;
            state.stdin_null.get_or_insert(b);
        }
        "sessiontype" => {
            let v = single_val()?;
            let parsed = match v.to_ascii_lowercase().as_str() {
                "none" => SessionType::None,
                "subsystem" => SessionType::Subsystem,
                "default" => SessionType::Default,
                _ => return Err(OxError::Config(format!("invalid SessionType '{v}'"))),
            };
            state.session_type.get_or_insert(parsed);
        }
        "tag" => {
            let v = single_val()?;
            if state.tag.is_none() {
                state.tag = Some(v);
            }
        }
        "loglevel" => {
            let v = single_val()?;
            let parsed = parse_log_level(&v)?;
            state.log_level.get_or_insert(parsed);
        }
        "refuseconnection" => {
            let reason = split_config_tokens(&rest)?;
            if reason.is_empty() {
                return Err(OxError::Config("missing RefuseConnection reason".into()));
            }
            // Preserve OxSSH's legacy boolean form, accepting OpenSSH's reason text.
            let refuse = reason.len() != 1 || parse_bool_option(&reason[0]).unwrap_or(true);
            state.refuse_connection.get_or_insert(refuse);
        }
        "addkeystoagent" => {
            let tokens = split_config_tokens(&rest)?;
            let parsed = parse_add_keys_to_agent(&tokens)?;
            state.add_keys_to_agent.get_or_insert(parsed);
        }
        "canonicalizehostname" => {
            let v = single_val()?;
            let parsed = match v.to_ascii_lowercase().as_str() {
                "no" | "false" => CanonicalizeHostname::No,
                "yes" | "true" => CanonicalizeHostname::Yes,
                "always" => CanonicalizeHostname::Always,
                _ => {
                    return Err(OxError::Config(format!(
                        "invalid CanonicalizeHostname '{v}'"
                    )));
                }
            };
            state.canonicalize_hostname.get_or_insert(parsed);
        }
        "canonicaldomains" => {
            let tokens = split_config_tokens(&rest)?;
            if state.canonical_domains.is_none() {
                if tokens.len() == 1 && tokens[0].eq_ignore_ascii_case("none") {
                    state.canonical_domains = Some(Vec::new());
                } else {
                    state.canonical_domains = Some(tokens);
                }
            }
        }
        "canonicalizemaxdots" => {
            let v = single_val()?;
            let n: u32 = v
                .parse()
                .map_err(|_| OxError::Config(format!("invalid CanonicalizeMaxDots '{v}'")))?;
            state.canonicalize_max_dots.get_or_insert(n);
        }
        "canonicalizefallbacklocal" => {
            let b = parse_bool_option(&single_val()?)?;
            state.canonicalize_fallback_local.get_or_insert(b);
        }

        // OxSSH extensions
        "transportmode" => {
            let v = single_val()?;
            let parsed = parse_transport_mode(&v)?;
            state.transport_mode.get_or_insert(parsed);
        }
        "quicport" => {
            let v = single_val()?;
            let p: u16 = v
                .parse()
                .map_err(|_| OxError::Config(format!("invalid QuicPort '{v}'")))?;
            if p == 0 {
                return Err(OxError::Config("QuicPort must be in range 1..=65535".into()));
            }
            state.quic_port.get_or_insert(p);
        }
        "udpmuxlinks" => {
            let v = single_val()?;
            let n: usize = v
                .parse()
                .map_err(|_| OxError::Config(format!("invalid UdpMuxLinks '{v}'")))?;
            if n == 0 {
                return Err(OxError::Config("UdpMuxLinks must be >= 1".into()));
            }
            state.udpmux_links.get_or_insert(n);
        }
        "redundancymode" => {
            let v = single_val()?;
            let parsed = parse_redundancy_mode(&v)?;
            state.redundancy_mode.get_or_insert(parsed);
        }
        "persistsession" => {
            let b = parse_bool_option(&single_val()?)?;
            state.persist_session.get_or_insert(b);
        }
        "restoresession" => {
            let v = single_val()?;
            if state.restore_session.is_none() {
                if v.eq_ignore_ascii_case("none") || v.eq_ignore_ascii_case("no") {
                    state.restore_session = Some(None);
                } else {
                    state.restore_session = Some(Some(v));
                }
            }
        }
        "zerortt" => {
            let b = parse_bool_option(&single_val()?)?;
            state.zero_rtt.get_or_insert(b);
        }
        "urlpath" => {
            let v = single_val()?;
            if state.url_path.is_none() {
                state.url_path = Some(v);
            }
        }
        "screendiff" => {
            let v = single_val()?;
            let parsed = parse_screen_diff_mode(&v)?;
            state.screen_diff.get_or_insert(parsed);
        }
        "predictiveecho" => {
            let v = single_val()?;
            let parsed = parse_predictive_echo_mode(&v)?;
            state.predictive_echo.get_or_insert(parsed);
        }
        "predictunderline" => {
            let b = parse_bool_option(&single_val()?)?;
            state.predict_underline.get_or_insert(b);
        }
        "predictthresholdms" => {
            let v = single_val()?;
            let ms: u32 = v
                .parse()
                .map_err(|_| OxError::Config(format!("invalid PredictThresholdMs '{v}'")))?;
            state.predict_threshold_ms.get_or_insert(ms);
        }
        "shellassist" => {
            let b = parse_bool_option(&single_val()?)?;
            state.shell_assist.get_or_insert(b);
        }
        "shellassistmaxhistory" => {
            let v = single_val()?;
            let n: usize = v
                .parse()
                .map_err(|_| OxError::Config(format!("invalid ShellAssistMaxHistory '{v}'")))?;
            state.shell_assist_max_history.get_or_insert(n);
        }
        "nestedterminalpassthrough" => {
            let b = parse_bool_option(&single_val()?)?;
            state.nested_terminal_passthrough.get_or_insert(b);
        }
        "hostnames" | "althostname" => {
            let tokens = split_config_tokens(&rest)?;
            for tok in tokens {
                for item in tok.split(',') {
                    let trimmed = item.trim();
                    if trimmed.eq_ignore_ascii_case("none") {
                        state.alt_hostnames.clear();
                    } else if !trimmed.is_empty()
                        && !state.alt_hostnames.iter().any(|x| x == trimmed)
                    {
                        state.alt_hostnames.push(trimmed.to_owned());
                    }
                }
            }
        }
        "multipath" => {
            let v = single_val()?;
            let parsed = parse_multipath_mode(&v)?;
            state.multipath.get_or_insert(parsed);
        }
        "requirepostquantum" => {
            let b = parse_bool_option(&single_val()?)?;
            state.require_post_quantum.get_or_insert(b);
        }
        "tcpcompanion" => {
            let v = single_val()?;
            let parsed = parse_tcp_companion_mode(&v)?;
            state.tcp_companion.get_or_insert(parsed);
        }
        "trustedproxyjump" => {
            let tokens = split_config_tokens(&rest)?;
            match tokens.as_slice() {
                [single] => {
                    if single.eq_ignore_ascii_case("none") {
                        state.trusted_proxy_jump.push(("*".to_string(), false));
                    } else if let Some((pat, flag)) = single.rsplit_once(':') {
                        let b = parse_bool_option(flag)?;
                        state.trusted_proxy_jump.push((pat.to_string(), b));
                    } else {
                        let b = parse_bool_option(single)?;
                        state.trusted_proxy_jump.push(("*".to_string(), b));
                    }
                }
                [pattern, flag] => {
                    let b = parse_bool_option(flag)?;
                    state.trusted_proxy_jump.push((pattern.clone(), b));
                }
                _ => {
                    return Err(OxError::Config(format!(
                        "invalid TrustedProxyJump '{rest}': expected '<pattern> yes|no' or 'yes|no'"
                    )));
                }
            }
        }
        "richtransportfd" => {
            let v = single_val()?;
            if state.rich_transport_fd.is_none() {
                if v.eq_ignore_ascii_case("none") {
                    state.rich_transport_fd = Some(None);
                } else {
                    let fd: i32 = v.parse().map_err(|_| {
                        OxError::Config(format!("invalid RichTransportFd '{v}'"))
                    })?;
                    if fd < 3 {
                        return Err(OxError::Config(format!(
                            "RichTransportFd must be >= 3, got {fd}"
                        )));
                    }
                    state.rich_transport_fd = Some(Some(fd));
                }
            }
        }
        "sftpbulk" => {
            let v = single_val()?;
            let value = if v.eq_ignore_ascii_case("auto") { None } else { Some(parse_bool_option(&v)?) };
            state.sftp_bulk.get_or_insert(value);
        }
        "bulkrammb" => {
            let v = single_val()?;
            let mb: u32 = v
                .parse()
                .map_err(|_| OxError::Config(format!("invalid BulkRamMb '{v}'")))?;
            if !(1..=4096).contains(&mb) {
                return Err(OxError::Config(format!(
                    "BulkRamMb must be in 1..=4096, got {mb}"
                )));
            }
            state.bulk_ram_mb.get_or_insert(mb);
        }

        other => {
            if is_compat_openssh_keyword(other) {
                let value = match other {
                    "knownhostscommand" => unquote_single_value(&rest),
                    "ciphers" | "macs" | "kexalgorithms" | "hostkeyalgorithms"
                    | "revokedhostkeys" | "casignaturealgorithms" | "requiredrsasize" => single_val()?,
                    _ => split_config_tokens(&rest)?.join(" "),
                };
                if value.is_empty() {
                    return Err(OxError::Config(format!("missing argument for option '{keyword}'")));
                }
                state.compat_options.entry(other.into()).or_insert(value);
            } else if is_ignored_unknown(other, &state.ignore_unknown) {
                tracing::debug!(option = %keyword, "ignoring unknown ssh_config option per IgnoreUnknown");
            } else {
                return Err(OxError::Config(format!(
                    "unknown ssh_config option '{keyword}'"
                )));
            }
        }
    }

    Ok(())
}

fn parse_forward_agent(v: &str) -> ForwardAgentRaw {
    match v.to_ascii_lowercase().as_str() {
        "no" | "false" => ForwardAgentRaw::No,
        "yes" | "true" => ForwardAgentRaw::Yes,
        _ => {
            if let Some(env_var) = v.strip_prefix('$') {
                ForwardAgentRaw::EnvVar(env_var.to_string())
            } else {
                ForwardAgentRaw::Path(v.to_string())
            }
        }
    }
}

fn parse_escape_char(v: &str) -> Result<EscapeChar> {
    if v.eq_ignore_ascii_case("none") {
        return Ok(EscapeChar::None);
    }
    let bytes = v.as_bytes();
    if bytes.len() == 1 {
        return Ok(EscapeChar::Char(bytes[0]));
    }
    if bytes.len() == 2 && bytes[0] == b'^' {
        let ch = bytes[1].to_ascii_uppercase();
        if (b'@'..=b'_').contains(&ch) {
            return Ok(EscapeChar::Char(ch - b'@'));
        }
    }
    Err(OxError::Config(format!("invalid EscapeChar '{v}'")))
}

fn parse_obscure_keystroke_timing(v: &str) -> Result<ObscureKeystrokeTiming> {
    let lower = v.to_ascii_lowercase();
    match lower.as_str() {
        "no" => Ok(ObscureKeystrokeTiming::No),
        "yes" => Ok(ObscureKeystrokeTiming::Yes),
        _ => {
            if let Some(ms_str) = lower.strip_prefix("interval:") {
                let ms: u32 = ms_str.parse().map_err(|_| {
                    OxError::Config(format!("invalid ObscureKeystrokeTiming '{v}'"))
                })?;
                Ok(ObscureKeystrokeTiming::IntervalMs(ms))
            } else {
                Err(OxError::Config(format!(
                    "invalid ObscureKeystrokeTiming '{v}'"
                )))
            }
        }
    }
}

fn parse_log_level(v: &str) -> Result<LogLevel> {
    match v.to_ascii_uppercase().as_str() {
        "QUIET" => Ok(LogLevel::Quiet),
        "FATAL" => Ok(LogLevel::Fatal),
        "ERROR" => Ok(LogLevel::Error),
        "INFO" => Ok(LogLevel::Info),
        "VERBOSE" => Ok(LogLevel::Verbose),
        "DEBUG" => Ok(LogLevel::Debug),
        "DEBUG1" => Ok(LogLevel::Debug1),
        "DEBUG2" => Ok(LogLevel::Debug2),
        "DEBUG3" => Ok(LogLevel::Debug3),
        _ => Err(OxError::Config(format!("invalid LogLevel '{v}'"))),
    }
}

fn parse_add_keys_to_agent(tokens: &[String]) -> Result<AddKeysToAgent> {
    match tokens {
        [v] => match v.to_ascii_lowercase().as_str() {
            "no" | "false" => Ok(AddKeysToAgent::No),
            "yes" | "true" => Ok(AddKeysToAgent::Yes),
            "ask" => Ok(AddKeysToAgent::Ask),
            "confirm" => Ok(AddKeysToAgent::Confirm),
            _ => Ok(AddKeysToAgent::Timeout(parse_ssh_duration(v)?)),
        },
        [first, second] if first.eq_ignore_ascii_case("confirm") => {
            Ok(AddKeysToAgent::ConfirmTimeout(parse_ssh_duration(second)?))
        }
        _ => Err(OxError::Config(format!(
            "invalid AddKeysToAgent '{tokens:?}'"
        ))),
    }
}

/// Parses an OxSSH `TransportMode` string (`auto|quic|ssh3|ssh2|udpmux`).
pub fn parse_transport_mode(v: &str) -> Result<TransportMode> {
    match v.trim().to_ascii_lowercase().as_str() {
        "auto" => Ok(TransportMode::Auto),
        "quic" => Ok(TransportMode::Quic),
        "ssh3" | "h3" => Ok(TransportMode::Ssh3),
        "ssh2" | "ssh2tcp" | "tcp" => Ok(TransportMode::Ssh2Tcp),
        "udpmux" | "quicoverudpmux" => Ok(TransportMode::QuicOverUdpMux),
        _ => Err(OxError::Config(format!(
            "invalid TransportMode '{v}': expected auto|quic|ssh3|ssh2|udpmux"
        ))),
    }
}

/// Parses an OxSSH `RedundancyMode` string (`auto|1|2|3`).
pub fn parse_redundancy_mode(v: &str) -> Result<RedundancyMode> {
    let lower = v.trim().to_ascii_lowercase();
    if lower == "auto" {
        return Ok(RedundancyMode::Auto);
    }
    let n: u8 = lower
        .parse()
        .map_err(|_| OxError::Config(format!("invalid RedundancyMode '{v}'")))?;
    if !(1..=MAX_REDUNDANCY_FACTOR).contains(&n) {
        return Err(OxError::Config(format!(
            "RedundancyMode must be 'auto' or 1..={MAX_REDUNDANCY_FACTOR}, got {n}"
        )));
    }
    Ok(RedundancyMode::Fixed(n))
}

/// Parses an OxSSH `ScreenDiff` setting (`no|auto|yes`).
pub fn parse_screen_diff_mode(v: &str) -> Result<ScreenDiffMode> {
    match v.trim().to_ascii_lowercase().as_str() {
        "no" | "off" | "false" => Ok(ScreenDiffMode::No),
        "auto" => Ok(ScreenDiffMode::Auto),
        "yes" | "on" | "true" => Ok(ScreenDiffMode::Yes),
        _ => Err(OxError::Config(format!(
            "invalid ScreenDiff '{v}' (expected no|auto|yes)"
        ))),
    }
}

/// Parses an OxSSH `PredictiveEcho` setting (`no|auto|yes`).
pub fn parse_predictive_echo_mode(v: &str) -> Result<PredictiveEchoConfigMode> {
    match v.trim().to_ascii_lowercase().as_str() {
        "no" | "off" | "false" => Ok(PredictiveEchoConfigMode::No),
        "auto" => Ok(PredictiveEchoConfigMode::Auto),
        "yes" | "on" | "always" | "true" => Ok(PredictiveEchoConfigMode::Yes),
        _ => Err(OxError::Config(format!(
            "invalid PredictiveEcho '{v}' (expected no|auto|yes)"
        ))),
    }
}

/// Parses an OxSSH `Multipath` setting (`auto|no|fastest|split`).
pub fn parse_multipath_mode(v: &str) -> Result<MultipathMode> {
    match v.trim().to_ascii_lowercase().as_str() {
        "auto" | "yes" | "on" => Ok(MultipathMode::Auto),
        "no" | "off" | "false" => Ok(MultipathMode::Off),
        "fastest" | "fastest-only" => Ok(MultipathMode::FastestOnly),
        "split" | "equal" | "balanced" => Ok(MultipathMode::EqualSplit),
        _ => Err(OxError::Config(format!(
            "invalid Multipath '{v}' (expected auto|no|fastest|split)"
        ))),
    }
}

/// Parses an OxSSH `TcpCompanion` setting (`auto|yes|no`).
pub fn parse_tcp_companion_mode(v: &str) -> Result<TcpCompanionMode> {
    match v.trim().to_ascii_lowercase().as_str() {
        "auto" => Ok(TcpCompanionMode::Auto),
        "yes" | "on" | "true" | "always" => Ok(TcpCompanionMode::Yes),
        "no" | "off" | "false" => Ok(TcpCompanionMode::No),
        _ => Err(OxError::Config(format!(
            "invalid TcpCompanion '{v}' (expected auto|yes|no)"
        ))),
    }
}

fn is_ignored_unknown(keyword_lower: &str, patterns: &[String]) -> bool {
    match_pattern_list(keyword_lower, patterns, true)
}

/// Value completion category for a client or server configuration option.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigValueKind {
    /// Free-form string, hostname, port, duration, or expression.
    FreeText,
    /// OpenSSH boolean (`yes` / `no`).
    Bool,
    /// Fixed set of canonical enum values.
    Enum(&'static [&'static str]),
    /// Filesystem path.
    File,
    /// Filesystem path or `none`.
    FileOrNone,
    /// Directory path or `none`.
    DirOrNone,
    /// SSH host alias or hostname.
    Host,
    /// SSH host alias/hostname or `none`.
    HostOrNone,
    /// Fixed keyword values or a filesystem path (e.g. `ForwardAgent`, `IdentityAgent`).
    ValuesOrFile(&'static [&'static str]),
    /// SSH cipher algorithm list.
    Ciphers,
    /// SSH MAC algorithm list.
    Macs,
    /// SSH KEX algorithm list.
    KexAlgorithms,
    /// SSH host key / public key signature algorithm list.
    KeyAlgorithms,
}

/// Declarative specification for a single supported `ssh_config` / `-o` option.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigOptionSpec {
    /// Canonical PascalCase option name (case-insensitive in OpenSSH / OxSSH).
    pub name: &'static str,
    /// Value completion category.
    pub value_kind: ConfigValueKind,
    /// Short human-readable description for shell completions.
    pub description: &'static str,
    /// True for OpenSSH compatibility directives stored in `compat_options`.
    pub is_compat: bool,
}

/// Authoritative single-source-of-truth table of every client `ssh_config` / `-o` option
/// recognized by OxSSH (used by both the config parser and shell completion generators).
pub const CLIENT_CONFIG_OPTIONS: &[ConfigOptionSpec] = &[
    // ---- Primary OpenSSH client directives ----
    ConfigOptionSpec { name: "AddKeysToAgent", value_kind: ConfigValueKind::Enum(&["no", "yes", "ask", "confirm"]), description: "Automatically add keys to SSH agent", is_compat: false },
    ConfigOptionSpec { name: "AddressFamily", value_kind: ConfigValueKind::Enum(&["any", "inet", "inet6"]), description: "Address family to use (any, inet, inet6)", is_compat: false },
    ConfigOptionSpec { name: "BatchMode", value_kind: ConfigValueKind::Bool, description: "Disable interactive passphrase/password prompts", is_compat: false },
    ConfigOptionSpec { name: "BindAddress", value_kind: ConfigValueKind::FreeText, description: "Local address to bind outgoing connections", is_compat: false },
    ConfigOptionSpec { name: "BindInterface", value_kind: ConfigValueKind::FreeText, description: "Local network interface for outgoing connections", is_compat: false },
    ConfigOptionSpec { name: "CanonicalDomains", value_kind: ConfigValueKind::FreeText, description: "Domains to search when canonicalizing hostnames", is_compat: false },
    ConfigOptionSpec { name: "CanonicalizeFallbackLocal", value_kind: ConfigValueKind::Bool, description: "Fall back to system resolver if canonicalization fails", is_compat: false },
    ConfigOptionSpec { name: "CanonicalizeHostname", value_kind: ConfigValueKind::Enum(&["no", "yes", "always"]), description: "Hostname canonicalization mode", is_compat: false },
    ConfigOptionSpec { name: "CanonicalizeMaxDots", value_kind: ConfigValueKind::FreeText, description: "Max dots in hostname before skipping canonicalization", is_compat: false },
    ConfigOptionSpec { name: "CertificateFile", value_kind: ConfigValueKind::FileOrNone, description: "User certificate file for authentication", is_compat: false },
    ConfigOptionSpec { name: "ChallengeResponseAuthentication", value_kind: ConfigValueKind::Bool, description: "Alias for KbdInteractiveAuthentication", is_compat: false },
    ConfigOptionSpec { name: "ClearAllForwardings", value_kind: ConfigValueKind::Bool, description: "Clear all configured port/socket forwardings", is_compat: false },
    ConfigOptionSpec { name: "Compression", value_kind: ConfigValueKind::Bool, description: "Enable connection compression", is_compat: false },
    ConfigOptionSpec { name: "ConnectTimeout", value_kind: ConfigValueKind::FreeText, description: "Connection timeout in seconds", is_compat: false },
    ConfigOptionSpec { name: "ConnectionAttempts", value_kind: ConfigValueKind::FreeText, description: "Number of connection attempts before failing", is_compat: false },
    ConfigOptionSpec { name: "ControlMaster", value_kind: ConfigValueKind::Enum(&["no", "yes", "ask", "auto", "autoask"]), description: "Enable connection sharing over a single transport", is_compat: false },
    ConfigOptionSpec { name: "ControlPath", value_kind: ConfigValueKind::FileOrNone, description: "Control socket path for connection sharing", is_compat: false },
    ConfigOptionSpec { name: "ControlPersist", value_kind: ConfigValueKind::Enum(&["no", "yes"]), description: "Keep ControlMaster running in background", is_compat: false },
    ConfigOptionSpec { name: "DynamicForward", value_kind: ConfigValueKind::FreeText, description: "Local SOCKS5 dynamic port forwarding", is_compat: false },
    ConfigOptionSpec { name: "EscapeChar", value_kind: ConfigValueKind::Enum(&["~", "none"]), description: "Session escape character", is_compat: false },
    ConfigOptionSpec { name: "ExitOnForwardFailure", value_kind: ConfigValueKind::Bool, description: "Terminate connection if any forwarding fails", is_compat: false },
    ConfigOptionSpec { name: "ForkAfterAuthentication", value_kind: ConfigValueKind::Bool, description: "Go to background after authentication", is_compat: false },
    ConfigOptionSpec { name: "ForwardAgent", value_kind: ConfigValueKind::ValuesOrFile(&["yes", "no"]), description: "Forward local authentication agent connection", is_compat: false },
    ConfigOptionSpec { name: "ForwardX11", value_kind: ConfigValueKind::Bool, description: "Redirect X11 connections over the secure channel", is_compat: false },
    ConfigOptionSpec { name: "ForwardX11Timeout", value_kind: ConfigValueKind::FreeText, description: "Timeout for untrusted X11 forwarding", is_compat: false },
    ConfigOptionSpec { name: "ForwardX11Trusted", value_kind: ConfigValueKind::Bool, description: "Grant remote X11 clients full display access", is_compat: false },
    ConfigOptionSpec { name: "GatewayPorts", value_kind: ConfigValueKind::Bool, description: "Allow remote hosts to connect to forwarded ports", is_compat: false },
    ConfigOptionSpec { name: "GlobalKnownHostsFile", value_kind: ConfigValueKind::FileOrNone, description: "Global known_hosts database file(s)", is_compat: false },
    ConfigOptionSpec { name: "HashKnownHosts", value_kind: ConfigValueKind::Bool, description: "Hash hostnames when adding to known_hosts", is_compat: false },
    ConfigOptionSpec { name: "HostKeyAlias", value_kind: ConfigValueKind::FreeText, description: "Alias used instead of hostname in known_hosts", is_compat: false },
    ConfigOptionSpec { name: "HostName", value_kind: ConfigValueKind::Host, description: "Real remote hostname or IP address to connect to", is_compat: false },
    ConfigOptionSpec { name: "IdentitiesOnly", value_kind: ConfigValueKind::Bool, description: "Use only explicitly configured identity files", is_compat: false },
    ConfigOptionSpec { name: "IdentityAgent", value_kind: ConfigValueKind::ValuesOrFile(&["none", "SSH_AUTH_SOCK"]), description: "Unix socket path for SSH authentication agent", is_compat: false },
    ConfigOptionSpec { name: "IdentityFile", value_kind: ConfigValueKind::FileOrNone, description: "Private key identity file", is_compat: false },
    ConfigOptionSpec { name: "IgnoreUnknown", value_kind: ConfigValueKind::FreeText, description: "Pattern list of unknown options to ignore", is_compat: false },
    ConfigOptionSpec { name: "KbdInteractiveAuthentication", value_kind: ConfigValueKind::Bool, description: "Allow keyboard-interactive authentication", is_compat: false },
    ConfigOptionSpec { name: "LocalCommand", value_kind: ConfigValueKind::FreeText, description: "Command to run locally after connecting", is_compat: false },
    ConfigOptionSpec { name: "LocalForward", value_kind: ConfigValueKind::FreeText, description: "Forward local TCP/Unix port to remote target", is_compat: false },
    ConfigOptionSpec { name: "LogLevel", value_kind: ConfigValueKind::Enum(&["QUIET", "FATAL", "ERROR", "INFO", "VERBOSE", "DEBUG", "DEBUG1", "DEBUG2", "DEBUG3"]), description: "Client logging verbosity level", is_compat: false },
    ConfigOptionSpec { name: "ObscureKeystrokeTiming", value_kind: ConfigValueKind::Enum(&["yes", "no"]), description: "Obfuscate interactive keystroke timing with chaff", is_compat: false },
    ConfigOptionSpec { name: "PasswordAuthentication", value_kind: ConfigValueKind::Bool, description: "Allow password authentication", is_compat: false },
    ConfigOptionSpec { name: "PermitLocalCommand", value_kind: ConfigValueKind::Bool, description: "Allow executing LocalCommand", is_compat: false },
    ConfigOptionSpec { name: "Port", value_kind: ConfigValueKind::FreeText, description: "Remote TCP/SSH port number", is_compat: false },
    ConfigOptionSpec { name: "ProxyCommand", value_kind: ConfigValueKind::FreeText, description: "Stdio proxy command used to reach the server", is_compat: false },
    ConfigOptionSpec { name: "ProxyJump", value_kind: ConfigValueKind::HostOrNone, description: "Comma-separated jump host(s) to tunnel through", is_compat: false },
    ConfigOptionSpec { name: "PubkeyAuthentication", value_kind: ConfigValueKind::Enum(&["yes", "no", "unbound", "host-bound"]), description: "Public key authentication mode", is_compat: false },
    ConfigOptionSpec { name: "RefuseConnection", value_kind: ConfigValueKind::Bool, description: "Refuse connections matching this host block", is_compat: false },
    ConfigOptionSpec { name: "RemoteCommand", value_kind: ConfigValueKind::FreeText, description: "Command to execute on the remote host", is_compat: false },
    ConfigOptionSpec { name: "RemoteForward", value_kind: ConfigValueKind::FreeText, description: "Forward remote TCP/Unix port to local target", is_compat: false },
    ConfigOptionSpec { name: "RequestTTY", value_kind: ConfigValueKind::Enum(&["auto", "yes", "no", "force"]), description: "Pseudo-terminal allocation policy", is_compat: false },
    ConfigOptionSpec { name: "SendEnv", value_kind: ConfigValueKind::FreeText, description: "Local environment variable patterns to send", is_compat: false },
    ConfigOptionSpec { name: "ServerAliveCountMax", value_kind: ConfigValueKind::FreeText, description: "Max missed keepalives before disconnecting", is_compat: false },
    ConfigOptionSpec { name: "ServerAliveInterval", value_kind: ConfigValueKind::FreeText, description: "Keepalive probe interval in seconds", is_compat: false },
    ConfigOptionSpec { name: "SessionType", value_kind: ConfigValueKind::Enum(&["default", "none", "subsystem"]), description: "Remote session type", is_compat: false },
    ConfigOptionSpec { name: "SetEnv", value_kind: ConfigValueKind::FreeText, description: "Explicit NAME=VALUE environment variables to send", is_compat: false },
    ConfigOptionSpec { name: "StdinNull", value_kind: ConfigValueKind::Bool, description: "Redirect standard input from /dev/null", is_compat: false },
    ConfigOptionSpec { name: "StreamLocalBindMask", value_kind: ConfigValueKind::FreeText, description: "Octal umask for forwarded Unix domain sockets", is_compat: false },
    ConfigOptionSpec { name: "StreamLocalBindUnlink", value_kind: ConfigValueKind::Bool, description: "Unlink existing Unix socket before forwarding", is_compat: false },
    ConfigOptionSpec { name: "StrictHostKeyChecking", value_kind: ConfigValueKind::Enum(&["ask", "accept-new", "yes", "no", "off"]), description: "Host key verification policy", is_compat: false },
    ConfigOptionSpec { name: "Tag", value_kind: ConfigValueKind::FreeText, description: "Tag name for Match tagged configuration blocks", is_compat: false },
    ConfigOptionSpec { name: "Tunnel", value_kind: ConfigValueKind::Enum(&["no", "yes", "point-to-point", "ethernet"]), description: "TUN/TAP VPN device forwarding mode", is_compat: false },
    ConfigOptionSpec { name: "TunnelDevice", value_kind: ConfigValueKind::FreeText, description: "Local and remote tunnel device numbers", is_compat: false },
    ConfigOptionSpec { name: "User", value_kind: ConfigValueKind::FreeText, description: "Remote login username", is_compat: false },
    ConfigOptionSpec { name: "UserKnownHostsFile", value_kind: ConfigValueKind::FileOrNone, description: "User known_hosts database file(s)", is_compat: false },
    ConfigOptionSpec { name: "XAuthLocation", value_kind: ConfigValueKind::File, description: "Full path to the xauth program", is_compat: false },

    // ---- OxSSH extension directives ----
    ConfigOptionSpec { name: "AltHostName", value_kind: ConfigValueKind::Host, description: "Additional target endpoint dialed in parallel", is_compat: false },
    ConfigOptionSpec { name: "SftpBulk", value_kind: ConfigValueKind::Enum(&["auto", "yes", "no"]), description: "Use negotiated SFTP range transfers over QUIC", is_compat: false },
    ConfigOptionSpec { name: "BulkRamMb", value_kind: ConfigValueKind::FreeText, description: "Per-transfer bulk receive RAM budget in MiB", is_compat: false },
    ConfigOptionSpec { name: "HostNames", value_kind: ConfigValueKind::Host, description: "Additional comma-separated target endpoints", is_compat: false },
    ConfigOptionSpec { name: "Multipath", value_kind: ConfigValueKind::Enum(&["auto", "no", "fastest", "split"]), description: "Multi-path QUIC bonding policy", is_compat: false },
    ConfigOptionSpec { name: "NestedTerminalPassthrough", value_kind: ConfigValueKind::Bool, description: "Allow nested terminal protocol passthrough", is_compat: false },
    ConfigOptionSpec { name: "PersistSession", value_kind: ConfigValueKind::Bool, description: "Keep remote session alive across disconnects", is_compat: false },
    ConfigOptionSpec { name: "PredictThresholdMs", value_kind: ConfigValueKind::FreeText, description: "RTT threshold in ms for PredictiveEcho auto", is_compat: false },
    ConfigOptionSpec { name: "PredictUnderline", value_kind: ConfigValueKind::Bool, description: "Underline unconfirmed predicted keystrokes", is_compat: false },
    ConfigOptionSpec { name: "PredictiveEcho", value_kind: ConfigValueKind::Enum(&["no", "auto", "yes"]), description: "Speculative local echo prediction mode", is_compat: false },
    ConfigOptionSpec { name: "QuicPort", value_kind: ConfigValueKind::FreeText, description: "UDP/QUIC destination port (defaults to Port)", is_compat: false },
    ConfigOptionSpec { name: "RedundancyMode", value_kind: ConfigValueKind::Enum(&["auto", "1", "2", "3"]), description: "Adaptive packet duplication redundancy", is_compat: false },
    ConfigOptionSpec { name: "RequirePostQuantum", value_kind: ConfigValueKind::Bool, description: "Require post-quantum hybrid key exchange", is_compat: false },
    ConfigOptionSpec { name: "RestoreSession", value_kind: ConfigValueKind::Enum(&["auto", "none"]), description: "Persistent session ID or name to reattach", is_compat: false },
    ConfigOptionSpec { name: "RichTransportFd", value_kind: ConfigValueKind::FreeText, description: "Inherited Unix socket fd (>= 3) for OxAppTransport v1", is_compat: false },
    ConfigOptionSpec { name: "ScreenDiff", value_kind: ConfigValueKind::Enum(&["no", "auto", "yes"]), description: "Virtual terminal screen-diff sync mode", is_compat: false },
    ConfigOptionSpec { name: "ShellAssist", value_kind: ConfigValueKind::Bool, description: "Enable local shell readline/completion assist", is_compat: false },
    ConfigOptionSpec { name: "ShellAssistMaxHistory", value_kind: ConfigValueKind::FreeText, description: "Maximum shell history entries synced", is_compat: false },
    ConfigOptionSpec { name: "TcpCompanion", value_kind: ConfigValueKind::Enum(&["auto", "yes", "no"]), description: "TCP QMUX companion and UDP-blocked failover mode", is_compat: false },
    ConfigOptionSpec { name: "TransportMode", value_kind: ConfigValueKind::Enum(&["auto", "quic", "ssh3", "ssh2", "udpmux"]), description: "Transport protocol selection", is_compat: false },
    ConfigOptionSpec { name: "TrustedProxyJump", value_kind: ConfigValueKind::FreeText, description: "Opt-in trusted ProxyJump host pattern for hop-by-hop bulk custody relay", is_compat: false },
    ConfigOptionSpec { name: "UdpLocalForward", value_kind: ConfigValueKind::FreeText, description: "Forward local UDP port to remote target", is_compat: false },
    ConfigOptionSpec { name: "UdpMuxLinks", value_kind: ConfigValueKind::FreeText, description: "Number of parallel UDP mux links", is_compat: false },
    ConfigOptionSpec { name: "UdpRemoteForward", value_kind: ConfigValueKind::FreeText, description: "Forward remote UDP port to local target", is_compat: false },
    ConfigOptionSpec { name: "UrlPath", value_kind: ConfigValueKind::FreeText, description: "SSH3 HTTP/3 endpoint URL path", is_compat: false },
    ConfigOptionSpec { name: "ZeroRtt", value_kind: ConfigValueKind::Bool, description: "Enable 0-RTT fast reconnect", is_compat: false },

    // ---- OpenSSH compatibility directives ----
    ConfigOptionSpec { name: "CASignatureAlgorithms", value_kind: ConfigValueKind::KeyAlgorithms, description: "Allowed CA signature algorithms", is_compat: true },
    ConfigOptionSpec { name: "CanonicalizePermittedCNAMEs", value_kind: ConfigValueKind::FreeText, description: "Permitted CNAME canonicalization rules", is_compat: true },
    ConfigOptionSpec { name: "ChannelTimeout", value_kind: ConfigValueKind::FreeText, description: "Idle timeout for open channels", is_compat: true },
    ConfigOptionSpec { name: "CheckHostIP", value_kind: ConfigValueKind::Bool, description: "Check host IP address in known_hosts", is_compat: true },
    ConfigOptionSpec { name: "Ciphers", value_kind: ConfigValueKind::Ciphers, description: "Allowed symmetric cipher algorithms", is_compat: true },
    ConfigOptionSpec { name: "EnableEscapeCommandline", value_kind: ConfigValueKind::Bool, description: "Enable OpenSSH's escape command line", is_compat: true },
    ConfigOptionSpec { name: "LogVerbose", value_kind: ConfigValueKind::FreeText, description: "Verbose log source patterns", is_compat: true },
    ConfigOptionSpec { name: "KbdInteractiveDevices", value_kind: ConfigValueKind::FreeText, description: "Keyboard interactive devices", is_compat: true },
    ConfigOptionSpec { name: "HostbasedKeyTypes", value_kind: ConfigValueKind::KeyAlgorithms, description: "Alias for HostbasedAcceptedAlgorithms", is_compat: true },
    ConfigOptionSpec { name: "EnableSSHKeysign", value_kind: ConfigValueKind::Bool, description: "Enable ssh-keysign helper for hostbased auth", is_compat: true },
    ConfigOptionSpec { name: "FingerprintHash", value_kind: ConfigValueKind::Enum(&["sha256", "md5"]), description: "Hash algorithm for key fingerprints", is_compat: true },
    ConfigOptionSpec { name: "GSSAPIAuthentication", value_kind: ConfigValueKind::Bool, description: "Allow GSSAPI authentication", is_compat: true },
    ConfigOptionSpec { name: "GSSAPIDelegateCredentials", value_kind: ConfigValueKind::Bool, description: "Forward GSSAPI credentials to server", is_compat: true },
    ConfigOptionSpec { name: "GSSAPIKeyExchange", value_kind: ConfigValueKind::Bool, description: "Allow GSSAPI key exchange", is_compat: true },
    ConfigOptionSpec { name: "GSSAPIRenewalForcesRekey", value_kind: ConfigValueKind::Bool, description: "Force rekey on GSSAPI credential renewal", is_compat: true },
    ConfigOptionSpec { name: "GSSAPITrustDns", value_kind: ConfigValueKind::Bool, description: "Trust DNS canonicalization for GSSAPI", is_compat: true },
    ConfigOptionSpec { name: "HostKeyAlgorithms", value_kind: ConfigValueKind::KeyAlgorithms, description: "Allowed server host key algorithms", is_compat: true },
    ConfigOptionSpec { name: "HostbasedAcceptedAlgorithms", value_kind: ConfigValueKind::KeyAlgorithms, description: "Accepted algorithms for hostbased auth", is_compat: true },
    ConfigOptionSpec { name: "HostbasedAuthentication", value_kind: ConfigValueKind::Bool, description: "Allow host-based authentication", is_compat: true },
    ConfigOptionSpec { name: "IPQoS", value_kind: ConfigValueKind::Enum(&["af11", "af12", "af13", "af21", "af22", "af23", "af31", "af32", "af33", "af41", "af42", "af43", "cs0", "cs1", "cs2", "cs3", "cs4", "cs5", "cs6", "cs7", "ef", "le", "lowdelay", "throughput", "reliability", "none"]), description: "IPv4 TOS / DSCP class for traffic", is_compat: true },
    ConfigOptionSpec { name: "KexAlgorithms", value_kind: ConfigValueKind::KexAlgorithms, description: "Allowed key exchange algorithms", is_compat: true },
    ConfigOptionSpec { name: "KnownHostsCommand", value_kind: ConfigValueKind::FreeText, description: "Command to obtain host keys", is_compat: true },
    ConfigOptionSpec { name: "MACs", value_kind: ConfigValueKind::Macs, description: "Allowed message authentication code algorithms", is_compat: true },
    ConfigOptionSpec { name: "NoHostAuthenticationForLocalhost", value_kind: ConfigValueKind::Bool, description: "Disable host key check for localhost", is_compat: true },
    ConfigOptionSpec { name: "NumberOfPasswordPrompts", value_kind: ConfigValueKind::FreeText, description: "Number of password authentication prompts", is_compat: true },
    ConfigOptionSpec { name: "PKCS11Provider", value_kind: ConfigValueKind::File, description: "PKCS#11 shared library path", is_compat: true },
    ConfigOptionSpec { name: "PermitRemoteOpen", value_kind: ConfigValueKind::FreeText, description: "Allowed remote forwarding destinations", is_compat: true },
    ConfigOptionSpec { name: "PreferredAuthentications", value_kind: ConfigValueKind::FreeText, description: "Preferred authentication method order", is_compat: true },
    ConfigOptionSpec { name: "Protocol", value_kind: ConfigValueKind::Enum(&["2"]), description: "SSH protocol version (2)", is_compat: true },
    ConfigOptionSpec { name: "ProxyUseFdpass", value_kind: ConfigValueKind::Bool, description: "Pass connected socket FD from ProxyCommand", is_compat: true },
    ConfigOptionSpec { name: "PubkeyAcceptedAlgorithms", value_kind: ConfigValueKind::KeyAlgorithms, description: "Accepted public key signature algorithms", is_compat: true },
    ConfigOptionSpec { name: "PubkeyAcceptedKeyTypes", value_kind: ConfigValueKind::KeyAlgorithms, description: "Alias for PubkeyAcceptedAlgorithms", is_compat: true },
    ConfigOptionSpec { name: "RekeyLimit", value_kind: ConfigValueKind::FreeText, description: "Maximum data/time before session rekey", is_compat: true },
    ConfigOptionSpec { name: "RequiredRSASize", value_kind: ConfigValueKind::FreeText, description: "Minimum RSA key size in bits", is_compat: true },
    ConfigOptionSpec { name: "RevokedHostKeys", value_kind: ConfigValueKind::File, description: "Revoked host keys file", is_compat: true },
    ConfigOptionSpec { name: "SecurityKeyProvider", value_kind: ConfigValueKind::File, description: "FIDO/U2F security key provider library", is_compat: true },
    ConfigOptionSpec { name: "SyslogFacility", value_kind: ConfigValueKind::Enum(&["DAEMON", "USER", "AUTH", "LOCAL0", "LOCAL1", "LOCAL2", "LOCAL3", "LOCAL4", "LOCAL5", "LOCAL6", "LOCAL7"]), description: "Syslog facility code for logging", is_compat: true },
    ConfigOptionSpec { name: "TCPKeepAlive", value_kind: ConfigValueKind::Bool, description: "Send OS-level TCP keepalive probes", is_compat: true },
    ConfigOptionSpec { name: "UpdateHostKeys", value_kind: ConfigValueKind::Enum(&["yes", "no", "ask"]), description: "Learn additional server host keys automatically", is_compat: true },
    ConfigOptionSpec { name: "UseKeychain", value_kind: ConfigValueKind::Bool, description: "Use macOS Keychain for key passphrases", is_compat: true },
    ConfigOptionSpec { name: "UseRoaming", value_kind: ConfigValueKind::Bool, description: "Legacy OpenSSH roaming option (no-op)", is_compat: true },
    ConfigOptionSpec { name: "VerifyHostKeyDNS", value_kind: ConfigValueKind::Enum(&["yes", "no", "ask"]), description: "Verify host key using DNS SSHFP records", is_compat: true },
    ConfigOptionSpec { name: "VisualHostKey", value_kind: ConfigValueKind::Bool, description: "Display ASCII art of remote host key", is_compat: true },
    ConfigOptionSpec { name: "WarnWeakCrypto", value_kind: ConfigValueKind::Bool, description: "Warn when negotiating weak algorithms", is_compat: true },
];

fn is_compat_openssh_keyword(lower: &str) -> bool {
    CLIENT_CONFIG_OPTIONS
        .iter()
        .any(|opt| opt.is_compat && opt.name.eq_ignore_ascii_case(lower))
}

fn is_known_client_keyword(lower: &str) -> bool {
    CLIENT_CONFIG_OPTIONS
        .iter()
        .any(|opt| opt.name.eq_ignore_ascii_case(lower))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct MockResolver {
        known: HashSet<String>,
    }

    impl HostnameResolver for MockResolver {
        fn resolves(&self, hostname: &str) -> bool {
            self.known.contains(hostname)
        }
    }

    pub(super) fn make_temp_dir(label: &str) -> PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "oxssh-config-client-test-{}-{}-{n}",
            std::process::id(),
            label
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn first_match_wins_and_precedence_layers() {
        let dir = make_temp_dir("precedence");
        let oxssh_cfg = dir.join("oxssh_config");
        let user_cfg = dir.join("ssh_config");
        let sys_cfg = dir.join("sys_ssh_config");

        std::fs::write(
            &oxssh_cfg,
            r#"
Host app
    Port 2201
    TransportMode quic
    UdpMuxLinks 32
"#,
        )
        .unwrap();

        std::fs::write(
            &user_cfg,
            r#"
Host app
    HostName 10.0.1.50
    User user_from_ssh
    Port 2202
    TransportMode ssh2
"#,
        )
        .unwrap();

        std::fs::write(
            &sys_cfg,
            r#"
Host *
    User sysuser
    Port 2222
    ServerAliveInterval 60
"#,
        )
        .unwrap();

        // File precedence: oxssh > ~/.ssh/config > /etc/ssh/ssh_config
        let cfg = ClientConfigLoader::empty()
            .with_oxssh_config(Some(oxssh_cfg.clone()))
            .with_user_config(Some(user_cfg.clone()))
            .with_system_config(Some(sys_cfg.clone()))
            .with_local_user("localme")
            .with_home_dir("/home/localme")
            .resolve("app")
            .unwrap();

        assert_eq!(cfg.hostname, "10.0.1.50");
        assert_eq!(cfg.port, 2201); // from oxssh config
        assert_eq!(cfg.user, "user_from_ssh"); // from ~/.ssh/config
        assert_eq!(cfg.server_alive_interval_secs, 60); // from system config
        assert_eq!(cfg.transport_mode, TransportMode::Quic);
        assert_eq!(cfg.udpmux_links, 32);

        // CLI > -o > files
        let cfg2 = ClientConfigLoader::empty()
            .with_oxssh_config(Some(oxssh_cfg))
            .with_user_config(Some(user_cfg))
            .with_system_config(Some(sys_cfg))
            .with_cli_options(["Port=2299", "User=optuser", "Port=2288"])
            .with_cli_overrides(CliOverrides {
                port: Some(2277),
                ..Default::default()
            })
            .resolve("app")
            .unwrap();

        assert_eq!(cfg2.port, 2277); // CLI flag beats -o
        assert_eq!(cfg2.user, "optuser"); // -o beats config files

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn host_wildcards_negation_and_match_blocks() {
        let cfg_text = r#"
Host *.prod.example.com !bastion.prod.example.com
    User prodops
    Tag production

Host bastion.prod.example.com
    User jump
    Port 2222

Match host *.prod.example.com !user jump
    ProxyJump jump@bastion.prod.example.com:2222

Match tagged production
    PersistSession yes
    RedundancyMode 3

Match final originalhost web1.prod.example.com
    ZeroRtt yes

Host *
    User fallback
    Port 22
"#;

        let web = ClientConfigLoader::empty()
            .with_inline_config(".", cfg_text)
            .with_local_user("alice")
            .with_home_dir("/home/alice")
            .resolve("web1.prod.example.com")
            .unwrap();

        assert_eq!(web.user, "prodops");
        assert_eq!(web.tag.as_deref(), Some("production"));
        assert_eq!(web.proxy_jump.len(), 1);
        assert_eq!(web.proxy_jump[0].host, "bastion.prod.example.com");
        assert_eq!(web.proxy_jump[0].port, Some(2222));
        assert!(web.persist_session);
        assert_eq!(web.redundancy_mode, RedundancyMode::Fixed(3));
        assert!(web.zero_rtt);

        let bastion = ClientConfigLoader::empty()
            .with_inline_config(".", cfg_text)
            .with_local_user("alice")
            .with_home_dir("/home/alice")
            .resolve("bastion.prod.example.com")
            .unwrap();

        assert_eq!(bastion.user, "jump");
        assert_eq!(bastion.port, 2222);
        assert!(bastion.proxy_jump.is_empty());
        assert!(!bastion.persist_session);
    }

    #[test]
    fn match_final_placed_above_host_block() {
        let cfg_text = r#"
Match final host *.internal.corp
    ProxyJump bastion.corp
    User internaluser

Match final tagged blue
    Port 2244

Host app
    HostName app01.internal.corp
    Tag blue

Host *
    User defaultuser
    Port 22
"#;

        let resolved = resolve_from_str(cfg_text, "app").unwrap();
        assert_eq!(resolved.hostname, "app01.internal.corp");
        // OpenSSH retains the values selected by Host * on pass one.
        assert_eq!(resolved.user, "defaultuser");
        assert_eq!(resolved.port, 22);
        assert_eq!(resolved.proxy_jump.len(), 1);
        assert_eq!(resolved.proxy_jump[0].host, "bastion.corp");
    }

    #[test]
    fn match_exec_and_negated_exec() {
        let cfg_text = r#"
Match exec "true"
    Port 2211

Match !exec "false"
    User execuser

Match exec "false"
    User neveruser
"#;
        let resolved = ClientConfigLoader::empty()
            .with_inline_config(".", cfg_text)
            .with_local_user("bob")
            .resolve("myhost")
            .unwrap();
        assert_eq!(resolved.port, 2211);
        assert_eq!(resolved.user, "execuser");
    }

    #[test]
    fn canonicalization_with_mock_resolver_and_match_canonical() {
        let cfg_text = r#"
CanonicalizeHostname yes
CanonicalDomains corp.example.com lab.example.com
CanonicalizeMaxDots 1
CanonicalizeFallbackLocal no

Match canonical host *.corp.example.com
    User corpuser
    Port 2222

Host *
    User defaultuser
    Port 22
"#;
        let mut known = HashSet::new();
        known.insert("db1.corp.example.com".to_string());
        let resolver = MockResolver { known };

        let resolved = ClientConfigLoader::empty()
            .with_inline_config(".", cfg_text)
            .resolve_with_resolver("db1", &resolver)
            .unwrap();

        assert_eq!(resolved.original_host, "db1");
        assert_eq!(resolved.hostname, "db1.corp.example.com");
        assert_eq!(resolved.user, "defaultuser");
        assert_eq!(resolved.port, 22);

        // Unresolvable host fails when CanonicalizeFallbackLocal is no.
        let err = ClientConfigLoader::empty()
            .with_inline_config(".", cfg_text)
            .resolve_with_resolver("missing", &resolver);
        assert!(err.is_err());
    }

    #[test]
    fn recursive_include_glob_cycle_and_depth_guard() {
        let dir = make_temp_dir("include");
        let conf_d = dir.join("conf.d");
        std::fs::create_dir_all(&conf_d).unwrap();

        std::fs::write(
            dir.join("main.conf"),
            "Include conf.d/*.conf\nHost *\n    User mainuser\n    Port 22\n",
        )
        .unwrap();
        std::fs::write(
            conf_d.join("10-first.conf"),
            "Host box\n    Port 2210\n",
        )
        .unwrap();
        std::fs::write(
            conf_d.join("20-second.conf"),
            "Host box\n    Port 2220\n    User boxuser\n",
        )
        .unwrap();

        let resolved = ClientConfigLoader::empty()
            .with_config_file(dir.join("main.conf"))
            .resolve("box")
            .unwrap();
        assert_eq!(resolved.port, 2210); // 10-first sorted before 20-second
        assert_eq!(resolved.user, "boxuser");

        // Cycle detection: a -> b -> a
        let a = dir.join("cycle_a.conf");
        let b = dir.join("cycle_b.conf");
        std::fs::write(&a, format!("Include {}\n", b.display())).unwrap();
        std::fs::write(&b, format!("Include {}\n", a.display())).unwrap();
        let cycle_err = ClientConfigLoader::empty()
            .with_config_file(&a)
            .resolve("box");
        assert!(cycle_err.is_err());
        assert!(cycle_err.unwrap_err().to_string().contains("cycle"));

        // Depth limit (> 16)
        for idx in 0..=18 {
            let p = dir.join(format!("depth_{idx}.conf"));
            if idx < 18 {
                let next = dir.join(format!("depth_{}.conf", idx + 1));
                std::fs::write(&p, format!("Include {}\n", next.display())).unwrap();
            } else {
                std::fs::write(&p, "Port 2222\n").unwrap();
            }
        }
        let depth_err = ClientConfigLoader::empty()
            .with_config_file(dir.join("depth_0.conf"))
            .resolve("box");
        assert!(depth_err.is_err());
        assert!(depth_err.unwrap_err().to_string().contains("depth"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn full_keywords_tokens_forwards_and_ssh_g_output() {
        let cfg_text = r#"
IgnoreUnknown CustomThing,Foo*

Host prod
    HostName %h.example.com
    User deploy
    Port 2222
    IdentityFile ~/.ssh/id_%r_%n
    CertificateFile ~/.ssh/id_%r-cert.pub
    IdentityAgent ~/.ssh/agent.sock
    IdentitiesOnly yes
    ForwardAgent yes
    LocalForward 8080 127.0.0.1:80
    LocalForward udp/5353 1.1.1.1:53
    LocalForward /tmp/%r.sock /var/run/docker.sock
    UdpLocalForward 5354 8.8.8.8:53
    RemoteForward 9090 127.0.0.1:9000
    RemoteForward 1081
    UdpRemoteForward 5355 127.0.0.1:5355
    DynamicForward 127.0.0.1:1080
    GatewayPorts yes
    ExitOnForwardFailure yes
    RequestTTY force
    RemoteCommand "tmux attach -t %r@%n"
    LocalCommand echo %u@%L:%l:%i:%d:%C
    PermitLocalCommand yes
    SendEnv LANG LC_* -LC_ALL
    SetEnv COLORTERM=truecolor FOO=bar
    StrictHostKeyChecking accept-new
    UserKnownHostsFile ~/.ssh/known_%n
    GlobalKnownHostsFile /etc/ssh/global_kh
    HashKnownHosts yes
    HostKeyAlias prod-alias
    ControlMaster auto
    ControlPath ~/.ssh/cm-%C
    ControlPersist 10m
    EscapeChar ^a
    AddressFamily inet
    BindAddress 192.168.1.5
    BindInterface eth0
    ConnectTimeout 15
    ConnectionAttempts 3
    ServerAliveInterval 30
    ServerAliveCountMax 5
    BatchMode yes
    PasswordAuthentication no
    PubkeyAuthentication host-bound
    KbdInteractiveAuthentication no
    ForwardX11 yes
    ForwardX11Trusted yes
    ForwardX11Timeout 20m
    XAuthLocation /opt/bin/xauth
    Tunnel point-to-point
    TunnelDevice 0:1
    Compression yes
    ObscureKeystrokeTiming interval:25
    StreamLocalBindMask 0111
    StreamLocalBindUnlink yes
    ForkAfterAuthentication yes
    StdinNull yes
    SessionType subsystem
    Tag web-tier
    LogLevel VERBOSE
    RefuseConnection no
    AddKeysToAgent confirm 1h
    TransportMode ssh3
    QuicPort 4433
    UdpMuxLinks 24
    RedundancyMode 2
    PersistSession yes
    RestoreSession auto
    ZeroRtt yes
    UrlPath /custom-ssh3
    CustomThing ignored_value
    FooBar also_ignored
"#;

        let resolved = ClientConfigLoader::empty()
            .with_inline_config(".", cfg_text)
            .with_local_user("alice")
            .with_local_uid(1000)
            .with_local_hostname("laptop.home.arpa")
            .with_home_dir("/home/alice")
            .resolve("prod")
            .unwrap();

        assert_eq!(resolved.hostname, "prod.example.com");
        assert_eq!(resolved.user, "deploy");
        assert_eq!(resolved.port, 2222);
        assert_eq!(
            resolved.identity_files,
            vec![PathBuf::from("/home/alice/.ssh/id_deploy_prod")]
        );
        assert_eq!(
            resolved.certificate_files,
            vec![PathBuf::from("/home/alice/.ssh/id_deploy-cert.pub")]
        );
        assert_eq!(
            resolved.identity_agent,
            IdentityAgent::Path(PathBuf::from("/home/alice/.ssh/agent.sock"))
        );
        assert!(resolved.identities_only);
        assert_eq!(resolved.forward_agent, ForwardAgent::Yes);
        assert_eq!(resolved.local_forwards.len(), 4);
        // GatewayPorts yes promoted omitted bind host to "*"
        assert_eq!(
            resolved.local_forwards[0],
            ForwardSpec::Local {
                bind: ForwardEndpoint::Tcp {
                    host: "*".into(),
                    port: 8080,
                },
                target: ForwardEndpoint::Tcp {
                    host: "127.0.0.1".into(),
                    port: 80,
                },
            }
        );
        assert_eq!(
            resolved.local_forwards[1],
            ForwardSpec::Local {
                bind: ForwardEndpoint::Udp {
                    host: "*".into(),
                    port: 5353,
                },
                target: ForwardEndpoint::Udp {
                    host: "1.1.1.1".into(),
                    port: 53,
                },
            }
        );
        assert_eq!(
            resolved.local_forwards[2],
            ForwardSpec::Local {
                bind: ForwardEndpoint::Unix(PathBuf::from("/tmp/deploy.sock")),
                target: ForwardEndpoint::Unix(PathBuf::from("/var/run/docker.sock")),
            }
        );
        assert_eq!(resolved.remote_forwards.len(), 3);
        assert_eq!(
            resolved.remote_forwards[1],
            ForwardSpec::ReverseDynamicSocks {
                bind_host: "*".into(),
                bind_port: 1081,
            }
        );
        assert_eq!(resolved.dynamic_forwards.len(), 1);
        assert_eq!(resolved.escape_char, EscapeChar::Char(1)); // ^a
        assert_eq!(resolved.control_persist, ControlPersist::Seconds(600));
        assert_eq!(resolved.forward_x11_timeout_secs, 1200);
        assert_eq!(resolved.stream_local_bind_mask, 0o111);
        assert_eq!(resolved.obscure_keystroke_timing, ObscureKeystrokeTiming::IntervalMs(25));
        assert_eq!(resolved.add_keys_to_agent, AddKeysToAgent::ConfirmTimeout(3600));
        assert_eq!(resolved.transport_mode, TransportMode::Ssh3);
        assert_eq!(resolved.effective_quic_port(), 4433);
        assert_eq!(resolved.udpmux_links, 24);
        assert_eq!(resolved.redundancy_mode, RedundancyMode::Fixed(2));
        assert!(resolved.persist_session);
        assert_eq!(resolved.restore_session.as_deref(), Some("auto"));
        assert!(resolved.zero_rtt);
        assert_eq!(resolved.url_path, "/custom-ssh3");
        assert!(resolved.control_path.as_ref().unwrap().to_string_lossy().starts_with("/home/alice/.ssh/cm-"));

        let dumped = format_ssh_G(&resolved);
        assert!(dumped.contains("hostname prod.example.com\n"));
        assert!(dumped.contains("port 2222\n"));
        assert!(dumped.contains("transportmode ssh3\n"));
        assert!(dumped.contains("quicport 4433\n"));
        assert!(dumped.contains("udpmuxlinks 24\n"));
        assert!(dumped.contains("urlpath /custom-ssh3\n"));
    }

    #[test]
    fn clear_all_forwardings_clears_local_remote_dynamic() {
        let cfg_text = r#"
Host box
    LocalForward 8080 127.0.0.1:80
    RemoteForward 9090 127.0.0.1:90
    DynamicForward 1080
    ClearAllForwardings yes
"#;
        let resolved = resolve_from_str(cfg_text, "box").unwrap();
        assert!(resolved.clear_all_forwardings);
        assert!(resolved.local_forwards.is_empty());
        assert!(resolved.remote_forwards.is_empty());
        assert!(resolved.dynamic_forwards.is_empty());
    }

    #[test]
    fn rejects_unknown_option_not_in_ignore_unknown() {
        let err = resolve_from_str("Host *\n    BogusOption 123\n", "example.com");
        assert!(err.is_err());
    }

    #[test]
    fn dash_f_replaces_default_configs_and_dash_f_none_skips_all() {
        let dir = make_temp_dir("dash_f");
        let user_cfg = dir.join("user.conf");
        let custom_cfg = dir.join("custom.conf");
        std::fs::write(&user_cfg, "Host *\n    Port 2201\n    User usercfg\n").unwrap();
        std::fs::write(&custom_cfg, "Host *\n    Port 2202\n").unwrap();

        let from_custom = ClientConfigLoader::empty()
            .with_user_config(Some(user_cfg.clone()))
            .with_config_file(&custom_cfg)
            .with_local_user("me")
            .resolve("box")
            .unwrap();
        assert_eq!(from_custom.port, 2202);
        assert_eq!(from_custom.user, "me"); // user_cfg was skipped!

        let from_none = ClientConfigLoader::empty()
            .with_user_config(Some(user_cfg))
            .with_config_file("none")
            .with_local_user("me")
            .resolve("box")
            .unwrap();
        assert_eq!(from_none.port, 22);
        assert_eq!(from_none.user, "me");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn canonicalize_yes_skips_with_proxy_but_always_runs() {
        let mut known = HashSet::new();
        known.insert("app.corp.local".to_string());
        let resolver = MockResolver { known };

        let cfg_yes = r#"
CanonicalizeHostname yes
CanonicalDomains corp.local
Host app
    ProxyJump bastion
"#;
        let res_yes = ClientConfigLoader::empty()
            .with_inline_config(".", cfg_yes)
            .resolve_with_resolver("app", &resolver)
            .unwrap();
        assert_eq!(res_yes.hostname, "app");

        let cfg_always = r#"
CanonicalizeHostname always
CanonicalDomains corp.local
Host app
    ProxyJump bastion
"#;
        let res_always = ClientConfigLoader::empty()
            .with_inline_config(".", cfg_always)
            .resolve_with_resolver("app", &resolver)
            .unwrap();
        assert_eq!(res_always.hostname, "app.corp.local");
    }

    #[test]
    fn conditional_include_and_none_clearings_and_sendenv_removal() {
        let dir = make_temp_dir("cond_inc");
        let included = dir.join("secret.conf");
        std::fs::write(&included, "Port 2299\nUser secretuser\n").unwrap();

        let main = dir.join("main.conf");
        std::fs::write(
            &main,
            format!(
                r#"
Host special
    Include {}

Host plain
    IdentityFile none
    ProxyJump none
    UserKnownHostsFile none
    GlobalKnownHostsFile none
    ControlPath none
    SendEnv LANG LC_ALL LC_CTYPE
    SendEnv -LC_*
    SetEnv A=first B=1
    SetEnv A=second C=3

Host *
    ProxyJump fallback-jump
    Port 2200
"#,
                included.display()
            ),
        )
        .unwrap();

        let special = ClientConfigLoader::empty()
            .with_config_file(&main)
            .resolve("special")
            .unwrap();
        assert_eq!(special.port, 2299);
        assert_eq!(special.user, "secretuser");

        let plain = ClientConfigLoader::empty()
            .with_config_file(&main)
            .resolve("plain")
            .unwrap();
        assert_eq!(plain.port, 2200); // secret.conf was NOT included!
        assert!(plain.identity_files.is_empty());
        assert!(plain.proxy_jump.is_empty());
        assert!(plain.user_known_hosts_files.is_empty());
        assert!(plain.global_known_hosts_files.is_empty());
        assert!(plain.control_path.is_none());
        assert_eq!(plain.send_env, vec!["LANG"]);
        assert_eq!(
            plain.set_env,
            vec![
                ("A".into(), "first".into()),
                ("B".into(), "1".into()),
                ("C".into(), "3".into()),
            ]
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn match_localuser_all_equals_syntax_and_short_circuit_exec() {
        let cfg_text = r#"
Match localuser=alice !originalhost=blocked
    Port 2255

Match host=never-matches exec="exit 1"
    Port 9999

Match all
    User alluser
"#;
        let resolved = ClientConfigLoader::empty()
            .with_inline_config(".", cfg_text)
            .with_local_user("alice")
            .with_allow_match_exec(false) // would fail or skip exec if reached
            .resolve("allowed")
            .unwrap();
        assert_eq!(resolved.port, 2255);
        assert_eq!(resolved.user, "alluser");
    }

    #[test]
    fn screen_diff_predict_shell_assist_and_multipath_defaults_and_opt_in() {
        // Default config MUST keep ScreenDiff, PredictiveEcho, ShellAssist,
        // and NestedTerminalPassthrough strictly OFF!
        let default_cfg = resolve_from_str("", "plain-host").unwrap();
        assert_eq!(default_cfg.screen_diff, ScreenDiffMode::No);
        assert_eq!(default_cfg.predictive_echo, PredictiveEchoConfigMode::No);
        assert!(default_cfg.predict_underline);
        assert_eq!(default_cfg.predict_threshold_ms, DEFAULT_PREDICT_THRESHOLD_MS);
        assert!(!default_cfg.shell_assist);
        assert_eq!(
            default_cfg.shell_assist_max_history,
            DEFAULT_SHELL_ASSIST_MAX_HISTORY
        );
        assert!(!default_cfg.nested_terminal_passthrough);
        assert!(default_cfg.alt_hostnames.is_empty());
        assert_eq!(default_cfg.multipath, MultipathMode::Auto);

        let opt_in_cfg = r#"
Host tsneo-fast
    HostName siratis-macbook-neo.tailb624ab.ts.net
    HostNames 100.110.132.92:2323, [fd7a:115c:a1e0::92]:2323
    AltHostName 192.168.1.50:2323
    Port 2323
    ScreenDiff yes
    PredictiveEcho auto
    PredictUnderline no
    PredictThresholdMs 45
    ShellAssist yes
    ShellAssistMaxHistory 2500
    NestedTerminalPassthrough yes
    Multipath split
"#;
        let resolved = resolve_from_str(opt_in_cfg, "tsneo-fast").unwrap();
        assert_eq!(resolved.screen_diff, ScreenDiffMode::Yes);
        assert_eq!(resolved.predictive_echo, PredictiveEchoConfigMode::Auto);
        assert!(!resolved.predict_underline);
        assert_eq!(resolved.predict_threshold_ms, 45);
        assert!(resolved.shell_assist);
        assert_eq!(resolved.shell_assist_max_history, 2500);
        assert!(resolved.nested_terminal_passthrough);
        assert_eq!(resolved.multipath, MultipathMode::EqualSplit);
        assert_eq!(
            resolved.all_target_specs(),
            vec![
                "siratis-macbook-neo.tailb624ab.ts.net",
                "100.110.132.92:2323",
                "[fd7a:115c:a1e0::92]:2323",
                "192.168.1.50:2323",
            ]
        );
        let g = format_ssh_G(&resolved);
        assert!(g.contains("screendiff yes\n"));
        assert!(g.contains("predictiveecho auto\n"));
        assert!(g.contains("shellassist yes\n"));
        assert!(g.contains("shellassistmaxhistory 2500\n"));
        assert!(g.contains("nestedterminalpassthrough yes\n"));
        assert!(g.contains("multipath split\n"));
    }

    #[test]
    fn require_post_quantum_client_directive_defaults_off_and_resolves() {
        let default_cfg = resolve_from_str("", "plain-box").unwrap();
        assert!(!default_cfg.require_post_quantum);
        assert!(format_ssh_G(&default_cfg).contains("requirepostquantum no\n"));

        let pq_cfg = resolve_from_str(
            "Host pq-box\n  HostName 10.0.0.5\n  RequirePostQuantum yes\n",
            "pq-box",
        )
        .unwrap();
        assert!(pq_cfg.require_post_quantum);
        assert!(format_ssh_G(&pq_cfg).contains("requirepostquantum yes\n"));

        let cli_opt_cfg = ClientConfigLoader::empty()
            .with_local_user("tester")
            .with_home_dir("/tmp")
            .with_cli_options(["RequirePostQuantum=yes"])
            .resolve("plain-box")
            .unwrap();
        assert!(cli_opt_cfg.require_post_quantum);
    }

    #[test]
    fn client_config_options_table_has_no_duplicates_and_all_parse() {
        let mut seen = HashSet::new();
        for spec in CLIENT_CONFIG_OPTIONS {
            let lower = spec.name.to_ascii_lowercase();
            assert!(
                seen.insert(lower.clone()),
                "duplicate client config option in CLIENT_CONFIG_OPTIONS: {}",
                spec.name
            );
            assert!(is_known_client_keyword(&lower));

            // Validate every advertised enum value (or a sample value) parses cleanly!
            match spec.value_kind {
                ConfigValueKind::Bool => {
                    for v in ["yes", "no"] {
                        let line = format!("{}={v}", spec.name);
                        ClientConfigLoader::empty()
                            .with_local_user("tester")
                            .with_home_dir("/tmp")
                            .with_cli_options([line.as_str()])
                            .resolve("example")
                            .unwrap_or_else(|e| panic!("failed to parse -o {line}: {e}"));
                    }
                }
                ConfigValueKind::Enum(vals) => {
                    for v in vals {
                        let line = format!("{}={v}", spec.name);
                        ClientConfigLoader::empty()
                            .with_local_user("tester")
                            .with_home_dir("/tmp")
                            .with_cli_options([line.as_str()])
                            .resolve("example")
                            .unwrap_or_else(|e| panic!("failed to parse -o {line}: {e}"));
                    }
                }
                ConfigValueKind::ValuesOrFile(vals) => {
                    for v in vals {
                        let line = format!("{}={v}", spec.name);
                        ClientConfigLoader::empty()
                            .with_local_user("tester")
                            .with_home_dir("/tmp")
                            .with_cli_options([line.as_str()])
                            .resolve("example")
                            .unwrap_or_else(|e| panic!("failed to parse -o {line}: {e}"));
                    }
                }
                _ => {
                    let sample = match lower.as_str() {
                        "port" | "quicport" | "connecttimeout" | "connectionattempts"
                        | "serveraliveinterval" | "serveralivecountmax" | "forwardx11timeout"
                        | "canonicalizemaxdots" | "udpmuxlinks" | "predictthresholdms"
                        | "shellassistmaxhistory" | "numberofpasswordprompts"
                        | "requiredrsasize" | "bulkrammb" | "richtransportfd" => "10",
                        "trustedproxyjump" => "bastion.example.com yes",
                        "streamlocalbindmask" => "0177",
                        "localforward" | "remoteforward" | "udplocalforward"
                        | "udpremoteforward" => "8080 127.0.0.1:80",
                        "dynamicforward" => "1080",
                        "tunneldevice" => "0:0",
                        "setenv" => "FOO=bar",
                        "urlpath" => "/ssh3-term",
                        _ => "example",
                    };
                    let line = format!("{}={sample}", spec.name);
                    if matches!(lower.as_str(), "knownhostscommand" | "revokedhostkeys" | "casignaturealgorithms" | "requiredrsasize") {
                        assert!(ClientConfigLoader::empty()
                            .with_cli_options([line.as_str()])
                            .resolve("example").is_err());
                        continue;
                    }
                    ClientConfigLoader::empty()
                        .with_local_user("tester")
                        .with_home_dir("/tmp")
                        .with_cli_options([line.as_str()])
                        .resolve("example")
                        .unwrap_or_else(|e| panic!("failed to parse -o {line}: {e}"));
                }
            }
        }
    }

    #[test]
    fn bulk_options_are_bounded_and_trust_is_first_match() {
        let defaults = resolve_from_str("", "target").unwrap();
        assert!(!defaults.is_trusted_proxy_jump("bastion"));
        assert_eq!(defaults.rich_transport_fd, None);
        assert!(defaults.sftp_bulk_auto);
        assert!(resolve_from_str("SftpBulk auto\nSftpBulk no", "target").unwrap().sftp_bulk_auto);
        let off = resolve_from_str("SftpBulk no", "target").unwrap();
        assert!(!off.sftp_bulk && !off.sftp_bulk_auto);
        assert!(resolve_from_str("SftpBulk yes", "target").unwrap().sftp_bulk);
        let cfg = resolve_from_str(
            "Host target\n TrustedProxyJump excluded no\n TrustedProxyJump * yes\n RichTransportFd 3\n BulkRamMb 4\n",
            "target",
        ).unwrap();
        assert!(!cfg.is_trusted_proxy_jump("excluded"));
        assert!(cfg.is_trusted_proxy_jump("bastion"));
        assert_eq!(cfg.rich_transport_fd, Some(3));
        assert_eq!(cfg.bulk_ram_mb, 4);
        for bad in ["RichTransportFd 2", "BulkRamMb 0", "BulkRamMb 4097"] {
            assert!(resolve_from_str(bad, "target").is_err());
        }
    }
}
