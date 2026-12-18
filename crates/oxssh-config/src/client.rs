//! OpenSSH-compatible client configuration parser and resolver (`ssh_config`)
//! with full OxSSH transport/session/UDP extensions.
//!
//! Resolution follows OpenSSH first-match-wins precedence:
//! CLI flags > `-o` options > `-F <file>` (or `~/.config/oxssh/config` >
//! `~/.ssh/config` > `/etc/ssh/ssh_config`) > defaults.

mod authentication;
mod directives;
mod openssh;
mod host_trust;
#[cfg(test)]
mod openssh_tests;
pub use openssh::unsupported_options;
use openssh::{ALGORITHMS, split_config_tokens};

use crate::forward::parse_forward_spec_with_meta;
pub use crate::forward::{
    ForwardFlag, format_forward_endpoint, format_forward_spec, parse_config_forward, parse_dynamic_forward,
    parse_forward_flag, parse_forward_spec, parse_stdio_forward, parse_tunnel_device,
};
use crate::pattern::{
    match_pattern_list, match_wildcard, parse_bool_option, parse_ssh_duration, split_keyword_and_rest,
    unquote_single_value,
};
pub use crate::tokens::{TokenContext, expand_path_tokens, expand_tilde, expand_tokens};
use crate::tokens::{detect_local_hostname, detect_local_uid, detect_local_user, expand_hostname_tokens};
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

/// `EscapeChar` setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EscapeChar {
    None,
    Char(u8),
}

/// `TunnelDevice` specification (`local:remote`, where `None` means `any`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TunnelDeviceSpec {
    pub local: Option<u32>,
    pub remote: Option<u32>,
}

/// OxSSH adaptive packet duplication mode (`RedundancyMode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum RedundancyMode {
    #[default]
    Auto,
    Fixed(u8),
}

/// Default `ShellAssistMaxHistory` cap (1,000 recent commands).
pub const DEFAULT_SHELL_ASSIST_MAX_HISTORY: usize = 1000;
/// Default `PredictThresholdMs` RTT threshold for `PredictiveEcho auto`.
pub const DEFAULT_PREDICT_THRESHOLD_MS: u32 = 30;

/// Single jump hop parsed from `ProxyJump` / `-J`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JumpHost {
    pub user: Option<String>,
    pub host: String,
    pub port: Option<u16>,
}

/// DNS resolver abstraction used by `CanonicalizeHostname`.
pub trait HostnameResolver {
    /// Returns `true` if `hostname` resolves to at least one address.
    fn resolves(&self, hostname: &str) -> bool;
}

/// Default resolver backed by the operating system resolver (`ToSocketAddrs`).
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemHostnameResolver;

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

#[cfg(test)]
mod tests;

mod strict_host_key_checking;
pub use strict_host_key_checking::*;
mod pubkey_authentication;
pub use pubkey_authentication::*;
mod log_level;
pub use log_level::*;
mod multipath_mode_types;
pub use multipath_mode_types::*;
mod parse_jump_hosts;
pub use parse_jump_hosts::*;
mod resolved_host_config;
pub use resolved_host_config::*;
mod client_config_loader_new;
mod format_ssh_g;
pub use format_ssh_g::*;
mod default_system_ssh_config_path;
use default_system_ssh_config_path::*;
mod evaluate;
mod partial_client_config_apply_cli_overrides;
mod partial_client_config_finalize;
use evaluate::*;
mod evaluate_match_clause;
use evaluate_match_clause::*;
mod parse;
pub use parse::*;
mod client_config_options_types;
pub use client_config_options_types::*;
mod compat_openssh_keyword;
use compat_openssh_keyword::*;
