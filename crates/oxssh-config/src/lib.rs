//! OpenSSH-compatible client (`ssh_config`) and server (`oxsshd.toml` / `sshd_config`)
//! configuration parsing, resolution, validation, token expansion, and forwarding
//! specification helpers for OxSSH.

#![forbid(unsafe_code)]

pub mod client;
pub mod forward;
pub mod pattern;
pub mod server;
pub mod tokens;

pub use client::{
    AddKeysToAgent, AddressFamily, CLIENT_CONFIG_OPTIONS, CanonicalizeHostname, CliOverrides,
    ClientConfigLoader, ConfigOptionSpec, ConfigValueKind, ControlMaster, ControlPersist,
    DEFAULT_PREDICT_THRESHOLD_MS, DEFAULT_SHELL_ASSIST_MAX_HISTORY, DEFAULT_SSH3_URL_PATH,
    EscapeChar, ForwardAgent, HostnameResolver, IdentityAgent, JumpHost, LogLevel,
    MAX_INCLUDE_DEPTH, MultipathMode, ObscureKeystrokeTiming, PredictiveEchoConfigMode,
    PubkeyAuthentication, RedundancyMode, RequestTty, ResolvedHostConfig, ScreenDiffMode,
    SessionType, StrictHostKeyChecking, SystemHostnameResolver, TcpCompanionMode, TunnelDeviceSpec,
    TunnelOption, format_ssh_G, parse_jump_hosts, parse_multipath_mode, parse_predictive_echo_mode,
    parse_redundancy_mode, parse_screen_diff_mode, parse_tcp_companion_mode, parse_transport_mode,
    resolve_from_str, resolve_host_config,
};
pub use forward::{
    ForwardFlag, format_forward_endpoint, format_forward_spec, parse_config_forward,
    parse_dynamic_forward, parse_forward_flag, parse_forward_spec, parse_stdio_forward,
    parse_tunnel_device,
};
pub use pattern::{
    CidrBlock, match_address_entry, match_address_list, match_pattern_list, match_wildcard,
    parse_ssh_duration,
};
pub use server::{
    AllowForwarding, DEFAULT_SERVER_SSH3_URL_PATH, EffectiveServerConfig, LoginContext,
    MaxStartups, PenaltyConfig, PenaltyOverflowMode, PermitRootLogin, PermitTunnel, ServerConfig,
    ServerGatewayPorts, ServerMatchBlock, parse_sshd_connection_spec,
};
pub use tokens::{
    TokenContext, detect_local_hostname, detect_local_uid, detect_local_user,
    expand_hostname_tokens, expand_path_tokens, expand_tilde, expand_tokens,
};
