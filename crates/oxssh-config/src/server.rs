//! OxSSH server configuration (`oxsshd.toml` and OpenSSH `sshd_config` compatibility),
//! `[[match]]` block resolution, access control evaluation, validation (`oxsshd -t`),
//! and effective configuration dumping (`oxsshd -T -C ...`).

mod auth_policy;
pub use auth_policy::ServerKeyPolicy;
mod global;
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

/// Parsed `-C user=...,addr=...,group=...` connection context for `oxsshd -T -C`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginContext {
    pub user: String,
    pub groups: Vec<String>,
    pub addr: IpAddr,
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
    refuse_connection: bool,
    authentication_methods: bool,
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

#[cfg(test)]
mod tests;

mod allow_forwarding;
pub use allow_forwarding::*;
mod max_startups;
pub use max_startups::*;
mod penalty_config;
pub use penalty_config::*;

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

mod server_config;
pub use server_config::*;
mod effective_server_config_types;
pub use effective_server_config_types::*;
mod deserialize_opt_string_or_list;
mod effective_server_config_allows_password_for;
mod effective_server_config_dump_effective;
mod server_config_load_default;
mod server_config_resolve_for_login;
mod server_config_validate;
use deserialize_opt_string_or_list::*;
mod sshd;
mod sshd_config_parser_apply_match_directive;
mod sshd_config_parser_parse_file;
use sshd::*;
