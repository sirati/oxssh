use super::*;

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
