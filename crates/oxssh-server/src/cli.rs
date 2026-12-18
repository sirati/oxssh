//! OpenSSH-compatible `oxsshd` CLI parsing, `-o` directive overrides,
//! configuration validation (`-t`), and effective configuration dumping (`-T -C ...`).
//!
//! Zero locks, zero `unsafe` code.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

use clap::{ArgAction, Parser, ValueEnum};
use oxssh_config::{
    AllowForwarding, MaxStartups, PenaltyConfig, PermitRootLogin, PermitTunnel, ServerConfig,
    ServerGatewayPorts, parse_ssh_duration, parse_sshd_connection_spec,
};
use oxssh_core::{OxError, Result, paths};
use oxssh_crypto::{HostKeyPair, RevokedKeys, parse_openssh_certificate, parse_openssh_pubkey};
use oxssh_platform::UserIdentity;

/// Shell target for `oxsshd --completions <bash|zsh|fish>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CompletionShell {
    Bash,
    Zsh,
    Fish,
}

/// OxSSH server daemon (`oxsshd`) CLI arguments with OpenSSH `sshd` flag compatibility.
#[derive(Debug, Clone, Parser)]
#[command(
    name = "oxsshd",
    version,
    about = "OxSSH dual-stack QUIC / SSH3 / SSHv2 server daemon",
    disable_help_flag = true
)]
pub struct OxsshdCli {
    /// Print help information and exit.
    #[arg(long = "help", action = ArgAction::Help)]
    pub help: Option<bool>,

    /// Path to server configuration file (`oxsshd.toml` or OpenSSH `sshd_config`).
    #[arg(short = 'f', value_name = "CONFIG")]
    pub config_file: Option<PathBuf>,

    /// Port(s) to listen on (overrides `Port` / `listen_addrs` ports). Repeatable.
    #[arg(short = 'p', value_name = "PORT")]
    pub ports: Vec<u16>,

    /// Run in foreground and do not detach/daemonize.
    #[arg(short = 'D')]
    pub no_daemon: bool,

    /// Write diagnostic logs to standard error instead of syslog/default sink.
    #[arg(short = 'e')]
    pub log_stderr: bool,

    /// Debug mode / increase log verbosity (repeatable: `-d`, `-dd`, `-ddd`).
    #[arg(short = 'd', action = ArgAction::Count)]
    pub debug: u8,

    /// Increase log verbosity (repeatable: `-v`, `-vv`, `-vvv`).
    #[arg(short = 'v', action = ArgAction::Count)]
    pub verbose: u8,

    /// Test configuration validity and host keys, then exit.
    #[arg(short = 't')]
    pub test_config: bool,

    /// Extended test mode: check configuration, dump effective configuration, and exit.
    #[arg(short = 'T')]
    pub extended_test: bool,

    /// Connection parameters for `-T` (`user=...,addr=...,group=...`).
    #[arg(short = 'C', value_name = "CONNECTION_SPEC")]
    pub connection_spec: Option<String>,

    /// Host private key file(s) (overrides configured `HostKey` / `host_keys`). Repeatable.
    #[arg(short = 'h', value_name = "HOST_KEY_FILE")]
    pub host_keys: Vec<PathBuf>,

    /// OpenSSH-style `Option=Value` configuration override. Repeatable.
    #[arg(short = 'o', value_name = "OPTION")]
    pub options: Vec<String>,

    /// Run unprivileged for the current user only (single-user daemon mode).
    #[arg(long = "single-user")]
    pub single_user: bool,

    /// Run in-process without two-process privilege separation (for unprivileged/embedded/test runs).
    #[arg(long = "no-privsep")]
    pub no_privsep: bool,

    /// Listen on UDP (QUIC `oxssh/1` + `h3`) only; disable TCP listener.
    #[arg(long = "udp-only", conflicts_with = "tcp_only")]
    pub udp_only: bool,

    /// Listen on TCP (`SSH-2.0` + `QMUX`) only; disable UDP listener.
    #[arg(long = "tcp-only", conflicts_with = "udp_only")]
    pub tcp_only: bool,

    /// Directory for persistent server state (stateless reset key, auto-generated host keys).
    #[arg(long = "data-dir", value_name = "DIR")]
    pub data_dir: Option<PathBuf>,

    /// Directory for detached per-session IPC sockets (`<session_id>.sock`).
    #[arg(long = "sessions-dir", value_name = "DIR")]
    pub sessions_dir: Option<PathBuf>,

    /// Emit shell completion script to stdout and exit (`bash`, `zsh`, or `fish`).
    #[arg(long = "completions", value_name = "SHELL", value_enum)]
    pub completions: Option<CompletionShell>,

    /// Internal subprocess role: unprivileged network/QUIC/SSH parser child process.
    #[arg(long = "privsep-net-child", hide = true)]
    pub privsep_net_child: bool,

    /// Internal subprocess role: detached per-session user holder surviving `oxsshd` restarts.
    #[arg(long = "session-holder", hide = true)]
    pub session_holder: bool,
}

impl OxsshdCli {
    /// Effective verbosity count combining `-d` and `-v`.
    pub fn verbosity(&self) -> u8 {
        self.debug.saturating_add(self.verbose)
    }

    /// True if `-D` or `-d` is set (matching OpenSSH `sshd`, where `-d` implies foreground).
    pub fn run_in_foreground(&self) -> bool {
        self.no_daemon || self.debug > 0 || self.single_user
    }
}

/// Resolve the persistent server data directory (`quic_stateless_reset.key`, auto host keys).
pub fn resolve_data_dir(cli: &OxsshdCli) -> PathBuf {
    if let Some(ref dir) = cli.data_dir {
        return dir.clone();
    }
    if cli.single_user || oxssh_platform::current_euid() != 0 {
        paths::config_dir().join("server")
    } else {
        paths::system_server_dir()
    }
}

/// Resolve the detached session-holder IPC socket directory.
pub fn resolve_sessions_dir(cli: &OxsshdCli) -> PathBuf {
    if let Some(ref dir) = cli.sessions_dir {
        return dir.clone();
    }
    if cli.single_user || oxssh_platform::current_euid() != 0 {
        oxssh_session::default_sessions_dir()
    } else {
        #[cfg(unix)]
        {
            PathBuf::from("/run/oxssh/sessions")
        }
        #[cfg(windows)]
        {
            paths::system_server_dir().join("sessions")
        }
    }
}

/// Load `ServerConfig` from `-f` (or default search locations) and apply all CLI overrides.
pub fn load_and_apply_config(cli: &OxsshdCli) -> Result<ServerConfig> {
    load_and_apply_config_with_algorithms(cli).map(|(cfg, _)| cfg)
}

/// Retain transport policy separately because it applies before a login or Match rule exists.
pub fn load_and_apply_config_with_algorithms(
    cli: &OxsshdCli,
) -> Result<(ServerConfig, BTreeMap<String, String>)> {
    let (mut cfg, file_algorithms) = match &cli.config_file {
        Some(path) => ServerConfig::load_file_with_algorithms(path)?,
        None => ServerConfig::load_default_with_algorithms()?,
    };

    let mut algorithms = BTreeMap::new();
    for opt in &cli.options {
        if let Some((raw_key, raw_value)) = split_option_pair(opt.trim()) {
            let key = raw_key.to_ascii_lowercase();
            if matches!(key.as_str(), "ciphers" | "macs" | "kexalgorithms" | "hostkeyalgorithms") {
                let values = oxssh_config::pattern::split_config_tokens(raw_value.trim())?;
                if values.len() > 1 {
                    return Err(OxError::Config(format!("-o {raw_key} requires one algorithm list")));
                }
                algorithms.entry(key).or_insert_with(|| values.into_iter().next().unwrap_or_default());
                continue;
            }
        }
        apply_cli_option(&mut cfg, opt)?;
    }
    for (key, value) in file_algorithms {
        algorithms.entry(key).or_insert(value);
    }

    // Apply explicit `-h <host_key>` overrides.
    if !cli.host_keys.is_empty() {
        cfg.host_keys = cli.host_keys.clone();
    }

    // Apply explicit `-p <port>` overrides across the configured listen IPs.
    if !cli.ports.is_empty() {
        let mut unique_ips: Vec<IpAddr> = Vec::new();
        for addr in &cfg.listen_addrs {
            if !unique_ips.contains(&addr.ip()) {
                unique_ips.push(addr.ip());
            }
        }
        if unique_ips.is_empty() {
            unique_ips.push(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
            unique_ips.push(IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        }
        let mut new_addrs = Vec::with_capacity(unique_ips.len() * cli.ports.len());
        for &port in &cli.ports {
            for &ip in &unique_ips {
                let sa = SocketAddr::new(ip, port);
                if !new_addrs.contains(&sa) {
                    new_addrs.push(sa);
                }
            }
        }
        cfg.listen_addrs = new_addrs;
    }

    if cli.udp_only {
        cfg.udp_enabled = true;
        cfg.tcp_enabled = false;
    } else if cli.tcp_only {
        cfg.udp_enabled = false;
        cfg.tcp_enabled = true;
    }

    if cli.single_user
        && let Ok(me) = UserIdentity::current()
        && cfg.allow_users.is_empty()
    {
        cfg.allow_users = vec![me.username];
    }

    if cfg.use_pam {
        tracing::warn!("UsePAM yes requested but OxSSH does not run PAM authentication, account or session modules");
    }
    Ok((cfg, algorithms))
}

/// Apply a single OpenSSH-style `-o Option=Value` or `-o "Option Value"` override onto `cfg`.
pub fn apply_cli_option(cfg: &mut ServerConfig, spec: &str) -> Result<()> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(OxError::Config("empty -o option".into()));
    }

    let (raw_key, raw_val) = split_option_pair(trimmed).ok_or_else(|| {
        OxError::Config(format!(
            "invalid -o option '{trimmed}': expected Key=Value or 'Key Value'"
        ))
    })?;
    let key = raw_key.trim().to_ascii_lowercase();
    let val = unquote(raw_val.trim());
    let tokens: Vec<String> = split_tokens(&val);
    let first = || -> Result<&str> {
        tokens
            .first()
            .map(String::as_str)
            .ok_or_else(|| OxError::Config(format!("missing value for -o {raw_key}")))
    };

    match key.as_str() {
        "port" => {
            let port: u16 = first()?
                .parse()
                .map_err(|_| OxError::Config(format!("invalid Port '{val}'")))?;
            let mut ips: Vec<IpAddr> = Vec::new();
            for a in &cfg.listen_addrs {
                if !ips.contains(&a.ip()) {
                    ips.push(a.ip());
                }
            }
            if ips.is_empty() {
                ips.push(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
            }
            cfg.listen_addrs = ips.into_iter().map(|ip| SocketAddr::new(ip, port)).collect();
        }
        "listenaddress" => {
            let sa = parse_listen_addr(first()?, cfg.listen_addrs.first().map(|a| a.port()).unwrap_or(22))?;
            cfg.listen_addrs = vec![sa];
        }
        "udpenabled" => cfg.udp_enabled = parse_bool(first()?)?,
        "tcpenabled" => cfg.tcp_enabled = parse_bool(first()?)?,
        "hostkey" => cfg.host_keys.push(PathBuf::from(val)),
        "hostcertificate" => cfg.host_certificates.push(PathBuf::from(val)),
        "trustedusercakeys" => {
            cfg.trusted_user_ca_keys = if val.eq_ignore_ascii_case("none") {
                None
            } else {
                Some(PathBuf::from(val))
            };
        }
        "revokedkeys" => {
            cfg.revoked_keys = if val.eq_ignore_ascii_case("none") {
                None
            } else {
                Some(PathBuf::from(val))
            };
        }
        "authorizedkeysfile" => {
            if tokens.len() == 1 && tokens[0].eq_ignore_ascii_case("none") {
                cfg.authorized_keys_files.clear();
            } else {
                cfg.authorized_keys_files = tokens;
            }
        }
        "authorizedkeyscommand" => {
            cfg.authorized_keys_command = if val.eq_ignore_ascii_case("none") {
                None
            } else {
                Some(val)
            };
        }
        "authorizedkeyscommanduser" => {
            cfg.authorized_keys_command_user = if val.eq_ignore_ascii_case("none") {
                None
            } else {
                Some(val)
            };
        }
        "allowusers" => cfg.allow_users = tokens,
        "denyusers" => cfg.deny_users = tokens,
        "allowgroups" => cfg.allow_groups = tokens,
        "denygroups" => cfg.deny_groups = tokens,
        "permitrootlogin" => cfg.permit_root_login = PermitRootLogin::parse_str(first()?)?,
        "passwordauthentication" => cfg.password_authentication = parse_bool(first()?)?,
        "pubkeyauthentication" => cfg.pubkey_authentication = parse_bool(first()?)?,
        "kbdinteractiveauthentication" | "challengeresponseauthentication" => {
            cfg.kbd_interactive_authentication = parse_bool(first()?)?;
        }
        "usepam" => cfg.use_pam = parse_bool(first()?)?,
        "allowtcpforwarding" => cfg.allow_tcp_forwarding = AllowForwarding::parse_str(first()?)?,
        "allowudpforwarding" => cfg.allow_udp_forwarding = AllowForwarding::parse_str(first()?)?,
        "allowstreamlocalforwarding" => {
            cfg.allow_stream_local_forwarding = AllowForwarding::parse_str(first()?)?;
        }
        "allowagentforwarding" => cfg.allow_agent_forwarding = parse_bool(first()?)?,
        "gatewayports" => cfg.gateway_ports = ServerGatewayPorts::parse_str(first()?)?,
        "x11forwarding" => cfg.x11_forwarding = parse_bool(first()?)?,
        "x11displayoffset" => {
            cfg.x11_display_offset = first()?
                .parse()
                .map_err(|_| OxError::Config(format!("invalid X11DisplayOffset '{val}'")))?;
        }
        "x11uselocalhost" => cfg.x11_use_localhost = parse_bool(first()?)?,
        "permittunnel" => cfg.permit_tunnel = PermitTunnel::parse_str(first()?)?,
        "permittty" => cfg.permit_tty = parse_bool(first()?)?,
        "permitopen" => cfg.permit_open = tokens,
        "permitlisten" => cfg.permit_listen = tokens,
        "disableforwarding" => cfg.disable_forwarding = parse_bool(first()?)?,
        "forcecommand" => {
            cfg.force_command = if val.eq_ignore_ascii_case("none") {
                None
            } else {
                Some(val)
            };
        }
        "chrootdirectory" => {
            cfg.chroot_directory = if val.eq_ignore_ascii_case("none") {
                None
            } else {
                Some(PathBuf::from(val))
            };
        }
        "banner" => {
            cfg.banner = if val.eq_ignore_ascii_case("none") {
                None
            } else {
                Some(PathBuf::from(val))
            };
        }
        "printmotd" => cfg.print_motd = parse_bool(first()?)?,
        "acceptenv" => {
            if tokens.len() == 1 && tokens[0].eq_ignore_ascii_case("none") {
                cfg.accept_env.clear();
            } else {
                cfg.accept_env.extend(tokens);
            }
        }
        "setenv" => {
            for tok in tokens {
                if tok.eq_ignore_ascii_case("none") {
                    cfg.set_env.clear();
                } else if let Some((k, v)) = tok.split_once('=') {
                    cfg.set_env.insert(k.to_owned(), v.to_owned());
                } else {
                    return Err(OxError::Config(format!(
                        "invalid SetEnv entry '{tok}': expected KEY=VALUE"
                    )));
                }
            }
        }
        "subsystem" => {
            let mut parts = val.splitn(2, char::is_whitespace);
            let name = parts
                .next()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| OxError::Config("Subsystem missing name".into()))?;
            let cmd = parts
                .next()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| OxError::Config("Subsystem missing command".into()))?;
            cfg.subsystems.insert(name.to_owned(), cmd.to_owned());
        }
        "maxstartups" => cfg.max_startups = MaxStartups::parse_str(first()?)?,
        "persourcemaxstartups" => {
            cfg.max_startups_per_ip = first()?
                .parse()
                .map_err(|_| OxError::Config(format!("invalid PerSourceMaxStartups '{val}'")))?;
        }
        "maxconnections" => {
            cfg.max_connections = first()?
                .parse()
                .map_err(|_| OxError::Config(format!("invalid MaxConnections '{val}'")))?;
        }
        "maxsessions" => {
            cfg.max_sessions = first()?
                .parse()
                .map_err(|_| OxError::Config(format!("invalid MaxSessions '{val}'")))?;
        }
        "maxauthtries" => {
            cfg.max_auth_tries = first()?
                .parse()
                .map_err(|_| OxError::Config(format!("invalid MaxAuthTries '{val}'")))?;
        }
        "logingracetime" => cfg.login_grace_time_secs = parse_ssh_duration(first()?)?,
        "persourcepenalties" => {
            cfg.per_source_penalties = PenaltyConfig::parse_sshd_tokens(&tokens)?;
        }
        "persourcepenaltyexemptlist" => {
            if tokens.len() == 1 && tokens[0].eq_ignore_ascii_case("none") {
                cfg.per_source_penalty_exempt_list.clear();
            } else {
                cfg.per_source_penalty_exempt_list = tokens
                    .into_iter()
                    .flat_map(|t| {
                        t.split(',')
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(ToOwned::to_owned)
                            .collect::<Vec<_>>()
                    })
                    .collect();
            }
        }
        "sessiontimeout" => cfg.session_timeout_secs = parse_ssh_duration(first()?)?,
        "requirepostquantum" => cfg.require_post_quantum = parse_bool(first()?)?,
        "ssh3enabled" => cfg.ssh3_enabled = parse_bool(first()?)?,
        "ssh3urlpath" => cfg.ssh3_url_path = first()?.to_owned(),
        "privsepuser" => cfg.privsep_user = first()?.to_owned(),
        other => {
            return Err(OxError::Config(format!(
                "unsupported -o option '{other}'"
            )));
        }
    }

    Ok(())
}

/// Validate server config and configured host keys / certs / CAs / KRL (`oxsshd -t`).
pub fn run_test_mode(cli: &OxsshdCli) -> Result<()> {
    let (cfg, algorithms) = load_and_apply_config_with_algorithms(cli)?;
    cfg.validate()?;
    crate::algorithms::preflight(&cfg, &algorithms, true)?;
    validate_crypto_files(&cfg)?;
    Ok(())
}

/// Load, validate, and dump effective server configuration (`oxsshd -T` / `oxsshd -T -C ...`).
pub fn run_dump_effective_mode(cli: &OxsshdCli) -> Result<String> {
    let (cfg, algorithms) = load_and_apply_config_with_algorithms(cli)?;
    cfg.validate()?;
    let transport = crate::algorithms::preflight(&cfg, &algorithms, false)?;

    let mut output = if let Some(ref spec) = cli.connection_spec {
        let mut ctx = parse_sshd_connection_spec(spec)?;
        if ctx.groups.is_empty() && !ctx.user.is_empty() {
            ctx.groups = crate::auth::lookup_user_group_names(&ctx.user);
        }
        let group_refs: Vec<&str> = ctx.groups.iter().map(String::as_str).collect();
        let eff = cfg.resolve_for_login(&ctx.user, &group_refs, ctx.addr);
        eff.dump_effective()
    } else {
        cfg.dump_effective()
    };
    output.push_str(&transport);
    Ok(output)
}

/// Load and validate all configured host keys (and optional host certificates, CA keys, and KRL).
pub fn load_host_keys(cfg: &ServerConfig, auto_generate_dir: Option<&Path>) -> Result<Vec<HostKeyPair>> {
    let mut keys = Vec::new();
    let mut loaded_certs = Vec::new();

    for cert_path in &cfg.host_certificates {
        let text = std::fs::read_to_string(cert_path).map_err(|e| {
            OxError::Config(format!(
                "failed to read host certificate '{}': {e}",
                cert_path.display()
            ))
        })?;
        loaded_certs.push(parse_openssh_certificate(&text)?);
    }

    let mut first_error = None;
    for key_path in &cfg.host_keys {
        // Never create a private key at a path taken from an OpenSSH file. In
        // particular a missing RSA host key must not turn into an Ed25519 key.
        let mut kp = match HostKeyPair::load(key_path, None) {
            Ok(kp) => kp,
            Err(err) => {
                tracing::warn!(path = ?key_path, error = %err, "skipping unusable SSH host key");
                first_error.get_or_insert(err);
                continue;
            }
        };
        if let Some(cert) = loaded_certs.iter().find(|c| c.public_key() == kp.public_key().key_data()) {
            kp = kp.with_host_certificate(cert.clone())?;
        }
        keys.push(kp);
    }

    if loaded_certs.iter().any(|cert| {
        !keys.iter().any(|key| key.public_key().key_data() == cert.public_key())
    }) {
        return Err(OxError::Config("HostCertificate has no usable matching HostKey".into()));
    }

    if keys.is_empty() {
        // Keep first-run provisioning for the native implicit identity, but
        // never replace an unreadable or encrypted existing identity.
        let native = paths::system_server_dir().join("ssh_host_ed25519_key");
        if let Some(dir) = auto_generate_dir
            && !dir.starts_with("/etc/ssh")
            && (cfg.host_keys.is_empty()
                || (cfg.host_keys.as_slice() == std::slice::from_ref(&native) && !native.try_exists()?)
                || (cfg.host_keys.as_slice() == [dir.join("ssh_host_ed25519_key")]
                    && !cfg.host_keys[0].try_exists()?))
        {
            keys.push(HostKeyPair::load_or_generate(dir.join("ssh_host_ed25519_key"))?);
        } else {
            return Err(first_error.unwrap_or_else(|| OxError::Config("no host keys configured".into())));
        }
    }

    // Keep a stable Ed25519 identity first for the QUIC host binding even
    // when an OpenSSH configuration lists RSA or ECDSA first.
    keys.sort_by_key(|key| key.public_key().algorithm() != ssh_key::Algorithm::Ed25519);
    Ok(keys)
}

fn validate_crypto_files(cfg: &ServerConfig) -> Result<()> {
    // The strict algorithm preflight already loaded host keys and certificates.
    if let Some(ref ca_path) = cfg.trusted_user_ca_keys {
        let text = std::fs::read_to_string(ca_path).map_err(|e| {
            OxError::Config(format!(
                "failed to read TrustedUserCAKeys '{}': {e}",
                ca_path.display()
            ))
        })?;
        for (idx, line) in text.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let pk = parse_openssh_pubkey(trimmed).map_err(|e| {
                OxError::Config(format!(
                    "invalid CA key in '{}' line {}: {e}",
                    ca_path.display(),
                    idx + 1
                ))
            })?;
            if pk.key_data().is_certificate() {
                return Err(OxError::Config(format!(
                    "TrustedUserCAKeys '{}' line {} contains a certificate instead of a raw CA public key",
                    ca_path.display(),
                    idx + 1
                )));
            }
        }
    }

    if let Some(ref revoked_path) = cfg.revoked_keys {
        RevokedKeys::from_file(revoked_path).map_err(|e| {
            OxError::Config(format!(
                "invalid RevokedKeys '{}': {e}",
                revoked_path.display()
            ))
        })?;
    }

    Ok(())
}

fn split_option_pair(s: &str) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'=' || b.is_ascii_whitespace() {
            let key = &s[..i];
            let mut rest = &s[i + 1..];
            if b != b'=' {
                rest = rest.trim_start();
                if let Some(after_eq) = rest.strip_prefix('=') {
                    rest = after_eq;
                }
            }
            if !key.is_empty() {
                return Some((key, rest));
            }
        }
    }
    None
}

fn unquote(s: &str) -> String {
    if s.len() >= 2 && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\''))) {
        s[1..s.len() - 1].to_owned()
    } else {
        s.to_owned()
    }
}

fn split_tokens(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut quote_char = '"';
    for ch in s.chars() {
        if in_quotes {
            if ch == quote_char {
                in_quotes = false;
            } else {
                cur.push(ch);
            }
        } else if ch == '"' || ch == '\'' {
            in_quotes = true;
            quote_char = ch;
        } else if ch.is_whitespace() {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

fn parse_bool(s: &str) -> Result<bool> {
    match s.trim().to_ascii_lowercase().as_str() {
        "yes" | "true" | "1" | "on" => Ok(true),
        "no" | "false" | "0" | "off" => Ok(false),
        other => Err(OxError::Config(format!(
            "invalid boolean value '{other}': expected yes|no"
        ))),
    }
}

fn parse_listen_addr(s: &str, default_port: u16) -> Result<SocketAddr> {
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return Ok(sa);
    }
    let clean = s.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, default_port));
    }
    if s == "*" {
        return Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), default_port));
    }
    Err(OxError::Config(format!("invalid ListenAddress '{s}'")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_openssh_flags_and_h_host_key() {
        let cli = OxsshdCli::try_parse_from([
            "oxsshd",
            "-f",
            "/tmp/oxsshd.toml",
            "-p",
            "2222",
            "-D",
            "-e",
            "-dd",
            "-h",
            "/tmp/host_ed25519",
            "-o",
            "PermitRootLogin=no",
            "-o",
            "PasswordAuthentication=yes",
            "--no-privsep",
        ])
        .expect("parse CLI");

        assert_eq!(cli.config_file, Some(PathBuf::from("/tmp/oxsshd.toml")));
        assert_eq!(cli.ports, vec![2222]);
        assert!(cli.no_daemon);
        assert!(cli.log_stderr);
        assert_eq!(cli.debug, 2);
        assert_eq!(cli.host_keys, vec![PathBuf::from("/tmp/host_ed25519")]);
        assert_eq!(cli.options.len(), 2);
        assert!(cli.no_privsep);
    }

    #[test]
    fn cli_option_overrides_apply_cleanly() {
        let mut cfg = ServerConfig::default();
        apply_cli_option(&mut cfg, "PermitRootLogin=no").unwrap();
        apply_cli_option(&mut cfg, "PasswordAuthentication yes").unwrap();
        apply_cli_option(&mut cfg, "AllowTcpForwarding=local").unwrap();
        apply_cli_option(&mut cfg, "GatewayPorts=clientspecified").unwrap();
        apply_cli_option(&mut cfg, "X11Forwarding=yes").unwrap();
        apply_cli_option(&mut cfg, "PermitTunnel=point-to-point").unwrap();
        apply_cli_option(&mut cfg, "ForceCommand=internal-sftp -R").unwrap();
        apply_cli_option(&mut cfg, "MaxAuthTries=4").unwrap();

        assert_eq!(cfg.permit_root_login, PermitRootLogin::No);
        assert!(cfg.password_authentication);
        assert_eq!(cfg.allow_tcp_forwarding, AllowForwarding::Local);
        assert_eq!(cfg.gateway_ports, ServerGatewayPorts::ClientSpecified);
        assert!(cfg.x11_forwarding);
        assert_eq!(cfg.permit_tunnel, PermitTunnel::PointToPoint);
        assert_eq!(cfg.force_command.as_deref(), Some("internal-sftp -R"));
        assert_eq!(cfg.max_auth_tries, 4);
    }

    #[test]
    fn cli_algorithm_options_override_included_values_before_negotiation() {
        let dir = std::env::temp_dir().join(format!("oxssh-transport-cli-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let host = dir.join("ed25519");
        HostKeyPair::load_or_generate(&host).unwrap();
        let missing = dir.join("missing");
        let file = dir.join("sshd_config");
        std::fs::write(
            &file,
            format!(
                "Include *.conf\nCiphers aes256-ctr\nHostKey \"{}\"\nHostKey \"{}\"\n",
                missing.display(),
                host.display()
            ),
        ).unwrap();
        std::fs::write(dir.join("early.conf"), "Ciphers aes128-ctr\nMACs hmac-sha2-256\n").unwrap();
        let (cfg, options) = ServerConfig::load_file_with_algorithms(&file).unwrap();
        assert_eq!(options["ciphers"], "aes128-ctr");
        assert_eq!(load_host_keys(&cfg, Some(&dir)).unwrap().len(), 1);
        assert!(!missing.exists());

        let cli = OxsshdCli::try_parse_from([
            "oxsshd", "-f", file.to_str().unwrap(), "-T",
            "-o", "Ciphers=aes256-ctr", "-o", "Ciphers aes192-ctr",
        ]).unwrap();
        let output = run_dump_effective_mode(&cli).unwrap();
        assert!(output.contains("ciphers aes256-ctr\n"));
        assert!(output.contains("macs hmac-sha2-256\n"));
        run_test_mode(&cli).unwrap();
        let mut bad = cli;
        bad.options = vec!["Ciphers=unsupported".into()];
        assert!(run_test_mode(&bad).is_err());
        assert!(!missing.exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn cli_dump_effective_with_match_block() {
        let dir = std::env::temp_dir().join(format!("oxssh-cli-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let cfg_path = dir.join("oxsshd.toml");
        std::fs::write(
            &cfg_path,
            r#"
listen_addrs = ["127.0.0.1:2222"]
allow_tcp_forwarding = "yes"
x11_forwarding = false

[[match]]
user = "alice"
address = "127.0.0.1"
allow_tcp_forwarding = "local"
x11_forwarding = true
force_command = "internal-sftp"
"#,
        )
        .unwrap();

        let cli = OxsshdCli::try_parse_from([
            "oxsshd",
            "-f",
            cfg_path.to_str().unwrap(),
            "-T",
            "-C",
            "user=alice,addr=127.0.0.1",
        ])
        .unwrap();

        let dumped = run_dump_effective_mode(&cli).unwrap();
        assert!(dumped.contains("allowtcpforwarding local\n"));
        assert!(dumped.contains("x11forwarding yes\n"));
        assert!(dumped.contains("forcecommand internal-sftp\n"));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
