//! OpenSSH-compatible CLI argument parser with OxSSH extensions.
//!
//! Supports full OpenSSH command-line grammar including:
//! - Combined short flag clusters (`-tt`, `-NL`, `-fNT`, `-vvv`)
//! - Attached short option values (`-p22`, `-i~/.ssh/id_ed25519`, `-oBatchMode=yes`, `-L8080:localhost:80`)
//! - Options placed before OR after `[user@]host` (stopping option parsing at `--` or the first remote command token)
//! - `ssh://[user@]host[:port]` URI destinations
//! - All OxSSH extensions (`--transport`, `--redundancy`, `--udpmux-links`, `--attach`, `--list-sessions`,
//!   `--end-session`, `--no-zero-rtt`, `--url-path`, `--doctor`, `--quic-port`)
//!
//! Zero locks, zero `unsafe` code.

use std::fmt;
use std::path::PathBuf;
use std::str::FromStr;

use oxssh_config::{
    AddressFamily, CliOverrides, ClientConfigLoader, ControlMaster, EscapeChar, ForwardAgent,
    JumpHost, LogLevel, MultipathMode, PredictiveEchoConfigMode, RedundancyMode, RequestTty,
    ResolvedHostConfig, ScreenDiffMode, SessionType, TcpCompanionMode, TunnelDeviceSpec,
    TunnelOption, parse_dynamic_forward, parse_forward_spec, parse_jump_hosts,
    parse_multipath_mode, parse_predictive_echo_mode, parse_redundancy_mode,
    parse_screen_diff_mode, parse_stdio_forward, parse_tcp_companion_mode, parse_transport_mode,
    parse_tunnel_device,
};
use oxssh_core::{ForwardEndpoint, ForwardSpec, OxError, Result, TransportMode};

/// Version banner printed by `-V`.
pub const VERSION_STRING: &str = concat!(
    "OxSSH_", env!("CARGO_PKG_VERSION"),
    ", OpenSSH_compat, QUIC_oxssh/1, SSH3_h3, PQ_MLKEM768"
);

/// Shell target for `oxssh shell-init <bash|zsh>` / `--shell-init <bash|zsh>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellInitKind {
    Bash,
    Zsh,
}

impl FromStr for ShellInitKind {
    type Err = OxError;

    fn from_str(s: &str) -> Result<Self> {
        parse_shell_init_kind(s)
    }
}

impl fmt::Display for ShellInitKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Bash => "bash",
            Self::Zsh => "zsh",
        })
    }
}

/// Parse a `shell-init` shell name (`bash` or `zsh`).
pub fn parse_shell_init_kind(raw: &str) -> Result<ShellInitKind> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "bash" => Ok(ShellInitKind::Bash),
        "zsh" => Ok(ShellInitKind::Zsh),
        other => Err(OxError::Config(format!(
            "unsupported shell '{other}' for shell-init (expected bash|zsh)"
        ))),
    }
}

/// Shell target for `--completions <bash|zsh|fish>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompletionShell {
    Bash,
    Zsh,
    Fish,
}

impl FromStr for CompletionShell {
    type Err = OxError;

    fn from_str(s: &str) -> Result<Self> {
        parse_completion_shell(s)
    }
}

impl fmt::Display for CompletionShell {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Bash => "bash",
            Self::Zsh => "zsh",
            Self::Fish => "fish",
        })
    }
}

/// Parse a `--completions` shell name (`bash`, `zsh`, or `fish`).
pub fn parse_completion_shell(raw: &str) -> Result<CompletionShell> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "bash" => Ok(CompletionShell::Bash),
        "zsh" => Ok(CompletionShell::Zsh),
        "fish" => Ok(CompletionShell::Fish),
        other => Err(OxError::Config(format!(
            "unsupported shell '{other}' for --completions (expected bash|zsh|fish)"
        ))),
    }
}

/// ControlMaster command passed via `-O <ctl_cmd>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlCommand {
    /// `-O check`: check that the master process is running.
    Check,
    /// `-O forward`: request forwardings without command execution.
    Forward,
    /// `-O cancel`: cancel active forwardings.
    Cancel,
    /// `-O exit`: request the master to exit immediately.
    Exit,
    /// `-O stop`: request the master to stop accepting further multiplexing requests.
    Stop,
}

impl FromStr for ControlCommand {
    type Err = OxError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "check" => Ok(Self::Check),
            "forward" => Ok(Self::Forward),
            "cancel" => Ok(Self::Cancel),
            "exit" => Ok(Self::Exit),
            "stop" => Ok(Self::Stop),
            other => Err(OxError::Config(format!(
                "unsupported ControlMaster command '-O {other}' (expected check|forward|cancel|exit|stop)"
            ))),
        }
    }
}

impl fmt::Display for ControlCommand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Check => "check",
            Self::Forward => "forward",
            Self::Cancel => "cancel",
            Self::Exit => "exit",
            Self::Stop => "stop",
        })
    }
}

/// Parsed OpenSSH + OxSSH command-line arguments.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CliArgs {
    /// Original destination token (`[user@]host` or `ssh://[user@]host[:port]`).
    pub destination: Option<String>,
    /// Extracted remote hostname without user/scheme/port.
    pub host: Option<String>,
    /// Username extracted from `user@host` or `ssh://user@host`.
    pub destination_user: Option<String>,
    /// Port extracted from `ssh://host:port`.
    pub destination_port: Option<u16>,
    /// Remote command tokens (empty for interactive shell or `-N`).
    pub command: Vec<String>,

    // ---- Standard OpenSSH flags ----
    /// `-p <port>`
    pub port: Option<u16>,
    /// `-l <login_name>`
    pub login_name: Option<String>,
    /// `-i <identity_file>` (repeatable)
    pub identity_files: Vec<String>,
    /// `-F <configfile>`
    pub config_file: Option<PathBuf>,
    /// `-o <option>` (repeatable)
    pub options: Vec<String>,
    /// `-L <spec>` (repeatable)
    pub local_forwards: Vec<ForwardSpec>,
    /// Indices into `local_forwards` whose bind address was omitted (eligible for `-g`).
    pub local_forwards_implicit_bind: Vec<bool>,
    /// `-R <spec>` (repeatable)
    pub remote_forwards: Vec<ForwardSpec>,
    /// `-D <spec>` (repeatable)
    pub dynamic_forwards: Vec<ForwardSpec>,
    /// Indices into `dynamic_forwards` whose bind address was omitted (eligible for `-g`).
    pub dynamic_forwards_implicit_bind: Vec<bool>,
    /// `-W <host:port>`
    pub stdio_forward: Option<ForwardSpec>,
    /// `-J <jump_hosts>`
    pub proxy_jump: Option<Vec<JumpHost>>,
    /// `-A` / `-a`
    pub forward_agent: Option<ForwardAgent>,
    /// `-X` / `-x` / `-Y`
    pub forward_x11: Option<bool>,
    /// `-Y`
    pub forward_x11_trusted: Option<bool>,
    /// `-w <local[:remote]>`
    pub tunnel_device: Option<TunnelDeviceSpec>,
    /// Number of `-t` flags seen (`1` = `Yes`, `>= 2` = `Force`).
    pub tty_count: u8,
    /// Resolved `-t`/`-T` override (last flag wins, `-tt` yields `Force`).
    pub request_tty: Option<RequestTty>,
    /// `-N` (do not execute remote command)
    pub no_command: bool,
    /// `-n` (redirect stdin from `/dev/null`)
    pub stdin_null: bool,
    /// `-f` (background after authentication)
    pub fork_after_auth: bool,
    /// `-g` (`GatewayPorts yes`)
    pub gateway_ports: bool,
    /// `-s` (invoke subsystem e.g. `sftp`)
    pub subsystem: bool,
    /// `-e <escape_char>`
    pub escape_char: Option<EscapeChar>,
    /// `-4` / `-6`
    pub address_family: Option<AddressFamily>,
    /// `-b <bind_address>`
    pub bind_address: Option<String>,
    /// `-B <bind_interface>`
    pub bind_interface: Option<String>,
    /// `-C` (compression)
    pub compression: bool,
    /// `-q` (quiet)
    pub quiet: bool,
    /// `-v` count (0..=3+)
    pub verbosity: u8,
    /// `-G` (print resolved config and exit)
    pub print_config: bool,
    /// `-V` (print version and exit)
    pub print_version: bool,
    /// `-h` / `--help`
    pub print_help: bool,
    /// `-Q <query_option>`
    pub query_option: Option<String>,
    /// `-M` count (`1` = `Yes`, `>= 2` = `Ask`)
    pub master_mode_count: u8,
    /// `-S <ctl_path>` (`Some(None)` for `-S none`)
    pub control_path: Option<Option<String>>,
    /// `-O <ctl_cmd>`
    pub control_command: Option<ControlCommand>,
    /// `-P <tag>`
    pub tag: Option<String>,
    /// `-E <log_file>`
    pub log_file: Option<PathBuf>,

    // ---- OxSSH extensions ----
    /// `--transport <auto|quic|ssh3|ssh2|udpmux>`
    pub transport: Option<TransportMode>,
    /// `--redundancy <auto|1|2|3>`
    pub redundancy: Option<RedundancyMode>,
    /// `--udpmux-links <N>`
    pub udpmux_links: Option<usize>,
    /// `--quic-port <PORT>`
    pub quic_port: Option<u16>,
    /// `--persist` / `--no-persist`
    pub persist_session: Option<bool>,
    /// `--attach <NAME>`
    pub attach: Option<String>,
    /// `--list-sessions`
    pub list_sessions: bool,
    /// `--end-session <NAME>`
    pub end_session: Option<String>,
    /// `--no-zero-rtt`
    pub no_zero_rtt: bool,
    /// `--url-path <PATH>`
    pub url_path: Option<String>,
    /// `--doctor`
    pub doctor: bool,
    /// `--screen-diff [no|auto|yes]` (bare flag defaults to `yes`; strictly off by default)
    pub screen_diff: Option<ScreenDiffMode>,
    /// `--predict [no|auto|yes]` (bare flag defaults to `auto`; strictly off by default)
    pub predictive_echo: Option<PredictiveEchoConfigMode>,
    /// `--predict-underline` / `--no-predict-underline`
    pub predict_underline: Option<bool>,
    /// `--predict-threshold-ms <MS>`
    pub predict_threshold_ms: Option<u32>,
    /// `--shell-assist` / `--no-shell-assist` (strictly off by default)
    pub shell_assist: Option<bool>,
    /// `--shell-assist-max-history <N>`
    pub shell_assist_max_history: Option<usize>,
    /// `--nested-passthrough` / `--no-nested-passthrough` (strictly off by default)
    pub nested_terminal_passthrough: Option<bool>,
    /// `--multipath <auto|no|fastest|split>`
    pub multipath: Option<MultipathMode>,
    /// `--tcp-companion <auto|yes|no>` (default `auto`)
    pub tcp_companion: Option<TcpCompanionMode>,
    /// `--alt-host <TARGET>` (repeatable additional endpoints dialed in parallel)
    pub alt_hostnames: Vec<String>,
    /// `oxssh shell-init <bash|zsh>` or `--shell-init <bash|zsh>`
    pub shell_init: Option<ShellInitKind>,
    /// `--completions <bash|zsh|fish>`
    pub completions: Option<CompletionShell>,
    /// Hidden internal flag: `--restore-terminal-session` (existing reboot-reconnect hooks).
    pub restore_terminal_session: bool,
    /// `--wait-for-network` (keep retrying initial connect until network/agent is ready; Ctrl-C cancels)
    pub wait_for_network: bool,
    /// Hidden legacy compatibility flag: `--install-macos-reconnect`.
    pub install_macos_reconnect: bool,
    /// Hidden legacy compatibility flag: `--uninstall-macos-reconnect`.
    pub uninstall_macos_reconnect: bool,
    /// Exact original CLI arguments (excluding `argv[0]`) preserved for reboot session restoration.
    pub raw_argv: Vec<String>,
}

impl CliArgs {
    /// Parse arguments from `std::env::args()` (skipping `argv[0]`).
    pub fn parse_env() -> Result<Self> {
        let raw: Vec<String> = std::env::args().skip(1).collect();
        Self::parse_from(raw)
    }

    /// Parse arguments from an iterator of argument strings (excluding `argv[0]`).
    pub fn parse_from<I, S>(iter: I) -> Result<Self>
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let argv: Vec<String> = iter.into_iter().map(Into::into).collect();
        let mut args = Self {
            raw_argv: argv.clone(),
            ..Self::default()
        };

        // Handle top-level helper subcommand: `oxssh shell-init <bash|zsh>`.
        if argv.first().map(String::as_str) == Some("shell-init") {
            let Some(shell_arg) = argv.get(1) else {
                return Err(OxError::Config(
                    "subcommand 'shell-init' requires a shell argument (bash|zsh)".into(),
                ));
            };
            if argv.len() > 2 {
                return Err(OxError::Config(format!(
                    "unexpected extra argument '{}' after 'shell-init {shell_arg}'",
                    argv[2]
                )));
            }
            args.shell_init = Some(parse_shell_init_kind(shell_arg)?);
            return Ok(args);
        }

        let mut idx = 0usize;
        let mut stop_options = false;

        while idx < argv.len() {
            let token = &argv[idx];

            // Once `--` or a remote command token has been seen, all remaining
            // tokens belong verbatim to the remote command (or destination if not yet set).
            if stop_options {
                args.push_positional(token)?;
                idx += 1;
                continue;
            }

            if token == "--" {
                stop_options = true;
                idx += 1;
                continue;
            }

            if let Some(long_body) = token.strip_prefix("--") {
                idx += 1;
                args.parse_long_option(long_body, &argv, &mut idx)?;
                continue;
            }

            if token.starts_with('-') && token.len() > 1 {
                let cluster = &token[1..];
                idx += 1;
                args.parse_short_cluster(cluster, &argv, &mut idx)?;
                continue;
            }

            // Positional token:
            // - First positional token is `destination`.
            // - Second positional token begins the remote command and stops option parsing
            //   so `oxssh host ls -la` forwards `-la` to `ls` rather than treating `-l a` as an oxssh option!
            //   Meanwhile `oxssh host -p 2222 -N` keeps parsing trailing options after `host`!
            if args.destination.is_none() {
                args.set_destination(token)?;
            } else {
                args.command.push(token.clone());
                stop_options = true;
            }
            idx += 1;
        }

        // Validate that a destination is present unless an early-exit informational or restore flag is set.
        if !args.print_version
            && !args.print_help
            && args.query_option.is_none()
            && args.shell_init.is_none()
            && args.completions.is_none()
            && !args.restore_terminal_session
            && !args.install_macos_reconnect
            && !args.uninstall_macos_reconnect
            && args.host.is_none()
        {
            return Err(OxError::Config(
                "missing destination host (run with --help for usage)".into(),
            ));
        }

        // Apply `-g` (`GatewayPorts`) promotion to CLI forwards whose bind address was omitted.
        if args.gateway_ports {
            for (spec, implicit) in args
                .local_forwards
                .iter_mut()
                .zip(args.local_forwards_implicit_bind.iter().copied())
            {
                if implicit
                    && let ForwardSpec::Local { bind, .. } = spec
                {
                    promote_bind_wildcard(bind);
                }
            }
            for (spec, implicit) in args
                .dynamic_forwards
                .iter_mut()
                .zip(args.dynamic_forwards_implicit_bind.iter().copied())
            {
                if implicit
                    && let ForwardSpec::DynamicSocks { bind_host, .. } = spec
                {
                    *bind_host = "*".to_owned();
                }
            }
        }

        Ok(args)
    }

    fn push_positional(&mut self, token: &str) -> Result<()> {
        if self.destination.is_none() {
            self.set_destination(token)
        } else {
            self.command.push(token.to_owned());
            Ok(())
        }
    }

    fn set_destination(&mut self, raw: &str) -> Result<()> {
        let (user, host, port) = parse_destination(raw)?;
        self.destination = Some(raw.to_owned());
        self.host = Some(host);
        if self.destination_user.is_none() {
            self.destination_user = user;
        }
        if self.destination_port.is_none() {
            self.destination_port = port;
        }
        Ok(())
    }

    fn parse_long_option(
        &mut self,
        body: &str,
        argv: &[String],
        idx: &mut usize,
    ) -> Result<()> {
        let (name, inline_val) = match body.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (body, None),
        };

        let take_value = |inline: Option<&str>, idx: &mut usize| -> Result<String> {
            if let Some(v) = inline {
                return Ok(v.to_owned());
            }
            if *idx < argv.len() {
                let v = argv[*idx].clone();
                *idx += 1;
                Ok(v)
            } else {
                Err(OxError::Config(format!(
                    "option '--{name}' requires an argument"
                )))
            }
        };

        let reject_inline = |inline: Option<&str>| -> Result<()> {
            if inline.is_some() {
                return Err(OxError::Config(format!(
                    "option '--{name}' does not take a value"
                )));
            }
            Ok(())
        };

        match name {
            "help" => {
                reject_inline(inline_val)?;
                self.print_help = true;
            }
            "version" => {
                reject_inline(inline_val)?;
                self.print_version = true;
            }
            "transport" => {
                let v = take_value(inline_val, idx)?;
                self.transport = Some(parse_transport_mode(&v)?);
            }
            "redundancy" => {
                let v = take_value(inline_val, idx)?;
                self.redundancy = Some(parse_redundancy_mode(&v)?);
            }
            "udpmux-links" => {
                let v = take_value(inline_val, idx)?;
                let n: usize = v.parse().map_err(|_| {
                    OxError::Config(format!("invalid --udpmux-links value '{v}'"))
                })?;
                if n == 0 {
                    return Err(OxError::Config(
                        "--udpmux-links must be at least 1".into(),
                    ));
                }
                self.udpmux_links = Some(n);
            }
            "quic-port" => {
                let v = take_value(inline_val, idx)?;
                let p = parse_port_nonzero(&v, "--quic-port")?;
                self.quic_port = Some(p);
            }
            "attach" => {
                let v = take_value(inline_val, idx)?;
                if v.is_empty() {
                    return Err(OxError::Config("--attach requires a session name or ID".into()));
                }
                self.attach = Some(v);
            }
            "list-sessions" => {
                reject_inline(inline_val)?;
                self.list_sessions = true;
            }
            "end-session" => {
                let v = take_value(inline_val, idx)?;
                if v.is_empty() {
                    return Err(OxError::Config(
                        "--end-session requires a session name or ID".into(),
                    ));
                }
                self.end_session = Some(v);
            }
            "no-zero-rtt" => {
                reject_inline(inline_val)?;
                self.no_zero_rtt = true;
            }
            "url-path" => {
                let v = take_value(inline_val, idx)?;
                if !v.starts_with('/') {
                    return Err(OxError::Config(format!(
                        "--url-path must start with '/' (got '{v}')"
                    )));
                }
                self.url_path = Some(v);
            }
            "doctor" => {
                reject_inline(inline_val)?;
                self.doctor = true;
            }
            "screen-diff" => {
                let mode = if let Some(v) = inline_val {
                    parse_screen_diff_mode(v)?
                } else if *idx < argv.len()
                    && let Ok(parsed) = parse_screen_diff_mode(&argv[*idx])
                {
                    *idx += 1;
                    parsed
                } else {
                    ScreenDiffMode::Yes
                };
                self.screen_diff = Some(mode);
            }
            "predict" => {
                let mode = if let Some(v) = inline_val {
                    parse_predictive_echo_mode(v)?
                } else if *idx < argv.len()
                    && let Ok(parsed) = parse_predictive_echo_mode(&argv[*idx])
                {
                    *idx += 1;
                    parsed
                } else {
                    PredictiveEchoConfigMode::Auto
                };
                self.predictive_echo = Some(mode);
            }
            "predict-underline" => {
                reject_inline(inline_val)?;
                self.predict_underline = Some(true);
            }
            "no-predict-underline" => {
                reject_inline(inline_val)?;
                self.predict_underline = Some(false);
            }
            "predict-threshold-ms" => {
                let v = take_value(inline_val, idx)?;
                let ms: u32 = v.parse().map_err(|_| {
                    OxError::Config(format!("invalid --predict-threshold-ms value '{v}'"))
                })?;
                self.predict_threshold_ms = Some(ms);
            }
            "shell-assist" => {
                reject_inline(inline_val)?;
                self.shell_assist = Some(true);
            }
            "no-shell-assist" => {
                reject_inline(inline_val)?;
                self.shell_assist = Some(false);
            }
            "shell-assist-max-history" => {
                let v = take_value(inline_val, idx)?;
                let n: usize = v.parse().map_err(|_| {
                    OxError::Config(format!("invalid --shell-assist-max-history value '{v}'"))
                })?;
                self.shell_assist_max_history = Some(n);
            }
            "nested-passthrough" => {
                reject_inline(inline_val)?;
                self.nested_terminal_passthrough = Some(true);
            }
            "no-nested-passthrough" => {
                reject_inline(inline_val)?;
                self.nested_terminal_passthrough = Some(false);
            }
            "persist" => {
                reject_inline(inline_val)?;
                self.persist_session = Some(true);
            }
            "no-persist" => {
                reject_inline(inline_val)?;
                self.persist_session = Some(false);
            }
            "restore-terminal-session" => {
                reject_inline(inline_val)?;
                self.restore_terminal_session = true;
            }
            "wait-for-network" => {
                reject_inline(inline_val)?;
                self.wait_for_network = true;
            }
            "install-macos-reconnect" => {
                reject_inline(inline_val)?;
                self.install_macos_reconnect = true;
            }
            "uninstall-macos-reconnect" => {
                reject_inline(inline_val)?;
                self.uninstall_macos_reconnect = true;
            }
            "multipath" => {
                let v = take_value(inline_val, idx)?;
                self.multipath = Some(parse_multipath_mode(&v)?);
            }
            "tcp-companion" => {
                let mode = if let Some(v) = inline_val {
                    parse_tcp_companion_mode(v)?
                } else if *idx < argv.len()
                    && let Ok(parsed) = parse_tcp_companion_mode(&argv[*idx])
                {
                    *idx += 1;
                    parsed
                } else {
                    TcpCompanionMode::Yes
                };
                self.tcp_companion = Some(mode);
            }
            "no-tcp-companion" => {
                reject_inline(inline_val)?;
                self.tcp_companion = Some(TcpCompanionMode::No);
            }
            "alt-host" => {
                let v = take_value(inline_val, idx)?;
                let trimmed = v.trim();
                if trimmed.is_empty() {
                    return Err(OxError::Config("--alt-host requires a non-empty target".into()));
                }
                self.alt_hostnames.push(trimmed.to_owned());
            }
            "shell-init" => {
                let v = take_value(inline_val, idx)?;
                self.shell_init = Some(parse_shell_init_kind(&v)?);
            }
            "completions" => {
                let v = take_value(inline_val, idx)?;
                self.completions = Some(parse_completion_shell(&v)?);
            }
            other => {
                return Err(OxError::Config(format!("unknown option '--{other}'")));
            }
        }
        Ok(())
    }

    fn parse_short_cluster(
        &mut self,
        cluster: &str,
        argv: &[String],
        idx: &mut usize,
    ) -> Result<()> {
        for (byte_pos, ch) in cluster.char_indices() {
            let remainder = &cluster[byte_pos + ch.len_utf8()..];

            let mut take_arg = |flag: char| -> Result<(String, bool)> {
                if !remainder.is_empty() {
                    Ok((remainder.to_owned(), true))
                } else if *idx < argv.len() {
                    let v = argv[*idx].clone();
                    *idx += 1;
                    Ok((v, false))
                } else {
                    Err(OxError::Config(format!(
                        "option '-{flag}' requires an argument"
                    )))
                }
            };

            match ch {
                // Boolean flags (cluster continues)
                'A' => self.forward_agent = Some(ForwardAgent::Yes),
                'a' => self.forward_agent = Some(ForwardAgent::No),
                'X' => {
                    self.forward_x11 = Some(true);
                    self.forward_x11_trusted = Some(false);
                }
                'x' => {
                    self.forward_x11 = Some(false);
                    self.forward_x11_trusted = Some(false);
                }
                'Y' => {
                    self.forward_x11 = Some(true);
                    self.forward_x11_trusted = Some(true);
                }
                't' => {
                    self.tty_count = self.tty_count.saturating_add(1);
                    self.request_tty = Some(if self.tty_count >= 2 {
                        RequestTty::Force
                    } else {
                        RequestTty::Yes
                    });
                }
                'T' => {
                    self.request_tty = Some(RequestTty::No);
                }
                'N' => self.no_command = true,
                'n' => self.stdin_null = true,
                'f' => {
                    self.fork_after_auth = true;
                    self.stdin_null = true;
                }
                'g' => self.gateway_ports = true,
                's' => self.subsystem = true,
                '4' => self.address_family = Some(AddressFamily::Inet),
                '6' => self.address_family = Some(AddressFamily::Inet6),
                'C' => self.compression = true,
                'q' => self.quiet = true,
                'v' => self.verbosity = self.verbosity.saturating_add(1),
                'G' => self.print_config = true,
                'V' => self.print_version = true,
                'M' => self.master_mode_count = self.master_mode_count.saturating_add(1),
                'h' => self.print_help = true,
                // OpenSSH compatibility no-op flags passed by legacy scripts/tools
                '2' | 'k' | 'K' => {}

                // Argument-taking short flags (consume remainder of cluster OR next argv)
                'p' => {
                    let (v, consumed_rest) = take_arg('p')?;
                    self.port = Some(parse_port_nonzero(&v, "-p")?);
                    if consumed_rest {
                        break;
                    }
                }
                'l' => {
                    let (v, consumed_rest) = take_arg('l')?;
                    if v.is_empty() {
                        return Err(OxError::Config("empty login name for -l".into()));
                    }
                    self.login_name = Some(v);
                    if consumed_rest {
                        break;
                    }
                }
                'i' => {
                    let (v, consumed_rest) = take_arg('i')?;
                    self.identity_files.push(v);
                    if consumed_rest {
                        break;
                    }
                }
                'F' => {
                    let (v, consumed_rest) = take_arg('F')?;
                    self.config_file = Some(PathBuf::from(v));
                    if consumed_rest {
                        break;
                    }
                }
                'o' => {
                    let (v, consumed_rest) = take_arg('o')?;
                    self.options.push(v);
                    if consumed_rest {
                        break;
                    }
                }
                'L' => {
                    let (v, consumed_rest) = take_arg('L')?;
                    let implicit = is_implicit_bind_local_forward(&v);
                    let spec = parse_forward_spec(&v, false)?;
                    self.local_forwards.push(spec);
                    self.local_forwards_implicit_bind.push(implicit);
                    if consumed_rest {
                        break;
                    }
                }
                'R' => {
                    let (v, consumed_rest) = take_arg('R')?;
                    let spec = parse_forward_spec(&v, true)?;
                    self.remote_forwards.push(spec);
                    if consumed_rest {
                        break;
                    }
                }
                'D' => {
                    let (v, consumed_rest) = take_arg('D')?;
                    let implicit = is_implicit_bind_dynamic(&v);
                    let spec = parse_dynamic_forward(&v)?;
                    self.dynamic_forwards.push(spec);
                    self.dynamic_forwards_implicit_bind.push(implicit);
                    if consumed_rest {
                        break;
                    }
                }
                'W' => {
                    let (v, consumed_rest) = take_arg('W')?;
                    let spec = parse_stdio_forward(&v)?;
                    self.stdio_forward = Some(spec);
                    if consumed_rest {
                        break;
                    }
                }
                'J' => {
                    let (v, consumed_rest) = take_arg('J')?;
                    let hops = parse_jump_hosts(&v)?;
                    match &mut self.proxy_jump {
                        Some(existing) if !hops.is_empty() => existing.extend(hops),
                        _ => self.proxy_jump = Some(hops),
                    }
                    if consumed_rest {
                        break;
                    }
                }
                'w' => {
                    let (v, consumed_rest) = take_arg('w')?;
                    let (local, remote) = parse_tunnel_device(&v)?;
                    self.tunnel_device = Some(TunnelDeviceSpec { local, remote });
                    if consumed_rest {
                        break;
                    }
                }
                'e' => {
                    let (v, consumed_rest) = take_arg('e')?;
                    self.escape_char = Some(parse_escape_char(&v)?);
                    if consumed_rest {
                        break;
                    }
                }
                'b' => {
                    let (v, consumed_rest) = take_arg('b')?;
                    self.bind_address = Some(v);
                    if consumed_rest {
                        break;
                    }
                }
                'B' => {
                    let (v, consumed_rest) = take_arg('B')?;
                    self.bind_interface = Some(v);
                    if consumed_rest {
                        break;
                    }
                }
                'S' => {
                    let (v, consumed_rest) = take_arg('S')?;
                    if v.eq_ignore_ascii_case("none") {
                        self.control_path = Some(None);
                    } else {
                        self.control_path = Some(Some(v));
                    }
                    if consumed_rest {
                        break;
                    }
                }
                'O' => {
                    let (v, consumed_rest) = take_arg('O')?;
                    self.control_command = Some(v.parse()?);
                    if consumed_rest {
                        break;
                    }
                }
                'P' => {
                    let (v, consumed_rest) = take_arg('P')?;
                    self.tag = Some(v);
                    if consumed_rest {
                        break;
                    }
                }
                'E' => {
                    let (v, consumed_rest) = take_arg('E')?;
                    self.log_file = Some(PathBuf::from(v));
                    if consumed_rest {
                        break;
                    }
                }
                'c' => {
                    let (v, consumed_rest) = take_arg('c')?;
                    self.options.push(format!("Ciphers={v}"));
                    if consumed_rest {
                        break;
                    }
                }
                'm' => {
                    let (v, consumed_rest) = take_arg('m')?;
                    self.options.push(format!("MACs={v}"));
                    if consumed_rest {
                        break;
                    }
                }
                'Q' => {
                    let (v, consumed_rest) = take_arg('Q')?;
                    self.query_option = Some(v);
                    if consumed_rest {
                        break;
                    }
                }
                'I' => {
                    // PKCS#11 provider compatibility option (accepted & ignored)
                    let (_, consumed_rest) = take_arg('I')?;
                    if consumed_rest {
                        break;
                    }
                }
                other => {
                    return Err(OxError::Config(format!("unknown option '-{other}'")));
                }
            }
        }
        Ok(())
    }

    /// Effective remote username from `-l` or `user@host` (with `-l` taking precedence).
    pub fn effective_cli_user(&self) -> Option<String> {
        self.login_name
            .clone()
            .or_else(|| self.destination_user.clone())
    }

    /// Effective remote port from `-p` or `ssh://host:port` (with `-p` taking precedence).
    pub fn effective_cli_port(&self) -> Option<u16> {
        self.port.or(self.destination_port)
    }

    /// Effective remote command string joined with spaces (OpenSSH convention), if any.
    pub fn remote_command_string(&self) -> Option<String> {
        if self.command.is_empty() {
            None
        } else {
            Some(self.command.join(" "))
        }
    }

    /// Effective CLI `LogLevel` derived from `-q` / `-v`.
    ///
    /// Matches OpenSSH precedence: explicit `-v` overrides `-q`.
    pub fn cli_log_level(&self) -> Option<LogLevel> {
        match self.verbosity {
            1 => Some(LogLevel::Debug1),
            2 => Some(LogLevel::Debug2),
            n if n >= 3 => Some(LogLevel::Debug3),
            _ if self.quiet => Some(LogLevel::Quiet),
            _ => None,
        }
    }

    /// Convert parsed CLI flags into [`CliOverrides`] for [`ClientConfigLoader`].
    pub fn to_cli_overrides(&self) -> CliOverrides {
        let control_master = match self.master_mode_count {
            0 => None,
            1 => Some(ControlMaster::Yes),
            _ => Some(ControlMaster::Ask),
        };

        let session_type = if self.no_command {
            Some(SessionType::None)
        } else if self.subsystem {
            Some(SessionType::Subsystem)
        } else {
            None
        };

        // If `-w` was given without an explicit `-o Tunnel=...`, enable point-to-point tunnel.
        let has_explicit_tunnel_opt = self.options.iter().any(|o| {
            let trimmed = o.trim();
            let key = trimmed
                .split(['=', ' ', '\t'])
                .next()
                .unwrap_or_default();
            key.eq_ignore_ascii_case("tunnel")
        });
        let tunnel = if self.tunnel_device.is_some() && !has_explicit_tunnel_opt {
            Some(TunnelOption::PointToPoint)
        } else {
            None
        };

        CliOverrides {
            user: self.effective_cli_user(),
            port: self.effective_cli_port(),
            identity_files: self.identity_files.clone(),
            local_forwards: self.local_forwards.clone(),
            remote_forwards: self.remote_forwards.clone(),
            dynamic_forwards: self.dynamic_forwards.clone(),
            stdio_forward: self.stdio_forward.clone(),
            proxy_jump: self.proxy_jump.clone(),
            forward_agent: self.forward_agent.clone(),
            forward_x11: self.forward_x11,
            forward_x11_trusted: self.forward_x11_trusted,
            request_tty: self.request_tty,
            address_family: self.address_family,
            bind_address: self.bind_address.clone(),
            bind_interface: self.bind_interface.clone(),
            compression: if self.compression { Some(true) } else { None },
            escape_char: self.escape_char,
            control_master,
            control_path: self.control_path.clone(),
            fork_after_authentication: if self.fork_after_auth {
                Some(true)
            } else {
                None
            },
            stdin_null: if self.stdin_null { Some(true) } else { None },
            session_type,
            gateway_ports: if self.gateway_ports { Some(true) } else { None },
            log_level: self.cli_log_level(),
            tunnel,
            tunnel_device: self.tunnel_device,
            batch_mode: None,
            transport_mode: self.transport,
            quic_port: self.quic_port,
            udpmux_links: self.udpmux_links,
            redundancy_mode: self.redundancy,
            persist_session: self.persist_session,
            restore_session: self.attach.as_ref().map(|s| Some(s.clone())),
            zero_rtt: if self.no_zero_rtt { Some(false) } else { None },
            url_path: self.url_path.clone(),
            screen_diff: self.screen_diff,
            predictive_echo: self.predictive_echo,
            predict_underline: self.predict_underline,
            predict_threshold_ms: self.predict_threshold_ms,
            shell_assist: self.shell_assist,
            shell_assist_max_history: self.shell_assist_max_history,
            nested_terminal_passthrough: self.nested_terminal_passthrough,
            alt_hostnames: self.alt_hostnames.clone(),
            multipath: self.multipath,
            require_post_quantum: None,
            tcp_companion: self.tcp_companion,
            rich_transport_fd: None,
            bulk_ram_mb: None,
        }
    }

    /// Construct a [`ClientConfigLoader`] configured with `-F`, `-o`, `-P`, and CLI overrides.
    pub fn build_config_loader(&self) -> ClientConfigLoader {
        let mut loader = ClientConfigLoader::new();
        if let Some(ref cfg_file) = self.config_file {
            loader = loader.with_config_file(cfg_file);
        }
        let mut all_opts = Vec::with_capacity(self.options.len() + usize::from(self.tag.is_some()));
        if let Some(ref tag) = self.tag {
            all_opts.push(format!("Tag={tag}"));
        }
        all_opts.extend(self.options.iter().cloned());
        loader
            .with_cli_options(all_opts)
            .with_cli_overrides(self.to_cli_overrides())
    }

    /// Resolve the final [`ResolvedHostConfig`] for the target destination using standard config files.
    pub fn resolve_config(&self) -> Result<ResolvedHostConfig> {
        let host = self
            .host
            .as_deref()
            .ok_or_else(|| OxError::Config("missing target host".into()))?;
        self.build_config_loader().resolve(host)
    }

    /// Resolve configuration using a caller-supplied base [`ClientConfigLoader`] (handy for tests).
    pub fn resolve_config_with_loader(
        &self,
        mut loader: ClientConfigLoader,
    ) -> Result<ResolvedHostConfig> {
        let host = self
            .host
            .as_deref()
            .ok_or_else(|| OxError::Config("missing target host".into()))?;
        if let Some(ref cfg_file) = self.config_file {
            loader = loader.with_config_file(cfg_file);
        }
        let mut all_opts = Vec::with_capacity(self.options.len() + usize::from(self.tag.is_some()));
        if let Some(ref tag) = self.tag {
            all_opts.push(format!("Tag={tag}"));
        }
        all_opts.extend(self.options.iter().cloned());
        loader
            .with_cli_options(all_opts)
            .with_cli_overrides(self.to_cli_overrides())
            .resolve(host)
    }
}

/// Parse an OpenSSH `-e <escape_char>` argument (`none`, `^X`, or single ASCII character).
pub fn parse_escape_char(raw: &str) -> Result<EscapeChar> {
    if raw.eq_ignore_ascii_case("none") {
        return Ok(EscapeChar::None);
    }
    let bytes = raw.as_bytes();
    if bytes.len() == 1 {
        return Ok(EscapeChar::Char(bytes[0]));
    }
    if bytes.len() == 2 && bytes[0] == b'^' {
        let ch = bytes[1];
        if ch.is_ascii_alphabetic() || matches!(ch, b'@' | b'[' | b'\\' | b']' | b'^' | b'_') {
            return Ok(EscapeChar::Char(ch.to_ascii_uppercase() & 0x1f));
        }
    }
    Err(OxError::Config(format!(
        "invalid escape character '{raw}' (expected single character, '^X', or 'none')"
    )))
}

/// Parse a destination token (`host`, `user@host`, `[::1]`, `user@[::1]`, or `ssh://[user@]host[:port]`).
pub fn parse_destination(raw: &str) -> Result<(Option<String>, String, Option<u16>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(OxError::Config("empty destination host".into()));
    }

    if let Some(uri_rest) = trimmed.strip_prefix("ssh://") {
        let authority = uri_rest.split('/').next().unwrap_or("");
        let (user, host_port) = split_user_host(authority)?;
        let (host, port) = split_uri_host_port(host_port)?;
        return Ok((user, host, port));
    }

    let (user, host_raw) = split_user_host(trimmed)?;
    let host = strip_ipv6_brackets(host_raw)?;
    if host.is_empty() {
        return Err(OxError::Config(format!(
            "missing hostname in destination '{raw}'"
        )));
    }
    Ok((user, host, None))
}

fn split_user_host(s: &str) -> Result<(Option<String>, &str)> {
    if let Some((u, h)) = s.rsplit_once('@') {
        if u.is_empty() {
            return Err(OxError::Config(format!("empty username in '{s}'")));
        }
        Ok((Some(u.to_owned()), h))
    } else {
        Ok((None, s))
    }
}

fn split_uri_host_port(s: &str) -> Result<(String, Option<u16>)> {
    if let Some(after_open) = s.strip_prefix('[') {
        let Some((host, rest)) = after_open.split_once(']') else {
            return Err(OxError::Config(format!(
                "unclosed IPv6 bracket in destination '{s}'"
            )));
        };
        if host.is_empty() {
            return Err(OxError::Config(format!(
                "empty IPv6 host in destination '{s}'"
            )));
        }
        let port = if let Some(p_str) = rest.strip_prefix(':') {
            Some(parse_port_nonzero(p_str, "ssh:// URI port")?)
        } else if rest.is_empty() {
            None
        } else {
            return Err(OxError::Config(format!("invalid ssh:// destination '{s}'")));
        };
        return Ok((host.to_owned(), port));
    }

    if let Some((host, p_str)) = s.rsplit_once(':')
        && !host.contains(':')
    {
        if host.is_empty() {
            return Err(OxError::Config(format!("missing host in '{s}'")));
        }
        let port = parse_port_nonzero(p_str, "ssh:// URI port")?;
        return Ok((host.to_owned(), Some(port)));
    }

    if s.is_empty() {
        return Err(OxError::Config("missing host in ssh:// URI".into()));
    }
    Ok((s.to_owned(), None))
}

fn strip_ipv6_brackets(s: &str) -> Result<String> {
    if let Some(inner) = s.strip_prefix('[') {
        let Some(host) = inner.strip_suffix(']') else {
            return Err(OxError::Config(format!("unclosed bracket in host '{s}'")));
        };
        Ok(host.to_owned())
    } else {
        Ok(s.to_owned())
    }
}

fn parse_port_nonzero(raw: &str, label: &str) -> Result<u16> {
    let port: u16 = raw
        .parse()
        .map_err(|_| OxError::Config(format!("invalid port '{raw}' for {label}")))?;
    if port == 0 {
        return Err(OxError::Config(format!("port for {label} must be 1..=65535")));
    }
    Ok(port)
}

fn promote_bind_wildcard(ep: &mut ForwardEndpoint) {
    match ep {
        ForwardEndpoint::Tcp { host, .. } | ForwardEndpoint::Udp { host, .. } => {
            *host = "*".to_owned();
        }
        ForwardEndpoint::Unix(_) => {}
    }
}

/// Heuristic matching OpenSSH's `-L` bind-host omission rule so `-g` promotes only implicit binds.
fn is_implicit_bind_local_forward(raw: &str) -> bool {
    let s = raw.trim();
    let s = s
        .strip_prefix("udp://")
        .or_else(|| s.strip_prefix("udp/"))
        .or_else(|| s.strip_prefix("udp:"))
        .unwrap_or(s);
    if s.starts_with('/') || s.starts_with("./") || s.starts_with("../") || s.starts_with("unix:") {
        return false;
    }
    // Count colon-separated fields outside `[...]`.
    let count = count_colon_fields(s);
    // `port:host:hostport` (3 fields) or `port:/remote.sock` (2 fields where first is port)
    // omit the bind host.
    match count {
        2 => s.split(':').next().is_some_and(|p| p.parse::<u16>().is_ok()),
        3 => s.split(':').next().is_some_and(|p| p.parse::<u16>().is_ok()),
        _ => false,
    }
}

fn is_implicit_bind_dynamic(raw: &str) -> bool {
    let s = raw.trim();
    !s.contains(':') && s.parse::<u16>().is_ok()
}

fn count_colon_fields(s: &str) -> usize {
    let mut in_brackets = false;
    let mut count = 1usize;
    for ch in s.chars() {
        match ch {
            '[' => in_brackets = true,
            ']' => in_brackets = false,
            ':' if !in_brackets => count += 1,
            _ => {}
        }
    }
    count
}

/// Format OpenSSH-style usage/help text.
pub fn format_usage() -> String {
    format!(
        "\
{VERSION_STRING}
usage: oxssh [-46AaCfGgMNnqsTtVvXxY] [-B bind_interface] [-b bind_address]
             [-c cipher_spec] [-D [bind_address:]port] [-E log_file]
             [-e escape_char] [-F configfile] [-I pkcs11] [-i identity_file]
             [-J destination] [-L address] [-l login_name] [-m mac_spec]
             [-O ctl_cmd] [-o option] [-P tag] [-p port] [-Q query_option]
             [-R address] [-S ctl_path] [-W host:port]
             [-w local_tun[:remote_tun]] [oxssh_options]
             [user@]hostname [command [argument ...]]
       oxssh shell-init <bash|zsh>
       oxssh --completions <bash|zsh|fish>

Transport & multipath options:
  --transport <auto|quic|ssh3|ssh2|udpmux>   Select transport protocol
  --quic-port <PORT>                         UDP/QUIC destination port
  --redundancy <auto|1|2|3>                  Packet duplication redundancy
  --udpmux-links <N>                         UDP mux parallel links
  --multipath <auto|no|fastest|split>        Multi-path bonding policy
  --tcp-companion [auto|yes|no]              TCP QMUX companion/failover mode
  --no-tcp-companion                         Disable TCP QMUX companion
  --alt-host <TARGET>                        Additional endpoint to race/bond
  --no-zero-rtt                              Disable 0-RTT fast reconnect
  --url-path <PATH>                          SSH3 HTTP/3 endpoint URL path

Session options:
  --[no-]persist                             Keep remote session across drops
  --attach <NAME>                            Attach to a persistent session
  --list-sessions                            List remote persistent sessions
  --end-session <NAME>                       Terminate a persistent session
  --wait-for-network                         Retry initial connect until ready

Terminal & shell options:
  --screen-diff [no|auto|yes]                Virtual terminal screen-diff sync
  --predict [no|auto|yes]                    Speculative local echo prediction
  --[no-]predict-underline                   Underline unconfirmed predictions
  --predict-threshold-ms <MS>                RTT threshold for --predict auto
  --[no-]shell-assist                        Enable local shell readline assist
  --shell-assist-max-history <N>             Max shell history entries synced
  --[no-]nested-passthrough                  Allow nested terminal passthrough

Diagnostics & setup:
  --doctor                                   Run DNS, TCP, QUIC, and key checks
  --shell-init <bash|zsh>                    Emit shell integration script
  --completions <bash|zsh|fish>              Emit shell completion script
  -h, --help                                 Show this help message and exit
  -V, --version                              Show version information and exit"
    )
}
