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
    "OxSSH_",
    env!("CARGO_PKG_VERSION"),
    ", OpenSSH_compat, QUIC_oxssh/1, SSH3_h3, PQ_MLKEM768"
);

/// Shell target for `oxssh shell-init <bash|zsh>` / `--shell-init <bash|zsh>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShellInitKind {
    Bash,
    Zsh,
}

/// Shell target for `--completions <bash|zsh|fish>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompletionShell {
    Bash,
    Zsh,
    Fish,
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

mod control_command;
pub use control_command::*;
mod cli_args_parse_env;
mod cli_args_parse_long_option;
mod cli_args_parse_short_cluster;
mod cli_args_remote_command_string;
pub use cli_args_remote_command_string::*;
mod format_usage;
pub use format_usage::*;
