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

#[cfg(test)]
mod tests;

mod load_and_apply_config_with;
pub use load_and_apply_config_with::*;
mod apply_cli_option;
pub use apply_cli_option::*;
mod load_host_keys;
pub use load_host_keys::*;
