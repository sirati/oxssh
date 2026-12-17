//! Drop-in OpenSSH-compatible client CLI & library for OxSSH (`oxssh`).
//!
//! Architectural invariants:
//! - `#![forbid(unsafe_code)]`: zero unsafe code.
//! - Zero locks: never uses `Mutex` or `RwLock` anywhere; all shared state is
//!   driven by single-owner Tokio actor tasks, channels (`mpsc`, `oneshot`, `watch`),
//!   and lock-free atomics.

#![forbid(unsafe_code)]

use oxssh_session::sftp::bulk as sftp_bulk;

mod auth_prompt;
mod private_state;
mod rich;
mod bulk_session;
pub mod cli;
pub mod completions;
pub mod diag;
pub mod escape;
pub mod forwards;
pub mod macos_restore;
mod mux_bulk;
pub mod overlay_input;
pub mod runner;
pub mod session_reconnect;

pub use macos_restore::{
    MacosInstallReport, TerminalSessionRestoreRecord, current_terminal_session_id,
    generate_macos_reconnect_hook, install_macos_reconnect, install_macos_reconnect_in,
    load_terminal_session_record, macos_reconnect_hook_path, remove_terminal_session_record,
    sanitize_terminal_session_id, save_terminal_session_record, strip_restore_args,
    terminal_sessions_dir, uninstall_macos_reconnect, uninstall_macos_reconnect_in,
};

pub use cli::{
    CliArgs, CompletionShell, ControlCommand, ShellInitKind, VERSION_STRING, format_usage,
    parse_completion_shell, parse_destination, parse_escape_char, parse_shell_init_kind,
};
pub use completions::{
    ArgKind, COMPLETION_SHELLS, CONTROL_COMMANDS, HIDDEN_LONG_OPTIONS, HIDDEN_SHORT_OPTIONS,
    LongOptionSpec, PUBLIC_LONG_OPTIONS, PUBLIC_SHORT_OPTIONS, QUERY_OPTIONS, SHELL_INIT_TARGETS,
    ShortOptionSpec, generate_client_completions,
};
pub use escape::{
    CancelTarget, EscapeCommand, EscapeEvent, EscapeFeature, EscapeProcessor,
    format_command_line_help, format_escape_help, parse_escape_command,
};
pub use forwards::{
    ActiveForwardEntry, ClientTransport, DEFAULT_UDP_NAT_GC_INTERVAL, DEFAULT_UDP_NAT_IDLE_TIMEOUT,
    ForwardConnector, ForwardOptions, ForwardRegistryActor, ForwardRegistryHandle, ForwardedStream,
    MAX_UDP_NAT_PEERS, RemoteUdpChannel, X11ForwardConfig, format_active_forwards,
    pump_forwarded_stream, pump_stdio, run_stdio_forward, serve_socks_stream,
    start_agent_forwarding, start_tunnel_forwarding, start_x11_forwarding,
};
pub use runner::{
    BG_READY_PATH_ENV, ClientRunner, ControlCommandOutput, DoctorReport, EXIT_CODE_ERROR,
    execute_control_command, format_system_notice, load_known_hosts_store,
    load_known_hosts_store_with_oxssh_path, load_oxssh_known_hosts_from, run_cli, run_doctor,
};
#[cfg(target_os = "linux")]
pub use session_reconnect::Tpm2MemorySealer;
pub use session_reconnect::{
    DEFAULT_PREGENERATED_BATCHES, DEFAULT_SPEARHEAD_ROUTES, InMemoryBatchSealer,
    InMemorySessionReconnectPool, ZeroizeMemorySealer, default_in_memory_sealer,
};
