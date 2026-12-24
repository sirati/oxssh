//! End-to-end OxSSH client session orchestrator (`ClientRunner`).
//!
//! Coordinates:
//! - Host configuration resolution (`oxssh_config::ClientConfigLoader`, `-G`, `-V`, `-Q`)
//! - Connectivity & QUIC/TCP diagnostics (`--doctor`)
//! - `ControlMaster` / `ControlPath` / `ControlPersist` slave & master flows (`oxssh_mux`)
//! - Dual-UDP + TCP handshake racing and all 4 `ProxyJump` topologies (`oxssh_transport`)
//! - `ProxyCommand` stdio subprocess transport
//! - Automatic QUIC socket migration on IP/interface changes (`oxssh_platform::netmon`)
//! - Seamless 0-RTT `OxQuic` auto-reconnect on network drops & `GracefulRestartNotice`
//! - Keystroke timing obfuscation (`oxssh_crypto::KeystrokeChaffScheduler`)
//! - Interactive raw-mode PTY sessions (`EscapeProcessor`, `SIGWINCH`, `~C`, `~#`, `~^Z`)
//!   and binary-clean piped non-PTY sessions (`-T`, remote commands, `sftp`, `scp`, `rsync`, `git`)
//! - `-N` no-command forwarding mode and safe `-f` backgrounding handshake
//!
//! Zero locks (`Mutex` / `RwLock` never used), zero `unsafe` code.

use std::collections::{HashMap, VecDeque};
use std::io::{self, IsTerminal, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use crate::auth_prompt::{Prompt, visible};
use bytes::Bytes;
use oxssh_config::{
    AddressFamily, ControlMaster, ControlPersist as ConfigControlPersist, EscapeChar, ForwardAgent,
    MultipathMode, ObscureKeystrokeTiming, PredictiveEchoConfigMode, RequestTty,
    ResolvedHostConfig, ScreenDiffMode, SessionType, TcpCompanionMode, TunnelOption,
    format_forward_spec, format_ssh_G, match_wildcard,
};
use oxssh_core::{
    FlakyMetrics, ForwardSpec, MAX_FRAME_BYTES, OxError, Result, ResumeSecret, SessionId,
    TransportMode, TunnelMode, WindowSize, paths,
};
use oxssh_crypto::{
    ChaffConfig, ChaffFrame, ClientChallengeVault, DEFAULT_CHAFF_INTERVAL, HostKeyPromptCallback,
    KeystrokeChaffScheduler, ssh_fingerprint_sha256,
};
use oxssh_multipath::SplitPolicy;
use oxssh_mux::{
    ActiveForwardInfo, BackendCmd, BackendSessionIo, ChannelMuxBackend, ControlClient,
    ControlMasterActor, ControlMasterConfig, ControlMasterHandle,
    ControlPersist as MuxControlPersist, MasterCheckInfo, MuxServerFrame, OpenSessionRequest,
    PtySpec, SessionInputEvent, SessionOutputEvent,
};
use oxssh_platform::agent::connect_local_agent;
use oxssh_platform::netmon::{
    NetworkChangeEvent, probe_route_local_ip, spawn_network_event_watcher,
};
use oxssh_platform::privsep::{check_private_key_modes, detach_daemon_session};
use oxssh_platform::pty::{StdinPollOutcome, local_window_size, poll_stdin_readable};
use oxssh_proto::{
    IssuedChallengeWire, OxMessage, SessionSummary, SystemNoticeEvent, SystemNoticeKind,
};
use oxssh_session::{decompress_output, parse_session_id_hex};
use oxssh_shell::{
    ANSI_EXT_PROTOCOL_VERSION, AnsiExtMessage, AnsiExtStreamParser, LocalReadline,
    LocalReadlineConfig, PrefetchHint, decode_apc_frame, encode_apc_frame,
    encode_tmux_passthrough_frame, generate_bash_init, generate_zsh_init, render_discovery_grid,
    render_discovery_grid_restore,
};
use oxssh_ssh2::{
    DEFAULT_CLIENT_ID, HostKeyPromptFn, KbdInteractiveCallback, PassphraseCallback,
    PasswordCallback, SessionChannelEvent, Ssh2Client, Ssh2ClientConfig,
    kex::{OXSSH_CIPHER_ORDER, OXSSH_KEX_ORDER, OXSSH_KEY_ORDER, OXSSH_MAC_ORDER},
};
use oxssh_ssh3::{Ssh3Client, Ssh3SessionEvent};
use oxssh_term::{
    ClientScreenDecoder, FloatingOverlay, LocalEchoPredictor, OverlayKind, PredictiveEchoMode,
    TerminalMirror,
};
use oxssh_transport::{
    BondedPathInfo, ConnectParams, DirectHolderConnectParams, ForwardSecretZeroRttBuilder,
    HandshakeRacer, JumpConnectSpec, OXSSH_CLOSE_REASON_CLIENT_REPLACE,
    OXSSH_CLOSE_REASON_TRANSPORT_UPGRADE, OxQuicClient, OxSessionStream, OxSessionWriter,
    OxTransportKind, RacedConnection, SealedBoundZeroRttEnvelope, SessionHandoffInfo,
    SessionResumedInfo, ZeroRttClientIntent, ZeroRttClientSpec, negotiated_alpn,
    peer_host_key_binding,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tracing::{debug, info, warn};
use zeroize::Zeroizing;

use crate::cli::{CliArgs, ControlCommand, ShellInitKind, VERSION_STRING, format_usage};
use crate::completions::generate_client_completions;
use crate::diag;
use crate::escape::{
    EscapeCommand, EscapeEvent, EscapeFeature, EscapeProcessor, format_command_line_help,
    format_escape_help, parse_escape_command,
};
use crate::forwards::{
    ClientTransport, ForwardOptions, ForwardRegistryActor, ForwardRegistryHandle, X11ForwardConfig,
    auxiliary::Auxiliary, run_stdio_forward,
};
use crate::macos_restore::{
    TerminalSessionRestoreRecord, current_terminal_session_id, install_macos_reconnect,
    load_terminal_session_record, remove_terminal_session_record, save_terminal_session_record,
    strip_restore_args, uninstall_macos_reconnect, unix_timestamp_secs,
};
use crate::overlay_input::{
    HudMouseAction, InputToken, OverlayCleanupFlags, OverlayDragState, OverlayInputSplitter,
    should_dismiss_help_modal,
};
use crate::session_reconnect::InMemorySessionReconnectPool;
use crate::{diag_debug1, diag_debug2, diag_debug3};

/// Environment variable carrying the temporary readiness file path used by safe `-f` backgrounding.
pub const BG_READY_PATH_ENV: &str = "OXSSH_BG_READY_PATH";

/// OpenSSH exit status returned on transport, authentication, or configuration errors.
pub const EXIT_CODE_ERROR: i32 = 255;

/// Top-level OxSSH client runner.
pub struct ClientRunner;
mod session_options;
use session_options::*;

mod session_state;
use session_state::*;

// ============================================================================
// Interactive `~C` Command Prompt, `~^Z` Suspend, Stdin & Resize Watchers
// ============================================================================

mod input_state;
use input_state::*;

mod reconnect_state;
use reconnect_state::*;

// ============================================================================
// ProxyCommand Subprocess Stream & Misc Helpers
// ============================================================================

struct ProxyCommandStream {
    stdin: tokio::process::ChildStdin,
    stdout: tokio::process::ChildStdout,
    _child: tokio::process::Child,
}

#[cfg(test)]
mod tests;

mod doctor_report_types;
pub use doctor_report_types::*;
mod doctor;
mod doctor_report;
pub use doctor::*;
mod cli;
pub use cli::*;
mod local_cli;
use local_cli::*;
mod mux_session;
use mux_session::*;
mod establish_primary_connection;
use establish_primary_connection::*;
mod prepare_session_forwards;
use prepare_session_forwards::*;
mod hosts;
pub use hosts::*;
mod log_established_connection;
use log_established_connection::*;
mod netmon_migration_task;
use netmon_migration_task::*;
mod interactive_enhance_state_controls;
mod interactive_enhance_state_new;
mod interactive_enhance_state_on_ox_stream_ready;
mod interactive_enhance_state_on_shell_assist_message;
mod interactive_enhance_state_predictor;
use interactive_enhance_state_on_shell_assist_message::*;
mod nested_client;
use nested_client::*;
mod nested_client_stdin;
mod nested_client_telemetry;
mod nested_downstream;
use nested_downstream::*;
mod nested_downstream_relay;
use nested_downstream_relay::*;
mod nested_sock;
use nested_sock::*;
mod session_writer;
use session_writer::*;
mod ox_quic_session_with_reconnect;
use ox_quic_session_with_reconnect::*;
mod open_initial_ox_session;
use open_initial_ox_session::*;
mod drive_persistent_session;
use drive_persistent_session::*;
mod forward_help;
mod forward_recovery;
use forward_help::*;
mod restore_session_transport;
use restore_session_transport::*;
mod reconnect_ox_session_loop;
use reconnect_ox_session_loop::*;
mod udp_stall_watcher;
use udp_stall_watcher::*;
mod udp_upgrade_prober;
use udp_upgrade_prober::*;
mod drive_ox_session_once;
use drive_ox_session_once::*;
mod session_notifications;
use session_notifications::*;
mod keyboard;
use keyboard::*;
mod input;
use input::*;
mod session_escape;
use session_escape::*;
mod session_event;
use session_event::*;
mod session_message;
use session_message::*;
mod ssh2_session;
use ssh2_session::*;
mod ssh3_session;
use ssh3_session::*;
mod mux_slave_session;
use mux_slave_session::*;
mod no_command_loop;
use no_command_loop::*;
mod open_mux_backend_session;
use open_mux_backend_session::*;

/// Open an unbuffered handle to standard input on Unix by cloning fd 0 into a `std::fs::File`.
///
/// Rust's `std::io::stdin()` is wrapped in an internal 8 KiB `BufReader`. Polling raw kernel
/// `fd 0` (`poll_stdin_readable`) before calling `io::stdin().read()` strands any read-ahead
/// bytes inside `BufReader` whenever an upstream pipe stops writing without EOF (e.g. `nix copy`
/// waiting for `nix-daemon --stdio`). Reading directly from a cloned `File` descriptor bypasses
/// user-space buffering completely with zero `unsafe` and zero locks.
#[cfg(unix)]
fn open_unbuffered_stdin() -> io::Result<std::fs::File> {
    use std::os::fd::AsFd;
    let owned = io::stdin().as_fd().try_clone_to_owned()?;
    Ok(std::fs::File::from(owned))
}

mod stdin_escape_control;

impl<'a> EscapePauseGuard<'a> {
    fn enter(ctrl: &'a StdinEscapeControl) -> Self {
        ctrl.paused.store(true, Ordering::Release);
        Self { ctrl }
    }
}

impl Drop for EscapePauseGuard<'_> {
    fn drop(&mut self) {
        self.ctrl.reset_line_start.store(true, Ordering::Release);
        self.ctrl.paused.store(false, Ordering::Release);
    }
}

mod emergency_disconnect_scanner;
use emergency_disconnect_scanner::*;
mod path_metrics;
use path_metrics::*;
mod stats_hud_overlay;
use stats_hud_overlay::*;
mod connection_status;
use connection_status::*;
mod escape_command_line;
use escape_command_line::*;
mod seal_forward_secret_zero_rtt;
use seal_forward_secret_zero_rtt::*;
mod zero_rtt_vault;
use zero_rtt_vault::*;
mod select_saved_session;
use select_saved_session::*;
mod proxy_command;
pub use proxy_command::*;
mod query_option;
use query_option::*;
mod legacy_input;
mod legacy_input_nested;
