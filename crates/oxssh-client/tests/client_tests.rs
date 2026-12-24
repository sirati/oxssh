//! Comprehensive unit and async integration tests for `oxssh-client`.
//!
//! Covers:
//! - Full OpenSSH & OxSSH CLI flag parsing (including combined clusters, attached values,
//!   trailing options after host, command option stop, `-G`, `-V`, `-w`, `-L udp:`, `-L unix`, `-J`, `-W`)
//! - `EscapeProcessor` state machine (`~.`, `~C`, `~#`, `~^Z`, `~?`, `~~`, mid-line tilde,
//!   split chunks, custom escape char, `EscapeChar::None`) and `~C` command parser
//! - Full RFC 1928 SOCKS5 & SOCKS4a handshake and bidirectional TCP tunneling
//! - `ForwardRegistryActor` live add / list / cancel (TCP, SOCKS5, UDP with NAT GC, Unix)
//! - `ControlMaster` `-O check`, `-O forward`, `-O cancel`, `-O stop`, `-O exit` via `execute_control_command`
//! - `--doctor` diagnostic probing against a live local TCP SSH banner listener

#![forbid(unsafe_code)]

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use oxssh_client::{
    CancelTarget, CliArgs, ControlCommand, ControlCommandOutput, EscapeCommand, EscapeEvent,
    EscapeFeature, EscapeProcessor, ForwardConnector, ForwardOptions, ForwardRegistryActor,
    ShellInitKind, VERSION_STRING, execute_control_command, format_active_forwards,
    format_escape_help, load_known_hosts_store_with_oxssh_path, parse_escape_char,
    parse_escape_command, run_doctor,
};
use oxssh_config::{
    AddressFamily, ClientConfigLoader, ControlMaster, EscapeChar, ForwardAgent, LogLevel,
    MultipathMode, PredictiveEchoConfigMode, RedundancyMode, RequestTty, ScreenDiffMode,
    SessionType, TunnelDeviceSpec, TunnelOption, format_ssh_G,
};
use oxssh_core::{ForwardEndpoint, ForwardSpec, TransportMode};
use oxssh_mux::{
    BackendCmd, ChannelMuxBackend, ControlMasterActor, ControlMasterConfig, ControlPersist,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

// ============================================================================
// 3. SOCKS5 (RFC 1928) & SOCKS4a Tunneling Integration Tests
// ============================================================================

async fn spawn_tcp_echo_server() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind echo server");
    let addr = listener.local_addr().expect("echo local_addr");
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

#[path = "client_tests/binary_handles_version_config_dump_tests.rs"]
mod binary_handles_version_config_dump_tests;
#[path = "client_tests/binary_trusts_oxssh_config_known_tests.rs"]
mod binary_trusts_oxssh_config_known_tests;
#[path = "client_tests/cli_and_config_parse_tcp_tests.rs"]
mod cli_and_config_parse_tcp_tests;
#[cfg(unix)]
#[path = "client_tests/cli_bulk_half_duplex_stdin_tests.rs"]
mod cli_bulk_half_duplex_stdin_tests;
#[cfg(unix)]
#[path = "client_tests/cli_forward_grant_policy_e2e_tests.rs"]
mod cli_forward_grant_policy_e2e_tests;
#[cfg(unix)]
#[path = "client_tests/cli_graceful_close_e2e_tests.rs"]
mod cli_graceful_close_e2e_tests;
#[cfg(unix)]
#[path = "client_tests/cli_half_close_e2e_tests.rs"]
mod cli_half_close_e2e_tests;
#[path = "client_tests/cli_parses_opt_in_interactive_tests.rs"]
mod cli_parses_opt_in_interactive_tests;
#[path = "client_tests/cli_tests.rs"]
mod cli_tests;
#[cfg(unix)]
#[path = "client_tests/cli_verbose_diagnostics_levels_trailing_tests.rs"]
mod cli_verbose_diagnostics_levels_trailing_tests;
#[cfg(unix)]
#[path = "client_tests/cli_zero_rtt_bound_e2e_tests.rs"]
mod cli_zero_rtt_bound_e2e_tests;
#[cfg(unix)]
#[path = "client_tests/cli_zero_rtt_multi_user_e2e_tests.rs"]
mod cli_zero_rtt_multi_user_e2e_tests;
#[cfg(unix)]
#[path = "client_tests/cli_zero_rtt_attach_scope_e2e_tests.rs"]
mod cli_zero_rtt_attach_scope_e2e_tests;
#[path = "client_tests/control_master_o_check_forward_tests.rs"]
mod control_master_o_check_forward_tests;
#[path = "client_tests/diag_level_resolution_and_event_tests.rs"]
mod diag_level_resolution_and_event_tests;
#[path = "client_tests/escape_tests.rs"]
mod escape_tests;
#[cfg(unix)]
#[path = "client_tests/forward_registry_unix_socket_local_tests.rs"]
mod forward_registry_unix_socket_local_tests;
#[path = "client_tests/known_hosts_loader_includes_oxssh_tests.rs"]
mod known_hosts_loader_includes_oxssh_tests;
#[path = "client_tests/socks5_rfc1928_and_socks4a_tunnel_tests.rs"]
mod socks5_rfc1928_and_socks4a_tunnel_tests;
