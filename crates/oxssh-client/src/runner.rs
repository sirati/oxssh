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
    IssuedChallenge, KeystrokeChaffScheduler, SealedSpearheadBatch, load_private_key,
    ssh_fingerprint_sha256, zero_rtt_challenge_agent_sign_data,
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
    ZeroRttIntent,
};
use oxssh_session::{decompress_output, parse_session_id_hex};
use oxssh_shell::{
    ANSI_EXT_PROTOCOL_VERSION, AnsiExtMessage, AnsiExtStreamParser, LocalReadline,
    LocalReadlineConfig, PrefetchHint, decode_apc_frame, encode_apc_frame,
    encode_tmux_passthrough_frame, generate_bash_init, generate_zsh_init, render_discovery_grid,
    render_discovery_grid_restore,
};
use oxssh_ssh2::{
    AgentConnectSpec, DEFAULT_CLIENT_ID, HostKeyPromptFn, KbdInteractiveCallback,
    PassphraseCallback, PasswordCallback, SessionChannelEvent, Ssh2Client, Ssh2ClientConfig,
    connect_agent_client,
    kex::{OXSSH_CIPHER_ORDER, OXSSH_KEX_ORDER, OXSSH_KEY_ORDER, OXSSH_MAC_ORDER},
};
use oxssh_ssh3::{Ssh3Client, Ssh3SessionEvent};
use oxssh_term::{
    ClientScreenDecoder, FloatingOverlay, LocalEchoPredictor, OverlayKind, PredictiveEchoMode,
    TerminalMirror,
};
use oxssh_transport::{
    BondedPathInfo, ConnectParams, DirectHolderConnectParams, HandshakeRacer, JumpConnectSpec,
    OxQuicClient, OxSessionStream, OxSessionWriter, OxTransportKind, RacedConnection,
    SessionHandoffInfo, SessionResumedInfo, ZeroRttClientIntent, ZeroRttClientSpec,
    negotiated_alpn, peer_host_key_binding,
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
use crate::{diag_debug1, diag_debug2, diag_debug3};
use crate::escape::{
    EscapeCommand, EscapeEvent, EscapeFeature, EscapeProcessor, format_command_line_help,
    format_escape_help, parse_escape_command,
};
use crate::forwards::{
    ClientTransport, ForwardOptions, ForwardRegistryActor, ForwardRegistryHandle,
    X11ForwardConfig, format_active_forwards, run_stdio_forward, start_agent_forwarding,
    start_tunnel_forwarding, start_x11_forwarding,
};
use crate::overlay_input::{
    HudMouseAction, InputToken, OverlayCleanupFlags, OverlayDragState, OverlayInputSplitter,
    should_dismiss_help_modal,
};
use crate::macos_restore::{
    TerminalSessionRestoreRecord, current_terminal_session_id, install_macos_reconnect,
    load_terminal_session_record, remove_terminal_session_record, save_terminal_session_record,
    strip_restore_args, uninstall_macos_reconnect, unix_timestamp_secs,
};
use crate::session_reconnect::InMemorySessionReconnectPool;

/// Environment variable carrying the temporary readiness file path used by safe `-f` backgrounding.
pub const BG_READY_PATH_ENV: &str = "OXSSH_BG_READY_PATH";

/// OpenSSH exit status returned on transport, authentication, or configuration errors.
pub const EXIT_CODE_ERROR: i32 = 255;

/// Output returned by [`execute_control_command`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlCommandOutput {
    Check(MasterCheckInfo),
    ExitSent,
    StopSent,
    ForwardsAdded(Vec<ActiveForwardInfo>),
    ForwardsCancelled(usize),
}

/// Connectivity & protocol diagnostic report produced by `--doctor`.
#[derive(Debug, Clone)]
pub struct DoctorReport {
    pub host: String,
    pub port: u16,
    pub quic_port: u16,
    pub resolved_addrs: Vec<SocketAddr>,
    pub dns_latency: Option<Duration>,
    pub tcp_reachable: bool,
    pub tcp_rtt: Option<Duration>,
    pub ssh_banner: Option<String>,
    pub udp_bind_ok: bool,
    pub quic_probe_note: String,
    pub agent_available: bool,
    pub identity_checks: Vec<(PathBuf, String)>,
    pub multipath: MultipathMode,
    pub alt_hostnames: Vec<String>,
    pub screen_diff: ScreenDiffMode,
    pub predictive_echo: PredictiveEchoConfigMode,
    pub shell_assist: bool,
    pub nested_terminal_passthrough: bool,
    pub zero_rtt_vault_backend: String,
}

impl DoctorReport {
    /// Format a human-readable diagnostic summary.
    pub fn format_report(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("OxSSH Doctor — {}\n", VERSION_STRING));
        out.push_str(&format!(
            "Target: {} (TCP port {}, QUIC/UDP port {})\n",
            self.host, self.port, self.quic_port
        ));

        match self.dns_latency {
            Some(lat) => {
                let addrs: Vec<String> = self.resolved_addrs.iter().map(ToString::to_string).collect();
                out.push_str(&format!(
                    "[OK]   DNS resolution ({:.1} ms): {}\n",
                    lat.as_secs_f64() * 1000.0,
                    addrs.join(", ")
                ));
            }
            None => {
                out.push_str("[FAIL] DNS resolution failed\n");
            }
        }

        if self.tcp_reachable {
            let rtt_str = self
                .tcp_rtt
                .map(|d| format!("{:.1} ms", d.as_secs_f64() * 1000.0))
                .unwrap_or_else(|| "n/a".into());
            let banner = self.ssh_banner.as_deref().unwrap_or("(no banner)");
            out.push_str(&format!("[OK]   TCP:{port} reachable ({rtt_str}) banner={banner}\n", port = self.port));
        } else {
            out.push_str(&format!("[FAIL] TCP:{} unreachable\n", self.port));
        }

        let udp_tag = if self.udp_bind_ok { "[OK]  " } else { "[WARN]" };
        out.push_str(&format!(
            "{udp_tag} UDP/QUIC:{port} — {note}\n",
            port = self.quic_port,
            note = self.quic_probe_note
        ));

        let agent_tag = if self.agent_available { "[OK]  " } else { "[INFO]" };
        out.push_str(&format!(
            "{agent_tag} SSH agent: {}\n",
            if self.agent_available {
                "reachable"
            } else {
                "not available"
            }
        ));

        for (path, status) in &self.identity_checks {
            out.push_str(&format!("       Identity {}: {status}\n", path.display()));
        }

        let yn = |b: bool| if b { "yes" } else { "no" };
        out.push_str(&format!(
            "[INFO] Multipath: {}{}\n",
            self.multipath,
            if self.alt_hostnames.is_empty() {
                String::new()
            } else {
                format!(" (alt hosts: {})", self.alt_hostnames.join(", "))
            }
        ));
        out.push_str(&format!(
            "[INFO] ScreenDiff: {}, PredictiveEcho: {}, ShellAssist: {}, NestedTerminalPassthrough: {}\n",
            self.screen_diff,
            self.predictive_echo,
            yn(self.shell_assist),
            yn(self.nested_terminal_passthrough)
        ));
        out.push_str(&format!(
            "[INFO] 0-RTT Challenge Vault backend: {}\n",
            self.zero_rtt_vault_backend
        ));

        out
    }
}

/// Top-level OxSSH client runner.
pub struct ClientRunner;

impl ClientRunner {
    /// Execute a full OxSSH client invocation from parsed [`CliArgs`], returning the process exit code.
    pub async fn run(args: CliArgs) -> Result<i32> {
        run_cli(args).await
    }
}

/// Execute a ControlMaster `-O <cmd>` command against `control_path`.
pub async fn execute_control_command(
    control_path: &Path,
    cmd: ControlCommand,
    forwards: &[ForwardSpec],
) -> Result<ControlCommandOutput> {
    let client = ControlClient::new(control_path);
    match cmd {
        ControlCommand::Check => {
            let info = client.check().await?;
            Ok(ControlCommandOutput::Check(info))
        }
        ControlCommand::Exit => {
            client.exit().await?;
            Ok(ControlCommandOutput::ExitSent)
        }
        ControlCommand::Stop => {
            client.stop().await?;
            Ok(ControlCommandOutput::StopSent)
        }
        ControlCommand::Forward => {
            let mut added = Vec::with_capacity(forwards.len());
            for spec in forwards {
                let info = client.add_forward(spec.clone()).await?;
                added.push(info);
            }
            Ok(ControlCommandOutput::ForwardsAdded(added))
        }
        ControlCommand::Cancel => {
            let mut count = 0usize;
            for spec in forwards {
                client.cancel_forward(spec.clone()).await?;
                count += 1;
            }
            Ok(ControlCommandOutput::ForwardsCancelled(count))
        }
    }
}

/// Run non-destructive connectivity, banner, UDP/QUIC, agent, and identity key diagnostics (`--doctor`).
pub async fn run_doctor(resolved: &ResolvedHostConfig) -> DoctorReport {
    let host = resolved.hostname.clone();
    let port = resolved.port;
    let quic_port = resolved.effective_quic_port();

    let t_dns = Instant::now();
    let resolved_addrs: Vec<SocketAddr> = match tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::lookup_host((host.as_str(), port)),
    )
    .await
    {
        Ok(Ok(addrs)) => filter_addrs_by_family(addrs.collect(), resolved.address_family),
        _ => Vec::new(),
    };
    let dns_latency = (!resolved_addrs.is_empty()).then(|| t_dns.elapsed());

    let mut tcp_reachable = false;
    let mut tcp_rtt = None;
    let mut ssh_banner = None;

    if let Some(&addr) = resolved_addrs.first() {
        let t_tcp = Instant::now();
        if let Ok(Ok(mut stream)) =
            tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(addr)).await
        {
            tcp_reachable = true;
            tcp_rtt = Some(t_tcp.elapsed());
            let mut buf = [0u8; 256];
            if let Ok(Ok(n)) =
                tokio::time::timeout(Duration::from_secs(2), stream.read(&mut buf)).await
                && n > 0
            {
                let line = String::from_utf8_lossy(&buf[..n]);
                ssh_banner = line.lines().next().map(|l| l.trim().to_owned());
            }
        }
    }

    let (udp_bind_ok, quic_probe_note) = match resolved_addrs.first() {
        Some(&first_addr) => {
            let quic_addr = SocketAddr::new(first_addr.ip(), quic_port);
            let bind_addr = if quic_addr.is_ipv6() {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
            } else {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
            };
            match UdpSocket::bind(bind_addr).await {
                Ok(sock) => {
                    let local = sock.local_addr().ok();
                    let note = match sock.connect(quic_addr).await {
                        Ok(()) => format!(
                            "local UDP socket bound ({:?}) and routed to {quic_addr} (ALPN: oxssh/1, h3)",
                            local.map(|a| a.to_string()).unwrap_or_default()
                        ),
                        Err(e) => format!("local UDP route to {quic_addr} failed: {e}"),
                    };
                    (true, note)
                }
                Err(e) => (false, format!("UDP socket bind failed: {e}")),
            }
        }
        None => (false, "skipped (DNS failed)".to_owned()),
    };

    let agent_available = connect_local_agent(None).await.is_ok();

    let uid = oxssh_platform::privsep::current_uid();
    let mut identity_checks = Vec::new();
    for id_path in &resolved.identity_files {
        let status = if !id_path.exists() {
            "not found".to_owned()
        } else {
            match check_private_key_modes(id_path, uid) {
                Ok(()) => "present (permissions OK)".to_owned(),
                Err(e) => format!("present (PERMISSION WARNING: {e})"),
            }
        };
        identity_checks.push((id_path.clone(), status));
    }

    let zero_rtt_vault_backend = match ClientChallengeVault::open_default(paths::config_dir()) {
        Ok(v) => v.backend_name().to_owned(),
        Err(e) => format!("unavailable ({e})"),
    };

    DoctorReport {
        host,
        port,
        quic_port,
        resolved_addrs,
        dns_latency,
        tcp_reachable,
        tcp_rtt,
        ssh_banner,
        udp_bind_ok,
        quic_probe_note,
        agent_available,
        identity_checks,
        multipath: resolved.multipath,
        alt_hostnames: resolved.alt_hostnames.clone(),
        screen_diff: resolved.screen_diff,
        predictive_echo: resolved.predictive_echo,
        shell_assist: resolved.shell_assist,
        nested_terminal_passthrough: resolved.nested_terminal_passthrough,
        zero_rtt_vault_backend,
    }
}

/// Main async entry point for [`ClientRunner`].
pub async fn run_cli(args: CliArgs) -> Result<i32> {
    if args.print_version {
        eprintln!("{VERSION_STRING}");
        return Ok(0);
    }

    if args.print_help {
        println!("{}", format_usage());
        return Ok(0);
    }

    if let Some(shell) = args.completions {
        print!("{}", generate_client_completions(shell));
        return Ok(0);
    }

    if let Some(shell_kind) = args.shell_init {
        match shell_kind {
            ShellInitKind::Bash => print!("{}", generate_bash_init()),
            ShellInitKind::Zsh => print!("{}", generate_zsh_init()),
        }
        return Ok(0);
    }

    if args.install_macos_reconnect {
        let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("oxssh"));
        let report = install_macos_reconnect(&exe)?;
        println!(
            "Installed macOS Terminal.app / iTerm2 auto-reconnect hook: {}",
            report.hook_script_path.display()
        );
        println!("Session manifests directory: {}", report.sessions_dir.display());
        for p in &report.modified_rc_files {
            println!("Updated shell startup file: {}", p.display());
        }
        if report.terminal_defaults_updated {
            println!("Enabled com.apple.Terminal NSQuitAlwaysKeepsWindows=true");
        }
        for note in &report.manual_snippets {
            println!("Note: {note}");
        }
        return Ok(0);
    }

    if args.uninstall_macos_reconnect {
        let removed = uninstall_macos_reconnect()?;
        if removed.is_empty() {
            println!("No macOS auto-reconnect hook files were installed.");
        } else {
            for p in removed {
                println!("Cleaned: {}", p.display());
            }
        }
        return Ok(0);
    }

    if args.restore_terminal_session {
        return run_restore_terminal_session().await;
    }

    if let Some(ref query) = args.query_option {
        return run_query_option(query);
    }

    // Initialize early CLI diagnostics when `run_cli` is called directly (idempotent if `main.rs` ran it).
    diag::init_for_cli(&args)?;
    diag::emit_version_banner_once();

    let resolved = args.resolve_config()?;
    let _effective_log_level = diag::apply_resolved_config(&args, &resolved)?;
    diag::emit_version_banner_once();
    diag::log_config_files_read(&args);
    diag::log_resolved_config(&resolved);

    if resolved.refuse_connection {
        return Err(OxError::PermissionDenied(format!(
            "connection to '{}' refused by RefuseConnection configuration",
            resolved.original_host
        )));
    }

    for option in oxssh_config::client::unsupported_options(&resolved) {
        eprintln!("oxssh: unsupported client option {option} has no effect");
    }
    if args.print_config {
        let mut effective = resolved.clone();
        let known = load_known_hosts_store(&resolved)?;
        let has_ca = known.entries().iter()
            .any(|e| e.marker == oxssh_crypto::known_hosts::KnownHostMarker::CertAuthority);
        let defaults = oxssh_ssh2::preferred_algorithms(resolved.require_post_quantum, has_ca);
        let (pref, warnings, errors) = oxssh_ssh2::kex::resolve_compat_overrides(defaults, &resolved.compat_options);
        for diagnostic in warnings.iter().chain(&errors) {
            eprintln!("oxssh: {diagnostic}");
        }
        effective.compat_options.extend(oxssh_ssh2::kex::compat_algorithm_names(&pref));
        print!("{}", format_ssh_G(&effective));
        return Ok(0);
    }

    if args.doctor {
        let report = run_doctor(&resolved).await;
        print!("{}", report.format_report());
        return Ok(if report.tcp_reachable || report.udp_bind_ok {
            0
        } else {
            1
        });
    }

    // Prevent proxy commands and local hooks from inheriting application IPC.
    #[cfg(unix)]
    if let Some(fd) = resolved.rich_transport_fd.or_else(|| {
        std::env::var(oxssh_rich::RICH_ENV_FD).ok()?.parse().ok().filter(|n| *n >= 3)
    }) {
        oxssh_platform::set_fd_cloexec(fd, true)?;
    }

    // Handle `-O check|forward|cancel|exit|stop` against an existing ControlMaster.
    if let Some(ctl_cmd) = args.control_command {
        let ctl_path = resolved.control_path.as_deref().ok_or_else(|| {
            OxError::Config("ControlPath is not configured (use -S <path> or ControlPath)".into())
        })?;
        diag_debug1!(
            "Control socket \"{}\" command: {}.",
            ctl_path.display(),
            ctl_cmd
        );
        let mut forwards = Vec::new();
        if !args.local_forwards.is_empty()
            || !args.remote_forwards.is_empty()
            || !args.dynamic_forwards.is_empty()
        {
            forwards.extend(args.local_forwards.iter().cloned());
            forwards.extend(args.remote_forwards.iter().cloned());
            forwards.extend(args.dynamic_forwards.iter().cloned());
        } else {
            forwards.extend(resolved.local_forwards.iter().cloned());
            forwards.extend(resolved.remote_forwards.iter().cloned());
            forwards.extend(resolved.dynamic_forwards.iter().cloned());
        }

        let output = execute_control_command(ctl_path, ctl_cmd, &forwards).await?;
        match output {
            ControlCommandOutput::Check(info) => {
                eprintln!(
                    "Master running (pid={}, sessions={}, forwards={})",
                    info.master_pid, info.active_sessions, info.forwards
                );
            }
            ControlCommandOutput::ExitSent => eprintln!("Exit request sent."),
            ControlCommandOutput::StopSent => eprintln!("Stop listening request sent."),
            ControlCommandOutput::ForwardsAdded(list) => {
                for item in list {
                    eprintln!(
                        "Forward #{} established ({} -> {})",
                        item.id,
                        format_forward_spec(&item.spec),
                        item.bound_addr
                    );
                }
            }
            ControlCommandOutput::ForwardsCancelled(n) => {
                eprintln!("Cancelled {n} forward(s).");
            }
        }
        return Ok(0);
    }

    let effective_command = args
        .remote_command_string()
        .or_else(|| resolved.remote_command.clone());

    if resolved.fork_after_authentication
        && resolved.session_type != SessionType::None
        && effective_command.is_none()
        && resolved.stdio_forward.is_none()
    {
        return Err(OxError::Config(
            "Cannot fork into background without a command to execute.".into(),
        ));
    }

    let stdin_is_tty = io::stdin().is_terminal();
    let allocate_pty = decide_allocate_pty(
        resolved.request_tty,
        stdin_is_tty,
        effective_command.is_some(),
        resolved.session_type,
        resolved.stdin_null,
    );

    // Try reusing an existing ControlMaster if configured and applicable.
    let can_use_existing_master = matches!(
        resolved.control_master,
        ControlMaster::No | ControlMaster::Auto | ControlMaster::AutoAsk
    ) && resolved.stdio_forward.is_none()
        && resolved.tunnel == TunnelOption::No
        && !args.list_sessions
        && args.end_session.is_none()
        && args.attach.is_none();

    if can_use_existing_master && let Some(ref ctl_path) = resolved.control_path {
        diag_debug1!(
            "auto-mux: Trying existing master at '{}'",
            ctl_path.display()
        );
        let ctl_client = ControlClient::new(ctl_path);
        match ctl_client.check().await {
            Ok(info) if resolved.session_type == SessionType::Subsystem
                && !info.supports_subsystems =>
            {
                diag_debug2!("Legacy master lacks subsystem support; connecting directly.");
            }
            Ok(info) => {
                diag_debug1!(
                    "Control socket \"{}\" active (pid={}, sessions={}, forwards={}); reusing master.",
                    ctl_path.display(),
                    info.master_pid,
                    info.active_sessions,
                    info.forwards
                );
                // Apply any CLI-supplied forwards to the running master.
                for spec in args
                    .local_forwards
                    .iter()
                    .chain(args.remote_forwards.iter())
                    .chain(args.dynamic_forwards.iter())
                {
                    match ctl_client.add_forward(spec.clone()).await {
                        Ok(item) => {
                            diag_debug1!(
                                "ControlMaster forwarding active: {} (bound {}).",
                                format_forward_spec(&item.spec),
                                item.bound_addr
                            );
                        }
                        Err(e) => {
                            if resolved.exit_on_forward_failure {
                                return Err(e);
                            }
                            emit_pre_session_error(&format!(
                                "oxssh: forward {}: {}",
                                format_forward_spec(spec),
                                format_setup_error(&e)
                            ));
                        }
                    }
                }
                if resolved.session_type == SessionType::None {
                    notify_bg_ready_and_detach(resolved.fork_after_authentication);
                    return Ok(0);
                }
                let pty = if allocate_pty {
                    let term = std::env::var("TERM").unwrap_or_else(|_| "xterm-256color".into());
                    let size = local_window_size().unwrap_or_default();
                    Some(PtySpec::new(term, size))
                } else {
                    None
                };
                let env_vars = collect_forwarded_env(&resolved);
                let is_subsystem = resolved.session_type == SessionType::Subsystem;
                let (mux_cmd, mux_subsystem) = if is_subsystem {
                    (None, effective_command.clone())
                } else {
                    (effective_command.clone(), None)
                };
                // Each invoking process owns its own inherited descriptors.
                let listener = if !is_subsystem && !allocate_pty && mux_cmd.is_some()
                    && crate::rich::requested(resolved.rich_transport_fd)
                {
                    crate::mux_bulk::rendezvous().ok()
                } else {
                    None
                };
                let app_transport_sock = listener.as_ref().map(|l| l.path().display().to_string());
                let req = OpenSessionRequest {
                    command: mux_cmd,
                    subsystem: mux_subsystem,
                    pty,
                    env: env_vars,
                    forward_agent: !matches!(resolved.forward_agent, ForwardAgent::No),
                    app_transport_sock,
                    sftp_bulk: resolved.sftp_bulk,
                    sftp_bulk_auto: resolved.sftp_bulk_auto,
                };
                notify_bg_ready_and_detach(resolved.fork_after_authentication);
                return run_mux_slave_session(
                    ctl_client,
                    ctl_path,
                    &resolved,
                    req,
                    allocate_pty,
                    listener,
                )
                .await;
            }
            Err(_) => {
                diag_debug2!(
                    "Control socket \"{}\" does not exist or is not listening; establishing direct connection.",
                    ctl_path.display()
                );
            }
        }
    }

    // Prepare optional 0-RTT ResumeSession hint if `--attach` matches a locally saved session.
    let saved_attach = args
        .attach
        .as_deref()
        .or(resolved.restore_session.as_deref())
        .and_then(|name| load_saved_session(&resolved.hostname, resolved.effective_quic_port(), &resolved.user, name));

    let initial_fs_batch = if resolved.zero_rtt
        && let Some(ref saved) = saved_attach
        && let Some(ref fp) = saved.host_key_fingerprint
    {
        let intent = ZeroRttIntent::ResumeSession {
            session_id: saved.session_id,
            resume_secret: saved.resume_secret.clone(),
            last_acked_offset: 0,
        };
        try_seal_forward_secret_zero_rtt(fp, &resolved.user, &intent, 4, &resolved).await
    } else {
        None
    };

    let initial_zero_rtt = if resolved.zero_rtt
        && initial_fs_batch.is_none()
        && let Some(ref saved) = saved_attach
        && let Some(pub_key) = saved.server_x25519_pub
    {
        Some(ZeroRttClientSpec {
            server_x25519_pub: pub_key,
            intent: ZeroRttClientIntent::ResumeSession {
                session_id: saved.session_id,
                resume_secret: saved.resume_secret.clone(),
                last_acked_offset: 0,
            },
        })
    } else {
        None
    };

    // Establish authenticated connection via HandshakeRacer (direct, ProxyJump, or ProxyCommand).
    let (raced, base_params, jump_specs) = match connect_with_config(
        &args,
        &resolved,
        initial_zero_rtt,
        initial_fs_batch.as_ref(),
    )
    .await
    {
        Ok(conn) => conn,
        Err(OxError::Io(ref e))
            if e.kind() == io::ErrorKind::Interrupted && args.wait_for_network =>
        {
            if let Some(tid) = current_terminal_session_id() {
                remove_terminal_session_record(&tid);
            }
            return Ok(0);
        }
        Err(e) => return Err(e),
    };
    let transport = ClientTransport::from(raced);
    log_established_connection(&transport, &resolved);

    if let Some(ox) = transport.as_ox_quic() {
        let bonded = ox.bonded_path_count();
        if bonded > 1 {
            diag_debug1!(
                "Multipath bonded QUIC paths active (active_paths={}, policy={}).",
                bonded,
                resolved.multipath
            );
        }
        if resolved.zero_rtt {
            spawn_zero_rtt_vault_replenish(ox.clone(), resolved.clone());
        }
    }

    if !resolved.batch_mode && diag::current_level() != diag::DiagLevel::Quiet {
        if let Some(ox) = transport.as_ox_quic()
            && let Some(banner) = ox.server_banner()
            && !banner.is_empty()
        {
            eprint!("{banner}");
        } else if let Some(s2) = transport.as_ssh2()
            && let Some(banner) = s2.auth_banner()
            && !banner.is_empty()
        {
            eprint!("{banner}");
        }
    }

    // Handle OxSSH persistent session management subcommands (`--list-sessions`, `--end-session`).
    if args.list_sessions {
        let Some(ox) = transport.as_ox_quic() else {
            return Err(OxError::Unsupported(
                "--list-sessions requires a native oxssh/1 QUIC server".into(),
            ));
        };
        let sessions = ox.list_sessions().await?;
        print!("{}", format_session_table(&sessions));
        transport.close();
        return Ok(0);
    }

    if let Some(ref target_name) = args.end_session {
        let Some(ox) = transport.as_ox_quic() else {
            return Err(OxError::Unsupported(
                "--end-session requires a native oxssh/1 QUIC server".into(),
            ));
        };
        let sessions = ox.list_sessions().await?;
        let sid = resolve_session_id_by_name_or_hex(target_name, &sessions)?;
        ox.end_session(sid).await?;
        remove_saved_session(&resolved.hostname, resolved.effective_quic_port(), sid);
        eprintln!("Ended session {sid}.");
        transport.close();
        return Ok(0);
    }

    // Handle `-W host:port` stdio forwarding.
    if let Some(ForwardSpec::Stdio {
        target_host,
        target_port,
    }) = resolved.stdio_forward
    {
        diag_debug1!("Forwarding stdio to {}:{}.", target_host, target_port);
        let established_guard = diag::SessionEstablishedGuard::enter();
        run_stdio_forward(&transport, &target_host, target_port).await?;
        drop(established_guard);
        transport.close();
        return Ok(0);
    }

    // Spawn ForwardRegistryActor and establish configured `-L`, `-R`, `-D` forwards.
    let fwd_opts = ForwardOptions {
        stream_local_bind_mask: resolved.stream_local_bind_mask,
        stream_local_bind_unlink: resolved.stream_local_bind_unlink,
        ..ForwardOptions::default()
    };
    let forward_registry = ForwardRegistryActor::spawn(transport.clone(), fwd_opts);
    let (aux_stop_tx, aux_stop_rx) = watch::channel(false);

    if !resolved.clear_all_forwardings {
        for spec in resolved
            .local_forwards
            .iter()
            .chain(resolved.remote_forwards.iter())
            .chain(resolved.dynamic_forwards.iter())
        {
            match forward_registry.add_forward(spec.clone()).await {
                Ok(entry) => {
                    diag_debug1!(
                        "Forwarding active: {} (bound {}).",
                        format_forward_spec(&entry.spec),
                        entry.bound_addr
                    );
                }
                Err(e) => {
                    if resolved.exit_on_forward_failure {
                        let _ = forward_registry.shutdown().await;
                        transport.close();
                        return Err(e);
                    }
                    emit_pre_session_error(&format!(
                        "oxssh: forward {}: {}",
                        format_forward_spec(spec),
                        format_setup_error(&e)
                    ));
                }
            }
        }
    }

    // Agent forwarding (`-A`).
    let agent_override = match &resolved.forward_agent {
        ForwardAgent::No => None,
        ForwardAgent::Yes => Some(None),
        ForwardAgent::Path(p) => Some(Some(p.clone())),
        ForwardAgent::EnvVar(var) => Some(std::env::var_os(var).map(PathBuf::from)),
    };
    let agent_enabled = agent_override.is_some();
    if let Some(ref override_path) = agent_override {
        diag_debug1!("Requesting authentication agent forwarding.");
        if let Err(e) =
            start_agent_forwarding(&transport, override_path.clone(), aux_stop_rx.clone()).await
        {
            emit_pre_session_error(&format!(
                "oxssh: agent forwarding failed: {}",
                format_setup_error(&e)
            ));
        }
    }

    // X11 forwarding (`-X` / `-Y`).
    let x11_config = if resolved.forward_x11 {
        match X11ForwardConfig::from_env(false) {
            Ok(cfg) => {
                diag_debug1!(
                    "Requesting X11 forwarding (trusted={}, screen={}).",
                    if resolved.forward_x11_trusted { "yes" } else { "no" },
                    cfg.screen_number
                );
                if let Err(e) = start_x11_forwarding(&transport, &cfg, aux_stop_rx.clone()).await {
                    emit_pre_session_error(&format!(
                        "oxssh: X11 forwarding failed: {}",
                        format_setup_error(&e)
                    ));
                    None
                } else {
                    Some(cfg)
                }
            }
            Err(e) => {
                emit_pre_session_error(&format!(
                    "oxssh: X11 forwarding disabled: {}",
                    format_setup_error(&e)
                ));
                None
            }
        }
    } else {
        None
    };

    // TUN/TAP VPN device forwarding (`-w`).
    if resolved.tunnel != TunnelOption::No {
        let mode = match resolved.tunnel {
            TunnelOption::Ethernet => TunnelMode::Ethernet,
            TunnelOption::Yes | TunnelOption::PointToPoint | TunnelOption::No => {
                TunnelMode::PointToPoint
            }
        };
        let iface = start_tunnel_forwarding(
            &transport,
            mode,
            resolved.tunnel_device.local,
            resolved.tunnel_device.remote,
            aux_stop_rx.clone(),
        )
        .await?;
        diag_debug1!("Tunnel device {} established (mode={:?}).", iface, mode);
    }

    // Transport watch channel shared by network-change migration and ControlMaster backend.
    let (transport_watch_tx, transport_watch_rx) = watch::channel(transport.clone());

    // Wire automatic QUIC socket migration on IP/interface changes via `oxssh_platform::netmon`.
    let netmon_persist_enabled = if resolved.session_type == SessionType::None || resolved.persist_session_explicit {
        resolved.persist_session
    } else {
        allocate_pty
    };
    if transport.as_ox_quic().is_some() {
        spawn_netmon_migration_task(
            transport_watch_rx.clone(),
            base_params.local_bind_addr,
            netmon_persist_enabled,
            aux_stop_rx.clone(),
        );
    }

    // Start in-process ControlMasterActor if requested (`ControlMaster=yes|ask|auto|autoask`).
    let want_control_master = matches!(
        resolved.control_master,
        ControlMaster::Yes | ControlMaster::Ask | ControlMaster::Auto | ControlMaster::AutoAsk
    );
    let mut master_handle: Option<ControlMasterHandle> = None;
    let mut master_join = None;

    if want_control_master && let Some(ref ctl_path) = resolved.control_path {
        let (backend, backend_rx) = ChannelMuxBackend::channel(128);
        spawn_transport_mux_backend(
            backend_rx,
            transport_watch_rx.clone(),
            forward_registry.clone(),
            resolved.bulk_ram_mb,
            resolved.require_post_quantum,
        );
        let mux_cfg = ControlMasterConfig::new(ctl_path, map_control_persist(resolved.control_persist))
            .with_primary_attached(resolved.session_type != SessionType::None);
        match ControlMasterActor::spawn(mux_cfg, backend).await {
            Ok((handle, join)) => {
                diag_debug1!(
                    "Control socket \"{}\" listening (ControlMaster={}, ControlPersist={}).",
                    ctl_path.display(),
                    resolved.control_master,
                    resolved.control_persist
                );
                master_handle = Some(handle);
                master_join = Some(join);
            }
            Err(e) => {
                emit_pre_session_error(&format!(
                    "oxssh: ControlMaster {}: {}",
                    ctl_path.display(),
                    format_setup_error(&e)
                ));
            }
        }
    }

    // Execute LocalCommand if permitted.
    if resolved.permit_local_command
        && let Some(ref local_cmd) = resolved.local_command
    {
        spawn_local_command(local_cmd);
    }

    // Notify `-f` background supervisor that auth & forwards succeeded, then detach!
    notify_bg_ready_and_detach(resolved.fork_after_authentication);

    // Run either `-N` (no remote command) or the primary remote session!
    let exit_code = if resolved.session_type == SessionType::None {
        run_no_command_loop(
            &args,
            &resolved,
            base_params,
            jump_specs,
            transport_watch_tx.clone(),
            forward_registry.clone(),
            master_handle.as_mut(),
        )
        .await?
    } else {
        let env_vars = collect_forwarded_env(&resolved);
        let effective_persist_session = if resolved.persist_session_explicit {
            resolved.persist_session
        } else {
            allocate_pty
        };
        let effective_zero_rtt = if resolved.zero_rtt_explicit {
            resolved.zero_rtt
        } else {
            effective_persist_session
        };
        let session_opts = PrimarySessionOptions {
            command: effective_command,
            is_subsystem: resolved.session_type == SessionType::Subsystem,
            allocate_pty,
            stdin_null: resolved.stdin_null,
            escape_char: resolved.escape_char,
            obscure_keystroke_timing: resolved.obscure_keystroke_timing,
            env_vars,
            forward_agent: agent_enabled,
            agent_override: agent_override.flatten(),
            x11: x11_config,
            persist_session: effective_persist_session,
            attach_name: args.attach.clone().or_else(|| resolved.restore_session.clone()),
            saved_attach,
            zero_rtt: effective_zero_rtt,
            host: resolved.hostname.clone(),
            quic_port: resolved.effective_quic_port(),
            screen_diff: resolved.screen_diff,
            predictive_echo: resolved.predictive_echo,
            predict_underline: resolved.predict_underline,
            predict_threshold_ms: resolved.predict_threshold_ms,
            shell_assist: resolved.shell_assist,
            shell_assist_max_history: resolved.shell_assist_max_history,
            nested_terminal_passthrough: resolved.nested_terminal_passthrough,
            tcp_companion: resolved.tcp_companion,
        };

        let initial_transport = transport_watch_rx.borrow().clone();
        match initial_transport {
            ClientTransport::OxQuic(ox_client) => {
                run_ox_quic_session_with_reconnect(
                    ox_client,
                    &args,
                    &resolved,
                    base_params,
                    jump_specs,
                    session_opts,
                    forward_registry.clone(),
                    transport_watch_tx.clone(),
                    aux_stop_rx.clone(),
                )
                .await?
            }
            ClientTransport::Ssh2(ssh2_client) => {
                crate::rich::decline(resolved.rich_transport_fd).await;
                run_ssh2_session(
                    ssh2_client,
                    &jump_specs,
                    session_opts,
                    forward_registry.clone(),
                )
                .await?
            }
            ClientTransport::Ssh3(ssh3_client) => {
                crate::rich::decline(resolved.rich_transport_fd).await;
                run_ssh3_session(
                    ssh3_client,
                    &jump_specs,
                    session_opts,
                    forward_registry.clone(),
                )
                .await?
            }
        }
    };

    // If acting as ControlMaster, detach primary session and wait for ControlPersist / slaves.
    if let Some(mut handle) = master_handle {
        let _ = handle.detach_primary().await;
        if handle.is_running() {
            let reason = handle.wait_exit().await;
            debug!(?reason, "ControlMaster exited");
        }
    }
    if let Some(join) = master_join {
        let _ = join.await;
    }

    let _ = aux_stop_tx.send(true);
    let _ = forward_registry.shutdown().await;
    transport_watch_rx.borrow().close();
    Ok(exit_code)
}

// ============================================================================
// Connection Establishment (Direct, ProxyJump, ProxyCommand)
// ============================================================================

async fn connect_with_config(
    args: &CliArgs,
    resolved: &ResolvedHostConfig,
    zero_rtt: Option<ZeroRttClientSpec>,
    forward_secret_batch: Option<&SealedSpearheadBatch>,
) -> Result<(RacedConnection, ConnectParams, Vec<JumpConnectSpec>)> {
    let mut params = build_connect_params(resolved, zero_rtt)?;
    if let Some(batch) = forward_secret_batch {
        params.set_forward_secret_zero_rtt(batch);
    }

    // Resolve ProxyJump hops via `ClientConfigLoader` if configured.
    let mut jump_specs = Vec::new();
    if !resolved.proxy_jump.is_empty() {
        let hop_desc: Vec<String> = resolved
            .proxy_jump
            .iter()
            .map(|h| match (&h.user, h.port) {
                (Some(u), Some(p)) => format!("{u}@{}:{p}", h.host),
                (Some(u), None) => format!("{u}@{}", h.host),
                (None, Some(p)) => format!("{}:{p}", h.host),
                (None, None) => h.host.clone(),
            })
            .collect();
        diag_debug1!("ProxyJump configured: {}", hop_desc.join(", "));
        for hop in &resolved.proxy_jump {
            let mut hop_loader = oxssh_config::ClientConfigLoader::new();
            if let Some(ref cfg_file) = args.config_file {
                hop_loader = hop_loader.with_config_file(cfg_file);
            }
            let mut hop_overrides = oxssh_config::CliOverrides::default();
            if let Some(ref u) = hop.user {
                hop_overrides.user = Some(u.clone());
            }
            if let Some(p) = hop.port {
                hop_overrides.port = Some(p);
            }
            let hop_resolved = hop_loader
                .with_cli_overrides(hop_overrides)
                .resolve(&hop.host)?;
            let hop_params = build_connect_params(&hop_resolved, None)?;
            jump_specs.push(
                JumpConnectSpec::new(hop_params)
                    .with_udpmux_links(resolved.udpmux_links)
                    .with_trusted_relay(resolved.is_trusted_proxy_jump(&hop.host)),
            );
        }
    }

    // Handle `ProxyCommand` if configured (and no `ProxyJump`).
    if jump_specs.is_empty() && let Some(ref proxy_cmd) = resolved.proxy_command {
        diag_debug1!("Executing proxy command: {}", diag::command_label(proxy_cmd));
        diag_debug1!(
            "Connecting to {} [proxy] port {} (user={}, transport=ssh2).",
            resolved.hostname,
            resolved.port,
            resolved.user
        );
        let stream = spawn_proxy_command(proxy_cmd)?;
        let mut ssh2_cfg = Ssh2ClientConfig::from_resolved(resolved)?;
        load_oxssh_known_hosts_from(
            &mut ssh2_cfg.known_hosts,
            resolved,
            &paths::oxssh_known_hosts(),
        )?;
        if ssh2_cfg
            .known_hosts
            .entries()
            .iter()
            .any(|e| e.marker == oxssh_crypto::known_hosts::KnownHostMarker::CertAuthority)
        {
            let base_pref = oxssh_ssh2::preferred_algorithms(resolved.require_post_quantum, true);
            ssh2_cfg.preferred = Some(oxssh_ssh2::kex::resolve_compat_overrides(
                base_pref,
                &resolved.compat_options,
            ).0);
        }
        ssh2_cfg.host_key_prompt = params.ssh2_host_key_prompt.clone();
        let ssh2_auth = params.auth.to_ssh2_auth_config();
        let (ssh2, _auth_summary) =
            Ssh2Client::connect_stream_and_authenticate(stream, ssh2_cfg, &ssh2_auth).await?;
        return Ok((RacedConnection::Ssh2(ssh2), params, jump_specs));
    }

    // Direct connection with `ConnectionAttempts` retry support (and optional
    // `--wait-for-network` loop for macOS post-reboot reconnect while Wi-Fi /
    // Tailscale / SSH agent unlock are still initializing).
    let attempts = resolved.connection_attempts.max(1);
    let mut attempt: u32 = 0;
    let mut wait_backoff = Duration::from_millis(500);
    let mut notified_waiting = false;
    let mut notified_agent_wait = false;

    loop {
        attempt = attempt.saturating_add(1);
        let connect_fut = async {
            if jump_specs.is_empty() {
                HandshakeRacer::connect(params.clone()).await
            } else {
                HandshakeRacer::connect_with_proxy_jump(&jump_specs, params.clone()).await
            }
        };
        let res = if args.wait_for_network {
            tokio::select! {
                biased;
                _ = tokio::signal::ctrl_c() => {
                    let _ = write_local_stderr(b"\r\n[oxssh: restore cancelled]\r\n");
                    return Err(OxError::Io(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "restore cancelled",
                    )));
                }
                r = connect_fut => r,
            }
        } else {
            connect_fut.await
        };

        match res {
            Ok(conn) => {
                if notified_waiting {
                    let msg = format!("\r\n[oxssh: reconnected to {}]\r\n", resolved.original_host);
                    let _ = write_local_stderr(msg.as_bytes());
                }
                return Ok((conn, params, jump_specs));
            }
            Err(e) => {
                if matches!(e, OxError::HostKeyMismatch(_) | OxError::Config(_)) {
                    return Err(e);
                }
                if args.wait_for_network {
                    if matches!(e, OxError::AuthFailed(_)) && !notified_agent_wait {
                        let msg = format!(
                            "\r\n[oxssh: waiting for SSH agent / 1Password unlock to restore {} (Ctrl-C to cancel)...]\r\n",
                            resolved.original_host
                        );
                        let _ = write_local_stderr(msg.as_bytes());
                        notified_waiting = true;
                        notified_agent_wait = true;
                    } else if !notified_waiting {
                        let msg = format!(
                            "\r\n[oxssh: restoring session on {} (waiting for network; Ctrl-C to cancel)...]\r\n",
                            resolved.original_host
                        );
                        let _ = write_local_stderr(msg.as_bytes());
                        notified_waiting = true;
                    }
                    debug!(attempt, error = %e, "waiting for network/auth during terminal session restore");
                    params.prebuilt_zero_rtt_envelope = None;
                    params.forward_secret_zero_rtt_envelopes = None;
                    params.handshake_id = None;
                    tokio::select! {
                        biased;
                        _ = tokio::signal::ctrl_c() => {
                            let _ = write_local_stderr(b"\r\n[oxssh: restore cancelled]\r\n");
                            return Err(OxError::Io(io::Error::new(
                                io::ErrorKind::Interrupted,
                                "restore cancelled",
                            )));
                        }
                        _ = tokio::time::sleep(wait_backoff) => {}
                    }
                    wait_backoff = (wait_backoff * 2).min(Duration::from_secs(3));
                    continue;
                }

                // Standard non-waiting mode: do not retry fatal auth failures.
                if matches!(e, OxError::AuthFailed(_)) || attempt >= attempts {
                    return Err(e);
                }
                diag_debug1!(
                    "Connection attempt {}/{} failed ({}); retrying.",
                    attempt,
                    attempts,
                    e
                );
                // Clear any single-use 0-RTT override on retry so a burned challenge is never reused.
                params.prebuilt_zero_rtt_envelope = None;
                params.forward_secret_zero_rtt_envelopes = None;
                params.handshake_id = None;
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }
}

/// Returns `true` when `path` is a sentinel disabling a `known_hosts` file
/// (`/dev/null`, `none`, or Windows `NUL`).
fn is_disabled_known_hosts_path(path: &Path) -> bool {
    path == Path::new("/dev/null")
        || path.as_os_str().eq_ignore_ascii_case("none")
        || path.as_os_str().eq_ignore_ascii_case("nul")
}

/// Returns `true` when OxSSH's own `known_hosts` file (`~/.config/oxssh/known_hosts`) should be
/// loaded in addition to `UserKnownHostsFile` / `GlobalKnownHostsFile`.
///
/// Suppressed only when the user explicitly disabled user `known_hosts` loading via
/// `-o UserKnownHostsFile=/dev/null` or `-o UserKnownHostsFile=none`.
fn should_load_oxssh_known_hosts(resolved: &ResolvedHostConfig) -> bool {
    if resolved.user_known_hosts_files.is_empty() {
        return false;
    }
    !resolved
        .user_known_hosts_files
        .iter()
        .all(|p| is_disabled_known_hosts_path(p))
}

/// Append entries from `oxssh_known_hosts_path` into `store` unless user `known_hosts` files
/// were explicitly disabled (e.g. `-o UserKnownHostsFile=/dev/null`) or the path was already
/// included in `UserKnownHostsFile` / `GlobalKnownHostsFile`.
pub fn load_oxssh_known_hosts_from(
    store: &mut oxssh_crypto::KnownHostsStore,
    resolved: &ResolvedHostConfig,
    oxssh_known_hosts_path: &Path,
) -> Result<()> {
    if !should_load_oxssh_known_hosts(resolved) {
        return Ok(());
    }
    if resolved
        .user_known_hosts_files
        .iter()
        .chain(resolved.global_known_hosts_files.iter())
        .any(|p| p == oxssh_known_hosts_path)
    {
        return Ok(());
    }
    store.load_file(oxssh_known_hosts_path)?;
    Ok(())
}

/// Load a [`oxssh_crypto::KnownHostsStore`] from `resolved`'s `UserKnownHostsFile` and
/// `GlobalKnownHostsFile`, ALWAYS also loading [`oxssh_core::paths::oxssh_known_hosts`]
/// (`~/.config/oxssh/known_hosts`) unless user `known_hosts` was explicitly disabled
/// (`-o UserKnownHostsFile=/dev/null` or `none`).
pub fn load_known_hosts_store(
    resolved: &ResolvedHostConfig,
) -> Result<oxssh_crypto::KnownHostsStore> {
    load_known_hosts_store_with_oxssh_path(resolved, &paths::oxssh_known_hosts())
}

/// Variant of [`load_known_hosts_store`] taking an explicit `oxssh_known_hosts_path`
/// (useful for hermetic testing without mutating process environment variables).
pub fn load_known_hosts_store_with_oxssh_path(
    resolved: &ResolvedHostConfig,
    oxssh_known_hosts_path: &Path,
) -> Result<oxssh_crypto::KnownHostsStore> {
    let mut store = oxssh_crypto::KnownHostsStore::new();
    for p in &resolved.user_known_hosts_files {
        if !is_disabled_known_hosts_path(p) {
            store.load_file(p)?;
        }
    }
    for p in &resolved.global_known_hosts_files {
        if !is_disabled_known_hosts_path(p) {
            store.load_file(p)?;
        }
    }
    load_oxssh_known_hosts_from(&mut store, resolved, oxssh_known_hosts_path)?;
    Ok(store)
}

fn build_connect_params(
    resolved: &ResolvedHostConfig,
    zero_rtt: Option<ZeroRttClientSpec>,
) -> Result<ConnectParams> {
    let mut params = ConnectParams::from_resolved(resolved)?;
    load_oxssh_known_hosts_from(
        &mut params.known_hosts,
        resolved,
        &paths::oxssh_known_hosts(),
    )?;
    diag_debug3!(
        "Loaded {} known_hosts entry(ies) for host key verification.",
        params.known_hosts.entries().len()
    );
    let has_ca = params.known_hosts.entries().iter()
        .any(|e| e.marker == oxssh_crypto::known_hosts::KnownHostMarker::CertAuthority);
    let base = oxssh_ssh2::preferred_algorithms(resolved.require_post_quantum, has_ca);
    let (_, warnings, errors) = oxssh_ssh2::kex::resolve_compat_overrides(base, &resolved.compat_options);
    for diagnostic in warnings.iter().chain(&errors) {
        eprintln!("oxssh: {diagnostic}");
    }
    params.zero_rtt = zero_rtt;

    if !resolved.batch_mode {
        params.quic_host_key_prompt = Some(make_quic_host_key_prompt());
        params.ssh2_host_key_prompt = Some(make_ssh2_host_key_prompt());
        params.auth.password_provider = Some(make_password_callback());
        params.auth.passphrase_provider = Some(make_passphrase_callback());
        params.auth.kbd_interactive_handler = Some(make_kbd_interactive_callback());
    }
    Ok(params)
}

fn log_established_connection(transport: &ClientTransport, resolved: &ResolvedHostConfig) {
    if !diag::current_level().shows_debug1() {
        return;
    }
    let yn = |b: bool| if b { "yes" } else { "no" };
    let host_key_name = resolved
        .host_key_alias
        .as_deref()
        .unwrap_or(resolved.hostname.as_str());

    match transport {
        ClientTransport::OxQuic(ox) => {
            let peer = ox.connection().remote_address();
            let rtt_ms = ox.connection().rtt().as_secs_f64() * 1000.0;
            let alpn = negotiated_alpn(ox.connection())
                .map(|b| String::from_utf8_lossy(&b).into_owned())
                .unwrap_or_else(|| "oxssh/1".into());
            let pq = if resolved.require_post_quantum {
                "X25519MLKEM768(strict)"
            } else {
                "X25519MLKEM768"
            };
            if ox.is_tcp_qmux() {
                let links = ox.qmux_links().unwrap_or(1);
                diag_debug1!(
                    "Connection established via QuicOxSSH over TCP QMUX ({}, links={}, rtt={:.1}ms, 0-RTT={}, alpn={}, PQ={}).",
                    peer,
                    links,
                    rtt_ms,
                    yn(ox.used_zero_rtt()),
                    alpn,
                    pq
                );
            } else {
                diag_debug1!(
                    "Connection established via QuicOxSSH (UDP, {}, rtt={:.1}ms, 0-RTT={}, alpn={}, PQ={}).",
                    peer,
                    rtt_ms,
                    yn(ox.used_zero_rtt()),
                    alpn,
                    pq
                );
            }

            if let Ok(binding) = peer_host_key_binding(ox.connection()) {
                diag_debug1!(
                    "Server host key: {} {}",
                    binding.presented_key.algorithm(),
                    binding.fingerprint_sha256
                );
                let status = ox.host_key_status().unwrap_or("verified");
                diag_debug1!("Host '{}' is {}.", host_key_name, status);
            }

            let method = if ox.auth_method().is_empty() {
                "oxssh/1"
            } else {
                ox.auth_method()
            };
            let fp_suffix = ox
                .auth_key_fingerprint()
                .map(|fp| format!(" ({fp})"))
                .unwrap_or_default();
            diag_debug1!(
                "Authenticated to {} ([{}]:{}) using \"{}\"{}.",
                resolved.hostname,
                peer.ip(),
                peer.port(),
                method,
                fp_suffix
            );
        }
        ClientTransport::Ssh2(s2) => {
            let peer_display = s2
                .peer_addr()
                .map(|a| a.to_string())
                .unwrap_or_else(|| format!("{}:{}", resolved.hostname, resolved.port));
            diag_debug1!("Connection established via SSHv2 (TCP, {}).", peer_display);

            if let Some(info) = s2.connection_info() {
                if let Some(ref remote_ver) = info.remote_sshid {
                    diag_debug1!(
                        "Remote protocol version {}, local software version {}.",
                        remote_ver,
                        DEFAULT_CLIENT_ID
                    );
                }
                let neg = &info.negotiated;
                diag_debug1!(
                    "kex: algorithm: {}, host key algorithm: {}, cipher: {}/{}, mac: {}/{} (strict_kex={}, PQ={}).",
                    neg.kex,
                    neg.host_key_algorithm,
                    neg.client_to_server_cipher,
                    neg.server_to_client_cipher,
                    neg.client_to_server_mac,
                    neg.server_to_client_mac,
                    yn(neg.strict_kex),
                    yn(neg.is_post_quantum)
                );
                if let Some(ref hk) = info.server_host_key {
                    diag_debug1!(
                        "Server host key: {} {}",
                        hk.algorithm(),
                        ssh_fingerprint_sha256(hk)
                    );
                    let status = info.host_key_status.as_deref().unwrap_or("verified");
                    diag_debug1!("Host '{}' is {}.", host_key_name, status);
                }
            }

            let (peer_ip, peer_port) = s2
                .peer_addr()
                .map(|a| (a.ip().to_string(), a.port()))
                .unwrap_or_else(|| (resolved.hostname.clone(), resolved.port));
            if let Some(summary) = s2.auth_summary() {
                let fp_suffix = summary
                    .key_fingerprint
                    .as_deref()
                    .map(|fp| format!(" ({fp})"))
                    .unwrap_or_default();
                diag_debug1!(
                    "Authenticated to {} ([{}]:{}) using \"{}\"{}.",
                    resolved.hostname,
                    peer_ip,
                    peer_port,
                    summary.method,
                    fp_suffix
                );
            } else {
                diag_debug1!(
                    "Authenticated to {} ([{}]:{}) using \"ssh2\".",
                    resolved.hostname,
                    peer_ip,
                    peer_port
                );
            }
        }
        ClientTransport::Ssh3(s3) => {
            let peer = s3.connection().remote_address();
            diag_debug1!(
                "Connection established via SSH3 (HTTP/3, {}, url={}).",
                peer,
                resolved.url_path
            );
            if let Ok(binding) = peer_host_key_binding(s3.connection()) {
                diag_debug1!(
                    "Server host key: {} {}",
                    binding.presented_key.algorithm(),
                    binding.fingerprint_sha256
                );
            }
            diag_debug1!(
                "Authenticated to {} ([{}]:{}) using \"ssh3\".",
                resolved.hostname,
                peer.ip(),
                peer.port()
            );
        }
    }
}

// ============================================================================
// Network Change Watcher -> Proactive QUIC Connection Migration
// ============================================================================

fn spawn_netmon_migration_task(
    transport_rx: watch::Receiver<ClientTransport>,
    local_bind_addr: Option<SocketAddr>,
    persist_session: bool,
    mut stop_rx: watch::Receiver<bool>,
) {
    let mut net_rx = spawn_network_event_watcher();
    tokio::spawn(async move {
        let initial_remote = {
            let current = transport_rx.borrow().clone();
            match current {
                ClientTransport::OxQuic(ox) => Some(ox.connection().remote_address()),
                _ => None,
            }
        };
        let mut last_route_ip = initial_remote.and_then(probe_route_local_ip);
        loop {
            tokio::select! {
                biased;
                res = stop_rx.changed() => {
                    if res.is_err() || *stop_rx.borrow() {
                        break;
                    }
                }
                changed = net_rx.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    let event = *net_rx.borrow();
                    let current = transport_rx.borrow().clone();
                    let ClientTransport::OxQuic(ox) = current else {
                        continue;
                    };
                    let remote_addr = ox.connection().remote_address();
                    let next_route_ip = probe_route_local_ip(remote_addr);

                    match event {
                        NetworkChangeEvent::Initial => continue,
                        NetworkChangeEvent::InterfaceChanged { generation } => {
                            if ox.is_tcp_qmux() {
                                last_route_ip = next_route_ip;
                                continue;
                            }
                            // Avoid unnecessary UDP port rebinds when unrelated interfaces
                            // (e.g. macOS AirDrop/awdl0 or secondary tunnels) change while
                            // the active route to our peer is unchanged!
                            if next_route_ip == last_route_ip && next_route_ip.is_some() {
                                debug!(
                                    generation,
                                    %remote_addr,
                                    route_ip = ?next_route_ip,
                                    "ignoring unrelated network change; route to peer unchanged"
                                );
                                continue;
                            }
                            last_route_ip = next_route_ip;
                            let new_bind = local_bind_addr.unwrap_or_else(|| {
                                if remote_addr.is_ipv6() {
                                    SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
                                } else {
                                    SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
                                }
                            });
                            match ox.migrate_local_socket(new_bind).await {
                                Ok(new_local) => {
                                    info!(
                                        generation,
                                        new_local_addr = %new_local,
                                        route_ip = ?next_route_ip,
                                        "migrated QUIC socket after route change to peer"
                                    );
                                }
                                Err(e) => {
                                    warn!(
                                        generation,
                                        error = %e,
                                        "QUIC local socket migration failed"
                                    );
                                }
                            }
                        }
                        NetworkChangeEvent::WakeFromSleep {
                            generation,
                            sleep_duration,
                        } => {
                            last_route_ip = next_route_ip;
                            info!(
                                generation,
                                sleep_secs = sleep_duration.as_secs(),
                                %remote_addr,
                                tcp_qmux = ox.is_tcp_qmux(),
                                "local wake-from-sleep detected; probing path"
                            );
                            if !ox.is_tcp_qmux() {
                                let new_bind = local_bind_addr.unwrap_or_else(|| {
                                    if remote_addr.is_ipv6() {
                                        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
                                    } else {
                                        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
                                    }
                                });
                                if let Err(e) = ox.migrate_local_socket(new_bind).await {
                                    debug!(generation, error = %e, "post-wake QUIC socket migration failed");
                                }
                            }
                            let ox_probe = ox.clone();
                            tokio::spawn(async move {
                                // Give Wi-Fi / Tailscale a brief grace window after OS wake
                                // before probing, and only force-close for instant reconnect when
                                // session persistence is enabled.
                                tokio::time::sleep(Duration::from_millis(500)).await;
                                match tokio::time::timeout(Duration::from_secs(8), ox_probe.ping())
                                    .await
                                {
                                    Ok(Ok(rtt)) => {
                                        info!(
                                            rtt_ms = rtt.as_millis() as u64,
                                            "post-wake QUIC path probe succeeded"
                                        );
                                    }
                                    Ok(Err(e)) => {
                                        debug!(
                                            error = %e,
                                            "post-wake QUIC path probe failed"
                                        );
                                        if persist_session {
                                            ox_probe.close();
                                        }
                                    }
                                    Err(_) => {
                                        debug!(
                                            "post-wake QUIC path probe timed out"
                                        );
                                        if persist_session {
                                            ox_probe.close();
                                        }
                                    }
                                }
                            });
                        }
                    }
                }
            }
        }
    });
}

// ============================================================================
// Primary Session Drivers (OxQuic + Seamless Reconnect, SSH2, SSH3, Mux Slave)
// ============================================================================

struct PrimarySessionOptions {
    command: Option<String>,
    is_subsystem: bool,
    allocate_pty: bool,
    stdin_null: bool,
    escape_char: EscapeChar,
    obscure_keystroke_timing: ObscureKeystrokeTiming,
    env_vars: Vec<(String, String)>,
    forward_agent: bool,
    agent_override: Option<PathBuf>,
    x11: Option<X11ForwardConfig>,
    persist_session: bool,
    attach_name: Option<String>,
    saved_attach: Option<SavedSessionRecord>,
    zero_rtt: bool,
    host: String,
    quic_port: u16,
    screen_diff: ScreenDiffMode,
    predictive_echo: PredictiveEchoConfigMode,
    predict_underline: bool,
    predict_threshold_ms: u32,
    shell_assist: bool,
    shell_assist_max_history: usize,
    nested_terminal_passthrough: bool,
    tcp_companion: TcpCompanionMode,
}

/// Auto-activation SRTT threshold (ms) for `ScreenDiffMode::Auto`.
const SCREEN_DIFF_AUTO_RTT_MS: f64 = 40.0;
/// Auto-activation loss rate threshold for `ScreenDiffMode::Auto`.
const SCREEN_DIFF_AUTO_LOSS_RATE: f64 = 0.02;

/// Single-owner interactive enhancement state for PTY sessions (ZERO LOCKS).
///
/// Strictly empty / zero-overhead when all opt-in flags (`ScreenDiff`, `PredictiveEcho`,
/// `ShellAssist`, `NestedTerminalPassthrough`) are left at their default OFF state.
struct InteractiveEnhanceState {
    screen_decoder: Option<ClientScreenDecoder>,
    screen_diff_active: bool,
    screen_diff_mode: ScreenDiffMode,
    predictor: Option<LocalEchoPredictor>,
    predict_mode: PredictiveEchoConfigMode,
    saved_predict_mode: PredictiveEchoConfigMode,
    predict_underline: bool,
    predict_threshold_ms: u32,
    local_readline: Option<LocalReadline>,
    shell_mirror: Option<TerminalMirror>,
    shell_mirror_has_output: bool,
    shell_assist_enabled: bool,
    shell_assist_max_history: usize,
    nested_passthrough_enabled: bool,
    apc_stdin_parser: Option<AnsiExtStreamParser>,
    nested_session_nonce: u64,
    next_probe_id: u32,
    is_tmux: bool,
    beacon_sent: bool,
    overlay_cleanup: Arc<OverlayCleanupFlags>,
    overlay_input: OverlayInputSplitter,
    overlay_drag: OverlayDragState,
    stats_hud_anchor: Option<(u16, u16)>,
    pending_cpr_overlay: Option<FloatingOverlay>,
    overlay_cpr_gen: u64,
    overlay_refresh_ticks: u8,
}

impl InteractiveEnhanceState {
    fn new(opts: &PrimarySessionOptions, size: WindowSize) -> Self {
        let saved_predict_mode = if opts.predictive_echo == PredictiveEchoConfigMode::No {
            PredictiveEchoConfigMode::Auto
        } else {
            opts.predictive_echo
        };
        let is_default_off = !opts.allocate_pty
            || (opts.screen_diff == ScreenDiffMode::No
                && opts.predictive_echo == PredictiveEchoConfigMode::No
                && !opts.shell_assist
                && !opts.nested_terminal_passthrough);

        if is_default_off {
            return Self {
                screen_decoder: None,
                screen_diff_active: false,
                screen_diff_mode: ScreenDiffMode::No,
                predictor: None,
                predict_mode: PredictiveEchoConfigMode::No,
                saved_predict_mode,
                predict_underline: opts.predict_underline,
                predict_threshold_ms: opts.predict_threshold_ms,
                local_readline: None,
                shell_mirror: None,
                shell_mirror_has_output: false,
                shell_assist_enabled: false,
                shell_assist_max_history: opts.shell_assist_max_history,
                nested_passthrough_enabled: false,
                apc_stdin_parser: None,
                nested_session_nonce: 0,
                next_probe_id: 1,
                is_tmux: false,
                beacon_sent: false,
                overlay_cleanup: Arc::new(OverlayCleanupFlags::new()),
                overlay_input: OverlayInputSplitter::new(),
                overlay_drag: OverlayDragState::new(),
                stats_hud_anchor: None,
                pending_cpr_overlay: None,
                overlay_cpr_gen: 0,
                overlay_refresh_ticks: 0,
            };
        }

        let screen_decoder = if opts.screen_diff != ScreenDiffMode::No {
            Some(ClientScreenDecoder::new(size))
        } else {
            None
        };

        let predictor = build_local_echo_predictor(opts, size);

        let local_readline = if opts.shell_assist {
            let term_cols = size.cols.clamp(1, u32::from(u16::MAX)) as u16;
            Some(LocalReadline::new(LocalReadlineConfig {
                enabled: true,
                max_history: opts.shell_assist_max_history,
                term_cols,
                ..LocalReadlineConfig::default()
            }))
        } else {
            None
        };

        // Keep a lightweight mirror ONLY when shell assist is enabled without screen_diff so
        // LocalReadline still auto-suspends cleanly on alt-screen and password prompts.
        let shell_mirror = if opts.shell_assist && screen_decoder.is_none() {
            Some(TerminalMirror::new(size))
        } else {
            None
        };

        let apc_stdin_parser = if opts.nested_terminal_passthrough {
            Some(AnsiExtStreamParser::new(true))
        } else {
            None
        };

        let nested_session_nonce = if opts.nested_terminal_passthrough {
            rand::rng().next_u64()
        } else {
            0
        };

        Self {
            screen_decoder,
            screen_diff_active: false,
            screen_diff_mode: opts.screen_diff,
            predictor,
            predict_mode: opts.predictive_echo,
            saved_predict_mode,
            predict_underline: opts.predict_underline,
            predict_threshold_ms: opts.predict_threshold_ms,
            local_readline,
            shell_mirror,
            shell_mirror_has_output: false,
            shell_assist_enabled: opts.shell_assist,
            shell_assist_max_history: opts.shell_assist_max_history,
            nested_passthrough_enabled: opts.nested_terminal_passthrough,
            apc_stdin_parser,
            nested_session_nonce,
            next_probe_id: 1,
            is_tmux: std::env::var_os("TMUX").is_some(),
            beacon_sent: false,
            overlay_cleanup: Arc::new(OverlayCleanupFlags::new()),
            overlay_input: OverlayInputSplitter::new(),
            overlay_drag: OverlayDragState::new(),
            stats_hud_anchor: None,
            pending_cpr_overlay: None,
            overlay_cpr_gen: 0,
            overlay_refresh_ticks: 0,
        }
    }

    fn with_overlay_cleanup(mut self, cleanup: Arc<OverlayCleanupFlags>) -> Self {
        self.overlay_cleanup = cleanup;
        self
    }

    fn sync_overlay_cleanup_flags(&self) {
        let Some(ref dec) = self.screen_decoder else {
            self.overlay_cleanup.clear();
            return;
        };
        if !dec.has_active_overlay() {
            self.overlay_cleanup.clear();
            return;
        }
        let remote_modes = dec.snapshot().modes;
        let leave_alt = dec.overlay_uses_alt_screen_modal();
        let disable_drag = leave_alt || (!remote_modes.mouse_drag && !remote_modes.mouse_motion);
        let disable_sgr = leave_alt || !remote_modes.any_mouse();
        let show_cursor = dec.active_overlay_kind() == Some(OverlayKind::HelpModal);
        self.overlay_cleanup
            .update(disable_drag, disable_sgr, leave_alt, show_cursor);
    }

    fn can_render_floating_overlay(&self) -> bool {
        self.screen_diff_active
            && self
                .screen_decoder
                .as_ref()
                .is_some_and(ClientScreenDecoder::is_initialized)
    }

    fn has_active_overlay(&self) -> bool {
        self.screen_decoder
            .as_ref()
            .is_some_and(ClientScreenDecoder::has_active_overlay)
    }

    fn active_overlay_kind(&self) -> Option<OverlayKind> {
        self.screen_decoder
            .as_ref()
            .and_then(ClientScreenDecoder::active_overlay_kind)
    }

    fn needs_cpr_for_overlay(&self) -> bool {
        self.screen_diff_active
            && self
                .screen_decoder
                .as_ref()
                .is_some_and(ClientScreenDecoder::needs_cpr_for_overlay)
    }

    fn open_floating_overlay(
        &mut self,
        mut overlay: FloatingOverlay,
        cpr_cursor_row_0based: Option<u16>,
    ) -> Result<bool> {
        if !self.can_render_floating_overlay() {
            return Ok(false);
        }
        if overlay.kind == OverlayKind::HelpModal
            && let Some(ref mut pred) = self.predictor
        {
            let clear = pred.clear_predictions();
            if !clear.is_empty() {
                if let Some(ref mut dec) = self.screen_decoder {
                    dec.note_local_output(&clear);
                }
                write_local_stdout(&clear)?;
            }
        }
        if overlay.kind == OverlayKind::StatsHud && overlay.anchor.is_none() {
            overlay.anchor = self.stats_hud_anchor;
        }
        self.overlay_drag.reset();
        self.overlay_refresh_ticks = 0;
        if let Some(ref mut dec) = self.screen_decoder {
            let ansi = dec.show_overlay(overlay, cpr_cursor_row_0based);
            if !ansi.is_empty() {
                write_local_stdout(&ansi)?;
            }
        }
        self.sync_overlay_cleanup_flags();
        Ok(true)
    }

    fn update_floating_overlay(&mut self, overlay: FloatingOverlay) -> Result<()> {
        if !self.has_active_overlay() {
            return Ok(());
        }
        if let Some(ref mut dec) = self.screen_decoder {
            let ansi = dec.update_overlay(overlay);
            if !ansi.is_empty() {
                write_local_stdout(&ansi)?;
            }
        }
        self.sync_overlay_cleanup_flags();
        Ok(())
    }

    fn move_floating_overlay(&mut self, screen_col: u16, screen_row: u16) -> Result<()> {
        if !self.has_active_overlay() {
            return Ok(());
        }
        if let Some(ref mut dec) = self.screen_decoder {
            let ansi = dec.move_overlay_to(screen_col, screen_row);
            if !ansi.is_empty() {
                write_local_stdout(&ansi)?;
            }
            if dec.active_overlay_kind() == Some(OverlayKind::StatsHud)
                && let Some(rect) = dec.active_overlay_rect_screen()
            {
                self.stats_hud_anchor = Some((rect.col, rect.row));
            }
        }
        Ok(())
    }

    fn dismiss_floating_overlay(&mut self) -> Result<()> {
        self.pending_cpr_overlay = None;
        self.overlay_drag.reset();
        self.overlay_input.clear();
        self.overlay_refresh_ticks = 0;
        if let Some(ref mut dec) = self.screen_decoder
            && dec.has_active_overlay()
        {
            let ansi = dec.dismiss_overlay();
            if !ansi.is_empty() {
                write_local_stdout(&ansi)?;
            }
        }
        self.sync_overlay_cleanup_flags();
        Ok(())
    }

    fn status_summary(&self) -> String {
        let sd = if self.screen_diff_active {
            "on"
        } else if self.screen_diff_mode == ScreenDiffMode::Auto {
            "auto(standby)"
        } else {
            "off"
        };
        let pr = match self.predict_mode {
            PredictiveEchoConfigMode::No => "off",
            PredictiveEchoConfigMode::Auto => "auto",
            PredictiveEchoConfigMode::Yes => "on",
        };
        let sa = if self.shell_assist_enabled {
            "on"
        } else {
            "off"
        };
        format!(
            "Active terminal features: screen-diff={sd}, predict={pr}, shell-assist={sa}\r\n"
        )
    }

    fn build_predictor(&self, mode: PredictiveEchoConfigMode, size: WindowSize) -> Option<LocalEchoPredictor> {
        build_local_echo_predictor_from_parts(
            true,
            mode,
            self.predict_underline,
            self.predict_threshold_ms,
            size,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_live_feature_toggle(
        &mut self,
        feature: EscapeFeature,
        enabled: Option<bool>,
        server_caps: oxssh_proto::Capabilities,
        writer_tx: &mpsc::Sender<SessionWriteCmd>,
        pending_writes: &mut VecDeque<SessionWriteCmd>,
        pending_tab_gen: &mut u64,
        stdin_eof_sent: bool,
    ) -> String {
        let queue_ctrl = |cmd: SessionWriteCmd, pending_writes: &mut VecDeque<SessionWriteCmd>| {
            if stdin_eof_sent {
                return;
            }
            if pending_writes.is_empty() {
                if let Err(mpsc::error::TrySendError::Full(cmd)) = writer_tx.try_send(cmd) {
                    pending_writes.push_back(cmd);
                }
            } else {
                pending_writes.push_back(cmd);
            }
        };

        match feature {
            EscapeFeature::ScreenDiff => {
                let target = enabled.unwrap_or(!self.screen_diff_active);
                if target {
                    if !server_caps.screen_diff {
                        return "\r\n[oxssh: screen-diff not supported by remote server]\r\n"
                            .to_owned();
                    }
                    self.screen_diff_mode = ScreenDiffMode::Yes;
                    if self.screen_decoder.is_none() {
                        self.screen_decoder = Some(ClientScreenDecoder::new(
                            local_window_size().unwrap_or_default(),
                        ));
                    }
                    self.screen_diff_active = true;
                    if let Some(ref mut rl) = self.local_readline {
                        rl.set_screen_diff_active(true);
                    }
                    queue_ctrl(
                        SessionWriteCmd::ScreenDiffControl {
                            enabled: true,
                            request_full_resync: true,
                        },
                        pending_writes,
                    );
                    "\r\n[oxssh: screen-diff buffering ON]\r\n".to_owned()
                } else {
                    let _ = self.dismiss_floating_overlay();
                    self.screen_diff_mode = ScreenDiffMode::No;
                    self.screen_diff_active = false;
                    if let Some(ref mut rl) = self.local_readline {
                        rl.set_screen_diff_active(false);
                    }
                    if self.shell_assist_enabled && self.shell_mirror.is_none() {
                        self.shell_mirror =
                            Some(TerminalMirror::new(local_window_size().unwrap_or_default()));
                    }
                    if server_caps.screen_diff {
                        queue_ctrl(
                            SessionWriteCmd::ScreenDiffControl {
                                enabled: false,
                                request_full_resync: false,
                            },
                            pending_writes,
                        );
                    }
                    "\r\n[oxssh: screen-diff buffering OFF]\r\n".to_owned()
                }
            }
            EscapeFeature::PredictiveEcho => {
                let target = enabled.unwrap_or(self.predictor.is_none());
                if target {
                    let size = local_window_size().unwrap_or_default();
                    let mode = if self.saved_predict_mode == PredictiveEchoConfigMode::No {
                        PredictiveEchoConfigMode::Auto
                    } else {
                        self.saved_predict_mode
                    };
                    self.predict_mode = mode;
                    self.predictor = self.build_predictor(mode, size);
                    format!("\r\n[oxssh: predictive local echo ON ({mode})]\r\n")
                } else {
                    if let Some(ref mut pred) = self.predictor {
                        let clear = pred.clear_predictions();
                        if !clear.is_empty() {
                            let _ = write_local_stdout(&clear);
                        }
                    }
                    self.predictor = None;
                    self.predict_mode = PredictiveEchoConfigMode::No;
                    "\r\n[oxssh: predictive local echo OFF]\r\n".to_owned()
                }
            }
            EscapeFeature::ShellAssist => {
                let target = enabled.unwrap_or(!self.shell_assist_enabled);
                if target {
                    if !server_caps.shell_assist {
                        return "\r\n[oxssh: shell-assist not supported by remote server]\r\n"
                            .to_owned();
                    }
                    let size = local_window_size().unwrap_or_default();
                    let term_cols = size.cols.clamp(1, u32::from(u16::MAX)) as u16;
                    let mut rl = LocalReadline::new(LocalReadlineConfig {
                        enabled: true,
                        max_history: self.shell_assist_max_history,
                        term_cols,
                        ..LocalReadlineConfig::default()
                    });
                    rl.set_server_confirmed(true);
                    rl.set_screen_diff_active(self.screen_diff_active);
                    if let Some(ref dec) = self.screen_decoder
                        && dec.is_initialized()
                    {
                        rl.sync_from_snapshot(dec.snapshot());
                    }
                    self.local_readline = Some(rl);
                    if !self.screen_diff_active && self.shell_mirror.is_none() {
                        self.shell_mirror = Some(TerminalMirror::new(size));
                    }
                    self.shell_assist_enabled = true;
                    let max_history = self.shell_assist_max_history.min(u32::MAX as usize) as u32;
                    queue_ctrl(
                        SessionWriteCmd::ShellAssistConfig {
                            enabled: true,
                            nested_passthrough: self.nested_passthrough_enabled,
                            max_history,
                        },
                        pending_writes,
                    );
                    "\r\n[oxssh: shell-assist history & completion ON]\r\n".to_owned()
                } else {
                    self.shell_assist_enabled = false;
                    self.nested_passthrough_enabled = false;
                    *pending_tab_gen = pending_tab_gen.saturating_add(1);
                    self.local_readline = None;
                    self.shell_mirror = None;
                    self.shell_mirror_has_output = false;
                    self.apc_stdin_parser = None;
                    if server_caps.shell_assist {
                        queue_ctrl(
                            SessionWriteCmd::ShellAssistConfig {
                                enabled: false,
                                nested_passthrough: false,
                                max_history: 0,
                            },
                            pending_writes,
                        );
                    }
                    "\r\n[oxssh: shell-assist history & completion OFF]\r\n".to_owned()
                }
            }
            EscapeFeature::StatsOverlay => {
                // Handled directly in `drive_ox_session_once` where live transport stats exist.
                String::new()
            }
            EscapeFeature::All => {
                let _ = self.dismiss_floating_overlay();
                if let Some(ref mut pred) = self.predictor {
                    let clear = pred.clear_predictions();
                    if !clear.is_empty() {
                        let _ = write_local_stdout(&clear);
                    }
                }
                self.predictor = None;
                self.predict_mode = PredictiveEchoConfigMode::No;
                let was_screen_diff = self.screen_diff_active || self.screen_diff_mode != ScreenDiffMode::No;
                self.screen_diff_mode = ScreenDiffMode::No;
                self.screen_diff_active = false;
                let was_shell_assist = self.shell_assist_enabled || self.nested_passthrough_enabled;
                self.shell_assist_enabled = false;
                self.nested_passthrough_enabled = false;
                *pending_tab_gen = pending_tab_gen.saturating_add(1);
                self.local_readline = None;
                self.shell_mirror = None;
                self.shell_mirror_has_output = false;
                self.apc_stdin_parser = None;
                if was_screen_diff && server_caps.screen_diff {
                    queue_ctrl(
                        SessionWriteCmd::ScreenDiffControl {
                            enabled: false,
                            request_full_resync: false,
                        },
                        pending_writes,
                    );
                }
                if was_shell_assist && server_caps.shell_assist {
                    queue_ctrl(
                        SessionWriteCmd::ShellAssistConfig {
                            enabled: false,
                            nested_passthrough: false,
                            max_history: 0,
                        },
                        pending_writes,
                    );
                }
                "\r\n[oxssh: raw passthrough (screen-diff=off, predict=off, shell-assist=off)]\r\n"
                    .to_owned()
            }
        }
    }

    async fn on_ox_stream_ready(
        &mut self,
        client: &OxQuicClient,
        stream: &mut OxSessionStream,
        opts: &PrimarySessionOptions,
        is_reconnect_or_resume: bool,
    ) {
        if !opts.allocate_pty {
            return;
        }
        let caps = client.capabilities();

        // 1. Opt-in double-sided terminal ScreenDiff negotiation (honoring live user toggles!).
        if self.screen_diff_mode != ScreenDiffMode::No && caps.screen_diff {
            let should_enable = match self.screen_diff_mode {
                ScreenDiffMode::No => false,
                ScreenDiffMode::Yes => true,
                ScreenDiffMode::Auto => {
                    if self.screen_diff_active {
                        true
                    } else {
                        let m = *client.flaky_metrics().borrow();
                        m.srtt_ms >= SCREEN_DIFF_AUTO_RTT_MS
                            || m.raw_loss_rate >= SCREEN_DIFF_AUTO_LOSS_RATE
                    }
                }
            };
            if should_enable {
                if self.screen_decoder.is_none() {
                    self.screen_decoder =
                        Some(ClientScreenDecoder::new(local_window_size().unwrap_or_default()));
                }
                if stream
                    .send_screen_diff_control(true, is_reconnect_or_resume)
                    .await
                    .is_ok()
                {
                    self.screen_diff_active = true;
                    if let Some(ref mut rl) = self.local_readline {
                        rl.set_screen_diff_active(true);
                    }
                }
            }
        } else {
            self.screen_diff_active = false;
        }

        // 2. Opt-in Bash/Zsh ShellAssist & NestedTerminalPassthrough configuration
        //    (honoring live user toggles across reconnects!).
        if self.shell_assist_enabled || self.nested_passthrough_enabled {
            let max_history = self.shell_assist_max_history.min(u32::MAX as usize) as u32;
            let _ = stream
                .send_shell_assist_config(
                    self.shell_assist_enabled,
                    self.nested_passthrough_enabled,
                    max_history,
                )
                .await;

            if let Some(ref mut rl) = self.local_readline
                && caps.shell_assist
            {
                rl.set_server_confirmed(true);
            }
        }

        // 3. Emit nested `ClientBeacon` once when explicitly opted into NestedTerminalPassthrough
        //    on an interactive stdout TTY.
        if self.nested_passthrough_enabled && !self.beacon_sent && io::stdout().is_terminal() {
            let sz = local_window_size().unwrap_or_default();
            let beacon = AnsiExtMessage::ClientBeacon {
                protocol_version: ANSI_EXT_PROTOCOL_VERSION,
                session_nonce: self.nested_session_nonce,
                advertised_cols: sz.cols.clamp(1, u32::from(u16::MAX)) as u16,
                advertised_rows: sz.rows.clamp(1, u32::from(u16::MAX)) as u16,
                shell_assist_opt_in: self.shell_assist_enabled,
                nested_passthrough_opt_in: true,
                hop_depth: 1,
            };
            if let Ok(frame) = encode_nested_frame(&beacon, self.is_tmux) {
                let _ = write_local_stdout(&frame);
                self.beacon_sent = true;
            }
        }

        let yn = |b: bool| if b { "yes" } else { "no" };
        if self.screen_diff_mode != ScreenDiffMode::No
            || self.predict_mode != PredictiveEchoConfigMode::No
            || self.shell_assist_enabled
            || self.nested_passthrough_enabled
        {
            diag_debug1!(
                "Interactive enhancements: ScreenDiff={} (active={}), PredictiveEcho={}, ShellAssist={} (server={}), NestedPassthrough={}.",
                self.screen_diff_mode,
                yn(self.screen_diff_active),
                self.predict_mode,
                yn(self.shell_assist_enabled),
                yn(caps.shell_assist),
                yn(self.nested_passthrough_enabled)
            );
        } else {
            diag_debug2!(
                "Interactive enhancements: ScreenDiff=no, PredictiveEcho=no, ShellAssist=no (default passthrough)."
            );
        }
    }

    fn on_resize(&mut self, size: WindowSize) {
        if let Some(ref mut dec) = self.screen_decoder {
            dec.resize(size);
        }
        if let Some(ref mut pred) = self.predictor {
            pred.on_resize(size);
        }
        if let Some(ref mut rl) = self.local_readline {
            rl.set_term_cols(size.cols.clamp(1, u32::from(u16::MAX)) as u16);
        }
        if let Some(ref mut mirror) = self.shell_mirror {
            mirror.resize(size);
        }
    }

    fn on_remote_stdout(&mut self, bytes: &[u8]) -> Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        if let Some(ref mut mirror) = self.shell_mirror {
            mirror.feed(bytes);
            self.shell_mirror_has_output = true;
            if let Some(ref mut rl) = self.local_readline {
                let snap = mirror.snapshot();
                rl.sync_from_snapshot(&snap);
            }
        }
        if let Some(ref mut pred) = self.predictor {
            let out = pred.on_server_output(bytes);
            if !out.is_empty() {
                write_local_stdout(&out)?;
            }
        } else {
            write_local_stdout(bytes)?;
        }
        Ok(())
    }

    fn on_screen_diff_bytes(&mut self, raw: &[u8]) -> Result<bool> {
        let dec = self
            .screen_decoder
            .get_or_insert_with(|| ClientScreenDecoder::new(local_window_size().unwrap_or_default()));
        let rendered = match dec.decode_bytes(raw) {
            Ok(bytes) => bytes,
            Err(e) => {
                warn!(error = %e, "failed to decode ScreenDiffFrame; requesting full resync");
                return Ok(false);
            }
        };
        let re_overlay = if let Some(ref mut rl) = self.local_readline {
            rl.sync_from_snapshot(dec.snapshot());
            if !rendered.is_empty() {
                rl.render_overlay_after_remote_diff()
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };
        if !rendered.is_empty() {
            if let Some(ref mut pred) = self.predictor {
                let out = pred.on_server_output(&rendered);
                if !out.is_empty() {
                    write_local_stdout(&out)?;
                }
            } else {
                write_local_stdout(&rendered)?;
            }
        }
        if !re_overlay.is_empty() {
            self.write_local_readline_render(&re_overlay)?;
        }
        Ok(true)
    }

    fn write_local_readline_render(&mut self, render: &[u8]) -> Result<()> {
        if render.is_empty() {
            return Ok(());
        }
        let to_write = if let Some(ref mut pred) = self.predictor {
            pred.on_local_passthrough(render)
        } else {
            render.to_vec()
        };
        if let Some(ref mut dec) = self.screen_decoder {
            dec.note_local_output(&to_write);
        }
        write_local_stdout(&to_write)?;
        Ok(())
    }

    /// Write a formatted broadcast system notice to stderr without corrupting cursor state
    /// when `--screen-diff`, `--predict`, or `--shell-assist` is active on a shared TTY.
    fn write_system_notice_stderr(&mut self, notice_bytes: &[u8]) -> Result<()> {
        if notice_bytes.is_empty() {
            return Ok(());
        }
        if self.active_overlay_kind() == Some(OverlayKind::HelpModal) {
            let _ = self.dismiss_floating_overlay();
        }
        if io::stderr().is_terminal() {
            let to_write = if let Some(ref mut pred) = self.predictor {
                pred.on_local_passthrough(notice_bytes)
            } else {
                notice_bytes.to_vec()
            };
            if let Some(ref mut dec) = self.screen_decoder {
                dec.note_local_output(&to_write);
            }
            if let Some(ref mut mirror) = self.shell_mirror {
                mirror.feed(&to_write);
                self.shell_mirror_has_output = true;
            }
            write_local_stderr(&to_write)?;
        } else {
            write_local_stderr(notice_bytes)?;
        }
        Ok(())
    }

    fn has_pending_tab(&self) -> bool {
        self.local_readline
            .as_ref()
            .is_some_and(LocalReadline::has_pending_tab)
    }

    fn fallback_pending_tab_to_remote(&mut self) -> Result<Vec<u8>> {
        let Some(ref mut rl) = self.local_readline else {
            return Ok(Vec::new());
        };
        let action = rl.fallback_pending_tab_to_remote(!self.screen_diff_active);
        if !action.local_render.is_empty() {
            self.write_local_readline_render(&action.local_render)?;
        }
        Ok(action.wire_bytes)
    }

    fn on_shell_assist_message(&mut self, msg: &AnsiExtMessage) -> Result<Vec<u8>> {
        let clear_local_on_fallback = !self.screen_diff_active;
        let action = if let Some(ref mut rl) = self.local_readline {
            if matches!(
                msg,
                AnsiExtMessage::HistorySync { .. }
                    | AnsiExtMessage::CompletionCacheUpdate { .. }
                    | AnsiExtMessage::ShellHookHello { .. }
                    | AnsiExtMessage::ShellAssistStatus { .. }
            ) {
                rl.set_server_confirmed(true);
            }
            let action = rl.apply_server_message_action(msg, clear_local_on_fallback);
            if matches!(
                msg,
                AnsiExtMessage::ShellAssistStatus { active: true, .. }
                    | AnsiExtMessage::HistorySync { .. }
                    | AnsiExtMessage::ShellHookHello { .. }
                    | AnsiExtMessage::CompletionCacheUpdate { .. }
            ) {
                if let Some(ref dec) = self.screen_decoder
                    && dec.is_initialized()
                {
                    rl.sync_from_snapshot(dec.snapshot());
                } else if self.shell_mirror_has_output
                    && let Some(ref mirror) = self.shell_mirror
                {
                    let snap = mirror.snapshot();
                    rl.sync_from_snapshot(&snap);
                }
            }
            action
        } else {
            Default::default()
        };
        if !action.local_render.is_empty() {
            self.write_local_readline_render(&action.local_render)?;
        }
        Ok(action.wire_bytes)
    }

    async fn handle_nested_server_ack(&mut self, msg: AnsiExtMessage) {
        if let AnsiExtMessage::ServerAck {
            session_nonce,
            request_grid_probe: true,
            ..
        } = msg
            && session_nonce == self.nested_session_nonce
            && io::stdout().is_terminal()
        {
            let probe_id = self.next_probe_id;
            self.next_probe_id = self.next_probe_id.wrapping_add(1).max(1);
            let sz = local_window_size().unwrap_or_default();
            let cols = sz.cols.clamp(1, u32::from(u16::MAX)) as u16;
            let rows = sz.rows.clamp(1, u32::from(u16::MAX)) as u16;

            let begin = AnsiExtMessage::GridProbeBegin {
                session_nonce,
                probe_id,
                cols,
                rows,
            };
            if let Ok(frame) = encode_nested_frame(&begin, self.is_tmux) {
                let _ = write_local_stdout(&frame);
            }
            let grid = render_discovery_grid(probe_id, cols, rows);
            if !grid.is_empty() {
                let _ = write_local_stdout(&grid);
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
            let end = AnsiExtMessage::GridProbeEnd {
                session_nonce,
                probe_id,
            };
            if let Ok(frame) = encode_nested_frame(&end, self.is_tmux) {
                let _ = write_local_stdout(&frame);
            }
            let _ = write_local_stdout(render_discovery_grid_restore());
        }
    }
}

fn build_local_echo_predictor(
    opts: &PrimarySessionOptions,
    size: WindowSize,
) -> Option<LocalEchoPredictor> {
    build_local_echo_predictor_from_parts(
        opts.allocate_pty,
        opts.predictive_echo,
        opts.predict_underline,
        opts.predict_threshold_ms,
        size,
    )
}

fn build_local_echo_predictor_from_parts(
    allocate_pty: bool,
    predictive_echo: PredictiveEchoConfigMode,
    predict_underline: bool,
    predict_threshold_ms: u32,
    size: WindowSize,
) -> Option<LocalEchoPredictor> {
    if !allocate_pty || predictive_echo == PredictiveEchoConfigMode::No {
        return None;
    }
    let mode = match predictive_echo {
        PredictiveEchoConfigMode::No => PredictiveEchoMode::Off,
        PredictiveEchoConfigMode::Auto => PredictiveEchoMode::Auto,
        PredictiveEchoConfigMode::Yes => PredictiveEchoMode::Always,
    };
    Some(
        LocalEchoPredictor::new(size)
            .with_mode(mode)
            .with_underline_predictions(predict_underline)
            .with_auto_rtt_threshold_ms(f64::from(predict_threshold_ms)),
    )
}

/// Live predictive echo toggle helper for SSHv2 / SSH3 interactive sessions.
fn toggle_predictor_only(
    predictor: &mut Option<LocalEchoPredictor>,
    opts: &PrimarySessionOptions,
    feature: EscapeFeature,
    enabled: Option<bool>,
) -> String {
    match feature {
        EscapeFeature::ScreenDiff => {
            "\r\n[oxssh: screen-diff buffering is only available on oxssh/1 QUIC sessions]\r\n"
                .to_owned()
        }
        EscapeFeature::ShellAssist => {
            "\r\n[oxssh: shell-assist is only available on oxssh/1 QUIC sessions]\r\n".to_owned()
        }
        EscapeFeature::StatsOverlay => {
            "\r\n[oxssh: draggable live stats HUD requires oxssh/1 with --screen-diff yes; use ~? or ~S for connection status]\r\n"
                .to_owned()
        }
        EscapeFeature::PredictiveEcho => {
            let target = enabled.unwrap_or(predictor.is_none());
            if target {
                let mode = if opts.predictive_echo == PredictiveEchoConfigMode::No {
                    PredictiveEchoConfigMode::Auto
                } else {
                    opts.predictive_echo
                };
                *predictor = build_local_echo_predictor_from_parts(
                    true,
                    mode,
                    opts.predict_underline,
                    opts.predict_threshold_ms,
                    local_window_size().unwrap_or_default(),
                );
                format!("\r\n[oxssh: predictive local echo ON ({mode})]\r\n")
            } else {
                if let Some(pred) = predictor.as_mut() {
                    let clear = pred.clear_predictions();
                    if !clear.is_empty() {
                        let _ = write_local_stdout(&clear);
                    }
                }
                *predictor = None;
                "\r\n[oxssh: predictive local echo OFF]\r\n".to_owned()
            }
        }
        EscapeFeature::All => {
            if let Some(pred) = predictor.as_mut() {
                let clear = pred.clear_predictions();
                if !clear.is_empty() {
                    let _ = write_local_stdout(&clear);
                }
            }
            *predictor = None;
            "\r\n[oxssh: raw passthrough (predict=off)]\r\n".to_owned()
        }
    }
}

fn encode_nested_frame(msg: &AnsiExtMessage, is_tmux: bool) -> Result<Vec<u8>> {
    if is_tmux {
        encode_tmux_passthrough_frame(msg)
    } else {
        encode_apc_frame(msg)
    }
}

fn decode_shell_assist_payload(raw: &[u8]) -> Option<AnsiExtMessage> {
    if let Ok(msg) = serde_json::from_slice::<AnsiExtMessage>(raw) {
        return Some(msg);
    }
    if let Ok(msg) = decode_apc_frame(raw) {
        return Some(msg);
    }
    oxssh_proto::decode_payload::<AnsiExtMessage>(raw).ok()
}

fn enqueue_prefetch_hint(writer_tx: &mpsc::Sender<SessionWriteCmd>, hint: PrefetchHint) {
    let (prefix, is_filepath, max_candidates, max_depth) = match hint {
        PrefetchHint::PrefixCommands { prefix, .. } => (prefix, false, 10u16, 1u8),
        PrefetchHint::Subcommands { prefix, level, .. } => {
            (prefix, false, 1000u16, level.clamp(1, 2))
        }
        PrefetchHint::FilePath { prefix, .. } => (prefix, true, 1000u16, 1u8),
    };
    let _ = writer_tx.try_send(SessionWriteCmd::ShellAssistPrefetch {
        prefix,
        is_filepath,
        max_candidates,
        max_depth,
    });
}

const MAX_RECENT_INPUT_ENTRIES: usize = 256;
const MAX_RECENT_INPUT_BYTES: usize = 256 * 1024;
const STDIN_READ_CHUNK_BYTES: usize = 256 * 1024;
/// Probe interval for background UDP path health checks (QUIC handles transient jitter natively).
const UDP_HEALTH_PROBE_INTERVAL: Duration = Duration::from_secs(3);
const UDP_HEALTH_STALL_MIN_TIMEOUT: Duration = Duration::from_secs(3);
const UDP_HEALTH_STALL_MAX_TIMEOUT: Duration = Duration::from_secs(8);
/// Require multiple consecutive unanswered probes with zero UDP RX progress before failing over
/// to TCP `QMUX` so brief Wi-Fi/Tailscale jitter never tears down a healthy QUIC session.
const UDP_HEALTH_STALL_CONSECUTIVE_MISSES: u32 = 3;
const UDP_UPGRADE_INITIAL_INTERVAL: Duration = Duration::from_secs(10);
const UDP_UPGRADE_MAX_INTERVAL: Duration = Duration::from_secs(60);
/// Bounded per-frame write timeout inside the dedicated `SessionWriter` task.
const SESSION_WRITE_TIMEOUT: Duration = Duration::from_secs(15);
/// Bounded timeout for post-reconnect / post-upgrade setup RPCs (replay, agent/X11, resize).
const POST_RECONNECT_SETUP_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum consecutive explicit `AuthFailed` errors during `SessionResume` reconnect before
/// concluding the remote session is permanently gone and tearing down cleanly.
const MAX_SESSION_RESUME_AUTH_RETRIES: u32 = 3;

type SessionChallengeReplenishItem = (String, [u8; 32], Vec<IssuedChallengeWire>);

/// Best-effort non-blocking replenishment of the RAM-only, session-scoped 0-RTT reconnect pool.
/// Authenticates purely with `(session_id, resume_secret)` — never touches SSH pubkeys/agents or disk.
fn spawn_session_reconnect_replenish(
    client: OxQuicClient,
    session_id: SessionId,
    resume_secret: ResumeSecret,
    device_binding: [u8; 32],
    requested_count: u8,
    tx: mpsc::Sender<SessionChallengeReplenishItem>,
) {
    if requested_count == 0 {
        return;
    }
    tokio::spawn(async move {
        match client
            .request_session_zero_rtt_challenges(
                session_id,
                &resume_secret,
                device_binding,
                requested_count,
            )
            .await
        {
            Ok(item) => {
                let _ = tx.send(item).await;
            }
            Err(e) => {
                debug!(
                    error = %e,
                    "in-memory session-scoped 0-RTT replenish skipped (1-RTT SessionResume remains active)"
                );
            }
        }
    });
}

fn drain_session_reconnect_replenish(
    pool: &mut Option<InMemorySessionReconnectPool>,
    rx: &mut mpsc::Receiver<SessionChallengeReplenishItem>,
) {
    while let Ok((host_fp, server_x25519_pub, challenges)) = rx.try_recv() {
        if let Some(p) = pool.as_mut() {
            match p.ingest_challenges(&host_fp, server_x25519_pub, challenges) {
                Ok(added) => {
                    diag_debug2!(
                        "Pre-prepared {} in-memory session-scoped 0-RTT reconnect batch(es) ({} ready, backend={}).",
                        added,
                        p.available_batches(),
                        p.backend_name()
                    );
                }
                Err(e) => {
                    debug!(error = %e, "failed to pre-seal in-memory session reconnect batch");
                }
            }
        }
    }
}

#[allow(clippy::large_enum_variant, reason = "move the live transport directly during handoff")]
enum ReconnectLoopOutcome {
    Connected(OxQuicClient, SessionResumedInfo, OxSessionStream),
    UserDisconnect,
    LocalDetached,
}

enum SessionWriteCmd {
    Input {
        seq: u64,
        payload: Vec<u8>,
    },
    Ack(u64),
    WindowChange(WindowSize),
    ScreenDiffControl {
        enabled: bool,
        request_full_resync: bool,
    },
    ShellAssistConfig {
        enabled: bool,
        nested_passthrough: bool,
        max_history: u32,
    },
    ShellAssistPrefetch {
        prefix: String,
        is_filepath: bool,
        max_candidates: u16,
        max_depth: u8,
    },
    Finish,
}

#[allow(clippy::large_enum_variant, reason = "move the live transport directly during handoff")]
enum OxSessionEvent {
    RemoteMessage(Result<Option<OxMessage>>),
    WriteFailed(OxError),
    SignalDetach,
    SessionHandoff(SessionHandoffInfo),
    UdpStalled,
    UdpUpgrade(OxQuicClient),
    GracefulRestart(u32),
    SystemNotice(SystemNoticeEvent),
    FlakyMetrics(FlakyMetrics),
    ChaffFrame(ChaffFrame),
    AckTick,
    PendingTabTimeout(u64),
    OverlayCprTimeout(u64),
}

fn spawn_session_writer(
    mut writer: OxSessionWriter,
    event_tx: mpsc::Sender<OxSessionEvent>,
    write_timeout: Duration,
) -> mpsc::Sender<SessionWriteCmd> {
    let (write_tx, mut write_rx) = mpsc::channel::<SessionWriteCmd>(256);
    tokio::spawn(async move {
        let mut finished = false;
        while let Some(cmd) = write_rx.recv().await {
            if finished {
                // Once local stdin EOF finished the QUIC send stream, ignore trailing
                // periodic `SessionAck` / control frames instead of triggering a bogus
                // `ClosedStream` reconnect on a healthy half-closed session!
                continue;
            }
            let res: Result<()> = match cmd {
                SessionWriteCmd::Input { seq, payload } => {
                    match tokio::time::timeout(write_timeout, writer.send_input(seq, payload)).await
                    {
                        Ok(r) => r,
                        Err(_) => Err(OxError::Timeout(
                            "timed out writing session input to QUIC stream".into(),
                        )),
                    }
                }
                SessionWriteCmd::Ack(offset) => {
                    match tokio::time::timeout(write_timeout, writer.send_ack(offset)).await {
                        Ok(r) => r,
                        Err(_) => Err(OxError::Timeout(
                            "timed out writing session ack to QUIC stream".into(),
                        )),
                    }
                }
                SessionWriteCmd::WindowChange(size) => {
                    match tokio::time::timeout(write_timeout, writer.window_change(size)).await {
                        Ok(r) => r,
                        Err(_) => Err(OxError::Timeout(
                            "timed out writing window resize to QUIC stream".into(),
                        )),
                    }
                }
                SessionWriteCmd::ScreenDiffControl {
                    enabled,
                    request_full_resync,
                } => {
                    match tokio::time::timeout(
                        write_timeout,
                        writer.send_screen_diff_control(enabled, request_full_resync),
                    )
                    .await
                    {
                        Ok(r) => r,
                        Err(_) => Err(OxError::Timeout(
                            "timed out writing screen-diff control to QUIC stream".into(),
                        )),
                    }
                }
                SessionWriteCmd::ShellAssistConfig {
                    enabled,
                    nested_passthrough,
                    max_history,
                } => {
                    match tokio::time::timeout(
                        write_timeout,
                        writer.send_shell_assist_config(enabled, nested_passthrough, max_history),
                    )
                    .await
                    {
                        Ok(r) => r,
                        Err(_) => Err(OxError::Timeout(
                            "timed out writing shell-assist config to QUIC stream".into(),
                        )),
                    }
                }
                SessionWriteCmd::ShellAssistPrefetch {
                    prefix,
                    is_filepath,
                    max_candidates,
                    max_depth,
                } => {
                    match tokio::time::timeout(
                        write_timeout,
                        writer.send_shell_assist_prefetch(
                            prefix,
                            is_filepath,
                            max_candidates,
                            max_depth,
                        ),
                    )
                    .await
                    {
                        Ok(r) => r,
                        Err(_) => Err(OxError::Timeout(
                            "timed out writing shell-assist prefetch to QUIC stream".into(),
                        )),
                    }
                }
                SessionWriteCmd::Finish => {
                    finished = true;
                    let _ = writer.finish();
                    Ok(())
                }
            };
            if let Err(err) = res {
                let _ = event_tx.send(OxSessionEvent::WriteFailed(err)).await;
                break;
            }
        }
    });
    write_tx
}

/// Bounded single-owner ring of recently sent `SessionInput` frames so keystrokes queued into a
/// blackholed UDP send buffer are seamlessly replayed (deduplicated by `seq`) on TCP `QMUX`
/// failover or `--session-holder` handoff with ZERO lost characters.
#[derive(Default)]
struct RecentInputBuffer {
    entries: VecDeque<(u64, Vec<u8>)>,
    total_bytes: usize,
}

impl RecentInputBuffer {
    fn push(&mut self, seq: u64, payload: Vec<u8>) {
        self.total_bytes = self.total_bytes.saturating_add(payload.len());
        self.entries.push_back((seq, payload));
        while self.entries.len() > MAX_RECENT_INPUT_ENTRIES
            || self.total_bytes > MAX_RECENT_INPUT_BYTES
        {
            if let Some((_, old)) = self.entries.pop_front() {
                self.total_bytes = self.total_bytes.saturating_sub(old.len());
            } else {
                break;
            }
        }
    }

    fn prune_up_to(&mut self, acked_seq: u64) {
        while let Some((seq, _)) = self.entries.front() {
            if *seq <= acked_seq {
                if let Some((_, old)) = self.entries.pop_front() {
                    self.total_bytes = self.total_bytes.saturating_sub(old.len());
                }
            } else {
                break;
            }
        }
    }

    fn unacked_after(&self, last_input_seq: u64) -> Vec<(u64, Vec<u8>)> {
        self.entries
            .iter()
            .filter(|(seq, _)| *seq > last_input_seq)
            .cloned()
            .collect()
    }

    fn earliest_seq(&self) -> Option<u64> {
        self.entries.front().map(|(seq, _)| *seq)
    }

    fn has_gap_after(&self, last_input_seq: u64) -> bool {
        self.entries
            .front()
            .is_some_and(|(first_seq, _)| *first_seq > last_input_seq.saturating_add(1))
    }
}

#[allow(clippy::large_enum_variant, reason = "move the live transport directly during handoff")]
enum OxIoOutcome {
    Exited(i32),
    UserDisconnect,
    /// Local terminal detached (SIGHUP, SIGTERM, or revoked PTY on macOS reboot/quit):
    /// leave the remote persistent session running and preserve per-tab restore metadata!
    LocalDetached,
    ReconnectNeeded {
        retry_after: Option<Duration>,
        reason: Option<String>,
        prefer_tcp_qmux: bool,
    },
    /// Background UDP probe succeeded while running on TCP `QMUX`; upgrade seamlessly to Direct UDP!
    UpgradeTransport(OxQuicClient),
}

#[allow(clippy::too_many_arguments)]
async fn run_ox_quic_session_with_reconnect(
    mut client: OxQuicClient,
    args: &CliArgs,
    resolved: &ResolvedHostConfig,
    mut base_params: ConnectParams,
    jump_specs: Vec<JumpConnectSpec>,
    opts: PrimarySessionOptions,
    forward_registry: ForwardRegistryHandle,
    transport_watch_tx: watch::Sender<ClientTransport>,
    aux_stop_rx: watch::Receiver<bool>,
) -> Result<i32> {
    let session_started = Instant::now();
    let mut server_x25519_pub = client.server_x25519_pub();
    let mut host_key_fingerprint = peer_host_key_binding(client.connection())
        .ok()
        .map(|b| b.fingerprint_sha256);
    if let Some(saved) = &opts.saved_attach
        && (saved.host_key_fingerprint.is_none()
            || saved.host_key_fingerprint != host_key_fingerprint)
    {
        return Err(OxError::HostKeyMismatch(
            "saved session requires its original SSH host key".into(),
        ));
    }
    // Also pin the in-memory reconnect and background upgrade paths, even
    // when the initial host policy allows trust on first use.
    base_params.auth.resume_host_fingerprint.clone_from(&host_key_fingerprint);

    let mut session_name = opts.attach_name.clone();
    let mut rich_driver = None;
    let mut sftp_driver = None;
    if !opts.persist_session && opts.saved_attach.is_none() && !opts.allocate_pty
        && session_name.is_none() && opts.command.is_some()
    {
        let rich = !opts.is_subsystem && crate::rich::requested(resolved.rich_transport_fd);
        let sftp = (resolved.sftp_bulk || resolved.sftp_bulk_auto) && opts.is_subsystem && opts.command.as_deref() == Some("sftp");
        if (rich || sftp)
            && let Some((name, driver)) = crate::bulk_session::prepare(
                &client, rich, resolved.sftp_bulk_auto, resolved.bulk_ram_mb, resolved.require_post_quantum, false,
            ).await
        {
            session_name = Some(name);
            if rich {
                rich_driver = Some(driver);
            } else {
                sftp_driver = Some(driver);
            }
        }
    }

    // Open a new session or attach/resume an existing persistent session.
    let (session_id, resume_secret, mut session_stream, is_resumed, initial_last_input_seq) =
        if let Some(ref saved) = opts.saved_attach {
            diag_debug2!(
                "Attempting to resume saved persistent session {} on {}:{}.",
                saved.session_id,
                opts.host,
                opts.quic_port
            );
            match client
                .resume_session(saved.session_id, saved.resume_secret.clone(), 0)
                .await
            {
                Ok((info, stream)) => {
                    diag_debug1!(
                        "Resumed persistent session {} (last_input_seq={}, truncated={}).",
                        saved.session_id,
                        info.last_input_seq,
                        if info.truncated { "yes" } else { "no" }
                    );
                    (
                        saved.session_id,
                        saved.resume_secret.clone(),
                        stream,
                        true,
                        info.last_input_seq,
                    )
                }
                Err(e) => {
                    diag_debug1!(
                        "Could not resume saved session {} ({}); opening a new persistent session.",
                        saved.session_id,
                        e
                    );
                    let (sid, secret, stream) = client
                        .open_session(session_name, opts.persist_session)
                        .await?;
                    diag_debug1!(
                        "Opened session {} (persist={}, 0-RTT={}).",
                        sid,
                        if opts.persist_session { "yes" } else { "no" },
                        if opts.zero_rtt { "yes" } else { "no" }
                    );
                    (sid, secret, stream, false, 0)
                }
            }
        } else {
            diag_debug2!(
                "Opening oxssh/1 session stream (persist={}, pty={}).",
                if opts.persist_session { "yes" } else { "no" },
                if opts.allocate_pty { "yes" } else { "no" }
            );
            let (sid, secret, stream) = client
                .open_session(session_name, opts.persist_session)
                .await?;
            diag_debug1!(
                "Opened session {} (persist={}, 0-RTT={}).",
                sid,
                if opts.persist_session { "yes" } else { "no" },
                if opts.zero_rtt { "yes" } else { "no" }
            );
            (sid, secret, stream, false, 0)
        };

    let term_session_id = if opts.persist_session && opts.allocate_pty {
        current_terminal_session_id()
    } else {
        None
    };
    let clean_restore_args = strip_restore_args(&args.raw_argv);
    let current_exe_path = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("oxssh"));
    let current_cwd = std::env::current_dir().ok();

    let persist_all_metadata = |sid: SessionId,
                                secret: &ResumeSecret,
                                x25519_pub: Option<[u8; 32]>,
                                fp: Option<&str>| {
        if !opts.persist_session {
            return;
        }
        save_session_record(&SavedSessionRecord {
            remote_user: Some(resolved.user.clone()),
            host: opts.host.clone(),
            quic_port: opts.quic_port,
            session_id: sid,
            name: opts.attach_name.clone(),
            resume_secret: secret.clone(),
            server_x25519_pub: x25519_pub,
            host_key_fingerprint: fp.map(str::to_owned),
        });
        if let Some(ref tid) = term_session_id {
            save_terminal_session_record(&TerminalSessionRestoreRecord {
                remote_user: Some(resolved.user.clone()),
                term_session_id: tid.clone(),
                host: opts.host.clone(),
                quic_port: opts.quic_port,
                session_id: sid,
                name: opts.attach_name.clone(),
                resume_secret: secret.clone(),
                server_x25519_pub: x25519_pub,
                host_key_fingerprint: fp.map(str::to_owned),
                oxssh_bin: current_exe_path.clone(),
                args: clean_restore_args.clone(),
                cwd: current_cwd.clone(),
                updated_at_secs: unix_timestamp_secs(),
            });
        }
    };

    // Persist session resume metadata locally (0600) so future `--attach` & macOS reboot
    // restore can resume in 0-RTT.
    persist_all_metadata(
        session_id,
        &resume_secret,
        server_x25519_pub,
        host_key_fingerprint.as_deref(),
    );

    let initial_size = if opts.allocate_pty {
        local_window_size().unwrap_or_default()
    } else {
        WindowSize::default()
    };

    if !is_resumed {
        configure_ox_session_stream(&mut session_stream, &opts).await?;
    } else if opts.allocate_pty {
        let _ = session_stream.window_change(initial_size).await;
    }

    if let Some(driver) = rich_driver {
        let _established = diag::SessionEstablishedGuard::enter();
        let ipc = crate::rich::connect(resolved.rich_transport_fd).await?;
        let (send, recv) = session_stream.into_raw_streams();
        return crate::rich::run(ipc, send, recv, driver, |stderr, bytes| async move {
            use tokio::io::AsyncWriteExt;
            if stderr {
                let mut out = tokio::io::stderr();
                out.write_all(&bytes).await?;
                out.flush().await?;
            } else {
                let mut out = tokio::io::stdout();
                out.write_all(&bytes).await?;
                out.flush().await?;
            }
            Ok(())
        })
        .await;
    }
    crate::rich::decline(resolved.rich_transport_fd).await;

    // Subsystems on `oxssh/1` (e.g. `scp`/`sftp` invoking `oxssh -s -- host sftp`) switch the
    // QUIC stream directly to raw bidirectional bytes after `SubsystemRequest`.
    if opts.is_subsystem {
        let established_guard = diag::SessionEstablishedGuard::enter();
        let (send, recv) = session_stream.into_raw_streams();
        let raw = oxssh_transport::OxByteStream::new(send, recv);
        if let Some(driver) = sftp_driver {
            crate::sftp_bulk::pump(tokio::io::stdin(), tokio::io::stdout(), raw, driver).await?;
            return Ok(0);
        }
        crate::forwards::pump_stdio(
            tokio::io::stdin(),
            tokio::io::stdout(),
            crate::forwards::ForwardedStream::OxQuic(raw),
        )
        .await?;
        drop(established_guard);
        return Ok(0);
    }

    // Flush pre-session setup output and enforce strict post-connect stderr silence unless `-v`
    // / `-E <log_file>` / explicit `RUST_LOG` is active.
    let established_guard = diag::SessionEstablishedGuard::enter();

    // Enter terminal raw mode for the lifetime of an interactive PTY session (RAII restored on exit!).
    let raw_guard = if opts.allocate_pty {
        diag::RawModeDiagGuard::enter()
    } else {
        None
    };

    // Single-owner stdin reader & resize watcher shared seamlessly across auto-reconnects!
    // Spawning the OS stdin thread BEFORE `on_ox_stream_ready` guarantees `Enter ~.` works
    // instantaneously even if initial enhancement setup, reconnects, or writes stall.
    let (mut stdin_rx, user_disconnect_rx, escape_ctrl) = if opts.stdin_null {
        let (_never_tx, rx) = watch::channel(false);
        (None, rx, None)
    } else {
        let effective_esc = if opts.allocate_pty {
            opts.escape_char
        } else {
            EscapeChar::None
        };
        let handle = spawn_stdin_reader(effective_esc);
        (
            Some(handle.rx),
            handle.user_disconnect_rx,
            Some(handle.escape_ctrl),
        )
    };
    let mut resize_rx = if opts.allocate_pty {
        Some(spawn_resize_watcher())
    } else {
        None
    };

    let overlay_cleanup = Arc::new(OverlayCleanupFlags::new());
    let race_outcome = race_with_user_disconnect(user_disconnect_rx, async {
        // Opt-in interactive enhancements (strictly OFF / no-op unless explicitly enabled).
        let mut enhance = InteractiveEnhanceState::new(&opts, initial_size)
            .with_overlay_cleanup(Arc::clone(&overlay_cleanup));
        enhance
            .on_ox_stream_ready(&client, &mut session_stream, &opts, is_resumed)
            .await;

        let mut escape_proc = EscapeProcessor::new(opts.escape_char);
        let mut last_acked_offset: u64 = 0;
        let mut next_input_seq: u64 = initial_last_input_seq.saturating_add(1);
        let mut stdin_eof_sent = opts.stdin_null;
        let mut recent_inputs = RecentInputBuffer::default();
        let mut current_handoff: Option<SessionHandoffInfo> = client.session_handoff(session_id);
        let (handoff_watch_tx, handoff_watch_rx) = watch::channel(current_handoff);
        let mut bytes_sent: u64 = 0;
        let mut bytes_received: u64 = 0;

        // In-memory-only, session-scoped 0-RTT reconnect pool (3 pre-prepared batches x 8 unlinkable
        // spearheads, zero disk writes, zero SSH pubkey / 1Password interaction on reconnect!).
        let mut reconnect_pool = if opts.persist_session && opts.zero_rtt {
            InMemorySessionReconnectPool::new(&resolved.user, session_id, resume_secret.clone())
                .ok()
        } else {
            None
        };
        let (session_replenish_tx, mut session_replenish_rx) =
            mpsc::channel::<SessionChallengeReplenishItem>(4);
        if let Some(ref pool) = reconnect_pool
            && peer_host_key_binding(client.connection()).is_ok()
        {
            spawn_session_reconnect_replenish(
                client.clone(),
                session_id,
                resume_secret.clone(),
                pool.device_binding(),
                pool.needed_challenges(),
                session_replenish_tx.clone(),
            );
        }

        if opts.stdin_null {
            let _ = session_stream.finish();
        }

        loop {
            if let Some(h) = client.session_handoff(session_id)
                && current_handoff != Some(h)
            {
                current_handoff = Some(h);
                handoff_watch_tx.send_replace(current_handoff);
            }

            let outcome = drive_ox_session_once(
                &client,
                session_id,
                &resume_secret,
                &base_params,
                &jump_specs,
                session_stream,
                &opts,
                &forward_registry,
                &mut enhance,
                &mut stdin_rx,
                escape_ctrl.as_ref(),
                &mut resize_rx,
                &mut escape_proc,
                &mut last_acked_offset,
                &mut next_input_seq,
                &mut stdin_eof_sent,
                &mut recent_inputs,
                &mut current_handoff,
                &handoff_watch_tx,
                handoff_watch_rx.clone(),
                &mut bytes_sent,
                &mut bytes_received,
            )
            .await?;

            match outcome {
                OxIoOutcome::Exited(code) => {
                    let qstats = client.connection().stats();
                    let tx_total = bytes_sent.max(qstats.udp_tx.bytes);
                    let rx_total = bytes_received.max(qstats.udp_rx.bytes);
                    return Ok::<SessionExitOutcome, OxError>(SessionExitOutcome::Exited {
                        code,
                        tx_total,
                        rx_total,
                    });
                }
                OxIoOutcome::UserDisconnect => {
                    return Ok(SessionExitOutcome::UserDisconnect {
                        already_printed: true,
                    });
                }
                OxIoOutcome::LocalDetached => {
                    return Ok(SessionExitOutcome::LocalDetached);
                }
            OxIoOutcome::UpgradeTransport(new_udp_client) => {
                match tokio::time::timeout(
                    POST_RECONNECT_SETUP_TIMEOUT,
                    new_udp_client.resume_session(
                        session_id,
                        resume_secret.clone(),
                        last_acked_offset,
                    ),
                )
                .await
                {
                    Ok(Ok((resumed_info, mut new_stream))) => {
                        next_input_seq =
                            next_input_seq.max(resumed_info.last_input_seq.saturating_add(1));
                        let replay = recent_inputs.unacked_after(resumed_info.last_input_seq);
                        recent_inputs.prune_up_to(resumed_info.last_input_seq);
                        for (seq, payload) in replay {
                            match tokio::time::timeout(
                                POST_RECONNECT_SETUP_TIMEOUT,
                                new_stream.send_input(seq, payload),
                            )
                            .await
                            {
                                Ok(Ok(())) => {}
                                _ => break,
                            }
                        }
                        info!("upgraded active TCP QMUX session seamlessly back to direct UDP QUIC");
                        client.close();
                        client = new_udp_client;
                        let is_oxsshd = peer_host_key_binding(client.connection()).is_ok();
                        if is_oxsshd && opts.tcp_companion != TcpCompanionMode::No {
                            let tcp_addr = SocketAddr::new(
                                client.connection().remote_address().ip(),
                                base_params.port,
                            );
                            HandshakeRacer::spawn_tcp_companion(
                                client.clone(),
                                tcp_addr,
                                base_params.clone(),
                            );
                        }
                        if let Some(h) = client.session_handoff(session_id) {
                            current_handoff = Some(h);
                            handoff_watch_tx.send_replace(current_handoff);
                        }
                        session_stream = new_stream;
                        drain_session_reconnect_replenish(
                            &mut reconnect_pool,
                            &mut session_replenish_rx,
                        );
                        if is_oxsshd
                            && let Some(ref pool) = reconnect_pool
                            && pool.needed_challenges() > 0
                        {
                            spawn_session_reconnect_replenish(
                                client.clone(),
                                session_id,
                                resume_secret.clone(),
                                pool.device_binding(),
                                pool.needed_challenges(),
                                session_replenish_tx.clone(),
                            );
                        }
                        let new_transport = ClientTransport::OxQuic(client.clone());
                        let _ = transport_watch_tx.send(new_transport.clone());
                        let _ = tokio::time::timeout(
                            POST_RECONNECT_SETUP_TIMEOUT,
                            forward_registry.replace_transport(new_transport.clone()),
                        )
                        .await;
                        if opts.allocate_pty {
                            let size = local_window_size().unwrap_or_default();
                            let _ = tokio::time::timeout(
                                POST_RECONNECT_SETUP_TIMEOUT,
                                session_stream.window_change(size),
                            )
                            .await;
                            enhance.on_resize(size);
                        }
                        let _ = tokio::time::timeout(
                            POST_RECONNECT_SETUP_TIMEOUT,
                            enhance.on_ox_stream_ready(&client, &mut session_stream, &opts, true),
                        )
                        .await;
                    }
                    Ok(Err(e)) => {
                        debug!(error = %e, "UDP upgrade resume failed; re-attaching session cleanly");
                        new_udp_client.close();
                        drain_session_reconnect_replenish(
                            &mut reconnect_pool,
                            &mut session_replenish_rx,
                        );
                        let (new_client, resumed_info, mut new_stream) =
                            match reconnect_ox_session_loop(
                                &base_params,
                                &jump_specs,
                                &opts,
                                session_id,
                                &resume_secret,
                                last_acked_offset,
                                &mut reconnect_pool,
                                current_handoff,
                                Some(Duration::ZERO),
                                true,
                                &mut stdin_rx,
                                &mut escape_proc,
                            )
                            .await?
                            {
                                ReconnectLoopOutcome::Connected(c, i, s) => (c, i, s),
                                ReconnectLoopOutcome::UserDisconnect => {
                                    return Ok(SessionExitOutcome::UserDisconnect {
                                        already_printed: true,
                                    });
                                }
                                ReconnectLoopOutcome::LocalDetached => {
                                    return Ok(SessionExitOutcome::LocalDetached);
                                }
                            };
                        next_input_seq =
                            next_input_seq.max(resumed_info.last_input_seq.saturating_add(1));
                        let replay = recent_inputs.unacked_after(resumed_info.last_input_seq);
                        recent_inputs.prune_up_to(resumed_info.last_input_seq);
                        for (seq, payload) in replay {
                            match tokio::time::timeout(
                                POST_RECONNECT_SETUP_TIMEOUT,
                                new_stream.send_input(seq, payload),
                            )
                            .await
                            {
                                Ok(Ok(())) => {}
                                _ => break,
                            }
                        }
                        client.close();
                        client = new_client;
                        if let Some(h) = client.session_handoff(session_id) {
                            current_handoff = Some(h);
                            handoff_watch_tx.send_replace(current_handoff);
                        }
                        session_stream = new_stream;
                        let new_transport = ClientTransport::OxQuic(client.clone());
                        let _ = transport_watch_tx.send(new_transport.clone());
                        let _ = tokio::time::timeout(
                            POST_RECONNECT_SETUP_TIMEOUT,
                            forward_registry.replace_transport(new_transport),
                        )
                        .await;
                        if opts.allocate_pty {
                            let size = local_window_size().unwrap_or_default();
                            let _ = tokio::time::timeout(
                                POST_RECONNECT_SETUP_TIMEOUT,
                                session_stream.window_change(size),
                            )
                            .await;
                            enhance.on_resize(size);
                        }
                        let _ = tokio::time::timeout(
                            POST_RECONNECT_SETUP_TIMEOUT,
                            enhance.on_ox_stream_ready(&client, &mut session_stream, &opts, true),
                        )
                        .await;
                    }
                    Err(_) => {
                        debug!("UDP upgrade resume timed out; re-attaching session cleanly");
                        new_udp_client.close();
                        drain_session_reconnect_replenish(
                            &mut reconnect_pool,
                            &mut session_replenish_rx,
                        );
                        let (new_client, resumed_info, mut new_stream) =
                            match reconnect_ox_session_loop(
                                &base_params,
                                &jump_specs,
                                &opts,
                                session_id,
                                &resume_secret,
                                last_acked_offset,
                                &mut reconnect_pool,
                                current_handoff,
                                Some(Duration::ZERO),
                                true,
                                &mut stdin_rx,
                                &mut escape_proc,
                            )
                            .await?
                            {
                                ReconnectLoopOutcome::Connected(c, i, s) => (c, i, s),
                                ReconnectLoopOutcome::UserDisconnect => {
                                    return Ok(SessionExitOutcome::UserDisconnect {
                                        already_printed: true,
                                    });
                                }
                                ReconnectLoopOutcome::LocalDetached => {
                                    return Ok(SessionExitOutcome::LocalDetached);
                                }
                            };
                        next_input_seq =
                            next_input_seq.max(resumed_info.last_input_seq.saturating_add(1));
                        let replay = recent_inputs.unacked_after(resumed_info.last_input_seq);
                        recent_inputs.prune_up_to(resumed_info.last_input_seq);
                        for (seq, payload) in replay {
                            match tokio::time::timeout(
                                POST_RECONNECT_SETUP_TIMEOUT,
                                new_stream.send_input(seq, payload),
                            )
                            .await
                            {
                                Ok(Ok(())) => {}
                                _ => break,
                            }
                        }
                        client.close();
                        client = new_client;
                        if let Some(h) = client.session_handoff(session_id) {
                            current_handoff = Some(h);
                            handoff_watch_tx.send_replace(current_handoff);
                        }
                        session_stream = new_stream;
                        let new_transport = ClientTransport::OxQuic(client.clone());
                        let _ = transport_watch_tx.send(new_transport.clone());
                        let _ = tokio::time::timeout(
                            POST_RECONNECT_SETUP_TIMEOUT,
                            forward_registry.replace_transport(new_transport),
                        )
                        .await;
                        if opts.allocate_pty {
                            let size = local_window_size().unwrap_or_default();
                            let _ = tokio::time::timeout(
                                POST_RECONNECT_SETUP_TIMEOUT,
                                session_stream.window_change(size),
                            )
                            .await;
                            enhance.on_resize(size);
                        }
                        let _ = tokio::time::timeout(
                            POST_RECONNECT_SETUP_TIMEOUT,
                            enhance.on_ox_stream_ready(&client, &mut session_stream, &opts, true),
                        )
                        .await;
                    }
                }
            }
            OxIoOutcome::ReconnectNeeded {
                retry_after,
                reason,
                prefer_tcp_qmux,
            } => {
                if !opts.persist_session {
                    let detail = reason.as_deref().unwrap_or("connection lost");
                    return Err(OxError::Transport(format!(
                        "{detail} (session persistence disabled; enable via --persist or `PersistSession yes`)"
                    )));
                }

                // Refresh handoff from client control watch before reconnecting (e.g. if `oxsshd`
                // sent a fresh `SessionHandoff` right alongside `GracefulRestartNotice`).
                if let Some(h) = client.session_handoff(session_id) {
                    current_handoff = Some(h);
                    handoff_watch_tx.send_replace(current_handoff);
                }

                drain_session_reconnect_replenish(
                    &mut reconnect_pool,
                    &mut session_replenish_rx,
                );

                let (new_client, resumed_info, mut new_stream) = match reconnect_ox_session_loop(
                    &base_params,
                    &jump_specs,
                    &opts,
                    session_id,
                    &resume_secret,
                    last_acked_offset,
                    &mut reconnect_pool,
                    current_handoff,
                    retry_after,
                    prefer_tcp_qmux,
                    &mut stdin_rx,
                    &mut escape_proc,
                )
                .await?
                {
                    ReconnectLoopOutcome::Connected(c, i, s) => (c, i, s),
                    ReconnectLoopOutcome::UserDisconnect => {
                        return Ok(SessionExitOutcome::UserDisconnect {
                            already_printed: true,
                        });
                    }
                    ReconnectLoopOutcome::LocalDetached => {
                        return Ok(SessionExitOutcome::LocalDetached);
                    }
                };

                next_input_seq =
                    next_input_seq.max(resumed_info.last_input_seq.saturating_add(1));
                if resumed_info.truncated {
                    if diag::current_level().shows_debug1() {
                        diag_debug1!("Reconnected; some output exceeded server replay buffer.");
                    } else if diag::has_log_file() {
                        diag::write_diag_line(
                            Some("debug1: "),
                            "Reconnected; some output exceeded server replay buffer.",
                        );
                    }
                }

                // Replay any inputs buffered while UDP was blackholed or during daemon handoff!
                if recent_inputs.has_gap_after(resumed_info.last_input_seq) {
                    warn!(
                        last_input_seq = resumed_info.last_input_seq,
                        earliest_buffered = ?recent_inputs.earliest_seq(),
                        "unacked stdin exceeded local replay ring during reconnect"
                    );
                }
                let replay = recent_inputs.unacked_after(resumed_info.last_input_seq);
                recent_inputs.prune_up_to(resumed_info.last_input_seq);
                for (seq, payload) in replay {
                    match tokio::time::timeout(
                        POST_RECONNECT_SETUP_TIMEOUT,
                        new_stream.send_input(seq, payload),
                    )
                    .await
                    {
                        Ok(Ok(())) => {}
                        _ => break,
                    }
                }

                client.close();
                client = new_client;
                server_x25519_pub = client.server_x25519_pub().or(server_x25519_pub);
                let connected_to_oxsshd = peer_host_key_binding(client.connection()).ok();
                host_key_fingerprint = connected_to_oxsshd
                    .as_ref()
                    .map(|b| b.fingerprint_sha256.clone())
                    .or(host_key_fingerprint);
                if let Some(h) = client.session_handoff(session_id) {
                    current_handoff = Some(h);
                    handoff_watch_tx.send_replace(current_handoff);
                }
                session_stream = new_stream;

                // Replenish ONLY the RAM-only, session-scoped 0-RTT reconnect pool (authenticates
                // with `resume_secret`, never touches disk or SSH pubkey/1Password!). Do NOT call
                // `spawn_zero_rtt_vault_replenish` on a `SessionResume` reconnect!
                drain_session_reconnect_replenish(
                    &mut reconnect_pool,
                    &mut session_replenish_rx,
                );
                if connected_to_oxsshd.is_some()
                    && let Some(ref pool) = reconnect_pool
                    && pool.needed_challenges() > 0
                {
                    spawn_session_reconnect_replenish(
                        client.clone(),
                        session_id,
                        resume_secret.clone(),
                        pool.device_binding(),
                        pool.needed_challenges(),
                        session_replenish_tx.clone(),
                    );
                }

                persist_all_metadata(
                    session_id,
                    &resume_secret,
                    server_x25519_pub,
                    host_key_fingerprint.as_deref(),
                );

                // Swap transport atomically across netmon, ControlMaster, and all active forwards!
                let new_transport = ClientTransport::OxQuic(client.clone());
                let _ = transport_watch_tx.send(new_transport.clone());
                let _ = tokio::time::timeout(
                    POST_RECONNECT_SETUP_TIMEOUT,
                    forward_registry.replace_transport(new_transport.clone()),
                )
                .await;

                if connected_to_oxsshd.is_some() {
                    if opts.forward_agent {
                        let _ = tokio::time::timeout(
                            POST_RECONNECT_SETUP_TIMEOUT,
                            start_agent_forwarding(
                                &new_transport,
                                opts.agent_override.clone(),
                                aux_stop_rx.clone(),
                            ),
                        )
                        .await;
                    }
                    if let Some(ref x11_cfg) = opts.x11 {
                        let _ = tokio::time::timeout(
                            POST_RECONNECT_SETUP_TIMEOUT,
                            start_x11_forwarding(&new_transport, x11_cfg, aux_stop_rx.clone()),
                        )
                        .await;
                    }
                }
                if opts.allocate_pty {
                    let size = local_window_size().unwrap_or_default();
                    let _ = tokio::time::timeout(
                        POST_RECONNECT_SETUP_TIMEOUT,
                        session_stream.window_change(size),
                    )
                    .await;
                    enhance.on_resize(size);
                }
                let _ = tokio::time::timeout(
                    POST_RECONNECT_SETUP_TIMEOUT,
                    enhance.on_ox_stream_ready(&client, &mut session_stream, &opts, true),
                )
                .await;
                let _ = args;
            }
        }
    }
    })
    .await;

    let teardown_ansi = overlay_cleanup.take_teardown_ansi();
    if !teardown_ansi.is_empty() {
        let _ = write_local_stdout(&teardown_ansi);
    }

    match race_outcome {
        DisconnectRace::UserDisconnect => {
            let _ = write_local_stderr(b"\r\nConnection closed by escape sequence.\r\n");
            transport_watch_tx.borrow().close();
            drop(raw_guard);
            drop(established_guard);
            if let Some(ref tid) = term_session_id {
                remove_terminal_session_record(tid);
            }
            diag_debug1!("Session closed by user escape sequence.");
            Ok(EXIT_CODE_ERROR)
        }
        DisconnectRace::Completed(Ok(SessionExitOutcome::Exited {
            code,
            tx_total,
            rx_total,
        })) => {
            drop(raw_guard);
            drop(established_guard);
            if opts.persist_session {
                remove_saved_session(&opts.host, opts.quic_port, session_id);
            }
            if let Some(ref tid) = term_session_id {
                remove_terminal_session_record(tid);
            }
            diag_debug1!("Exit status {}", code);
            diag_debug1!(
                "Transferred: sent {}, received {} bytes, in {:.1} seconds",
                tx_total,
                rx_total,
                session_started.elapsed().as_secs_f64()
            );
            Ok(code)
        }
        DisconnectRace::Completed(Ok(SessionExitOutcome::UserDisconnect { already_printed })) => {
            if !already_printed {
                let _ = write_local_stderr(b"\r\nConnection closed by escape sequence.\r\n");
            }
            transport_watch_tx.borrow().close();
            drop(raw_guard);
            drop(established_guard);
            if let Some(ref tid) = term_session_id {
                remove_terminal_session_record(tid);
            }
            diag_debug1!("Session closed by user escape sequence.");
            Ok(EXIT_CODE_ERROR)
        }
        DisconnectRace::Completed(Ok(SessionExitOutcome::LocalDetached)) => {
            drop(raw_guard);
            drop(established_guard);
            diag_debug1!(
                "Detached from persistent session {} (remote session remains active).",
                session_id
            );
            // macOS reboot / Terminal.app quit / SIGHUP / SIGTERM / revoked TTY:
            // keep remote persistent session alive and keep per-tab restore manifest intact!
            Ok(0)
        }
        DisconnectRace::Completed(Err(err)) => {
            drop(raw_guard);
            drop(established_guard);
            Err(err)
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn reconnect_ox_session_loop(
    base_params: &ConnectParams,
    jump_specs: &[JumpConnectSpec],
    opts: &PrimarySessionOptions,
    session_id: SessionId,
    resume_secret: &ResumeSecret,
    last_acked_offset: u64,
    reconnect_pool: &mut Option<InMemorySessionReconnectPool>,
    current_handoff: Option<SessionHandoffInfo>,
    retry_after: Option<Duration>,
    prefer_tcp_qmux: bool,
    stdin_rx: &mut Option<mpsc::Receiver<StdinChunk>>,
    escape_proc: &mut EscapeProcessor,
) -> Result<ReconnectLoopOutcome> {
    let mut backoff = if prefer_tcp_qmux || current_handoff.is_some() {
        Duration::ZERO
    } else {
        retry_after.unwrap_or(Duration::from_millis(200))
    };
    let mut attempt = 0u32;
    let mut consecutive_auth_failures = 0u32;

    loop {
        attempt = attempt.saturating_add(1);
        debug!(
            attempt,
            delay_ms = backoff.as_millis() as u64,
            last_acked_offset,
            prefer_tcp_qmux,
            has_handoff = current_handoff.is_some(),
            "reconnecting OxQuic session (pubkey-free session-scoped 0-RTT / 1-RTT SessionResume)"
        );

        if !backoff.is_zero() {
            match wait_reconnect_backoff(
                backoff,
                stdin_rx,
                escape_proc,
                opts.allocate_pty,
                opts.persist_session,
            )
            .await
            {
                BackoffWaitOutcome::Elapsed => {}
                BackoffWaitOutcome::UserDisconnect => {
                    return Ok(ReconnectLoopOutcome::UserDisconnect);
                }
                BackoffWaitOutcome::LocalDetached => {
                    return Ok(ReconnectLoopOutcome::LocalDetached);
                }
            }
        }

        let mut reconnect_params = base_params.clone();
        reconnect_params.handshake_id = None;
        reconnect_params.prebuilt_zero_rtt_envelope = None;
        reconnect_params.forward_secret_zero_rtt_envelopes = None;
        reconnect_params.zero_rtt = None;
        // Strictly disable ALL pubkey / SSH-agent / password / keyboard-interactive auth on
        // live-process reconnect! Reconnect authenticates ONLY via pre-prepared in-memory
        // session-scoped 0-RTT envelopes or 1-RTT `AuthMethodPayload::SessionResume`.
        reconnect_params.auth.pubkey_auth = false;
        reconnect_params.auth.try_agent = false;
        reconnect_params.auth.identity_files.clear();
        reconnect_params.auth.password_auth = false;
        reconnect_params.auth.kbd_interactive_auth = false;
        reconnect_params.auth.session_resume = Some((session_id, resume_secret.clone()));
        if prefer_tcp_qmux {
            reconnect_params.transport_mode = TransportMode::QuicOverUdpMux;
            reconnect_params.udpmux_links = base_params.tcp_companion_links.max(1);
        }

        // Pop ONE pre-generated, pre-solved session-scoped 0-RTT spearhead batch from working
        // memory (ZERO SSH pubkey / 1Password / disk I/O!). If the in-memory pool is exhausted
        // or the peer does not issue session challenges, transparently fall back to 1-RTT
        // `AuthMethodPayload::SessionResume`.
        if opts.zero_rtt
            && let Some(pool) = reconnect_pool.as_mut()
            && let Ok(Some(batch)) = pool.pop_batch()
        {
            diag_debug2!(
                "Using pre-prepared in-memory session-scoped 0-RTT batch ({} remaining, {} spearheads).",
                pool.available_batches(),
                batch.envelopes.len()
            );
            reconnect_params.set_forward_secret_zero_rtt(&batch);
        }

        let oxsshd_delay = if attempt == 1 && !prefer_tcp_qmux && current_handoff.is_some() {
            retry_after.unwrap_or(Duration::ZERO)
        } else {
            Duration::ZERO
        };

        // Run the dial+resume attempt in an abortable spawned task so `Enter ~.` or SIGHUP/SIGTERM
        // cancels reconnect IMMEDIATELY (<1 ms) even if sockets/TLS are stalled!
        let (res_tx, res_rx) =
            oneshot::channel::<Result<(OxQuicClient, SessionResumedInfo, OxSessionStream)>>();
        let dial_base_params = base_params.clone();
        let dial_jumps = jump_specs.to_vec();
        let dial_secret = resume_secret.clone();
        let dial_task = tokio::spawn(async move {
            // Read-only transport connect + auth (NEVER sends `SessionResume` while racing!).
            let dial_oxsshd = {
                let p = reconnect_params;
                let jumps = dial_jumps.clone();
                async move {
                    if !oxsshd_delay.is_zero() {
                        tokio::time::sleep(oxsshd_delay).await;
                    }
                    let raced = if jumps.is_empty() {
                        HandshakeRacer::connect(p).await?
                    } else {
                        HandshakeRacer::connect_with_proxy_jump(&jumps, p).await?
                    };
                    match raced {
                        RacedConnection::OxQuic(reconnected) => Ok(reconnected),
                        other => {
                            ClientTransport::from(other).close();
                            Err(OxError::Transport(
                                "reconnected over non-QUIC transport; need oxssh/1 resume".into(),
                            ))
                        }
                    }
                }
            };

            let resume_single = |source: &'static str,
                                 reconnected: OxQuicClient,
                                 secret: ResumeSecret| async move {
                match reconnected
                    .resume_session(session_id, secret, last_acked_offset)
                    .await
                {
                    Ok((info, stream)) => {
                        if source == "holder" {
                            info!(
                                session_id = %session_id,
                                tcp_qmux = reconnected.is_tcp_qmux(),
                                "zero-drop handoff succeeded directly to detached --session-holder"
                            );
                        }
                        Ok((reconnected, info, stream))
                    }
                    Err(e) => {
                        reconnected.close();
                        Err(e)
                    }
                }
            };

            let outcome = if dial_jumps.is_empty()
                && let Some(handoff) = current_handoff
            {
                let holder_params = DirectHolderConnectParams::from_connect_params(
                    &dial_base_params,
                    handoff,
                    dial_secret.clone(),
                );
                let (win_tx, mut win_rx) =
                    mpsc::channel::<(&'static str, Result<OxQuicClient>)>(2);
                let h_tx = win_tx.clone();
                let h_task = tokio::spawn(async move {
                    let res = if prefer_tcp_qmux {
                        HandshakeRacer::connect_direct_holder_tcp_only(holder_params).await
                    } else {
                        HandshakeRacer::connect_direct_holder(holder_params).await
                    };
                    let _ = h_tx.send(("holder", res)).await;
                });
                let o_task = tokio::spawn(async move {
                    let res = dial_oxsshd.await;
                    let _ = win_tx.send(("oxsshd", res)).await;
                });

                let mut last_err: Option<OxError> = None;
                let mut winner: Option<(&'static str, OxQuicClient)> = None;
                while let Some((source, res)) = win_rx.recv().await {
                    match res {
                        Ok(client) => {
                            winner = Some((source, client));
                            break;
                        }
                        Err(e) => {
                            debug!(source, error = %e, "reconnect transport candidate failed");
                            last_err = Some(e);
                        }
                    }
                }
                h_task.abort();
                o_task.abort();

                // Drain any losing transport that finished right before abort so we never leak
                // an idle connection (and can fall back to it cleanly if the winner fails resume).
                let mut backup: Option<(&'static str, OxQuicClient)> = None;
                while let Ok((src, res)) = win_rx.try_recv() {
                    if let Ok(c) = res
                        && let Some((_, prev)) = backup.replace((src, c))
                    {
                        prev.close();
                    }
                }

                // Send `SessionResume` strictly ONCE on the chosen winning transport.
                match winner {
                    Some((source, client)) => {
                        match resume_single(source, client, dial_secret.clone()).await {
                            Ok(triple) => {
                                if let Some((_, b)) = backup {
                                    b.close();
                                }
                                Ok(triple)
                            }
                            Err(first_err) => {
                                if let Some((b_src, b_client)) = backup {
                                    debug!(
                                        source,
                                        error = %first_err,
                                        backup = b_src,
                                        "primary reconnect resume failed; trying ready backup transport"
                                    );
                                    resume_single(b_src, b_client, dial_secret).await
                                } else {
                                    Err(first_err)
                                }
                            }
                        }
                    }
                    None => {
                        if let Some((_, b)) = backup {
                            b.close();
                        }
                        Err(last_err.unwrap_or_else(|| {
                            OxError::Transport("direct holder and oxsshd reconnect both failed".into())
                        }))
                    }
                }
            } else {
                match dial_oxsshd.await {
                    Ok(client) => resume_single("oxsshd", client, dial_secret).await,
                    Err(e) => Err(e),
                }
            };

            let _ = res_tx.send(outcome);
        });

        let attempt_res = match wait_reconnect_attempt_or_cancel(
            res_rx,
            &dial_task,
            stdin_rx,
            escape_proc,
            opts.allocate_pty,
            opts.persist_session,
        )
        .await
        {
            AttemptWaitOutcome::Finished(res) => res,
            AttemptWaitOutcome::UserDisconnect => {
                dial_task.abort();
                return Ok(ReconnectLoopOutcome::UserDisconnect);
            }
            AttemptWaitOutcome::LocalDetached => {
                dial_task.abort();
                return Ok(ReconnectLoopOutcome::LocalDetached);
            }
        };

        match attempt_res {
            Ok((reconnected, info, stream)) => {
                return Ok(ReconnectLoopOutcome::Connected(reconnected, info, stream));
            }
            Err(OxError::SessionNotFound(msg)) => {
                return Err(OxError::SessionNotFound(format!(
                    "remote session ended during reconnect: {msg}"
                )));
            }
            Err(OxError::PermissionDenied(msg)) => {
                return Err(OxError::PermissionDenied(format!(
                    "remote session rejected reconnect: {msg}"
                )));
            }
            Err(OxError::AuthFailed(msg)) => {
                consecutive_auth_failures = consecutive_auth_failures.saturating_add(1);
                if consecutive_auth_failures >= MAX_SESSION_RESUME_AUTH_RETRIES {
                    return Err(OxError::AuthFailed(format!(
                        "remote session no longer accepts resume token after {consecutive_auth_failures} attempts: {msg}"
                    )));
                }
                warn!(attempt, error = %msg, "session resume rejected; retrying briefly");
            }
            Err(e) => {
                consecutive_auth_failures = 0;
                warn!(attempt, error = %e, "reconnect attempt failed; retrying");
            }
        }

        backoff = if backoff.is_zero() {
            Duration::from_millis(200)
        } else {
            (backoff * 2).min(Duration::from_secs(5))
        };
    }
}

fn spawn_udp_stall_watcher(
    client: OxQuicClient,
    mut stop_rx: watch::Receiver<bool>,
) -> watch::Receiver<bool> {
    let (stalled_tx, stalled_rx) = watch::channel(false);
    tokio::spawn(async move {
        let mut shutdown_rx = client.shutdown_rx();
        let mut ticker = tokio::time::interval(UDP_HEALTH_PROBE_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // Skip immediate initial tick so freshly connected sessions settle first.
        ticker.tick().await;
        let mut consecutive_misses: u32 = 0;

        loop {
            tokio::select! {
                biased;
                res = stop_rx.changed() => {
                    if res.is_err() || *stop_rx.borrow() {
                        break;
                    }
                }
                res = shutdown_rx.changed() => {
                    if res.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = ticker.tick() => {
                    if client.connection().close_reason().is_some() {
                        stalled_tx.send_replace(true);
                        break;
                    }
                    let rx_before = client.connection().stats().udp_rx.datagrams;
                    let srtt_ms = client.flaky_metrics().borrow().srtt_ms;
                    let adaptive_ms = ((srtt_ms * 6.0) as u64)
                        .clamp(
                            UDP_HEALTH_STALL_MIN_TIMEOUT.as_millis() as u64,
                            UDP_HEALTH_STALL_MAX_TIMEOUT.as_millis() as u64,
                        );
                    let probe_timeout = Duration::from_millis(adaptive_ms);
                    match tokio::time::timeout(probe_timeout, client.ping()).await {
                        Ok(Ok(_)) => {
                            consecutive_misses = 0;
                        }
                        Ok(Err(_)) => {
                            stalled_tx.send_replace(true);
                            break;
                        }
                        Err(_) => {
                            // If UDP datagrams/ACKs are actively arriving (e.g. a saturated
                            // high-RTT bulk upload where the control Ping simply queued),
                            // the path is NOT blackholed — reset and avoid failover.
                            let rx_after = client.connection().stats().udp_rx.datagrams;
                            if rx_after > rx_before {
                                consecutive_misses = 0;
                                debug!(
                                    rx_delta = rx_after - rx_before,
                                    timeout_ms = adaptive_ms,
                                    "UDP control ping timed out while UDP RX is actively progressing; skipping failover"
                                );
                                continue;
                            }
                            consecutive_misses = consecutive_misses.saturating_add(1);
                            debug!(
                                consecutive_misses,
                                threshold = UDP_HEALTH_STALL_CONSECUTIVE_MISSES,
                                timeout_ms = adaptive_ms,
                                "UDP health probe missed with no UDP RX progress"
                            );
                            if consecutive_misses >= UDP_HEALTH_STALL_CONSECUTIVE_MISSES {
                                stalled_tx.send_replace(true);
                                break;
                            }
                        }
                    }
                }
            }
        }
    });
    stalled_rx
}

#[allow(clippy::too_many_arguments)]
fn spawn_udp_upgrade_prober(
    base_params: ConnectParams,
    session_id: SessionId,
    resume_secret: ResumeSecret,
    handoff_watch_rx: watch::Receiver<Option<SessionHandoffInfo>>,
    mut stop_rx: watch::Receiver<bool>,
) -> mpsc::Receiver<OxQuicClient> {
    let (tx, rx) = mpsc::channel::<OxQuicClient>(1);
    tokio::spawn(async move {
        let mut interval = UDP_UPGRADE_INITIAL_INTERVAL;
        loop {
            tokio::select! {
                biased;
                res = stop_rx.changed() => {
                    if res.is_err() || *stop_rx.borrow() {
                        break;
                    }
                }
                _ = tokio::time::sleep(interval) => {}
            }

            if *stop_rx.borrow() {
                break;
            }

            let mut udp_params = base_params.clone();
            udp_params.transport_mode = TransportMode::Quic;
            udp_params.tcp_companion = TcpCompanionMode::No;
            udp_params.handshake_id = None;
            udp_params.prebuilt_zero_rtt_envelope = None;
            udp_params.forward_secret_zero_rtt_envelopes = None;
            udp_params.zero_rtt = None;
            udp_params.connect_timeout = Duration::from_secs(3);
            udp_params.auth.pubkey_auth = false;
            udp_params.auth.password_auth = false;
            udp_params.auth.kbd_interactive_auth = false;
            udp_params.auth.session_resume = Some((session_id, resume_secret.clone()));

            let handoff = *handoff_watch_rx.borrow();
            let probe_fut = async {
                let mut oxsshd_udp = Box::pin(async {
                    match HandshakeRacer::connect(udp_params).await? {
                        RacedConnection::OxQuic(c) => Ok(c),
                        other => {
                            ClientTransport::from(other).close();
                            Err(OxError::Transport("non-QUIC probe result".into()))
                        }
                    }
                });
                let mut holder_udp = Box::pin(async {
                    if let Some(h) = handoff
                        && h.direct_udp_port != 0
                    {
                        let mut hp = DirectHolderConnectParams::from_connect_params(
                            &base_params,
                            h,
                            resume_secret.clone(),
                        );
                        hp.connect_timeout = Duration::from_secs(3);
                        HandshakeRacer::connect_direct_holder_udp_only(hp).await
                    } else {
                        Err(OxError::Transport("no holder direct UDP port".into()))
                    }
                });

                let mut ox_done = false;
                let mut h_done = false;
                let mut holder_winner: Option<OxQuicClient> = None;
                let mut grace: Option<Pin<Box<tokio::time::Sleep>>> = None;

                loop {
                    if ox_done {
                        if let Some(c) = holder_winner.take() {
                            return Some(c);
                        }
                        if h_done {
                            return None;
                        }
                    }
                    tokio::select! {
                        res = &mut oxsshd_udp, if !ox_done => {
                            ox_done = true;
                            if let Ok(c) = res {
                                if let Some(hc) = holder_winner.take() {
                                    hc.close();
                                }
                                return Some(c);
                            }
                        }
                        res = &mut holder_udp, if !h_done => {
                            h_done = true;
                            if let Ok(c) = res {
                                if ox_done {
                                    return Some(c);
                                }
                                holder_winner = Some(c);
                                grace = Some(Box::pin(tokio::time::sleep(Duration::from_millis(120))));
                            }
                        }
                        _ = async {
                            match grace.as_mut() {
                                Some(s) => s.await,
                                None => std::future::pending::<()>().await,
                            }
                        } => {
                            grace = None;
                            if let Some(c) = holder_winner.take() {
                                return Some(c);
                            }
                        }
                    }
                }
            };

            let maybe_udp = tokio::select! {
                biased;
                res = stop_rx.changed() => {
                    if res.is_err() || *stop_rx.borrow() {
                        break;
                    }
                    None
                }
                c = probe_fut => c,
            };

            if let Some(udp_client) = maybe_udp {
                if tokio::time::timeout(Duration::from_secs(2), udp_client.ping())
                    .await
                    .is_ok_and(|r| r.is_ok())
                {
                    let _ = tx.send(udp_client).await;
                    break;
                }
                udp_client.close();
            }

            interval = (interval * 2).min(UDP_UPGRADE_MAX_INTERVAL);
        }
    });
    rx
}

async fn configure_ox_session_stream(
    stream: &mut OxSessionStream,
    opts: &PrimarySessionOptions,
) -> Result<()> {
    for (k, v) in &opts.env_vars {
        diag_debug2!("Sending env {}", diag::format_env_for_diag(k, v));
        let _ = stream.set_env(k, v).await;
    }
    if opts.allocate_pty {
        let term = std::env::var("TERM").unwrap_or_else(|_| "xterm-256color".into());
        let size = local_window_size().unwrap_or_default();
        diag_debug1!("Requesting pty ({}, {}x{}).", term, size.cols, size.rows);
        stream.request_pty(&term, size, Vec::new()).await?;
    }
    if opts.is_subsystem {
        let sub = opts
            .command
            .as_deref()
            .ok_or_else(|| OxError::Config("subsystem (-s) requires a subsystem name".into()))?;
        diag_debug1!("Sending subsystem: {}", sub);
        stream.request_subsystem(sub).await?;
    } else if let Some(ref cmd) = opts.command {
        diag_debug1!("Sending command: {}", diag::command_label(cmd));
        stream.request_exec(cmd).await?;
    } else {
        diag_debug1!("Entering interactive session.");
        stream.request_shell().await?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn drive_ox_session_once(
    client: &OxQuicClient,
    session_id: SessionId,
    resume_secret: &ResumeSecret,
    base_params: &ConnectParams,
    jump_specs: &[JumpConnectSpec],
    session_stream: OxSessionStream,
    opts: &PrimarySessionOptions,
    forward_registry: &ForwardRegistryHandle,
    enhance: &mut InteractiveEnhanceState,
    stdin_rx: &mut Option<mpsc::Receiver<StdinChunk>>,
    escape_ctrl: Option<&Arc<StdinEscapeControl>>,
    resize_rx: &mut Option<mpsc::Receiver<WindowSize>>,
    escape_proc: &mut EscapeProcessor,
    last_acked_offset: &mut u64,
    next_input_seq: &mut u64,
    stdin_eof_sent: &mut bool,
    recent_inputs: &mut RecentInputBuffer,
    current_handoff: &mut Option<SessionHandoffInfo>,
    handoff_watch_tx: &watch::Sender<Option<SessionHandoffInfo>>,
    handoff_watch_rx: watch::Receiver<Option<SessionHandoffInfo>>,
    bytes_sent: &mut u64,
    bytes_received: &mut u64,
) -> Result<OxIoOutcome> {
    let is_direct_connect = jump_specs.is_empty();
    let (writer, mut reader) = session_stream.split();

    // Single unified event channel for all session-scoped async sources, plus a dedicated
    // single-owner `SessionWriter` task so the session loop NEVER blocks on QUIC network writes!
    let (event_tx, mut event_rx) = mpsc::channel::<OxSessionEvent>(256);
    let write_timeout = if opts.persist_session {
        SESSION_WRITE_TIMEOUT
    } else {
        Duration::from_secs(90)
    };
    let writer_tx = spawn_session_writer(writer, event_tx.clone(), write_timeout);

    // Dropping `_session_stop_tx` when `drive_ox_session_once` returns immediately halts every
    // session-scoped forwarder task, UDP stall watcher, and UDP upgrade prober.
    let (_session_stop_tx, session_stop_rx) = watch::channel(false);

    // 1. Dedicated non-cancelled remote reader task.
    {
        let tx = event_tx.clone();
        tokio::spawn(async move {
            loop {
                let msg = reader.recv_message().await;
                let stop = matches!(msg, Ok(None) | Err(_));
                if tx.send(OxSessionEvent::RemoteMessage(msg)).await.is_err() || stop {
                    break;
                }
            }
        });
    }

    // 2. Unix SIGHUP / SIGTERM forwarder (macOS Terminal.app quit / system reboot).
    #[cfg(unix)]
    {
        let tx = event_tx.clone();
        let mut stop = session_stop_rx.clone();
        tokio::spawn(async move {
            let mut sighup =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok();
            let mut sigterm =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
            let hup_fut = async {
                match sighup.as_mut() {
                    Some(s) => {
                        let _ = s.recv().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            };
            let term_fut = async {
                match sigterm.as_mut() {
                    Some(s) => {
                        let _ = s.recv().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            };
            tokio::select! {
                biased;
                _ = stop.changed() => {}
                _ = hup_fut => {
                    let _ = tx.send(OxSessionEvent::SignalDetach).await;
                }
                _ = term_fut => {
                    let _ = tx.send(OxSessionEvent::SignalDetach).await;
                }
            }
        });
    }

    // 3. SessionHandoff watch forwarder.
    {
        let tx = event_tx.clone();
        let mut handoff_rx = client.session_handoff_rx();
        let c = client.clone();
        let mut stop = session_stop_rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    res = stop.changed() => {
                        if res.is_err() || *stop.borrow() {
                            break;
                        }
                    }
                    res = handoff_rx.changed() => {
                        if res.is_err() {
                            break;
                        }
                        if let Some(h) = c.session_handoff(session_id)
                            && tx.send(OxSessionEvent::SessionHandoff(h)).await.is_err()
                        {
                            break;
                        }
                    }
                }
            }
        });
    }

    // 4. Background UDP stall watcher (requires 3 consecutive missed probes with zero RX progress).
    if !client.is_tcp_qmux()
        && opts.persist_session
        && opts.tcp_companion != TcpCompanionMode::No
    {
        let mut udp_stalled_rx = spawn_udp_stall_watcher(client.clone(), session_stop_rx.clone());
        let tx = event_tx.clone();
        let mut stop = session_stop_rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    res = stop.changed() => {
                        if res.is_err() || *stop.borrow() {
                            break;
                        }
                    }
                    res = udp_stalled_rx.changed() => {
                        if res.is_err() {
                            break;
                        }
                        let is_stalled = *udp_stalled_rx.borrow();
                        if is_stalled {
                            let _ = tx.send(OxSessionEvent::UdpStalled).await;
                            break;
                        }
                    }
                }
            }
        });
    }

    // 5. Background UDP upgrade prober while running on TCP `QMUX`.
    if client.is_tcp_qmux()
        && opts.persist_session
        && base_params.transport_mode == TransportMode::Auto
        && is_direct_connect
    {
        let mut udp_upgrade_rx = spawn_udp_upgrade_prober(
            base_params.clone(),
            session_id,
            resume_secret.clone(),
            handoff_watch_rx,
            session_stop_rx.clone(),
        );
        let tx = event_tx.clone();
        let mut stop = session_stop_rx.clone();
        tokio::spawn(async move {
            tokio::select! {
                biased;
                _ = stop.changed() => {}
                maybe_udp = udp_upgrade_rx.recv() => {
                    if let Some(new_udp) = maybe_udp {
                        let _ = tx.send(OxSessionEvent::UdpUpgrade(new_udp)).await;
                    }
                }
            }
        });
    }

    // 6. Server GracefulRestartNotice forwarder.
    {
        let tx = event_tx.clone();
        let mut restart_rx = client.graceful_restart_rx();
        let mut stop = session_stop_rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    res = stop.changed() => {
                        if res.is_err() || *stop.borrow() {
                            break;
                        }
                    }
                    res = restart_rx.changed() => {
                        if res.is_err() {
                            break;
                        }
                        let maybe_retry = *restart_rx.borrow();
                        if let Some(retry_ms) = maybe_retry {
                            let _ = tx.send(OxSessionEvent::GracefulRestart(retry_ms)).await;
                            break;
                        }
                    }
                }
            }
        });
    }

    // 7. Server SystemNotice broadcast forwarder.
    {
        let tx = event_tx.clone();
        let mut notice_rx = client.system_notice_rx();
        let mut stop = session_stop_rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    res = stop.changed() => {
                        if res.is_err() || *stop.borrow() {
                            break;
                        }
                    }
                    res = notice_rx.recv() => {
                        match res {
                            Ok(notice) => {
                                if tx.send(OxSessionEvent::SystemNotice(notice)).await.is_err() {
                                    break;
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(skipped)) => {
                                debug!(skipped, "system notice receiver lagged");
                            }
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                }
            }
        });
    }

    // 8. Flaky-link metrics watch forwarder.
    let flaky_rx = client.flaky_metrics();
    let mut last_logged_redundancy = flaky_rx.borrow().redundancy_factor;
    let mut last_logged_high_loss = flaky_rx.borrow().raw_loss_rate >= 0.01;
    let watch_auto_screen_diff = opts.allocate_pty
        && enhance.screen_diff_mode == ScreenDiffMode::Auto
        && client.capabilities().screen_diff;
    if watch_auto_screen_diff || diag::current_level().shows_debug2() {
        let tx = event_tx.clone();
        let mut metrics_rx = flaky_rx.clone();
        let mut stop = session_stop_rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    res = stop.changed() => {
                        if res.is_err() || *stop.borrow() {
                            break;
                        }
                    }
                    res = metrics_rx.changed() => {
                        if res.is_err() {
                            break;
                        }
                        let m = *metrics_rx.borrow();
                        if tx.try_send(OxSessionEvent::FlakyMetrics(m)).is_err()
                            && tx.is_closed()
                        {
                            break;
                        }
                    }
                }
            }
        });
    }

    // 9. Optional KeystrokeChaffScheduler forwarder.
    let chaff_tx = if opts.allocate_pty
        && let Some(cfg) = build_chaff_config(opts.obscure_keystroke_timing)
    {
        let (tx, mut rx) = KeystrokeChaffScheduler::spawn(cfg, 128);
        let ev_tx = event_tx.clone();
        let mut stop = session_stop_rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    res = stop.changed() => {
                        if res.is_err() || *stop.borrow() {
                            break;
                        }
                    }
                    maybe_frame = rx.recv() => {
                        let Some(frame) = maybe_frame else { break; };
                        if ev_tx.send(OxSessionEvent::ChaffFrame(frame)).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });
        Some(tx)
    } else {
        None
    };

    // 10. Periodic 200 ms SessionAck tick (non-blocking try_send).
    {
        let tx = event_tx.clone();
        let mut stop = session_stop_rx.clone();
        tokio::spawn(async move {
            let mut ack_interval = tokio::time::interval(Duration::from_millis(200));
            ack_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    biased;
                    res = stop.changed() => {
                        if res.is_err() || *stop.borrow() {
                            break;
                        }
                    }
                    _ = ack_interval.tick() => {
                        if tx.is_closed() {
                            break;
                        }
                        let _ = tx.try_send(OxSessionEvent::AckTick);
                    }
                }
            }
        });
    }

    let mut last_sent_ack: u64 = *last_acked_offset;
    let mut pending_tab_gen: u64 = 0;
    let mut pending_writes: VecDeque<SessionWriteCmd> = VecDeque::new();

    let describe_disconnect = |err: Option<&OxError>| -> Option<String> {
        if let Some(close) = client.connection().close_reason() {
            Some(format!("QUIC connection closed: {close}"))
        } else {
            err.map(|e| format!("session stream error: {e}"))
        }
    };

    // Enqueue a session write preserving FIFO order and smooth backpressure (so bulk piped
    // uploads like `nix copy`/`scp`/`rsync` pause stdin cleanly when the writer queue fills
    // instead of aborting, while genuine stalls still time out inside `SessionWriter`).
    let enqueue_write = |writer_tx: &mpsc::Sender<SessionWriteCmd>,
                         pending_writes: &mut VecDeque<SessionWriteCmd>,
                         cmd: SessionWriteCmd|
     -> std::result::Result<(), OxError> {
        if pending_writes.is_empty() {
            match writer_tx.try_send(cmd) {
                Ok(()) => Ok(()),
                Err(mpsc::error::TrySendError::Full(cmd)) => {
                    pending_writes.push_back(cmd);
                    Ok(())
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    Err(OxError::Transport("session writer closed".into()))
                }
            }
        } else {
            if writer_tx.is_closed() {
                return Err(OxError::Transport("session writer closed".into()));
            }
            pending_writes.push_back(cmd);
            Ok(())
        }
    };

    let arm_pending_tab_timer = |pending_tab_gen: &mut u64, event_tx: &mpsc::Sender<OxSessionEvent>| {
        *pending_tab_gen = pending_tab_gen.saturating_add(1);
        let gen_id = *pending_tab_gen;
        let tx = event_tx.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            let _ = tx.try_send(OxSessionEvent::PendingTabTimeout(gen_id));
        });
    };

    let request_open_overlay = |enhance: &mut InteractiveEnhanceState,
                                overlay: FloatingOverlay,
                                event_tx: &mpsc::Sender<OxSessionEvent>|
     -> Result<bool> {
        if !enhance.can_render_floating_overlay() {
            return Ok(false);
        }
        if enhance.needs_cpr_for_overlay() && io::stdout().is_terminal() {
            enhance.overlay_cpr_gen = enhance.overlay_cpr_gen.saturating_add(1);
            let gen_id = enhance.overlay_cpr_gen;
            enhance.pending_cpr_overlay = Some(overlay);
            let _ = write_local_stdout(b"\x1b[6n");
            let tx = event_tx.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(35)).await;
                let _ = tx.try_send(OxSessionEvent::OverlayCprTimeout(gen_id));
            });
            return Ok(true);
        }
        enhance.open_floating_overlay(overlay, None)
    };

    // Main session loop: cancel-safe `mpsc` channels + smooth writer backpressure and ZERO inline
    // blocking network writes, so bulk uploads flow at full speed AND `Enter ~.` never hangs!
    loop {
        let can_read_stdin =
            stdin_rx.is_some() && !*stdin_eof_sent && (opts.allocate_pty || pending_writes.is_empty());

        tokio::select! {
            biased;

            // Drain any backpressured writes as soon as the dedicated `SessionWriter` frees a slot.
            permit_res = writer_tx.reserve(), if !pending_writes.is_empty() => {
                match permit_res {
                    Ok(permit) => {
                        if let Some(cmd) = pending_writes.pop_front() {
                            permit.send(cmd);
                        }
                        while let Some(next_cmd) = pending_writes.pop_front() {
                            match writer_tx.try_send(next_cmd) {
                                Ok(()) => {}
                                Err(mpsc::error::TrySendError::Full(cmd)) => {
                                    pending_writes.push_front(cmd);
                                    break;
                                }
                                Err(mpsc::error::TrySendError::Closed(_)) => {
                                    let err = OxError::Transport("session writer closed".into());
                                    if opts.persist_session {
                                        return Ok(OxIoOutcome::ReconnectNeeded {
                                            retry_after: None,
                                            reason: describe_disconnect(Some(&err)),
                                            prefer_tcp_qmux: false,
                                        });
                                    }
                                    return Err(err);
                                }
                            }
                        }
                    }
                    Err(_) => {
                        let err = OxError::Transport("session writer closed".into());
                        if opts.persist_session {
                            return Ok(OxIoOutcome::ReconnectNeeded {
                                retry_after: None,
                                reason: describe_disconnect(Some(&err)),
                                prefer_tcp_qmux: false,
                            });
                        }
                        return Err(err);
                    }
                }
            }

            // Local stdin bytes prioritized first so `Enter ~.` is ALWAYS instantaneous (<1 ms)!
            maybe_in = recv_opt(stdin_rx), if can_read_stdin => {
                match maybe_in {
                    Some(StdinChunk::Data(bytes)) => {
                        if opts.allocate_pty {
                            let clean_bytes = if let Some(ref mut parser) = enhance.apc_stdin_parser
                            {
                                let (clean, ext_msgs) = parser.feed(&bytes);
                                for ext_msg in ext_msgs {
                                    enhance.handle_nested_server_ack(ext_msg).await;
                                }
                                clean
                            } else {
                                bytes
                            };

                            // Route mouse / CPR / dismissal input through active floating overlays
                            // (`~?` modal popup and `~S` draggable live stats HUD).
                            let clean_bytes = if enhance.pending_cpr_overlay.is_some()
                                || enhance.has_active_overlay()
                            {
                                let expect_cpr = enhance.pending_cpr_overlay.is_some();
                                let tokens = enhance.overlay_input.feed(&clean_bytes, expect_cpr);
                                let mut remaining = Vec::new();
                                let mut non_cpr_tokens = Vec::new();
                                for tok in tokens {
                                    match tok {
                                        InputToken::CprReply { row, .. }
                                            if enhance.pending_cpr_overlay.is_some() =>
                                        {
                                            if let Some(ov) = enhance.pending_cpr_overlay.take() {
                                                let _ = enhance.open_floating_overlay(ov, Some(row));
                                            }
                                        }
                                        other => non_cpr_tokens.push(other),
                                    }
                                }

                                match enhance.active_overlay_kind() {
                                    Some(OverlayKind::HelpModal) => {
                                        if should_dismiss_help_modal(&non_cpr_tokens) {
                                            let _ = enhance.dismiss_floating_overlay();
                                            escape_proc.reset_line_start();
                                            if let Some(ctrl) = escape_ctrl {
                                                ctrl.reset_line_start
                                                    .store(true, Ordering::Release);
                                            }
                                        }
                                    }
                                    Some(OverlayKind::StatsHud) => {
                                        for tok in non_cpr_tokens {
                                            match tok {
                                                InputToken::Keys(k) => {
                                                    remaining.extend_from_slice(&k);
                                                }
                                                InputToken::FocusEvent(f) => {
                                                    if enhance
                                                        .screen_decoder
                                                        .as_ref()
                                                        .is_some_and(|d| d.snapshot().modes.focus_in_out)
                                                    {
                                                        remaining.extend_from_slice(&f);
                                                    }
                                                }
                                                InputToken::CprReply { raw, .. } => {
                                                    remaining.extend_from_slice(&raw);
                                                }
                                                InputToken::Mouse(ev) => {
                                                    let rect_and_modes = enhance
                                                        .screen_decoder
                                                        .as_ref()
                                                        .and_then(|d| {
                                                            d.active_overlay_rect_screen()
                                                                .map(|r| (r, d.snapshot().modes))
                                                        });
                                                    if let Some((rect, remote_modes)) =
                                                        rect_and_modes
                                                    {
                                                        match enhance.overlay_drag.route_mouse(
                                                            ev,
                                                            rect,
                                                            remote_modes,
                                                        ) {
                                                            HudMouseAction::Close => {
                                                                let _ = enhance
                                                                    .dismiss_floating_overlay();
                                                            }
                                                            HudMouseAction::MoveTo { col, row } => {
                                                                let _ = enhance
                                                                    .move_floating_overlay(col, row);
                                                            }
                                                            HudMouseAction::Consume => {}
                                                            HudMouseAction::ForwardToRemote(raw) => {
                                                                remaining.extend_from_slice(&raw);
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    None => {
                                        for tok in non_cpr_tokens {
                                            match tok {
                                                InputToken::Keys(k)
                                                | InputToken::FocusEvent(k)
                                                | InputToken::CprReply { raw: k, .. } => {
                                                    remaining.extend_from_slice(&k);
                                                }
                                                InputToken::Mouse(ev) => {
                                                    remaining.extend_from_slice(&ev.raw);
                                                }
                                            }
                                        }
                                    }
                                }
                                remaining
                            } else {
                                clean_bytes
                            };

                            let mut pending_events = VecDeque::from(escape_proc.feed(&clean_bytes));
                            while let Some(ev) = pending_events.pop_front() {
                                match ev {
                                    EscapeEvent::ForwardBytes(data) => {
                                        let mut wire_data = data;
                                        let mut handled_by_readline = false;

                                        let rl_active = enhance
                                            .local_readline
                                            .as_ref()
                                            .is_some_and(LocalReadline::is_active);
                                        if rl_active {
                                            if let Some(ref mut rl) = enhance.local_readline {
                                                let action = rl.handle_input(&wire_data);
                                                let local_render = action.local_render;
                                                let prefetch_hint = action.prefetch_hint;
                                                if action.handled {
                                                    handled_by_readline = true;
                                                    wire_data = action.wire_bytes;
                                                }
                                                if !local_render.is_empty() {
                                                    enhance.write_local_readline_render(&local_render)?;
                                                }
                                                if let Some(hint) = prefetch_hint {
                                                    enqueue_prefetch_hint(&writer_tx, hint);
                                                }
                                                if enhance.has_pending_tab() {
                                                    arm_pending_tab_timer(&mut pending_tab_gen, &event_tx);
                                                } else {
                                                    pending_tab_gen = pending_tab_gen.saturating_add(1);
                                                }
                                            }
                                        } else if let Some(ref mut rl) = enhance.local_readline {
                                            let owned_snap;
                                            let snap_ref = if let Some(ref dec) =
                                                enhance.screen_decoder
                                                && dec.is_initialized()
                                            {
                                                Some(dec.snapshot())
                                            } else if enhance.shell_mirror_has_output
                                                && wire_data.iter().any(|&b| b == b'\r' || b == b'\n')
                                                && let Some(ref mirror) = enhance.shell_mirror
                                            {
                                                owned_snap = mirror.snapshot();
                                                Some(&owned_snap)
                                            } else {
                                                None
                                            };
                                            let _ = rl.observe_passthrough_input(&wire_data, snap_ref);
                                        }

                                        if !handled_by_readline
                                            && !wire_data.is_empty()
                                            && let Some(ref mut pred) = enhance.predictor
                                        {
                                            let m = *flaky_rx.borrow();
                                            let overlay = pred.on_user_input(
                                                *next_input_seq,
                                                &wire_data,
                                                m.srtt_ms,
                                                m.raw_loss_rate,
                                            );
                                            if !overlay.is_empty() {
                                                write_local_stdout(&overlay)?;
                                            }
                                        }

                                        if !wire_data.is_empty() {
                                            if let Some(ref tx) = chaff_tx {
                                                let _ = tx.try_send(wire_data);
                                            } else {
                                                let seq = *next_input_seq;
                                                *next_input_seq = next_input_seq.saturating_add(1);
                                                *bytes_sent = bytes_sent.saturating_add(wire_data.len() as u64);
                                                recent_inputs.push(seq, wire_data.clone());
                                                if let Err(err) = enqueue_write(
                                                    &writer_tx,
                                                    &mut pending_writes,
                                                    SessionWriteCmd::Input {
                                                        seq,
                                                        payload: wire_data,
                                                    },
                                                ) {
                                                    return Ok(OxIoOutcome::ReconnectNeeded {
                                                        retry_after: None,
                                                        reason: describe_disconnect(Some(&err)),
                                                        prefer_tcp_qmux: false,
                                                    });
                                                }
                                            }
                                        }
                                    }
                                    EscapeEvent::Disconnect => {
                                        let _ = write_local_stderr(b"\r\nConnection closed by escape sequence.\r\n");
                                        return Ok(OxIoOutcome::UserDisconnect);
                                    }
                                    EscapeEvent::PrintHelp => {
                                        if enhance.can_render_floating_overlay() {
                                            let overlay = build_help_modal_overlay(
                                                client,
                                                session_id,
                                                opts,
                                                jump_specs,
                                                *current_handoff,
                                                enhance,
                                            );
                                            let _ = request_open_overlay(
                                                enhance,
                                                overlay,
                                                &event_tx,
                                            );
                                        } else {
                                            let mut help = format_escape_help(opts.escape_char);
                                            help.push_str(&format_ox_quic_connection_status(
                                                client,
                                                session_id,
                                                opts,
                                                jump_specs,
                                                *current_handoff,
                                                enhance,
                                            ));
                                            let _ = enhance.write_system_notice_stderr(help.as_bytes());
                                        }
                                    }
                                    EscapeEvent::ToggleStatsOverlay => {
                                        if enhance.active_overlay_kind() == Some(OverlayKind::StatsHud) {
                                            let _ = enhance.dismiss_floating_overlay();
                                        } else if enhance.can_render_floating_overlay() {
                                            let overlay = build_stats_hud_overlay(
                                                client,
                                                session_id,
                                                opts,
                                                jump_specs,
                                                *current_handoff,
                                                enhance,
                                            );
                                            let _ = request_open_overlay(
                                                enhance,
                                                overlay,
                                                &event_tx,
                                            );
                                        } else {
                                            let mut status = format_ox_quic_connection_status(
                                                client,
                                                session_id,
                                                opts,
                                                jump_specs,
                                                *current_handoff,
                                                enhance,
                                            );
                                            status.push_str(
                                                "[oxssh: enable --screen-diff yes or press ~D for draggable floating stats HUD]\r\n",
                                            );
                                            let _ = enhance.write_system_notice_stderr(status.as_bytes());
                                        }
                                    }
                                    EscapeEvent::ToggleScreenDiff => {
                                        let msg = enhance.apply_live_feature_toggle(
                                            EscapeFeature::ScreenDiff,
                                            None,
                                            client.capabilities(),
                                            &writer_tx,
                                            &mut pending_writes,
                                            &mut pending_tab_gen,
                                            *stdin_eof_sent,
                                        );
                                        let _ = enhance.write_system_notice_stderr(msg.as_bytes());
                                    }
                                    EscapeEvent::TogglePredictiveEcho => {
                                        let msg = enhance.apply_live_feature_toggle(
                                            EscapeFeature::PredictiveEcho,
                                            None,
                                            client.capabilities(),
                                            &writer_tx,
                                            &mut pending_writes,
                                            &mut pending_tab_gen,
                                            *stdin_eof_sent,
                                        );
                                        let _ = enhance.write_system_notice_stderr(msg.as_bytes());
                                    }
                                    EscapeEvent::ToggleShellAssist => {
                                        let msg = enhance.apply_live_feature_toggle(
                                            EscapeFeature::ShellAssist,
                                            None,
                                            client.capabilities(),
                                            &writer_tx,
                                            &mut pending_writes,
                                            &mut pending_tab_gen,
                                            *stdin_eof_sent,
                                        );
                                        let _ = enhance.write_system_notice_stderr(msg.as_bytes());
                                    }
                                    EscapeEvent::DisableAllEnhancements => {
                                        let msg = enhance.apply_live_feature_toggle(
                                            EscapeFeature::All,
                                            Some(false),
                                            client.capabilities(),
                                            &writer_tx,
                                            &mut pending_writes,
                                            &mut pending_tab_gen,
                                            *stdin_eof_sent,
                                        );
                                        let _ = enhance.write_system_notice_stderr(msg.as_bytes());
                                    }
                                    EscapeEvent::ListForwards => {
                                        let list = tokio::time::timeout(
                                            Duration::from_secs(2),
                                            forward_registry.list_forwards(),
                                        )
                                        .await
                                        .ok()
                                        .and_then(|r| r.ok())
                                        .unwrap_or_default();
                                        let text = format_active_forwards(&list);
                                        let _ = enhance.write_system_notice_stderr(text.as_bytes());
                                    }
                                    EscapeEvent::Suspend => {
                                        let _ = enhance.dismiss_floating_overlay();
                                        {
                                            let _pause =
                                                escape_ctrl.map(|c| EscapePauseGuard::enter(c));
                                            suspend_client_tty();
                                        }
                                        escape_proc.reset_line_start();
                                        if let Ok(sz) = local_window_size() {
                                            enhance.on_resize(sz);
                                            let _ = writer_tx.try_send(SessionWriteCmd::WindowChange(sz));
                                        }
                                    }
                                    EscapeEvent::OpenCommandLine => {
                                        let _ = enhance.dismiss_floating_overlay();
                                        if let Some((feature, enabled)) = handle_escape_command_line(
                                            stdin_rx,
                                            CommandTarget::Registry(forward_registry),
                                            escape_ctrl,
                                        )
                                        .await
                                        {
                                            if feature == EscapeFeature::StatsOverlay {
                                                let want_on = enabled.unwrap_or(
                                                    enhance.active_overlay_kind()
                                                        != Some(OverlayKind::StatsHud),
                                                );
                                                if want_on {
                                                    if enhance.can_render_floating_overlay() {
                                                        let overlay = build_stats_hud_overlay(
                                                            client,
                                                            session_id,
                                                            opts,
                                                            jump_specs,
                                                            *current_handoff,
                                                            enhance,
                                                        );
                                                        let _ = request_open_overlay(
                                                            enhance,
                                                            overlay,
                                                            &event_tx,
                                                        );
                                                    } else {
                                                        let mut status =
                                                            format_ox_quic_connection_status(
                                                                client,
                                                                session_id,
                                                                opts,
                                                                jump_specs,
                                                                *current_handoff,
                                                                enhance,
                                                            );
                                                        status.push_str(
                                                            "[oxssh: enable --screen-diff yes or press ~D for draggable floating stats HUD]\r\n",
                                                        );
                                                        let _ = enhance.write_system_notice_stderr(
                                                            status.as_bytes(),
                                                        );
                                                    }
                                                } else {
                                                    let _ = enhance.dismiss_floating_overlay();
                                                }
                                            } else {
                                                let msg = enhance.apply_live_feature_toggle(
                                                    feature,
                                                    enabled,
                                                    client.capabilities(),
                                                    &writer_tx,
                                                    &mut pending_writes,
                                                    &mut pending_tab_gen,
                                                    *stdin_eof_sent,
                                                );
                                                let _ = enhance
                                                    .write_system_notice_stderr(msg.as_bytes());
                                            }
                                        }
                                        escape_proc.reset_line_start();
                                    }
                                }
                            }
                        } else {
                            let seq = *next_input_seq;
                            *next_input_seq = next_input_seq.saturating_add(1);
                            *bytes_sent = bytes_sent.saturating_add(bytes.len() as u64);
                            recent_inputs.push(seq, bytes.clone());
                            if let Err(err) = enqueue_write(
                                &writer_tx,
                                &mut pending_writes,
                                SessionWriteCmd::Input { seq, payload: bytes },
                            ) {
                                return Ok(OxIoOutcome::ReconnectNeeded {
                                    retry_after: None,
                                    reason: describe_disconnect(Some(&err)),
                                    prefer_tcp_qmux: false,
                                });
                            }
                        }
                    }
                    Some(StdinChunk::TtyRevoked) => {
                        if opts.allocate_pty && opts.persist_session {
                            return Ok(OxIoOutcome::LocalDetached);
                        }
                        *stdin_eof_sent = true;
                        let _ = enqueue_write(
                            &writer_tx,
                            &mut pending_writes,
                            SessionWriteCmd::Finish,
                        );
                    }
                    Some(StdinChunk::Eof) | None => {
                        *stdin_eof_sent = true;
                        let _ = enqueue_write(
                            &writer_tx,
                            &mut pending_writes,
                            SessionWriteCmd::Finish,
                        );
                    }
                }
            }

            // Terminal resize events (SIGWINCH / Windows size poll).
            maybe_size = recv_opt(resize_rx), if resize_rx.is_some() => {
                if let Some(size) = maybe_size {
                    enhance.on_resize(size);
                    let _ = writer_tx.try_send(SessionWriteCmd::WindowChange(size));
                } else {
                    *resize_rx = None;
                }
            }

            // All session-scoped async events funneled through one unified mpsc channel.
            maybe_ev = event_rx.recv() => {
                let Some(ev) = maybe_ev else {
                    if client.connection().close_reason().is_some() && opts.persist_session {
                        return Ok(OxIoOutcome::ReconnectNeeded {
                            retry_after: None,
                            reason: describe_disconnect(None),
                            prefer_tcp_qmux: false,
                        });
                    }
                    return Ok(OxIoOutcome::Exited(0));
                };

                match ev {
                    OxSessionEvent::SignalDetach => {
                        if opts.persist_session {
                            return Ok(OxIoOutcome::LocalDetached);
                        }
                        return Ok(OxIoOutcome::UserDisconnect);
                    }
                    OxSessionEvent::WriteFailed(err) => {
                        debug!(error = %err, "OxQuic session writer failed");
                        if opts.persist_session {
                            return Ok(OxIoOutcome::ReconnectNeeded {
                                retry_after: None,
                                reason: describe_disconnect(Some(&err)),
                                prefer_tcp_qmux: false,
                            });
                        }
                        return Err(err);
                    }
                    OxSessionEvent::SessionHandoff(h) => {
                        if *current_handoff != Some(h) {
                            *current_handoff = Some(h);
                            handoff_watch_tx.send_replace(*current_handoff);
                        }
                    }
                    OxSessionEvent::UdpStalled => {
                        return Ok(OxIoOutcome::ReconnectNeeded {
                            retry_after: Some(Duration::ZERO),
                            reason: Some("UDP path stalled; failing over to TCP QMUX".into()),
                            prefer_tcp_qmux: true,
                        });
                    }
                    OxSessionEvent::UdpUpgrade(new_udp) => {
                        return Ok(OxIoOutcome::UpgradeTransport(new_udp));
                    }
                    OxSessionEvent::GracefulRestart(retry_ms) => {
                        return Ok(OxIoOutcome::ReconnectNeeded {
                            retry_after: Some(Duration::from_millis(u64::from(retry_ms))),
                            reason: Some("server requested graceful restart".into()),
                            prefer_tcp_qmux: false,
                        });
                    }
                    OxSessionEvent::SystemNotice(notice) => {
                        let formatted = format_system_notice(&opts.host, &notice);
                        let _ = enhance.write_system_notice_stderr(formatted.as_bytes());
                        if notice.kind == SystemNoticeKind::Resume {
                            info!(
                                host = %opts.host,
                                message = %notice.message,
                                "remote host resumed from sleep/hibernate; triggering QUIC keepalive check"
                            );
                            let ping_client = client.clone();
                            let persist = opts.persist_session;
                            tokio::spawn(async move {
                                match tokio::time::timeout(
                                    Duration::from_secs(8),
                                    ping_client.ping(),
                                )
                                .await
                                {
                                    Ok(Ok(rtt)) => {
                                        info!(
                                            rtt_ms = rtt.as_millis() as u64,
                                            "post-resume QUIC keepalive check succeeded"
                                        );
                                    }
                                    Ok(Err(err)) => {
                                        debug!(
                                            error = %err,
                                            "post-resume QUIC keepalive check failed"
                                        );
                                        if persist {
                                            ping_client.close();
                                        }
                                    }
                                    Err(_) => {
                                        debug!("post-resume QUIC keepalive check timed out");
                                        if persist {
                                            ping_client.close();
                                        }
                                    }
                                }
                            });
                        }
                    }
                    OxSessionEvent::FlakyMetrics(m) => {
                        let high_loss = m.raw_loss_rate >= 0.01;
                        if m.redundancy_factor != last_logged_redundancy || high_loss != last_logged_high_loss {
                            last_logged_redundancy = m.redundancy_factor;
                            last_logged_high_loss = high_loss;
                            diag_debug2!(
                                "Flaky-link transition: srtt={:.1}ms, raw_loss={:.2}%, redundancy={}x.",
                                m.srtt_ms,
                                m.raw_loss_rate * 100.0,
                                m.redundancy_factor
                            );
                        }
                        if watch_auto_screen_diff
                            && enhance.screen_diff_mode == ScreenDiffMode::Auto
                            && !enhance.screen_diff_active
                            && !*stdin_eof_sent
                            && (m.srtt_ms >= SCREEN_DIFF_AUTO_RTT_MS
                                || m.raw_loss_rate >= SCREEN_DIFF_AUTO_LOSS_RATE)
                        {
                            if enhance.screen_decoder.is_none() {
                                enhance.screen_decoder = Some(ClientScreenDecoder::new(
                                    local_window_size().unwrap_or_default(),
                                ));
                            }
                            if writer_tx
                                .try_send(SessionWriteCmd::ScreenDiffControl {
                                    enabled: true,
                                    request_full_resync: true,
                                })
                                .is_ok()
                            {
                                enhance.screen_diff_active = true;
                                diag_debug1!(
                                    "ScreenDiff auto-activated (srtt={:.1}ms, loss={:.2}%).",
                                    m.srtt_ms,
                                    m.raw_loss_rate * 100.0
                                );
                                if let Some(ref mut rl) = enhance.local_readline {
                                    rl.set_screen_diff_active(true);
                                }
                            }
                        }
                    }
                    OxSessionEvent::PendingTabTimeout(gen_id) => {
                        if gen_id == pending_tab_gen && enhance.has_pending_tab() {
                            let fallback_wire = enhance.fallback_pending_tab_to_remote()?;
                            if !fallback_wire.is_empty() {
                                let seq = *next_input_seq;
                                *next_input_seq = next_input_seq.saturating_add(1);
                                recent_inputs.push(seq, fallback_wire.clone());
                                if let Err(err) = enqueue_write(
                                    &writer_tx,
                                    &mut pending_writes,
                                    SessionWriteCmd::Input {
                                        seq,
                                        payload: fallback_wire,
                                    },
                                ) {
                                    return Ok(OxIoOutcome::ReconnectNeeded {
                                        retry_after: None,
                                        reason: describe_disconnect(Some(&err)),
                                        prefer_tcp_qmux: false,
                                    });
                                }
                            }
                        }
                    }
                    OxSessionEvent::OverlayCprTimeout(gen_id) => {
                        if gen_id == enhance.overlay_cpr_gen
                            && let Some(ov) = enhance.pending_cpr_overlay.take()
                        {
                            let _ = enhance.open_floating_overlay(ov, None);
                        }
                    }
                    OxSessionEvent::AckTick => {
                        if !*stdin_eof_sent
                            && *last_acked_offset > last_sent_ack
                            && writer_tx
                                .try_send(SessionWriteCmd::Ack(*last_acked_offset))
                                .is_ok()
                        {
                            last_sent_ack = *last_acked_offset;
                        }
                        // Live-refresh RTT / packet-drop / path stats inside any open floating
                        // overlay every ~600 ms with zero flicker (only changed digits repaint).
                        if let Some(kind) = enhance.active_overlay_kind() {
                            enhance.overlay_refresh_ticks =
                                enhance.overlay_refresh_ticks.wrapping_add(1);
                            if enhance.overlay_refresh_ticks.is_multiple_of(3) {
                                let updated = match kind {
                                    OverlayKind::HelpModal => build_help_modal_overlay(
                                        client,
                                        session_id,
                                        opts,
                                        jump_specs,
                                        *current_handoff,
                                        enhance,
                                    ),
                                    OverlayKind::StatsHud => build_stats_hud_overlay(
                                        client,
                                        session_id,
                                        opts,
                                        jump_specs,
                                        *current_handoff,
                                        enhance,
                                    ),
                                };
                                let _ = enhance.update_floating_overlay(updated);
                            }
                        }
                    }
                    OxSessionEvent::ChaffFrame(frame) => match frame {
                        ChaffFrame::Data { payload, .. } => {
                            *bytes_sent = bytes_sent.saturating_add(payload.len() as u64);
                            let seq = *next_input_seq;
                            *next_input_seq = next_input_seq.saturating_add(1);
                            recent_inputs.push(seq, payload.clone());
                            if let Err(err) = enqueue_write(
                                &writer_tx,
                                &mut pending_writes,
                                SessionWriteCmd::Input { seq, payload },
                            ) {
                                return Ok(OxIoOutcome::ReconnectNeeded {
                                    retry_after: None,
                                    reason: describe_disconnect(Some(&err)),
                                    prefer_tcp_qmux: false,
                                });
                            }
                        }
                        ChaffFrame::Chaff { padding } => {
                            let c = client.clone();
                            tokio::spawn(async move {
                                let _ = c.send_keystroke_chaff(padding).await;
                            });
                        }
                    },
                    OxSessionEvent::RemoteMessage(msg) => match msg {
                        Ok(Some(OxMessage::SystemNotice {
                            kind: SystemNoticeKind::General, message, ..
                        })) if opts.allocate_pty && opts.command.is_none() && !opts.is_subsystem => {
                            enhance.write_system_notice_stderr(&format_login_notice(&message))?;
                        }
                        Ok(Some(OxMessage::SessionData {
                            offset,
                            is_stderr,
                            compressed_zstd,
                            payload,
                        })) => {
                            let raw = if compressed_zstd {
                                decompress_output(&payload, MAX_FRAME_BYTES)?
                            } else {
                                payload
                            };
                            let end = offset.saturating_add(raw.len() as u64);
                            if end > *last_acked_offset {
                                let skip = last_acked_offset.saturating_sub(offset) as usize;
                                let slice = &raw[skip.min(raw.len())..];
                                if !slice.is_empty() {
                                    *bytes_received = bytes_received.saturating_add(slice.len() as u64);
                                    if is_stderr {
                                        write_local_stderr(slice)?;
                                    } else {
                                        enhance.on_remote_stdout(slice)?;
                                    }
                                }
                                *last_acked_offset = end;
                                if !*stdin_eof_sent
                                    && last_acked_offset.saturating_sub(last_sent_ack) >= 4096
                                    && writer_tx
                                        .try_send(SessionWriteCmd::Ack(*last_acked_offset))
                                        .is_ok()
                                {
                                    last_sent_ack = *last_acked_offset;
                                }
                            }
                        }
                        Ok(Some(OxMessage::ScreenDiffFrame {
                            offset,
                            compressed_zstd,
                            ansi_diff,
                            ..
                        })) => {
                            let raw = if compressed_zstd {
                                decompress_output(&ansi_diff, MAX_FRAME_BYTES)?
                            } else {
                                ansi_diff
                            };
                            if !enhance.on_screen_diff_bytes(&raw)?
                                && enhance.screen_diff_active
                                && !*stdin_eof_sent
                            {
                                let _ = writer_tx.try_send(SessionWriteCmd::ScreenDiffControl {
                                    enabled: true,
                                    request_full_resync: true,
                                });
                            }
                            if offset > *last_acked_offset {
                                *last_acked_offset = offset;
                                if !*stdin_eof_sent
                                    && last_acked_offset.saturating_sub(last_sent_ack) >= 4096
                                    && writer_tx
                                        .try_send(SessionWriteCmd::Ack(*last_acked_offset))
                                        .is_ok()
                                {
                                    last_sent_ack = *last_acked_offset;
                                }
                            }
                        }
                        Ok(Some(OxMessage::ShellAssistPayload {
                            compressed_zstd,
                            payload,
                        })) => {
                            if enhance.shell_assist_enabled {
                                let raw = if compressed_zstd {
                                    decompress_output(&payload, MAX_FRAME_BYTES)?
                                } else {
                                    payload
                                };
                                if let Some(ext_msg) = decode_shell_assist_payload(&raw) {
                                    let fallback_wire = enhance.on_shell_assist_message(&ext_msg)?;
                                    if !enhance.has_pending_tab() {
                                        pending_tab_gen = pending_tab_gen.saturating_add(1);
                                    }
                                    if !fallback_wire.is_empty() {
                                        let seq = *next_input_seq;
                                        *next_input_seq = next_input_seq.saturating_add(1);
                                        recent_inputs.push(seq, fallback_wire.clone());
                                        if let Err(err) = enqueue_write(
                                            &writer_tx,
                                            &mut pending_writes,
                                            SessionWriteCmd::Input {
                                                seq,
                                                payload: fallback_wire,
                                            },
                                        ) {
                                            return Ok(OxIoOutcome::ReconnectNeeded {
                                                retry_after: None,
                                                reason: describe_disconnect(Some(&err)),
                                                prefer_tcp_qmux: false,
                                            });
                                        }
                                    }
                                }
                            }
                        }
                        Ok(Some(OxMessage::ExitStatus { code })) => {
                            if *last_acked_offset > last_sent_ack {
                                let _ = writer_tx.try_send(SessionWriteCmd::Ack(*last_acked_offset));
                            }
                            return Ok(OxIoOutcome::Exited(code));
                        }
                        Ok(Some(OxMessage::ExitSignal { signal, .. })) => {
                            return Ok(OxIoOutcome::Exited(signal_exit_code(&signal)));
                        }
                        Ok(Some(OxMessage::ErrorNotice { code, message })) => {
                            return Err(OxError::Protocol(format!(
                                "server error ({code}): {message}"
                            )));
                        }
                        Ok(Some(_)) => {}
                        Ok(None) => {
                            if client.connection().close_reason().is_some() && opts.persist_session {
                                return Ok(OxIoOutcome::ReconnectNeeded {
                                    retry_after: None,
                                    reason: describe_disconnect(None),
                                    prefer_tcp_qmux: false,
                                });
                            }
                            return Ok(OxIoOutcome::Exited(0));
                        }
                        Err(e) => {
                            debug!(error = %e, close_reason = ?client.connection().close_reason(), "OxQuic session stream error");
                            if opts.persist_session {
                                return Ok(OxIoOutcome::ReconnectNeeded {
                                    retry_after: None,
                                    reason: describe_disconnect(Some(&e)),
                                    prefer_tcp_qmux: false,
                                });
                            }
                            return Err(e);
                        }
                    },
                }
            }
        }
    }
}

async fn run_ssh2_session(
    client: Ssh2Client,
    jump_specs: &[JumpConnectSpec],
    opts: PrimarySessionOptions,
    forward_registry: ForwardRegistryHandle,
) -> Result<i32> {
    let session_started = Instant::now();
    diag_debug2!(
        "Opening SSHv2 session channel (pty={}).",
        if opts.allocate_pty { "yes" } else { "no" }
    );
    let channel = client.open_session().await?;
    diag_debug1!("Opened SSHv2 session channel {}.", channel.id());

    for (k, v) in &opts.env_vars {
        diag_debug2!("Sending env {}", diag::format_env_for_diag(k, v));
        let _ = channel.set_env(k, v, false).await;
    }
    if opts.forward_agent {
        let _ = channel.request_agent_forwarding(false).await;
    }
    if let Some(ref x11) = opts.x11 {
        let _ = channel
            .request_x11_forwarding(
                x11.single_connection,
                &x11.auth_protocol,
                &x11.auth_cookie,
                x11.screen_number,
                false,
            )
            .await;
    }
    if opts.allocate_pty {
        let term = std::env::var("TERM").unwrap_or_else(|_| "xterm-256color".into());
        let size = local_window_size().unwrap_or_default();
        diag_debug1!("Requesting pty ({}, {}x{}).", term, size.cols, size.rows);
        channel.request_pty(&term, size, &[], true).await?;
    }
    if opts.is_subsystem {
        let sub = opts
            .command
            .as_deref()
            .ok_or_else(|| OxError::Config("subsystem (-s) requires a subsystem name".into()))?;
        diag_debug1!("Sending subsystem: {}", sub);
        channel.request_subsystem(sub, true).await?;
    } else if let Some(ref cmd) = opts.command {
        diag_debug1!("Sending command: {}", diag::command_label(cmd));
        channel.exec(cmd.as_bytes(), true).await?;
    } else {
        diag_debug1!("Entering interactive session.");
        channel.request_shell(true).await?;
    }

    let established_guard = diag::SessionEstablishedGuard::enter();
    let raw_guard = if opts.allocate_pty {
        diag::RawModeDiagGuard::enter()
    } else {
        None
    };

    let (mut reader, writer) = channel.split();
    let (mut stdin_rx, user_disconnect_rx, escape_ctrl) = if opts.stdin_null {
        let (_never_tx, rx) = watch::channel(false);
        (None, rx, None)
    } else {
        let effective_esc = if opts.allocate_pty {
            opts.escape_char
        } else {
            EscapeChar::None
        };
        let handle = spawn_stdin_reader(effective_esc);
        (
            Some(handle.rx),
            handle.user_disconnect_rx,
            Some(handle.escape_ctrl),
        )
    };
    let mut resize_rx = if opts.allocate_pty {
        Some(spawn_resize_watcher())
    } else {
        None
    };

    let close_client = client.clone();
    let race_outcome = race_with_user_disconnect(user_disconnect_rx, async {
        if opts.stdin_null {
            let _ = writer.eof().await;
        }
        let (chaff_tx, mut chaff_rx) = if opts.allocate_pty
            && let Some(cfg) = build_chaff_config(opts.obscure_keystroke_timing)
        {
            let (tx, rx) = KeystrokeChaffScheduler::spawn(cfg, 128);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };

        let mut escape_proc = EscapeProcessor::new(opts.escape_char);
        let mut predictor = build_local_echo_predictor(
            &opts,
            if opts.allocate_pty {
                local_window_size().unwrap_or_default()
            } else {
                WindowSize::default()
            },
        );
        let mut input_seq: u64 = 1;
        let mut exit_code: Option<i32> = None;
        let mut stdin_eof_sent = opts.stdin_null;
        let mut bytes_sent: u64 = 0;
        let mut bytes_received: u64 = 0;

        loop {
            tokio::select! {
                biased;

                // Prioritize local stdin above remote output so `~?`/`~C`/`~P` never starve!
                maybe_in = recv_opt(&mut stdin_rx), if stdin_rx.is_some() && !stdin_eof_sent => {
                    match maybe_in {
                        Some(StdinChunk::Data(bytes)) => {
                            if opts.allocate_pty {
                                for ev in escape_proc.feed(&bytes) {
                                    match ev {
                                        EscapeEvent::ForwardBytes(data) => {
                                            if let Some(ref mut pred) = predictor {
                                                let overlay =
                                                    pred.on_user_input(input_seq, &data, 0.0, 0.0);
                                                input_seq = input_seq.saturating_add(1);
                                                if !overlay.is_empty() {
                                                    write_local_stdout(&overlay)?;
                                                }
                                            }
                                            if let Some(ref tx) = chaff_tx {
                                                let _ = tx.send(data).await;
                                            } else {
                                                bytes_sent = bytes_sent.saturating_add(data.len() as u64);
                                                if writer.write_stdin(data).await.is_err() {
                                                    return Ok(SessionExitOutcome::Exited {
                                                        code: exit_code.unwrap_or(EXIT_CODE_ERROR),
                                                        tx_total: bytes_sent,
                                                        rx_total: bytes_received,
                                                    });
                                                }
                                            }
                                        }
                                        EscapeEvent::Disconnect => {
                                            let _ = write_local_stderr(b"\r\nConnection closed by escape sequence.\r\n");
                                            let _ = tokio::time::timeout(
                                                Duration::from_millis(150),
                                                writer.close(),
                                            )
                                            .await;
                                            return Ok(SessionExitOutcome::UserDisconnect {
                                                already_printed: true,
                                            });
                                        }
                                        EscapeEvent::PrintHelp => {
                                            let mut help = format_escape_help(opts.escape_char);
                                            help.push_str(&format_ssh2_connection_status(
                                                &client,
                                                &opts,
                                                jump_specs,
                                                predictor.is_some(),
                                            ));
                                            let _ = write_local_stderr(help.as_bytes());
                                        }
                                        EscapeEvent::ToggleStatsOverlay => {
                                            let status = format_ssh2_connection_status(
                                                &client,
                                                &opts,
                                                jump_specs,
                                                predictor.is_some(),
                                            );
                                            let _ = write_local_stderr(status.as_bytes());
                                        }
                                        EscapeEvent::ToggleScreenDiff => {
                                            let msg = toggle_predictor_only(
                                                &mut predictor,
                                                &opts,
                                                EscapeFeature::ScreenDiff,
                                                None,
                                            );
                                            let _ = write_local_stderr(msg.as_bytes());
                                        }
                                        EscapeEvent::TogglePredictiveEcho => {
                                            let msg = toggle_predictor_only(
                                                &mut predictor,
                                                &opts,
                                                EscapeFeature::PredictiveEcho,
                                                None,
                                            );
                                            let _ = write_local_stderr(msg.as_bytes());
                                        }
                                        EscapeEvent::ToggleShellAssist => {
                                            let msg = toggle_predictor_only(
                                                &mut predictor,
                                                &opts,
                                                EscapeFeature::ShellAssist,
                                                None,
                                            );
                                            let _ = write_local_stderr(msg.as_bytes());
                                        }
                                        EscapeEvent::DisableAllEnhancements => {
                                            let msg = toggle_predictor_only(
                                                &mut predictor,
                                                &opts,
                                                EscapeFeature::All,
                                                Some(false),
                                            );
                                            let _ = write_local_stderr(msg.as_bytes());
                                        }
                                        EscapeEvent::ListForwards => {
                                            let list = tokio::time::timeout(
                                                Duration::from_secs(2),
                                                forward_registry.list_forwards(),
                                            )
                                            .await
                                            .ok()
                                            .and_then(|r| r.ok())
                                            .unwrap_or_default();
                                            let text = format_active_forwards(&list);
                                            let _ = write_local_stderr(text.as_bytes());
                                        }
                                        EscapeEvent::Suspend => {
                                            {
                                                let _pause = escape_ctrl
                                                    .as_ref()
                                                    .map(|c| EscapePauseGuard::enter(c));
                                                suspend_client_tty();
                                            }
                                            escape_proc.reset_line_start();
                                            if let Ok(sz) = local_window_size() {
                                                if let Some(ref mut pred) = predictor {
                                                    pred.on_resize(sz);
                                                }
                                                let _ = writer.window_change(sz).await;
                                            }
                                        }
                                        EscapeEvent::OpenCommandLine => {
                                            if let Some((feature, enabled)) =
                                                handle_escape_command_line(
                                                    &mut stdin_rx,
                                                    CommandTarget::Registry(&forward_registry),
                                                    escape_ctrl.as_ref(),
                                                )
                                                .await
                                            {
                                                let msg = toggle_predictor_only(
                                                    &mut predictor,
                                                    &opts,
                                                    feature,
                                                    enabled,
                                                );
                                                let _ = write_local_stderr(msg.as_bytes());
                                            }
                                            escape_proc.reset_line_start();
                                        }
                                    }
                                }
                            } else {
                                bytes_sent = bytes_sent.saturating_add(bytes.len() as u64);
                                if writer.write_stdin(bytes).await.is_err() {
                                    return Ok(SessionExitOutcome::Exited {
                                        code: exit_code.unwrap_or(EXIT_CODE_ERROR),
                                        tx_total: bytes_sent,
                                        rx_total: bytes_received,
                                    });
                                }
                            }
                        }
                        Some(StdinChunk::Eof | StdinChunk::TtyRevoked) | None => {
                            stdin_eof_sent = true;
                            let _ = writer.eof().await;
                        }
                    }
                }

                maybe_ev = reader.next_event() => {
                    match maybe_ev {
                        Some(SessionChannelEvent::Stdout(data)) => {
                            bytes_received = bytes_received.saturating_add(data.len() as u64);
                            if let Some(ref mut pred) = predictor {
                                let out = pred.on_server_output(&data);
                                if !out.is_empty() {
                                    write_local_stdout(&out)?;
                                }
                            } else {
                                write_local_stdout(&data)?;
                            }
                        }
                        Some(SessionChannelEvent::Stderr(data)) => {
                            bytes_received = bytes_received.saturating_add(data.len() as u64);
                            write_local_stderr(&data)?;
                        }
                        Some(SessionChannelEvent::ExitStatus(code)) => {
                            exit_code = Some(code as i32);
                        }
                        Some(SessionChannelEvent::ExitSignal { signal, .. }) => {
                            exit_code = Some(signal_exit_code(&russh_sig_name(&signal)));
                        }
                        Some(SessionChannelEvent::Closed) | None => {
                            return Ok::<SessionExitOutcome, OxError>(SessionExitOutcome::Exited {
                                code: exit_code.unwrap_or(0),
                                tx_total: bytes_sent,
                                rx_total: bytes_received,
                            });
                        }
                        _ => {}
                    }
                }

                maybe_frame = recv_opt(&mut chaff_rx), if chaff_rx.is_some() => {
                    let Some(frame) = maybe_frame else {
                        chaff_rx = None;
                        continue;
                    };
                    match frame {
                        ChaffFrame::Data { payload, .. } => {
                            bytes_sent = bytes_sent.saturating_add(payload.len() as u64);
                            if writer.write_stdin(payload).await.is_err() {
                                return Ok(SessionExitOutcome::Exited {
                                    code: exit_code.unwrap_or(EXIT_CODE_ERROR),
                                    tx_total: bytes_sent,
                                    rx_total: bytes_received,
                                });
                            }
                        }
                        ChaffFrame::Chaff { .. } => {
                            let _ = client.send_ping().await;
                        }
                    }
                }

                maybe_size = recv_opt(&mut resize_rx), if resize_rx.is_some() => {
                    if let Some(size) = maybe_size {
                        if let Some(ref mut pred) = predictor {
                            pred.on_resize(size);
                        }
                        let _ = writer.window_change(size).await;
                    } else {
                        resize_rx = None;
                    }
                }
            }
        }
    })
    .await;

    match race_outcome {
        DisconnectRace::UserDisconnect => {
            let _ = write_local_stderr(b"\r\nConnection closed by escape sequence.\r\n");
            close_client.try_disconnect();
            drop(raw_guard);
            drop(established_guard);
            diag_debug1!("Session closed by user escape sequence.");
            Ok(EXIT_CODE_ERROR)
        }
        DisconnectRace::Completed(Ok(SessionExitOutcome::Exited {
            code,
            tx_total,
            rx_total,
        })) => {
            drop(raw_guard);
            drop(established_guard);
            diag_debug1!("Exit status {}", code);
            diag_debug1!(
                "Transferred: sent {}, received {} bytes, in {:.1} seconds",
                tx_total,
                rx_total,
                session_started.elapsed().as_secs_f64()
            );
            Ok(code)
        }
        DisconnectRace::Completed(Ok(SessionExitOutcome::UserDisconnect { already_printed })) => {
            if !already_printed {
                let _ = write_local_stderr(b"\r\nConnection closed by escape sequence.\r\n");
            }
            close_client.try_disconnect();
            drop(raw_guard);
            drop(established_guard);
            diag_debug1!("Session closed by user escape sequence.");
            Ok(EXIT_CODE_ERROR)
        }
        DisconnectRace::Completed(Ok(SessionExitOutcome::LocalDetached)) => {
            drop(raw_guard);
            drop(established_guard);
            Ok(0)
        }
        DisconnectRace::Completed(Err(err)) => {
            drop(raw_guard);
            drop(established_guard);
            Err(err)
        }
    }
}

async fn run_ssh3_session(
    client: std::sync::Arc<Ssh3Client>,
    jump_specs: &[JumpConnectSpec],
    opts: PrimarySessionOptions,
    forward_registry: ForwardRegistryHandle,
) -> Result<i32> {
    let session_started = Instant::now();
    diag_debug2!(
        "Opening SSH3 session stream (pty={}).",
        if opts.allocate_pty { "yes" } else { "no" }
    );
    let session = client.open_session().await?;
    diag_debug1!("Opened SSH3 session stream.");

    for (k, v) in &opts.env_vars {
        diag_debug2!("Sending env {}", diag::format_env_for_diag(k, v));
        let _ = session.set_env(k, v).await;
    }
    if opts.forward_agent {
        let _ = session.request_agent_forwarding().await;
    }
    if opts.allocate_pty {
        let term = std::env::var("TERM").unwrap_or_else(|_| "xterm-256color".into());
        let size = local_window_size().unwrap_or_default();
        diag_debug1!("Requesting pty ({}, {}x{}).", term, size.cols, size.rows);
        session.request_pty(&term, size, Bytes::new()).await?;
    }
    if opts.is_subsystem {
        let sub = opts
            .command
            .as_deref()
            .ok_or_else(|| OxError::Config("subsystem (-s) requires a subsystem name".into()))?;
        diag_debug1!("Sending subsystem: {}", sub);
        session.request_subsystem(sub).await?;
    } else if let Some(ref cmd) = opts.command {
        diag_debug1!("Sending command: {}", diag::command_label(cmd));
        session.request_exec(cmd).await?;
    } else {
        diag_debug1!("Entering interactive session.");
        session.request_shell().await?;
    }

    let established_guard = diag::SessionEstablishedGuard::enter();
    let raw_guard = if opts.allocate_pty {
        diag::RawModeDiagGuard::enter()
    } else {
        None
    };

    let (writer, mut reader) = session.split();
    let (mut stdin_rx, user_disconnect_rx, escape_ctrl) = if opts.stdin_null {
        let (_never_tx, rx) = watch::channel(false);
        (None, rx, None)
    } else {
        let effective_esc = if opts.allocate_pty {
            opts.escape_char
        } else {
            EscapeChar::None
        };
        let handle = spawn_stdin_reader(effective_esc);
        (
            Some(handle.rx),
            handle.user_disconnect_rx,
            Some(handle.escape_ctrl),
        )
    };
    let mut resize_rx = if opts.allocate_pty {
        Some(spawn_resize_watcher())
    } else {
        None
    };

    let close_client = Arc::clone(&client);
    let race_outcome = race_with_user_disconnect(user_disconnect_rx, async {
        if opts.stdin_null {
            let _ = writer.send_eof().await;
        }
        let (chaff_tx, mut chaff_rx) = if opts.allocate_pty
            && let Some(cfg) = build_chaff_config(opts.obscure_keystroke_timing)
        {
            let (tx, rx) = KeystrokeChaffScheduler::spawn(cfg, 128);
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };

        let mut escape_proc = EscapeProcessor::new(opts.escape_char);
        let mut predictor = build_local_echo_predictor(
            &opts,
            if opts.allocate_pty {
                local_window_size().unwrap_or_default()
            } else {
                WindowSize::default()
            },
        );
        let mut input_seq: u64 = 1;
        let mut exit_code: Option<i32> = None;
        let mut stdin_eof_sent = opts.stdin_null;
        let mut bytes_sent: u64 = 0;
        let mut bytes_received: u64 = 0;

        loop {
            tokio::select! {
                biased;

                maybe_in = recv_opt(&mut stdin_rx), if stdin_rx.is_some() && !stdin_eof_sent => {
                    match maybe_in {
                        Some(StdinChunk::Data(bytes)) => {
                            if opts.allocate_pty {
                                for ev in escape_proc.feed(&bytes) {
                                    match ev {
                                        EscapeEvent::ForwardBytes(data) => {
                                            if let Some(ref mut pred) = predictor {
                                                let rtt_ms =
                                                    client.connection().rtt().as_secs_f64() * 1000.0;
                                                let overlay =
                                                    pred.on_user_input(input_seq, &data, rtt_ms, 0.0);
                                                input_seq = input_seq.saturating_add(1);
                                                if !overlay.is_empty() {
                                                    write_local_stdout(&overlay)?;
                                                }
                                            }
                                            if let Some(ref tx) = chaff_tx {
                                                let _ = tx.send(data).await;
                                            } else {
                                                bytes_sent = bytes_sent.saturating_add(data.len() as u64);
                                                if writer.send_stdin(Bytes::from(data)).await.is_err() {
                                                    return Ok(SessionExitOutcome::Exited {
                                                        code: exit_code.unwrap_or(EXIT_CODE_ERROR),
                                                        tx_total: bytes_sent,
                                                        rx_total: bytes_received,
                                                    });
                                                }
                                            }
                                        }
                                        EscapeEvent::Disconnect => {
                                            let _ = write_local_stderr(b"\r\nConnection closed by escape sequence.\r\n");
                                            return Ok(SessionExitOutcome::UserDisconnect {
                                                already_printed: true,
                                            });
                                        }
                                        EscapeEvent::PrintHelp => {
                                            let mut help = format_escape_help(opts.escape_char);
                                            help.push_str(&format_ssh3_connection_status(
                                                &client,
                                                &opts,
                                                jump_specs,
                                                predictor.is_some(),
                                            ));
                                            let _ = write_local_stderr(help.as_bytes());
                                        }
                                        EscapeEvent::ToggleStatsOverlay => {
                                            let status = format_ssh3_connection_status(
                                                &client,
                                                &opts,
                                                jump_specs,
                                                predictor.is_some(),
                                            );
                                            let _ = write_local_stderr(status.as_bytes());
                                        }
                                        EscapeEvent::ToggleScreenDiff => {
                                            let msg = toggle_predictor_only(
                                                &mut predictor,
                                                &opts,
                                                EscapeFeature::ScreenDiff,
                                                None,
                                            );
                                            let _ = write_local_stderr(msg.as_bytes());
                                        }
                                        EscapeEvent::TogglePredictiveEcho => {
                                            let msg = toggle_predictor_only(
                                                &mut predictor,
                                                &opts,
                                                EscapeFeature::PredictiveEcho,
                                                None,
                                            );
                                            let _ = write_local_stderr(msg.as_bytes());
                                        }
                                        EscapeEvent::ToggleShellAssist => {
                                            let msg = toggle_predictor_only(
                                                &mut predictor,
                                                &opts,
                                                EscapeFeature::ShellAssist,
                                                None,
                                            );
                                            let _ = write_local_stderr(msg.as_bytes());
                                        }
                                        EscapeEvent::DisableAllEnhancements => {
                                            let msg = toggle_predictor_only(
                                                &mut predictor,
                                                &opts,
                                                EscapeFeature::All,
                                                Some(false),
                                            );
                                            let _ = write_local_stderr(msg.as_bytes());
                                        }
                                        EscapeEvent::ListForwards => {
                                            let list = tokio::time::timeout(
                                                Duration::from_secs(2),
                                                forward_registry.list_forwards(),
                                            )
                                            .await
                                            .ok()
                                            .and_then(|r| r.ok())
                                            .unwrap_or_default();
                                            let text = format_active_forwards(&list);
                                            let _ = write_local_stderr(text.as_bytes());
                                        }
                                        EscapeEvent::Suspend => {
                                            {
                                                let _pause = escape_ctrl
                                                    .as_ref()
                                                    .map(|c| EscapePauseGuard::enter(c));
                                                suspend_client_tty();
                                            }
                                            escape_proc.reset_line_start();
                                            if let Ok(sz) = local_window_size() {
                                                let _ = writer.window_change(sz).await;
                                            }
                                        }
                                        EscapeEvent::OpenCommandLine => {
                                            if let Some((feature, enabled)) =
                                                handle_escape_command_line(
                                                    &mut stdin_rx,
                                                    CommandTarget::Registry(&forward_registry),
                                                    escape_ctrl.as_ref(),
                                                )
                                                .await
                                            {
                                                let msg = toggle_predictor_only(
                                                    &mut predictor,
                                                    &opts,
                                                    feature,
                                                    enabled,
                                                );
                                                let _ = write_local_stderr(msg.as_bytes());
                                            }
                                            escape_proc.reset_line_start();
                                        }
                                    }
                                }
                            } else {
                                bytes_sent = bytes_sent.saturating_add(bytes.len() as u64);
                                if writer.send_stdin(Bytes::from(bytes)).await.is_err() {
                                    return Ok(SessionExitOutcome::Exited {
                                        code: exit_code.unwrap_or(EXIT_CODE_ERROR),
                                        tx_total: bytes_sent,
                                        rx_total: bytes_received,
                                    });
                                }
                            }
                        }
                        Some(StdinChunk::Eof | StdinChunk::TtyRevoked) | None => {
                            stdin_eof_sent = true;
                            let _ = writer.send_eof().await;
                        }
                    }
                }

                maybe_ev = reader.recv_event() => {
                    match maybe_ev {
                        Some(Ssh3SessionEvent::Stdout(data)) => {
                            bytes_received = bytes_received.saturating_add(data.len() as u64);
                            if let Some(ref mut pred) = predictor {
                                let out = pred.on_server_output(&data);
                                if !out.is_empty() {
                                    write_local_stdout(&out)?;
                                }
                            } else {
                                write_local_stdout(&data)?;
                            }
                        }
                        Some(Ssh3SessionEvent::Stderr(data)) => {
                            bytes_received = bytes_received.saturating_add(data.len() as u64);
                            write_local_stderr(&data)?;
                        }
                        Some(Ssh3SessionEvent::ExitStatus(code)) => {
                            exit_code = Some(code as i32);
                        }
                        Some(Ssh3SessionEvent::ExitSignal { signal_name, .. }) => {
                            exit_code = Some(signal_exit_code(&signal_name));
                        }
                        Some(Ssh3SessionEvent::Eof) | None => {
                            return Ok::<SessionExitOutcome, OxError>(SessionExitOutcome::Exited {
                                code: exit_code.unwrap_or(0),
                                tx_total: bytes_sent,
                                rx_total: bytes_received,
                            });
                        }
                    }
                }

                maybe_frame = recv_opt(&mut chaff_rx), if chaff_rx.is_some() => {
                    let Some(frame) = maybe_frame else {
                        chaff_rx = None;
                        continue;
                    };
                    if let ChaffFrame::Data { payload, .. } = frame {
                        bytes_sent = bytes_sent.saturating_add(payload.len() as u64);
                        if writer.send_stdin(Bytes::from(payload)).await.is_err() {
                            return Ok(SessionExitOutcome::Exited {
                                code: exit_code.unwrap_or(EXIT_CODE_ERROR),
                                tx_total: bytes_sent,
                                rx_total: bytes_received,
                            });
                        }
                    }
                }

                maybe_size = recv_opt(&mut resize_rx), if resize_rx.is_some() => {
                    if let Some(size) = maybe_size {
                        if let Some(ref mut pred) = predictor {
                            pred.on_resize(size);
                        }
                        let _ = writer.window_change(size).await;
                    } else {
                        resize_rx = None;
                    }
                }
            }
        }
    })
    .await;

    match race_outcome {
        DisconnectRace::UserDisconnect => {
            let _ = write_local_stderr(b"\r\nConnection closed by escape sequence.\r\n");
            close_client.close();
            drop(raw_guard);
            drop(established_guard);
            diag_debug1!("Session closed by user escape sequence.");
            Ok(EXIT_CODE_ERROR)
        }
        DisconnectRace::Completed(Ok(SessionExitOutcome::Exited {
            code,
            tx_total,
            rx_total,
        })) => {
            drop(raw_guard);
            drop(established_guard);
            diag_debug1!("Exit status {}", code);
            diag_debug1!(
                "Transferred: sent {}, received {} bytes, in {:.1} seconds",
                tx_total,
                rx_total,
                session_started.elapsed().as_secs_f64()
            );
            Ok(code)
        }
        DisconnectRace::Completed(Ok(SessionExitOutcome::UserDisconnect { already_printed })) => {
            if !already_printed {
                let _ = write_local_stderr(b"\r\nConnection closed by escape sequence.\r\n");
            }
            close_client.close();
            drop(raw_guard);
            drop(established_guard);
            diag_debug1!("Session closed by user escape sequence.");
            Ok(EXIT_CODE_ERROR)
        }
        DisconnectRace::Completed(Ok(SessionExitOutcome::LocalDetached)) => {
            drop(raw_guard);
            drop(established_guard);
            Ok(0)
        }
        DisconnectRace::Completed(Err(err)) => {
            drop(raw_guard);
            drop(established_guard);
            Err(err)
        }
    }
}

async fn run_mux_slave_session(
    ctl_client: ControlClient,
    control_path: &Path,
    resolved: &ResolvedHostConfig,
    req: OpenSessionRequest,
    allocate_pty: bool,
    listener: Option<oxssh_platform::LocalIpcListener>,
) -> Result<i32> {
    let host = resolved.hostname.as_str();
    let escape_char = resolved.escape_char;
    let rich_fd = resolved.rich_transport_fd;
    let session_started = Instant::now();
    for (k, v) in &req.env {
        diag_debug2!("Sending env {}", diag::format_env_for_diag(k, v));
    }
    if let Some(ref pty) = req.pty {
        diag_debug1!(
            "Requesting pty ({}, {}x{}).",
            pty.term,
            pty.size.cols,
            pty.size.rows
        );
    }
    if let Some(ref sub) = req.subsystem {
        diag_debug1!("Sending subsystem: {}", sub);
    } else if let Some(ref cmd) = req.command {
        diag_debug1!("Sending command: {}", diag::command_label(cmd));
    } else {
        diag_debug1!("Entering interactive session.");
    }
    let is_subsystem = req.subsystem.is_some();
    let session = ctl_client.open_session(req).await?;
    let bridge = if session.rich_accepted() {
        let listener = listener.ok_or_else(|| {
            OxError::Protocol("unsolicited rich channel from control master".into())
        })?;
        Some(crate::mux_bulk::bridge(listener, rich_fd).await?)
    } else {
        drop(listener);
        crate::rich::decline(rich_fd).await;
        None
    };
    let stdin_null = resolved.stdin_null || session.rich_accepted();
    let established_guard = diag::SessionEstablishedGuard::enter();
    if is_subsystem && !allocate_pty {
        // Keep both directions live even if the master is blocked writing a
        // response while the SFTP client fills its request pipeline.
        let (mut writer, mut reader) = session.split();
        let upload = async {
            if !stdin_null {
                let mut rx = spawn_stdin_reader(EscapeChar::None).rx;
                while let Some(StdinChunk::Data(bytes)) = rx.recv().await {
                    writer.send_stdin(bytes).await?;
                }
            }
            writer.send_stdin_eof().await
        };
        let download = async {
            use tokio::io::AsyncWriteExt;
            let mut stdout = tokio::io::stdout();
            let mut stderr = tokio::io::stderr();
            let mut code = 0;
            while let Some(frame) = reader.recv().await? {
                match frame {
                    MuxServerFrame::Stdout(data) => {
                        stdout.write_all(&data).await?;
                        stdout.flush().await?;
                    }
                    MuxServerFrame::Stderr(data) => {
                        stderr.write_all(&data).await?;
                        stderr.flush().await?;
                    }
                    MuxServerFrame::ExitStatus { code: c } => code = c,
                    MuxServerFrame::ExitSignal { signal, .. } => code = signal_exit_code(&signal),
                    MuxServerFrame::Error { message } => return Err(OxError::Transport(message)),
                    MuxServerFrame::Eof => return Ok(code),
                }
            }
            Err(OxError::Transport("control master closed during subsystem transfer".into()))
        };
        tokio::pin!(download);
        return tokio::select! {
            result = &mut download => result,
            result = upload => {
                result?;
                download.await
            }
        };
    }
    let (mut writer, mut reader) = session.split();
    let raw_guard = if allocate_pty {
        diag::RawModeDiagGuard::enter()
    } else {
        None
    };

    // Dedicated non-cancelled reader task for mux frames.
    let (srv_tx, mut srv_rx) = mpsc::channel::<Result<Option<MuxServerFrame>>>(128);
    tokio::spawn(async move {
        loop {
            let res = reader.recv().await;
            let stop = matches!(res, Ok(None) | Err(_));
            if srv_tx.send(res).await.is_err() || stop {
                break;
            }
        }
    });

    let (mut stdin_rx, user_disconnect_rx, escape_ctrl) = if stdin_null {
        let (_never_tx, rx) = watch::channel(false);
        (None, rx, None)
    } else {
        let effective_esc = if allocate_pty {
            escape_char
        } else {
            EscapeChar::None
        };
        let handle = spawn_stdin_reader(effective_esc);
        (
            Some(handle.rx),
            handle.user_disconnect_rx,
            Some(handle.escape_ctrl),
        )
    };
    let mut resize_rx = if allocate_pty {
        Some(spawn_resize_watcher())
    } else {
        None
    };

    let race_outcome = race_with_user_disconnect(user_disconnect_rx, async {
        if stdin_null {
            let _ = writer.send_stdin_eof().await;
        }
        let mut escape_proc = EscapeProcessor::new(escape_char);
        let mut exit_code: Option<i32> = None;
        let mut stdin_eof_sent = stdin_null;
        let mut bytes_sent: u64 = 0;
        let mut bytes_received: u64 = 0;

        loop {
            tokio::select! {
                biased;

                maybe_in = recv_opt(&mut stdin_rx), if stdin_rx.is_some() && !stdin_eof_sent => {
                    match maybe_in {
                        Some(StdinChunk::Data(bytes)) => {
                            if allocate_pty {
                                for ev in escape_proc.feed(&bytes) {
                                    match ev {
                                        EscapeEvent::ForwardBytes(data) => {
                                            bytes_sent = bytes_sent.saturating_add(data.len() as u64);
                                            if writer.send_stdin(data).await.is_err() {
                                                return Ok(SessionExitOutcome::Exited {
                                                    code: exit_code.unwrap_or(EXIT_CODE_ERROR),
                                                    tx_total: bytes_sent,
                                                    rx_total: bytes_received,
                                                });
                                            }
                                        }
                                        EscapeEvent::Disconnect => {
                                            let _ = write_local_stderr(b"\r\nConnection closed by escape sequence.\r\n");
                                            let _ = tokio::time::timeout(
                                                Duration::from_millis(150),
                                                writer.close(),
                                            )
                                            .await;
                                            return Ok(SessionExitOutcome::UserDisconnect {
                                                already_printed: true,
                                            });
                                        }
                                        EscapeEvent::PrintHelp => {
                                            let check = tokio::time::timeout(
                                                Duration::from_millis(300),
                                                ctl_client.check(),
                                            )
                                            .await
                                            .ok()
                                            .and_then(|r| r.ok());
                                            let mut help = format_escape_help(escape_char);
                                            help.push_str(&format_mux_slave_connection_status(
                                                host,
                                                control_path,
                                                check.as_ref(),
                                            ));
                                            let _ = write_local_stderr(help.as_bytes());
                                        }
                                        EscapeEvent::ToggleStatsOverlay => {
                                            let check = tokio::time::timeout(
                                                Duration::from_millis(300),
                                                ctl_client.check(),
                                            )
                                            .await
                                            .ok()
                                            .and_then(|r| r.ok());
                                            let status = format_mux_slave_connection_status(
                                                host,
                                                control_path,
                                                check.as_ref(),
                                            );
                                            let _ = write_local_stderr(status.as_bytes());
                                        }
                                        EscapeEvent::ToggleScreenDiff
                                        | EscapeEvent::TogglePredictiveEcho
                                        | EscapeEvent::ToggleShellAssist
                                        | EscapeEvent::DisableAllEnhancements => {
                                            let _ = write_local_stderr(
                                                b"\r\n[oxssh: multiplexed ControlMaster channel already uses raw passthrough]\r\n",
                                            );
                                        }
                                        EscapeEvent::ListForwards => {
                                            let list = tokio::time::timeout(
                                                Duration::from_secs(2),
                                                ctl_client.list_forwards(),
                                            )
                                            .await
                                            .ok()
                                            .and_then(|r| r.ok())
                                            .unwrap_or_default();
                                            let mut out = String::from("Master active forwards:\r\n");
                                            if list.is_empty() {
                                                out = "No active forwarded connections.\r\n".to_owned();
                                            } else {
                                                for item in list {
                                                    out.push_str(&format!(
                                                        "  #{} {} (bound: {})\r\n",
                                                        item.id,
                                                        format_forward_spec(&item.spec),
                                                        item.bound_addr
                                                    ));
                                                }
                                            }
                                            let _ = write_local_stderr(out.as_bytes());
                                        }
                                        EscapeEvent::Suspend => {
                                            {
                                                let _pause = escape_ctrl
                                                    .as_ref()
                                                    .map(|c| EscapePauseGuard::enter(c));
                                                suspend_client_tty();
                                            }
                                            escape_proc.reset_line_start();
                                            if let Ok(sz) = local_window_size() {
                                                let _ = writer.resize(sz).await;
                                            }
                                        }
                                        EscapeEvent::OpenCommandLine => {
                                            if handle_escape_command_line(
                                                &mut stdin_rx,
                                                CommandTarget::ControlClient(&ctl_client),
                                                escape_ctrl.as_ref(),
                                            )
                                            .await
                                            .is_some()
                                            {
                                                let _ = write_local_stderr(
                                                    b"\r\n[oxssh: multiplexed ControlMaster channel already uses raw passthrough]\r\n",
                                                );
                                            }
                                            escape_proc.reset_line_start();
                                        }
                                    }
                                }
                            } else {
                                bytes_sent = bytes_sent.saturating_add(bytes.len() as u64);
                                if writer.send_stdin(bytes).await.is_err() {
                                    return Ok(SessionExitOutcome::Exited {
                                        code: exit_code.unwrap_or(EXIT_CODE_ERROR),
                                        tx_total: bytes_sent,
                                        rx_total: bytes_received,
                                    });
                                }
                            }
                        }
                        Some(StdinChunk::Eof | StdinChunk::TtyRevoked) | None => {
                            stdin_eof_sent = true;
                            let _ = writer.send_stdin_eof().await;
                        }
                    }
                }

                maybe_frame = srv_rx.recv() => {
                    match maybe_frame {
                        Some(Ok(Some(MuxServerFrame::Stdout(data)))) => {
                            bytes_received = bytes_received.saturating_add(data.len() as u64);
                            write_local_stdout(&data)?;
                        }
                        Some(Ok(Some(MuxServerFrame::Stderr(data)))) => {
                            bytes_received = bytes_received.saturating_add(data.len() as u64);
                            write_local_stderr(&data)?;
                        }
                        Some(Ok(Some(MuxServerFrame::ExitStatus { code }))) => {
                            exit_code = Some(code);
                        }
                        Some(Ok(Some(MuxServerFrame::ExitSignal { signal, .. }))) => {
                            exit_code = Some(signal_exit_code(&signal));
                        }
                        Some(Ok(Some(MuxServerFrame::Error { message }))) => {
                            return Err(OxError::Transport(message));
                        }
                        Some(Ok(Some(MuxServerFrame::Eof))) | Some(Ok(None)) | None => {
                            return Ok::<SessionExitOutcome, OxError>(SessionExitOutcome::Exited {
                                code: exit_code.unwrap_or(0),
                                tx_total: bytes_sent,
                                rx_total: bytes_received,
                            });
                        }
                        Some(Err(e)) => {
                            return Err(e);
                        }
                    }
                }

                maybe_size = recv_opt(&mut resize_rx), if resize_rx.is_some() => {
                    if let Some(size) = maybe_size {
                        let _ = writer.resize(size).await;
                    } else {
                        resize_rx = None;
                    }
                }
            }
        }
    })
    .await;

    if let Some(bridge) = bridge
        && matches!(race_outcome, DisconnectRace::Completed(Ok(SessionExitOutcome::Exited { .. })))
    {
        bridge.finish().await?;
    }

    match race_outcome {
        DisconnectRace::UserDisconnect => {
            let _ = write_local_stderr(b"\r\nConnection closed by escape sequence.\r\n");
            drop(raw_guard);
            drop(established_guard);
            diag_debug1!("Session closed by user escape sequence.");
            Ok(EXIT_CODE_ERROR)
        }
        DisconnectRace::Completed(Ok(SessionExitOutcome::Exited {
            code,
            tx_total,
            rx_total,
        })) => {
            drop(raw_guard);
            drop(established_guard);
            diag_debug1!("Exit status {}", code);
            diag_debug1!(
                "Transferred: sent {}, received {} bytes, in {:.1} seconds",
                tx_total,
                rx_total,
                session_started.elapsed().as_secs_f64()
            );
            Ok(code)
        }
        DisconnectRace::Completed(Ok(SessionExitOutcome::UserDisconnect { already_printed })) => {
            if !already_printed {
                let _ = write_local_stderr(b"\r\nConnection closed by escape sequence.\r\n");
            }
            drop(raw_guard);
            drop(established_guard);
            diag_debug1!("Session closed by user escape sequence.");
            Ok(EXIT_CODE_ERROR)
        }
        DisconnectRace::Completed(Ok(SessionExitOutcome::LocalDetached)) => {
            drop(raw_guard);
            drop(established_guard);
            Ok(0)
        }
        DisconnectRace::Completed(Err(err)) => {
            drop(raw_guard);
            drop(established_guard);
            Err(err)
        }
    }
}

// ============================================================================
// `-N` No-Command Forwarding Mode Loop (with OxQuic auto-reconnect)
// ============================================================================

async fn run_no_command_loop(
    _args: &CliArgs,
    resolved: &ResolvedHostConfig,
    base_params: ConnectParams,
    jump_specs: Vec<JumpConnectSpec>,
    transport_watch_tx: watch::Sender<ClientTransport>,
    forward_registry: ForwardRegistryHandle,
    mut master_handle: Option<&mut ControlMasterHandle>,
) -> Result<i32> {
    diag_debug1!("Entering forwarding-only session (-N).");
    let _established_guard = diag::SessionEstablishedGuard::enter();
    let mut ctrl_c = Box::pin(tokio::signal::ctrl_c());

    loop {
        let current = transport_watch_tx.borrow().clone();
        match current {
            ClientTransport::OxQuic(ox) => {
                let mut restart_rx = ox.graceful_restart_rx();
                let mut restart_open = true;
                let mut system_notice_rx = ox.system_notice_rx();
                let mut notice_open = true;
                let conn_closed = ox.connection().closed();
                tokio::pin!(conn_closed);

                let reconnect_delay = loop {
                    tokio::select! {
                        biased;
                        _ = &mut ctrl_c => return Ok(0),
                        _ = async {
                            match master_handle.as_mut() {
                                Some(h) => { let _ = h.wait_exit().await; }
                                None => std::future::pending::<()>().await,
                            }
                        } => return Ok(0),
                        res = system_notice_rx.recv(), if notice_open => {
                            match res {
                                Ok(notice) => {
                                    let formatted = format_system_notice(&resolved.hostname, &notice);
                                    let _ = write_local_stderr(formatted.as_bytes());
                                    if notice.kind == SystemNoticeKind::Resume {
                                        info!(
                                            host = %resolved.hostname,
                                            message = %notice.message,
                                            "remote host resumed from sleep/hibernate; triggering QUIC keepalive check"
                                        );
                                        let ping_ox = ox.clone();
                                        tokio::spawn(async move {
                                            match tokio::time::timeout(
                                                Duration::from_secs(4),
                                                ping_ox.ping(),
                                            )
                                            .await
                                            {
                                                Ok(Ok(_)) => {}
                                                Ok(Err(err)) => {
                                                    warn!(error = %err, "post-resume QUIC keepalive failed");
                                                }
                                                Err(_) => {
                                                    warn!("post-resume QUIC keepalive timed out");
                                                }
                                            }
                                        });
                                    }
                                }
                                Err(broadcast::error::RecvError::Lagged(_)) => {}
                                Err(broadcast::error::RecvError::Closed) => notice_open = false,
                            }
                        }
                        res = restart_rx.changed(), if restart_open => {
                            match res {
                                Ok(()) => {
                                    if let Some(ms) = *restart_rx.borrow() {
                                        break Some(Duration::from_millis(u64::from(ms)));
                                    }
                                }
                                Err(_) => {
                                    restart_open = false;
                                }
                            }
                        }
                        _ = &mut conn_closed => break Some(Duration::from_millis(250)),
                    }
                };

                let Some(mut backoff) = reconnect_delay else {
                    continue;
                };
                let effective_persist_n = if resolved.persist_session_explicit {
                    resolved.persist_session
                } else {
                    true
                };
                if !effective_persist_n {
                    let close = ox
                        .connection()
                        .close_reason()
                        .map(|r| format!("QUIC connection closed: {r}"))
                        .unwrap_or_else(|| "QUIC connection closed".into());
                    return Err(OxError::Transport(close));
                }

                // Auto-reconnect in `-N` forwarding mode and re-establish all forwards.
                loop {
                    tokio::select! {
                        biased;
                        _ = &mut ctrl_c => return Ok(0),
                        _ = tokio::time::sleep(backoff) => {}
                    }
                    let mut reconnect_params = base_params.clone();
                    reconnect_params.handshake_id = None;
                    let res = if jump_specs.is_empty() {
                        HandshakeRacer::connect(reconnect_params).await
                    } else {
                        HandshakeRacer::connect_with_proxy_jump(&jump_specs, reconnect_params).await
                    };
                    match res {
                        Ok(raced) => {
                            let new_t = ClientTransport::from(raced);
                            let _ = transport_watch_tx.send(new_t.clone());
                            let _ = forward_registry.replace_transport(new_t).await;
                            info!("reconnected forwarding transport cleanly");
                            break;
                        }
                        Err(e) => {
                            warn!(error = %e, "forwarding reconnect failed; retrying");
                            backoff = (backoff * 2).min(Duration::from_secs(5));
                        }
                    }
                }
            }
            ClientTransport::Ssh3(s3) => {
                let conn_closed = s3.connection().closed();
                tokio::select! {
                    biased;
                    _ = &mut ctrl_c => return Ok(0),
                    _ = conn_closed => return Ok(0),
                }
            }
            ClientTransport::Ssh2(s2) => {
                let mut poll = tokio::time::interval(Duration::from_millis(250));
                loop {
                    tokio::select! {
                        biased;
                        _ = &mut ctrl_c => return Ok(0),
                        _ = poll.tick() => {
                            if s2.is_closed() {
                                return Ok(0);
                            }
                        }
                    }
                }
            }
        }
    }
}

// ============================================================================
// ControlMaster Lock-Free Backend Adapter (`ChannelMuxBackend`)
// ============================================================================

fn spawn_transport_mux_backend(
    mut rx: mpsc::Receiver<BackendCmd>,
    transport_rx: watch::Receiver<ClientTransport>,
    forwards: ForwardRegistryHandle,
    ram_mb: u32,
    require_pq: bool,
) {
    tokio::spawn(async move {
        while let Some(cmd) = rx.recv().await {
            match cmd {
                BackendCmd::OpenSession { params, reply } => {
                    let transport = transport_rx.borrow().clone();
                    tokio::spawn(async move {
                        let res = open_mux_backend_session(transport, params, ram_mb, require_pq).await;
                        let _ = reply.send(res);
                    });
                }
                BackendCmd::AddForward { spec, reply, .. } => {
                    let fwds = forwards.clone();
                    tokio::spawn(async move {
                        let res = fwds.add_forward(spec).await.map(|e| e.bound_addr);
                        let _ = reply.send(res);
                    });
                }
                BackendCmd::CancelForward { spec, reply, .. } => {
                    let fwds = forwards.clone();
                    tokio::spawn(async move {
                        let res = fwds.cancel_forward(&spec).await;
                        let _ = reply.send(res);
                    });
                }
                BackendCmd::Shutdown => {
                    break;
                }
            }
        }
    });
}

async fn open_mux_backend_session(
    transport: ClientTransport,
    params: oxssh_mux::SessionOpenParams,
    ram_mb: u32,
    require_pq: bool,
) -> Result<BackendSessionIo> {
    let (input_tx, mut input_rx) = mpsc::channel::<SessionInputEvent>(128);
    let (output_tx, output_rx) = mpsc::channel::<SessionOutputEvent>(128);

    match transport {
        ClientTransport::OxQuic(ox) => {
            let login_pty = params.pty.is_some() && params.command.is_none() && params.subsystem.is_none();
            let (mut stream, driver, ipc) =
                crate::mux_bulk::open(&ox, &params, ram_mb, require_pq).await?;
            for (k, v) in &params.env {
                let _ = stream.set_env(k, v).await;
            }
            if let Some(ref pty) = params.pty {
                stream
                    .request_pty(&pty.term, pty.size, pty.modes.clone())
                    .await?;
            }
            if let Some(ref sub) = params.subsystem {
                stream.request_subsystem(sub).await?;
                // Native subsystems switch to raw QUIC bytes after the request.
                let (send, recv) = stream.into_raw_streams();
                return Ok(crate::mux_bulk::subsystem(
                    oxssh_transport::OxByteStream::new(send, recv), driver,
                ));
            } else if let Some(ref cmd) = params.command {
                stream.request_exec(cmd).await?;
                if let (Some(ipc), Some(driver)) = (ipc, driver) {
                    return Ok(crate::mux_bulk::rich(ipc, stream, driver));
                }
            } else {
                stream.request_shell().await?;
            }
            let (mut writer, mut reader) = stream.split();

            tokio::spawn(async move {
                let mut seq = 1u64;
                while let Some(ev) = input_rx.recv().await {
                    match ev {
                        SessionInputEvent::Stdin(data) => {
                            if writer.send_input(seq, data).await.is_err() {
                                break;
                            }
                            seq = seq.saturating_add(1);
                        }
                        SessionInputEvent::StdinEof => {
                            let _ = writer.finish();
                        }
                        SessionInputEvent::Resize(sz) => {
                            let _ = writer.window_change(sz).await;
                        }
                        SessionInputEvent::Signal(sig) => {
                            let _ = writer.send_signal(&sig).await;
                        }
                        SessionInputEvent::Close => {
                            let _ = writer.finish();
                            break;
                        }
                    }
                }
            });

            tokio::spawn(async move {
                loop {
                    match reader.recv_message().await {
                        Ok(Some(OxMessage::SystemNotice {
                            kind: SystemNoticeKind::General, message, ..
                        })) if login_pty => {
                            let ev = SessionOutputEvent::Stderr(format_login_notice(&message));
                            if output_tx.send(ev).await.is_err() {
                                break;
                            }
                        }
                        Ok(Some(OxMessage::SessionData {
                            is_stderr,
                            compressed_zstd,
                            payload,
                            ..
                        })) => {
                            let raw = if compressed_zstd {
                                match decompress_output(&payload, MAX_FRAME_BYTES) {
                                    Ok(d) => d,
                                    Err(e) => {
                                        let _ = output_tx
                                            .send(SessionOutputEvent::Error(e.to_string()))
                                            .await;
                                        break;
                                    }
                                }
                            } else {
                                payload
                            };
                            let ev = if is_stderr {
                                SessionOutputEvent::Stderr(raw)
                            } else {
                                SessionOutputEvent::Stdout(raw)
                            };
                            if output_tx.send(ev).await.is_err() {
                                break;
                            }
                        }
                        Ok(Some(OxMessage::ExitStatus { code })) => {
                            let _ = output_tx.send(SessionOutputEvent::ExitStatus(code)).await;
                        }
                        Ok(Some(OxMessage::ExitSignal {
                            signal,
                            core_dumped,
                            message,
                        })) => {
                            let _ = output_tx
                                .send(SessionOutputEvent::ExitSignal {
                                    signal,
                                    core_dumped,
                                    message,
                                })
                                .await;
                        }
                        Ok(Some(_)) => {}
                        Ok(None) => {
                            let _ = output_tx.send(SessionOutputEvent::Eof).await;
                            break;
                        }
                        Err(e) => {
                            let _ = output_tx
                                .send(SessionOutputEvent::Error(e.to_string()))
                                .await;
                            break;
                        }
                    }
                }
            });
        }

        ClientTransport::Ssh2(s2) => {
            let ch = s2.open_session().await?;
            for (k, v) in &params.env {
                let _ = ch.set_env(k, v, false).await;
            }
            if params.forward_agent {
                let _ = ch.request_agent_forwarding(false).await;
            }
            if let Some(ref pty) = params.pty {
                ch.request_pty(&pty.term, pty.size, &[], true).await?;
            }
            if let Some(ref sub) = params.subsystem {
                ch.request_subsystem(sub, true).await?;
            } else if let Some(ref cmd) = params.command {
                ch.exec(cmd.as_bytes(), true).await?;
            } else {
                ch.request_shell(true).await?;
            }
            let (mut reader, writer) = ch.split();

            tokio::spawn(async move {
                while let Some(ev) = input_rx.recv().await {
                    match ev {
                        SessionInputEvent::Stdin(data) => {
                            if writer.write_stdin(data).await.is_err() {
                                break;
                            }
                        }
                        SessionInputEvent::StdinEof => {
                            let _ = writer.eof().await;
                        }
                        SessionInputEvent::Resize(sz) => {
                            let _ = writer.window_change(sz).await;
                        }
                        SessionInputEvent::Signal(sig) => {
                            let _ = writer.signal(parse_russh_sig(&sig)).await;
                        }
                        SessionInputEvent::Close => {
                            let _ = writer.close().await;
                            break;
                        }
                    }
                }
            });

            tokio::spawn(async move {
                while let Some(ev) = reader.next_event().await {
                    let mapped = match ev {
                        SessionChannelEvent::Stdout(b) => Some(SessionOutputEvent::Stdout(b.to_vec())),
                        SessionChannelEvent::Stderr(b) => Some(SessionOutputEvent::Stderr(b.to_vec())),
                        SessionChannelEvent::ExitStatus(c) => {
                            Some(SessionOutputEvent::ExitStatus(c as i32))
                        }
                        SessionChannelEvent::ExitSignal {
                            signal,
                            core_dumped,
                            error_message,
                            ..
                        } => Some(SessionOutputEvent::ExitSignal {
                            signal: russh_sig_name(&signal),
                            core_dumped,
                            message: error_message,
                        }),
                        SessionChannelEvent::Eof | SessionChannelEvent::Closed => {
                            Some(SessionOutputEvent::Eof)
                        }
                        _ => None,
                    };
                    if let Some(out) = mapped {
                        let is_eof = matches!(out, SessionOutputEvent::Eof);
                        if output_tx.send(out).await.is_err() || is_eof {
                            break;
                        }
                    }
                }
            });
        }

        ClientTransport::Ssh3(s3) => {
            let sess = s3.open_session().await?;
            for (k, v) in &params.env {
                let _ = sess.set_env(k, v).await;
            }
            if params.forward_agent {
                let _ = sess.request_agent_forwarding().await;
            }
            if let Some(ref pty) = params.pty {
                sess.request_pty(&pty.term, pty.size, Bytes::from(pty.modes.clone()))
                    .await?;
            }
            if let Some(ref sub) = params.subsystem {
                sess.request_subsystem(sub).await?;
            } else if let Some(ref cmd) = params.command {
                sess.request_exec(cmd).await?;
            } else {
                sess.request_shell().await?;
            }
            let (writer, mut reader) = sess.split();

            tokio::spawn(async move {
                while let Some(ev) = input_rx.recv().await {
                    match ev {
                        SessionInputEvent::Stdin(data) => {
                            if writer.send_stdin(Bytes::from(data)).await.is_err() {
                                break;
                            }
                        }
                        SessionInputEvent::StdinEof => {
                            let _ = writer.send_eof().await;
                        }
                        SessionInputEvent::Resize(sz) => {
                            let _ = writer.window_change(sz).await;
                        }
                        SessionInputEvent::Signal(sig) => {
                            let _ = writer.send_signal(&sig).await;
                        }
                        SessionInputEvent::Close => {
                            let _ = writer.send_eof().await;
                            break;
                        }
                    }
                }
            });

            tokio::spawn(async move {
                while let Some(ev) = reader.recv_event().await {
                    let out = match ev {
                        Ssh3SessionEvent::Stdout(b) => SessionOutputEvent::Stdout(b.to_vec()),
                        Ssh3SessionEvent::Stderr(b) => SessionOutputEvent::Stderr(b.to_vec()),
                        Ssh3SessionEvent::ExitStatus(c) => SessionOutputEvent::ExitStatus(c as i32),
                        Ssh3SessionEvent::ExitSignal {
                            signal_name,
                            core_dumped,
                            error_message,
                            ..
                        } => SessionOutputEvent::ExitSignal {
                            signal: signal_name,
                            core_dumped,
                            message: error_message,
                        },
                        Ssh3SessionEvent::Eof => SessionOutputEvent::Eof,
                    };
                    let is_eof = matches!(out, SessionOutputEvent::Eof);
                    if output_tx.send(out).await.is_err() || is_eof {
                        break;
                    }
                }
            });
        }
    }

    Ok(BackendSessionIo {
        input_tx,
        output_rx,
        rich_accepted: false,
    })
}

// ============================================================================
// Interactive `~C` Command Prompt, `~^Z` Suspend, Stdin & Resize Watchers
// ============================================================================

enum StdinChunk {
    Data(Vec<u8>),
    Eof,
    TtyRevoked,
}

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

const STDIN_PENDING_QUEUE_MAX: usize = 256;

/// Lock-free coordination between the dedicated OS stdin thread (`oxssh-stdin`) and the
/// async session loop so `~C` / `~^Z` pause emergency `~.` scanning cleanly.
struct StdinEscapeControl {
    paused: AtomicBool,
    reset_line_start: AtomicBool,
}

impl StdinEscapeControl {
    fn new() -> Self {
        Self {
            paused: AtomicBool::new(false),
            reset_line_start: AtomicBool::new(false),
        }
    }
}

/// RAII guard that pauses OS-thread emergency `~.` scanning while `~C` or `~^Z` owns stdin,
/// and resets line-start state automatically on drop.
struct EscapePauseGuard<'a> {
    ctrl: &'a StdinEscapeControl,
}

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

/// Minimal byte-exact OpenSSH start-of-line `<newline><esc>.` scanner executed directly in the
/// dedicated OS stdin reader thread so `Enter ~.` NEVER waits on Tokio scheduling, `select!`,
/// network writes, reconnect timeouts, or `mpsc` backpressure.
#[derive(Debug, Clone, Copy)]
struct EmergencyDisconnectScanner {
    esc: u8,
    at_line_start: bool,
    pending_esc: bool,
}

impl EmergencyDisconnectScanner {
    fn new(esc: u8) -> Self {
        Self {
            esc,
            at_line_start: true,
            pending_esc: false,
        }
    }

    fn reset_line_start(&mut self) {
        self.at_line_start = true;
        self.pending_esc = false;
    }

    /// Feed raw stdin bytes. Returns `true` the instant a valid start-of-line `<esc>.` is seen.
    fn feed(&mut self, bytes: &[u8]) -> bool {
        for &b in bytes {
            if self.pending_esc {
                self.pending_esc = false;
                if b == b'.' {
                    self.at_line_start = true;
                    return true;
                }
                if matches!(b, b'C' | b'#' | 0x1a | b'D' | b'P' | b'H' | b'S' | b'0' | b'?') {
                    self.at_line_start = true;
                } else if b == self.esc {
                    // `~~` forwards one literal escape char and leaves line-start state (`~~.`
                    // must pass through to nested SSH sessions without disconnecting the outer hop).
                    self.at_line_start = false;
                } else {
                    self.at_line_start = matches!(b, b'\r' | b'\n');
                }
                continue;
            }
            if self.at_line_start && b == self.esc {
                self.pending_esc = true;
            } else {
                self.at_line_start = matches!(b, b'\r' | b'\n');
            }
        }
        false
    }
}

/// Handle returned by [`spawn_stdin_reader`]: normal stdin chunks plus an out-of-band,
/// non-blockable `user_disconnect_rx` signal fired directly by the OS stdin reader thread on `~.`.
struct StdinReaderHandle {
    rx: mpsc::Receiver<StdinChunk>,
    user_disconnect_rx: watch::Receiver<bool>,
    escape_ctrl: Arc<StdinEscapeControl>,
}

enum DisconnectRace<T> {
    Completed(T),
    UserDisconnect,
}

/// Unified session exit status returned from the inner future wrapped by [`race_with_user_disconnect`].
enum SessionExitOutcome {
    Exited {
        code: i32,
        tx_total: u64,
        rx_total: u64,
    },
    UserDisconnect {
        already_printed: bool,
    },
    LocalDetached,
}

/// Race any session future against the OS-thread emergency `Enter ~.` signal using direct
/// `poll_fn` (zero `tokio::select!` starvation risk). The emergency signal is always polled first
/// and immediately drops `fut` the instant `user_disconnect_rx` becomes `true`.
async fn race_with_user_disconnect<F, T>(
    mut disconnect_rx: watch::Receiver<bool>,
    fut: F,
) -> DisconnectRace<T>
where
    F: std::future::Future<Output = T>,
{
    if *disconnect_rx.borrow() {
        return DisconnectRace::UserDisconnect;
    }
    let disconnect_fut = async move {
        loop {
            if *disconnect_rx.borrow_and_update() {
                return;
            }
            if disconnect_rx.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    };
    tokio::pin!(disconnect_fut);
    tokio::pin!(fut);
    std::future::poll_fn(|cx| {
        if disconnect_fut.as_mut().poll(cx).is_ready() {
            return Poll::Ready(DisconnectRace::UserDisconnect);
        }
        match fut.as_mut().poll(cx) {
            Poll::Ready(val) => Poll::Ready(DisconnectRace::Completed(val)),
            Poll::Pending => Poll::Pending,
        }
    })
    .await
}

fn spawn_stdin_reader(escape_char: EscapeChar) -> StdinReaderHandle {
    let (tx, rx) = mpsc::channel(64);
    let (user_disconnect_tx, user_disconnect_rx) = watch::channel(false);
    let escape_ctrl = Arc::new(StdinEscapeControl::new());
    let thread_escape_ctrl = Arc::clone(&escape_ctrl);
    let stdin_is_tty = io::stdin().is_terminal();
    let disconnect_chunk = move || {
        if stdin_is_tty {
            StdinChunk::TtyRevoked
        } else {
            StdinChunk::Eof
        }
    };
    std::thread::Builder::new()
        .name("oxssh-stdin".into())
        .spawn(move || {
            #[cfg(unix)]
            let mut stdin = match open_unbuffered_stdin() {
                Ok(file) => file,
                Err(_) => {
                    let _ = tx.blocking_send(disconnect_chunk());
                    return;
                }
            };
            #[cfg(not(unix))]
            let mut stdin = io::stdin();

            let mut buf = vec![0u8; STDIN_READ_CHUNK_BYTES];
            let mut scanner = match escape_char {
                EscapeChar::Char(esc) => Some(EmergencyDisconnectScanner::new(esc)),
                EscapeChar::None => None,
            };

            if let Some(ref mut scanner) = scanner {
                // Interactive PTY mode: NEVER block in `tx.blocking_send(...)`! Keep a bounded
                // local queue so even if the async session task is wedged on a blackholed socket,
                // fd 0 stays continuously polled and `Enter ~.` fires in milliseconds.
                let mut pending: VecDeque<StdinChunk> = VecDeque::new();
                loop {
                    while let Some(chunk) = pending.pop_front() {
                        match tx.try_send(chunk) {
                            Ok(()) => {}
                            Err(mpsc::error::TrySendError::Full(chunk)) => {
                                pending.push_front(chunk);
                                break;
                            }
                            Err(mpsc::error::TrySendError::Closed(_)) => return,
                        }
                    }
                    if tx.is_closed() {
                        break;
                    }
                    let poll_timeout = if pending.is_empty() {
                        Duration::from_millis(50)
                    } else {
                        Duration::from_millis(10)
                    };
                    match poll_stdin_readable(poll_timeout) {
                        Ok(None) => continue,
                        Ok(Some(StdinPollOutcome::Hangup)) | Err(_) => {
                            let _ = tx.try_send(disconnect_chunk());
                            break;
                        }
                        Ok(Some(StdinPollOutcome::Readable)) => {}
                    }
                    match stdin.read(&mut buf) {
                        Ok(0) => {
                            let _ = tx.try_send(StdinChunk::Eof);
                            break;
                        }
                        Ok(n) => {
                            let slice = &buf[..n];
                            if thread_escape_ctrl
                                .reset_line_start
                                .swap(false, Ordering::AcqRel)
                            {
                                scanner.reset_line_start();
                            }
                            if !thread_escape_ctrl.paused.load(Ordering::Acquire)
                                && scanner.feed(slice)
                            {
                                user_disconnect_tx.send_replace(true);
                                break;
                            }
                            let chunk = StdinChunk::Data(slice.to_vec());
                            if pending.is_empty() {
                                match tx.try_send(chunk) {
                                    Ok(()) => {}
                                    Err(mpsc::error::TrySendError::Full(chunk)) => {
                                        pending.push_back(chunk);
                                    }
                                    Err(mpsc::error::TrySendError::Closed(_)) => break,
                                }
                            } else {
                                if pending.len() >= STDIN_PENDING_QUEUE_MAX {
                                    pending.pop_front();
                                }
                                pending.push_back(chunk);
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => {
                            let _ = tx.try_send(disconnect_chunk());
                            break;
                        }
                    }
                }
            } else {
                // Non-PTY / piped binary transfer mode (e.g. `nix copy`, `scp`, `sftp`, `tar`):
                // preserve strict lossless backpressure with zero dropped chunks.
                loop {
                    if tx.is_closed() {
                        break;
                    }
                    match poll_stdin_readable(Duration::from_millis(100)) {
                        Ok(None) => continue,
                        Ok(Some(StdinPollOutcome::Hangup)) => {
                            let _ = tx.blocking_send(disconnect_chunk());
                            break;
                        }
                        Ok(Some(StdinPollOutcome::Readable)) => {}
                        Err(_) => {
                            let _ = tx.blocking_send(disconnect_chunk());
                            break;
                        }
                    }
                    match stdin.read(&mut buf) {
                        Ok(0) => {
                            let _ = tx.blocking_send(StdinChunk::Eof);
                            break;
                        }
                        Ok(n) => {
                            if tx.blocking_send(StdinChunk::Data(buf[..n].to_vec())).is_err() {
                                break;
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => {
                            let _ = tx.blocking_send(disconnect_chunk());
                            break;
                        }
                    }
                }
            }
        })
        .ok();
    StdinReaderHandle {
        rx,
        user_disconnect_rx,
        escape_ctrl,
    }
}

fn format_jump_chain(jump_specs: &[JumpConnectSpec], target_host: &str, target_port: u16) -> Option<String> {
    if jump_specs.is_empty() {
        return None;
    }
    let mut parts: Vec<String> = jump_specs
        .iter()
        .map(|j| format!("{}:{}", j.params.host, j.params.port))
        .collect();
    parts.push(format!("{target_host}:{target_port}"));
    Some(parts.join(" -> "))
}

fn format_transport_kind_label(kind: OxTransportKind, qmux_links: Option<usize>) -> String {
    match kind {
        OxTransportKind::DirectUdp => "direct UDP QUIC".to_owned(),
        OxTransportKind::TcpQmux => match qmux_links {
            Some(n) => format!("TCP QMUX ({n} TCP links)"),
            None => "TCP QMUX".to_owned(),
        },
    }
}

fn format_quic_path_metrics(
    rtt_ms: u64,
    tx_dgrams: u64,
    rx_dgrams: u64,
    lost_pkts: u64,
    raw_loss_rate: Option<f64>,
    redundancy_factor: Option<u8>,
) -> String {
    let mut out = format!("rtt={rtt_ms}ms, tx={tx_dgrams}, rx={rx_dgrams} dgrams");
    if lost_pkts > 0 && tx_dgrams > 0 {
        let pct = (lost_pkts as f64 / tx_dgrams as f64) * 100.0;
        out.push_str(&format!(", drops={lost_pkts} ({pct:.1}%)"));
    } else if lost_pkts > 0 {
        out.push_str(&format!(", drops={lost_pkts}"));
    } else {
        out.push_str(", drops=0");
    }
    if let Some(loss) = raw_loss_rate
        && loss > 0.0005
    {
        out.push_str(&format!(", loss_ewma={:.1}%", loss * 100.0));
    }
    if let Some(rf) = redundancy_factor
        && rf > 1
    {
        out.push_str(&format!(", redundancy={rf}x"));
    }
    out
}

fn format_split_policy(policy: &SplitPolicy) -> String {
    match policy {
        SplitPolicy::Auto => "auto".to_owned(),
        SplitPolicy::FastestOnly => "fastest".to_owned(),
        SplitPolicy::EqualSplit => "equal".to_owned(),
        SplitPolicy::Weighted(_) => "weighted".to_owned(),
    }
}

struct OxConnectionStatusSnapshot {
    host: String,
    port: u16,
    remote_addr: SocketAddr,
    alpn: String,
    direct_holder: bool,
    used_zero_rtt: bool,
    persist_session: bool,
    server_banner: Option<String>,
    jump_chain: Option<String>,
    primary_kind: OxTransportKind,
    primary_qmux_links: Option<usize>,
    primary_rtt_ms: u64,
    primary_tx_dgrams: u64,
    primary_rx_dgrams: u64,
    primary_lost_pkts: u64,
    flaky: FlakyMetrics,
    siblings: Vec<BondedPathInfo>,
    multipath_policy: SplitPolicy,
    handoff: Option<SessionHandoffInfo>,
}

fn format_ox_quic_status_snapshot(snap: &OxConnectionStatusSnapshot) -> String {
    let mut out = String::from("Connection status:\r\n");
    out.push_str(&format!(
        "  Endpoint: {} ({})\r\n",
        snap.host, snap.remote_addr
    ));
    if let Some(ref route) = snap.jump_chain {
        out.push_str(&format!("  ProxyJump route: {route}\r\n"));
    }
    let mode_tag = if snap.direct_holder {
        ", direct session-holder survival"
    } else {
        ""
    };
    out.push_str(&format!(
        "  Protocol: QuicOxSSH (alpn={}{}, 0-RTT={}, persist={})\r\n",
        snap.alpn,
        mode_tag,
        if snap.used_zero_rtt { "yes" } else { "no" },
        if snap.persist_session { "yes" } else { "no" },
    ));
    match snap.server_banner.as_deref().filter(|s| !s.is_empty()) {
        Some(banner) => out.push_str(&format!("  Server supports QuicOxSSH: yes ({banner})\r\n")),
        None => out.push_str("  Server supports QuicOxSSH: yes\r\n"),
    }

    let total_paths = 1 + snap.siblings.len();
    if total_paths > 1 {
        out.push_str(&format!(
            "  Active paths ({total_paths}, multipath policy={}):\r\n",
            format_split_policy(&snap.multipath_policy),
        ));
    } else {
        out.push_str("  Active paths (1):\r\n");
    }

    let primary_label = format_transport_kind_label(snap.primary_kind, snap.primary_qmux_links);
    let primary_metrics = format_quic_path_metrics(
        snap.primary_rtt_ms,
        snap.primary_tx_dgrams,
        snap.primary_rx_dgrams,
        snap.primary_lost_pkts,
        (snap.primary_kind == OxTransportKind::DirectUdp).then_some(snap.flaky.raw_loss_rate),
        (snap.primary_kind == OxTransportKind::DirectUdp).then_some(snap.flaky.redundancy_factor),
    );
    out.push_str(&format!(
        "    - primary: {primary_label} -> {} ({primary_metrics})\r\n",
        snap.remote_addr
    ));

    for sib in &snap.siblings {
        let role = if sib.is_tcp_companion {
            "warm TCP companion"
        } else {
            "multipath"
        };
        let label = format_transport_kind_label(sib.transport_kind, sib.qmux_links);
        let metrics = format_quic_path_metrics(
            sib.rtt_ms,
            sib.tx_datagrams,
            sib.rx_datagrams,
            sib.lost_packets,
            None,
            None,
        );
        out.push_str(&format!(
            "    - sibling #{} ({role}): {label} -> {} ({metrics})\r\n",
            sib.path_id.0, sib.remote_addr
        ));
    }

    if let Some(h) = snap.handoff
        && (h.direct_udp_port != 0 || h.direct_tcp_port != 0)
    {
        let mut ports = Vec::new();
        if h.direct_udp_port != 0 {
            ports.push(format!("UDP :{}", h.direct_udp_port));
        }
        if h.direct_tcp_port != 0 {
            ports.push(format!("TCP :{}", h.direct_tcp_port));
        }
        out.push_str(&format!("  Survival handoff ports: {}\r\n", ports.join(", ")));
    }
    let _ = snap.port;
    out
}

fn build_help_modal_overlay(
    client: &OxQuicClient,
    session_id: SessionId,
    opts: &PrimarySessionOptions,
    jump_specs: &[JumpConnectSpec],
    current_handoff: Option<SessionHandoffInfo>,
    enhance: &InteractiveEnhanceState,
) -> FloatingOverlay {
    let status = format_ox_quic_connection_status(
        client,
        session_id,
        opts,
        jump_specs,
        current_handoff,
        enhance,
    );
    let help = format_escape_help(opts.escape_char);
    let mut lines: Vec<String> = status
        .split('\n')
        .map(|l| l.trim_end_matches('\r').to_owned())
        .filter(|l| !l.is_empty())
        .collect();
    lines.push(String::new());
    for line in help.split('\n') {
        let trimmed = line.trim_end_matches('\r');
        if !trimmed.is_empty() {
            lines.push(trimmed.to_owned());
        }
    }
    FloatingOverlay {
        kind: OverlayKind::HelpModal,
        title: "OxSSH Help & Connection".to_owned(),
        lines,
        footer: Some("Press any key or click [x] to close".to_owned()),
        compact_line: None,
        anchor: None,
    }
}

fn build_stats_hud_overlay(
    client: &OxQuicClient,
    session_id: SessionId,
    opts: &PrimarySessionOptions,
    jump_specs: &[JumpConnectSpec],
    current_handoff: Option<SessionHandoffInfo>,
    enhance: &InteractiveEnhanceState,
) -> FloatingOverlay {
    let conn = client.connection();
    let stats = conn.stats();
    let remote_addr = conn.remote_address();
    let alpn = negotiated_alpn(conn)
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_else(|| "oxssh/1".to_owned());
    let flaky = *client.flaky_metrics().borrow();
    let siblings = client.bonded_sibling_paths();
    let handoff = current_handoff.or_else(|| client.session_handoff(session_id));

    let primary_label = format_transport_kind_label(client.transport_kind(), client.qmux_links());
    let primary_metrics = format_quic_path_metrics(
        stats.path.rtt.as_millis() as u64,
        stats.udp_tx.datagrams,
        stats.udp_rx.datagrams,
        stats.path.lost_packets,
        (client.transport_kind() == OxTransportKind::DirectUdp).then_some(flaky.raw_loss_rate),
        (client.transport_kind() == OxTransportKind::DirectUdp).then_some(flaky.redundancy_factor),
    );

    let mut lines = Vec::new();
    lines.push(format!(
        "Proto: QuicOxSSH ({alpn}, 0-RTT={}, persist={})",
        if client.used_zero_rtt() { "yes" } else { "no" },
        if opts.persist_session { "yes" } else { "no" },
    ));
    lines.push(format!("Peer:  {} ({remote_addr})", opts.host));
    if let Some(route) = format_jump_chain(jump_specs, &opts.host, opts.quic_port) {
        lines.push(format!("Jump:  {route}"));
    }
    let total_paths = 1 + siblings.len();
    if total_paths > 1 {
        lines.push(format!(
            "Paths ({total_paths}, policy={}):",
            format_split_policy(&client.multipath_policy())
        ));
    }
    lines.push(format!("P1: {primary_label} | {primary_metrics}"));
    for (idx, sib) in siblings.iter().enumerate() {
        let role = if sib.is_tcp_companion { "TCP-bk" } else { "MP" };
        let label = format_transport_kind_label(sib.transport_kind, sib.qmux_links);
        let m = format_quic_path_metrics(
            sib.rtt_ms,
            sib.tx_datagrams,
            sib.rx_datagrams,
            sib.lost_packets,
            None,
            None,
        );
        lines.push(format!("P{}({role}): {label} | {m}", idx + 2));
    }
    if let Some(h) = handoff
        && (h.direct_udp_port != 0 || h.direct_tcp_port != 0)
    {
        lines.push(format!(
            "Survival: UDP :{} / TCP :{}",
            h.direct_udp_port, h.direct_tcp_port
        ));
    }
    lines.push(enhance.status_summary().trim_end().to_owned());

    let primary_short = match client.transport_kind() {
        OxTransportKind::DirectUdp => "UDP",
        OxTransportKind::TcpQmux => "QMUX",
    };
    let compact_line = format!(
        "QuicOxSSH {primary_short} {}ms drop:{} paths:{total_paths}",
        stats.path.rtt.as_millis(),
        stats.path.lost_packets,
    );

    FloatingOverlay {
        kind: OverlayKind::StatsHud,
        title: "OxSSH Stats".to_owned(),
        lines,
        footer: Some("Drag to move | [x] or ~S to close".to_owned()),
        compact_line: Some(compact_line),
        anchor: None,
    }
}

fn format_ox_quic_connection_status(
    client: &OxQuicClient,
    session_id: SessionId,
    opts: &PrimarySessionOptions,
    jump_specs: &[JumpConnectSpec],
    current_handoff: Option<SessionHandoffInfo>,
    enhance: &InteractiveEnhanceState,
) -> String {
    let conn = client.connection();
    let stats = conn.stats();
    let alpn = negotiated_alpn(conn)
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_else(|| "oxssh/1".to_owned());
    let snap = OxConnectionStatusSnapshot {
        host: opts.host.clone(),
        port: opts.quic_port,
        remote_addr: conn.remote_address(),
        alpn,
        direct_holder: peer_host_key_binding(conn).is_err(),
        used_zero_rtt: client.used_zero_rtt(),
        persist_session: opts.persist_session,
        server_banner: client.server_banner().map(str::to_owned),
        jump_chain: format_jump_chain(jump_specs, &opts.host, opts.quic_port),
        primary_kind: client.transport_kind(),
        primary_qmux_links: client.qmux_links(),
        primary_rtt_ms: stats.path.rtt.as_millis() as u64,
        primary_tx_dgrams: stats.udp_tx.datagrams,
        primary_rx_dgrams: stats.udp_rx.datagrams,
        primary_lost_pkts: stats.path.lost_packets,
        flaky: *client.flaky_metrics().borrow(),
        siblings: client.bonded_sibling_paths(),
        multipath_policy: client.multipath_policy(),
        handoff: current_handoff.or_else(|| client.session_handoff(session_id)),
    };
    let mut out = format_ox_quic_status_snapshot(&snap);
    out.push_str(&enhance.status_summary());
    out
}

fn format_ssh2_status_details(
    host: &str,
    peer_addr: Option<SocketAddr>,
    jump_chain: Option<&str>,
    remote_sshid: Option<&str>,
    kex_summary: Option<(&str, &str, bool)>,
    predict_mode: PredictiveEchoConfigMode,
    predictor_active: bool,
) -> String {
    let mut out = String::from("Connection status:\r\n");
    match peer_addr {
        Some(addr) => out.push_str(&format!("  Endpoint: {host} ({addr})\r\n")),
        None => out.push_str(&format!("  Endpoint: {host} (stream/ProxyCommand)\r\n")),
    }
    if let Some(route) = jump_chain {
        out.push_str(&format!("  ProxyJump route: {route}\r\n"));
    }
    match kex_summary {
        Some((kex, cipher, is_pq)) => out.push_str(&format!(
            "  Protocol: SSHv2 over TCP (kex={kex}, cipher={cipher}, PQ={})\r\n",
            if is_pq { "yes" } else { "no" },
        )),
        None => out.push_str("  Protocol: SSHv2 over TCP\r\n"),
    }
    match remote_sshid.filter(|s| !s.is_empty()) {
        Some(banner) if banner.to_ascii_lowercase().contains("oxssh") => {
            out.push_str(&format!(
                "  Server supports QuicOxSSH: yes (banner: {banner}; currently connected via SSHv2/TCP)\r\n"
            ));
        }
        Some(banner) => {
            out.push_str(&format!(
                "  Server supports QuicOxSSH: no (banner: {banner})\r\n"
            ));
        }
        None => out.push_str("  Server supports QuicOxSSH: unknown\r\n"),
    }
    let path_desc = match peer_addr {
        Some(addr) => format!("TCP -> {addr} (kernel TCP retransmission; no QUIC UDP drop counters)"),
        None => "stream/ProxyCommand (no QUIC UDP drop counters)".to_owned(),
    };
    out.push_str(&format!("  Active paths (1):\r\n    - primary: {path_desc}\r\n"));
    let pred = if predictor_active {
        match predict_mode {
            PredictiveEchoConfigMode::Auto => "auto",
            PredictiveEchoConfigMode::Yes => "on",
            PredictiveEchoConfigMode::No => "off",
        }
    } else {
        "off"
    };
    out.push_str(&format!(
        "Active terminal features: screen-diff=off (SSHv2), predict={pred}, shell-assist=off (SSHv2)\r\n"
    ));
    out
}

fn format_ssh2_connection_status(
    client: &Ssh2Client,
    opts: &PrimarySessionOptions,
    jump_specs: &[JumpConnectSpec],
    predictor_active: bool,
) -> String {
    let info = client.connection_info();
    let peer_addr = client.peer_addr();
    let jump_chain = format_jump_chain(
        jump_specs,
        &opts.host,
        peer_addr.map(|a| a.port()).unwrap_or(22),
    );
    let kex_summary = info.as_ref().map(|i| {
        (
            i.negotiated.kex.as_str(),
            i.negotiated.client_to_server_cipher.as_str(),
            i.negotiated.is_post_quantum,
        )
    });
    format_ssh2_status_details(
        &opts.host,
        peer_addr,
        jump_chain.as_deref(),
        info.as_ref().and_then(|i| i.remote_sshid.as_deref()),
        kex_summary,
        opts.predictive_echo,
        predictor_active,
    )
}

fn format_ssh3_connection_status(
    client: &Ssh3Client,
    opts: &PrimarySessionOptions,
    jump_specs: &[JumpConnectSpec],
    predictor_active: bool,
) -> String {
    let conn = client.connection();
    let remote_addr = conn.remote_address();
    let stats = conn.stats();
    let mut out = String::from("Connection status:\r\n");
    out.push_str(&format!("  Endpoint: {} ({remote_addr})\r\n", opts.host));
    if let Some(route) = format_jump_chain(jump_specs, &opts.host, remote_addr.port()) {
        out.push_str(&format!("  ProxyJump route: {route}\r\n"));
    }
    out.push_str("  Protocol: SSH3 (HTTP/3 over UDP QUIC)\r\n");
    out.push_str("  Server supports QuicOxSSH: unknown (connected via SSH3/h3)\r\n");
    let metrics = format_quic_path_metrics(
        stats.path.rtt.as_millis() as u64,
        stats.udp_tx.datagrams,
        stats.udp_rx.datagrams,
        stats.path.lost_packets,
        None,
        None,
    );
    out.push_str(&format!(
        "  Active paths (1):\r\n    - primary: direct UDP QUIC (SSH3/h3) -> {remote_addr} ({metrics})\r\n"
    ));
    let pred = if predictor_active {
        match opts.predictive_echo {
            PredictiveEchoConfigMode::Auto => "auto",
            PredictiveEchoConfigMode::Yes => "on",
            PredictiveEchoConfigMode::No => "off",
        }
    } else {
        "off"
    };
    out.push_str(&format!(
        "Active terminal features: screen-diff=off (SSH3), predict={pred}, shell-assist=off (SSH3)\r\n"
    ));
    out
}

fn format_mux_slave_connection_status(
    host: &str,
    control_path: &Path,
    check: Option<&MasterCheckInfo>,
) -> String {
    let mut out = String::from("Connection status:\r\n");
    out.push_str(&format!(
        "  Endpoint: {host} (multiplexed via ControlMaster {})\r\n",
        control_path.display()
    ));
    match check {
        Some(info) => out.push_str(&format!(
            "  Protocol: ControlMaster mux channel (master PID {}, sessions={}, forwards={})\r\n",
            info.master_pid, info.active_sessions, info.forwards
        )),
        None => out.push_str("  Protocol: ControlMaster mux channel\r\n"),
    }
    out.push_str("  Server supports QuicOxSSH: managed by primary ControlMaster connection\r\n");
    out.push_str(&format!(
        "  Active paths (1):\r\n    - primary: local IPC -> {}\r\n",
        control_path.display()
    ));
    out.push_str("Active terminal features: raw passthrough (ControlMaster channel)\r\n");
    out
}

fn spawn_resize_watcher() -> mpsc::Receiver<WindowSize> {
    let (tx, rx) = mpsc::channel(16);

    #[cfg(unix)]
    {
        tokio::spawn(async move {
            let Ok(mut sig) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::window_change())
            else {
                return;
            };
            while sig.recv().await.is_some() {
                if let Ok(size) = local_window_size()
                    && tx.send(size).await.is_err()
                {
                    break;
                }
            }
        });
    }

    #[cfg(not(unix))]
    {
        tokio::spawn(async move {
            let mut last = local_window_size().ok();
            let mut ticker = tokio::time::interval(Duration::from_millis(200));
            loop {
                ticker.tick().await;
                if let Ok(now) = local_window_size() {
                    if last != Some(now) {
                        last = Some(now);
                        if tx.send(now).await.is_err() {
                            break;
                        }
                    }
                }
                if tx.is_closed() {
                    break;
                }
            }
        });
    }

    rx
}

enum CommandTarget<'a> {
    Registry(&'a ForwardRegistryHandle),
    ControlClient(&'a ControlClient),
}

async fn handle_escape_command_line(
    stdin_rx: &mut Option<mpsc::Receiver<StdinChunk>>,
    target: CommandTarget<'_>,
    escape_ctrl: Option<&Arc<StdinEscapeControl>>,
) -> Option<(EscapeFeature, Option<bool>)> {
    let pause_guard = escape_ctrl.map(|c| EscapePauseGuard::enter(c));
    let _ = crossterm::terminal::disable_raw_mode();
    diag::set_raw_mode_active(false);
    let _ = write_local_stderr(b"\r\noxssh> ");

    let mut line = Vec::new();
    if let Some(rx) = stdin_rx.as_mut() {
        'read_line: while let Some(chunk) = rx.recv().await {
            match chunk {
                StdinChunk::Data(bytes) => {
                    for b in bytes {
                        match b {
                            b'\r' | b'\n' => break 'read_line,
                            0x03 | 0x04 => {
                                line.clear();
                                break 'read_line;
                            }
                            0x7f | 0x08 => {
                                line.pop();
                            }
                            other => line.push(other),
                        }
                    }
                }
                StdinChunk::Eof | StdinChunk::TtyRevoked => break,
            }
        }
    }
    // Re-arm OS-thread emergency `~.` before executing any potentially slow forward RPC!
    drop(pause_guard);

    let mut feature_action: Option<(EscapeFeature, Option<bool>)> = None;
    let line_str = String::from_utf8_lossy(&line);
    match parse_escape_command(&line_str) {
        Ok(EscapeCommand::Noop) => {}
        Ok(EscapeCommand::Help) => {
            let _ = write_local_stderr(format_command_line_help().as_bytes());
        }
        Ok(EscapeCommand::SetFeature { feature, enabled }) => {
            feature_action = Some((feature, enabled));
        }
        Ok(EscapeCommand::AddForward(spec)) => {
            let res = match target {
                CommandTarget::Registry(reg) => {
                    reg.add_forward(spec).await.map(|e| e.bound_addr)
                }
                CommandTarget::ControlClient(ctl) => {
                    ctl.add_forward(spec).await.map(|e| e.bound_addr)
                }
            };
            match res {
                Ok(bound) => {
                    let msg = format!("Forwarding port ({bound}).\r\n");
                    let _ = write_local_stderr(msg.as_bytes());
                }
                Err(e) => {
                    let msg = format!("Port forwarding failed: {e}\r\n");
                    let _ = write_local_stderr(msg.as_bytes());
                }
            }
        }
        Ok(EscapeCommand::CancelForward(cancel_target)) => {
            let res = match target {
                CommandTarget::Registry(reg) => reg
                    .cancel_by_target(&cancel_target)
                    .await
                    .map(|s| format_forward_spec(&s)),
                CommandTarget::ControlClient(ctl) => {
                    let maybe_spec = match cancel_target {
                        crate::escape::CancelTarget::ExactSpec(s) => Some(s),
                        other => ctl
                            .list_forwards()
                            .await
                            .ok()
                            .and_then(|list| {
                                list.into_iter()
                                    .find(|f| match_cancel_for_mux(&f.spec, &other))
                                    .map(|f| f.spec)
                            }),
                    };
                    match maybe_spec {
                        Some(s) => {
                            let desc = format_forward_spec(&s);
                            ctl.cancel_forward(s).await.map(|()| desc)
                        }
                        None => Err(OxError::Config("no matching active forward on master".into())),
                    }
                }
            };
            match res {
                Ok(desc) => {
                    let msg = format!("Canceled forwarding ({desc}).\r\n");
                    let _ = write_local_stderr(msg.as_bytes());
                }
                Err(e) => {
                    let msg = format!("Cancel forwarding failed: {e}\r\n");
                    let _ = write_local_stderr(msg.as_bytes());
                }
            }
        }
        Err(e) => {
            let msg = format!("{e}\r\n");
            let _ = write_local_stderr(msg.as_bytes());
        }
    }

    let _ = crossterm::terminal::enable_raw_mode();
    diag::set_raw_mode_active(true);
    feature_action
}

fn match_cancel_for_mux(spec: &ForwardSpec, target: &crate::escape::CancelTarget) -> bool {
    match target {
        crate::escape::CancelTarget::ExactSpec(s) => spec == s,
        crate::escape::CancelTarget::LocalBind(ep) => {
            matches!(spec, ForwardSpec::Local { bind, .. } if bind == ep)
        }
        crate::escape::CancelTarget::RemoteBind(ep) => {
            matches!(spec, ForwardSpec::Remote { bind, .. } if bind == ep)
        }
        crate::escape::CancelTarget::DynamicBind { bind_port, .. } => {
            matches!(spec, ForwardSpec::DynamicSocks { bind_port: p, .. } if p == bind_port)
        }
    }
}

/// Suspend the local client process on Unix (`~^Z` -> `SIGTSTP`) safely with zero `unsafe`.
fn suspend_client_tty() {
    let _ = crossterm::terminal::disable_raw_mode();
    diag::set_raw_mode_active(false);
    let _ = write_local_stderr(b"\r\n[suspend oxssh]\r\n");
    #[cfg(unix)]
    {
        let pid = std::process::id().to_string();
        let _ = std::process::Command::new("kill")
            .args(["-TSTP", &pid])
            .status();
    }
    let _ = crossterm::terminal::enable_raw_mode();
    diag::set_raw_mode_active(true);
}

enum BackoffWaitOutcome {
    Elapsed,
    UserDisconnect,
    LocalDetached,
}

enum AttemptWaitOutcome<T> {
    Finished(Result<T>),
    UserDisconnect,
    LocalDetached,
}

fn check_local_cancel_chunk(
    chunk: Option<StdinChunk>,
    escape_proc: &mut EscapeProcessor,
    allocate_pty: bool,
    persist_session: bool,
) -> Option<BackoffWaitOutcome> {
    match chunk {
        Some(StdinChunk::Data(bytes)) => {
            if allocate_pty {
                for ev in escape_proc.feed(&bytes) {
                    if matches!(ev, EscapeEvent::Disconnect) {
                        let _ = write_local_stderr(b"\r\nConnection closed by escape sequence.\r\n");
                        return Some(BackoffWaitOutcome::UserDisconnect);
                    }
                }
            } else if bytes.contains(&0x03) {
                return Some(BackoffWaitOutcome::UserDisconnect);
            }
            None
        }
        Some(StdinChunk::TtyRevoked) => {
            if allocate_pty && persist_session {
                Some(BackoffWaitOutcome::LocalDetached)
            } else {
                Some(BackoffWaitOutcome::UserDisconnect)
            }
        }
        _ => None,
    }
}

async fn wait_reconnect_backoff(
    delay: Duration,
    stdin_rx: &mut Option<mpsc::Receiver<StdinChunk>>,
    escape_proc: &mut EscapeProcessor,
    allocate_pty: bool,
    persist_session: bool,
) -> BackoffWaitOutcome {
    let sleep = tokio::time::sleep(delay);
    tokio::pin!(sleep);
    #[cfg(unix)]
    let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok();
    #[cfg(unix)]
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();

    loop {
        #[cfg(unix)]
        let sig_fut = async {
            match (sighup.as_mut(), sigterm.as_mut()) {
                (Some(h), Some(t)) => {
                    tokio::select! {
                        _ = h.recv() => {}
                        _ = t.recv() => {}
                    }
                }
                (Some(h), None) => {
                    let _ = h.recv().await;
                }
                (None, Some(t)) => {
                    let _ = t.recv().await;
                }
                (None, None) => std::future::pending::<()>().await,
            }
        };
        #[cfg(not(unix))]
        let sig_fut = std::future::pending::<()>();

        tokio::select! {
            biased;
            _ = sig_fut => {
                return if persist_session {
                    BackoffWaitOutcome::LocalDetached
                } else {
                    BackoffWaitOutcome::UserDisconnect
                };
            }
            maybe_in = recv_opt(stdin_rx), if stdin_rx.is_some() => {
                if matches!(maybe_in, None | Some(StdinChunk::Eof)) {
                    *stdin_rx = None;
                    continue;
                }
                if let Some(cancel) = check_local_cancel_chunk(maybe_in, escape_proc, allocate_pty, persist_session) {
                    return cancel;
                }
            }
            _ = &mut sleep => return BackoffWaitOutcome::Elapsed,
        }
    }
}

async fn wait_reconnect_attempt_or_cancel<T>(
    mut res_rx: oneshot::Receiver<Result<T>>,
    _dial_task: &tokio::task::JoinHandle<()>,
    stdin_rx: &mut Option<mpsc::Receiver<StdinChunk>>,
    escape_proc: &mut EscapeProcessor,
    allocate_pty: bool,
    persist_session: bool,
) -> AttemptWaitOutcome<T> {
    #[cfg(unix)]
    let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok();
    #[cfg(unix)]
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();

    loop {
        #[cfg(unix)]
        let sig_fut = async {
            match (sighup.as_mut(), sigterm.as_mut()) {
                (Some(h), Some(t)) => {
                    tokio::select! {
                        _ = h.recv() => {}
                        _ = t.recv() => {}
                    }
                }
                (Some(h), None) => {
                    let _ = h.recv().await;
                }
                (None, Some(t)) => {
                    let _ = t.recv().await;
                }
                (None, None) => std::future::pending::<()>().await,
            }
        };
        #[cfg(not(unix))]
        let sig_fut = std::future::pending::<()>();

        tokio::select! {
            biased;
            _ = sig_fut => {
                return if persist_session {
                    AttemptWaitOutcome::LocalDetached
                } else {
                    AttemptWaitOutcome::UserDisconnect
                };
            }
            maybe_in = recv_opt(stdin_rx), if stdin_rx.is_some() => {
                if matches!(maybe_in, None | Some(StdinChunk::Eof)) {
                    *stdin_rx = None;
                    continue;
                }
                match check_local_cancel_chunk(maybe_in, escape_proc, allocate_pty, persist_session) {
                    Some(BackoffWaitOutcome::UserDisconnect) => {
                        return AttemptWaitOutcome::UserDisconnect;
                    }
                    Some(BackoffWaitOutcome::LocalDetached) => {
                        return AttemptWaitOutcome::LocalDetached;
                    }
                    _ => {}
                }
            }
            res = &mut res_rx => {
                return AttemptWaitOutcome::Finished(res.unwrap_or_else(|_| {
                    Err(OxError::Transport("reconnect attempt task aborted".into()))
                }));
            }
        }
    }
}

// ============================================================================
// Forward-Secret Single-Use 0-RTT Challenge Vault Replenishment & Sealing
// ============================================================================

/// Minimum unused single-use 0-RTT challenges before triggering background replenishment.
const ZERO_RTT_VAULT_LOW_WATERMARK: usize = 4;
/// Number of fresh single-use 0-RTT challenges requested per replenishment batch.
const ZERO_RTT_VAULT_REPLENISH_COUNT: u8 = 16;
/// Maximum cached single-use challenges kept per host in the local sealed vault.
const ZERO_RTT_VAULT_MAX_PER_HOST: usize = 32;

/// Best-effort background replenishment of the sealed forward-secret single-use 0-RTT
/// challenge vault after a successful `oxssh/1` connection.
fn spawn_zero_rtt_vault_replenish(client: OxQuicClient, resolved: ResolvedHostConfig) {
    tokio::spawn(async move {
        if let Err(e) = replenish_zero_rtt_vault_once(&client, &resolved).await {
            debug!(error = %e, "0-RTT challenge vault replenishment skipped");
        }
    });
}

async fn replenish_zero_rtt_vault_once(
    client: &OxQuicClient,
    resolved: &ResolvedHostConfig,
) -> Result<()> {
    let Some(server_x25519_pub) = client.server_x25519_pub() else {
        return Ok(());
    };
    let host_fp = peer_host_key_binding(client.connection())?.fingerprint_sha256;
    let config_dir = paths::config_dir();

    let (unused_before, needs_replenish, device_binding, backend_name) = {
        let vault = ClientChallengeVault::open_default(&config_dir)?;
        let unused = vault.unused_count(&host_fp);
        (
            unused,
            unused < ZERO_RTT_VAULT_LOW_WATERMARK,
            vault.device_binding_for_host(&host_fp),
            vault.backend_name().to_owned(),
        )
    };
    diag_debug2!(
        "0-RTT challenge vault ({}): {} unused challenge(s) for {}.",
        backend_name,
        unused_before,
        host_fp
    );
    if !needs_replenish {
        return Ok(());
    }

    let (resp_fp, wire_challenges) = client
        .request_zero_rtt_challenges(device_binding, ZERO_RTT_VAULT_REPLENISH_COUNT)
        .await?;
    if wire_challenges.is_empty() {
        return Ok(());
    }
    let effective_fp = if resp_fp.is_empty() { host_fp } else { resp_fp };
    let issued: Vec<IssuedChallenge> = wire_challenges.into_iter().map(IssuedChallenge::from).collect();

    // If an unencrypted local Ed25519 identity file is present, seal challenge secrets directly
    // to that Ed25519 public key; otherwise store under the OS VaultSealer (TPM2/Keychain/DPAPI/0600).
    let local_ed25519_pub = find_first_unencrypted_identity_key(&resolved.identity_files)
        .and_then(|k| k.key_data().ed25519().map(|kp| kp.public.0));

    let mut vault = ClientChallengeVault::open_default(&config_dir)?;
    if let Some(ed_pub) = local_ed25519_pub {
        vault.store_challenges_encrypted_ed25519(
            &effective_fp,
            server_x25519_pub,
            issued,
            &ed_pub,
            ZERO_RTT_VAULT_MAX_PER_HOST,
        )?;
    } else {
        vault.store_challenges_plain(
            &effective_fp,
            server_x25519_pub,
            issued,
            ZERO_RTT_VAULT_MAX_PER_HOST,
        )?;
    }
    diag_debug2!(
        "Replenished 0-RTT challenge vault ({}): {} unused challenge(s) available for {}.",
        vault.backend_name(),
        vault.unused_count(&effective_fp),
        effective_fp
    );
    Ok(())
}

/// Pop ONE unused forward-secret 0-RTT challenge for `host_fp`, sign the live SSH proof ONCE
/// (using a local identity key or `ssh-agent`), and seal `route_count` unlinkable spearhead envelopes.
async fn try_seal_forward_secret_zero_rtt(
    host_fp: &str,
    username: &str,
    intent: &ZeroRttIntent,
    route_count: u8,
    resolved: &ResolvedHostConfig,
) -> Option<SealedSpearheadBatch> {
    let config_dir = paths::config_dir();
    let mut vault = ClientChallengeVault::open_default(&config_dir).ok()?;
    let unused = vault.unused_count(host_fp);
    diag_debug2!(
        "0-RTT challenge pool ({}): {} unused challenge(s) for {}.",
        vault.backend_name(),
        unused,
        host_fp
    );
    if unused == 0 {
        return None;
    }

    // 1. Prefer an unlocked local identity key file (also able to decrypt Ed25519-sealed secrets).
    if let Some(privkey) = find_first_unencrypted_identity_key(&resolved.identity_files) {
        match vault.pop_and_seal_spearheads_with_key(host_fp, username, intent, route_count, &privkey)
        {
            Ok(Some(batch)) => return Some(batch),
            Ok(None) => return None,
            Err(e) => {
                debug!(error = %e, "local key 0-RTT challenge sealing failed; trying ssh-agent");
            }
        }
    }

    // 2. Fall back to live signing via local `ssh-agent` (1Password / FIDO2 / agent-loaded key).
    let agent_spec = match &resolved.identity_agent {
        oxssh_config::IdentityAgent::Disabled => return None,
        oxssh_config::IdentityAgent::Path(p) => AgentConnectSpec::Path(p.clone()),
        oxssh_config::IdentityAgent::Default | oxssh_config::IdentityAgent::SshAuthSock => {
            AgentConnectSpec::Env
        }
    };
    let mut agent = connect_agent_client(&agent_spec).await.ok()?;
    let identities = agent.request_identities().await.ok()?;
    let first_pubkey = identities.into_iter().next()?.public_key().into_owned();
    let hash_alg = match first_pubkey.algorithm() {
        oxssh_ssh2::russh::keys::ssh_key::Algorithm::Rsa { .. } => {
            Some(oxssh_ssh2::russh::keys::ssh_key::HashAlg::Sha512)
        }
        _ => None,
    };

    let host_fp_owned = host_fp.to_owned();
    let user_owned = username.to_owned();
    let intent_owned = intent.clone();
    let handle = tokio::runtime::Handle::current();

    tokio::task::spawn_blocking(move || {
        vault.pop_and_seal_spearheads_with_signer(
            &host_fp_owned,
            &user_owned,
            &intent_owned,
            route_count,
            None,
            |cid, hid, fp, user, intent| {
                let sign_data = zero_rtt_challenge_agent_sign_data(cid, hid, fp, user, intent)?;
                let sig = handle
                    .block_on(agent.sign_request_signature(&first_pubkey, hash_alg, &sign_data))
                    .map_err(|e| OxError::AuthFailed(format!("ssh-agent 0-RTT sign failed: {e}")))?;
                Ok(sig.as_bytes().to_vec())
            },
        )
    })
    .await
    .ok()?
    .ok()
    .flatten()
}

fn find_first_unencrypted_identity_key(
    identity_files: &[PathBuf],
) -> Option<oxssh_ssh2::russh::keys::ssh_key::PrivateKey> {
    for path in identity_files {
        if path.is_file()
            && let Ok(key) = load_private_key(path, None)
        {
            return Some(key);
        }
    }
    None
}

// ============================================================================
// Persistent Session Resume Metadata Store (`0600` atomic JSON)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SavedSessionRecord {
    #[serde(default)]
    remote_user: Option<String>,
    host: String,
    quic_port: u16,
    session_id: SessionId,
    name: Option<String>,
    resume_secret: ResumeSecret,
    server_x25519_pub: Option<[u8; 32]>,
    #[serde(default)]
    host_key_fingerprint: Option<String>,
}

/// Automatic macOS Terminal.app / iTerm2 tab restore handler (`--restore-terminal-session`).
async fn run_restore_terminal_session() -> Result<i32> {
    let Some(tid) = current_terminal_session_id() else {
        return Ok(0);
    };
    let Some(record) = load_terminal_session_record(&tid) else {
        return Ok(0);
    };

    // Ensure the persistent `client_sessions.json` also contains this record so 0-RTT
    // ResumeSession lookup via `--attach <session_id>` always hits immediately.
    save_session_record(&SavedSessionRecord {
        remote_user: record.remote_user.clone(),
        host: record.host.clone(),
        quic_port: record.quic_port,
        session_id: record.session_id,
        name: record.name.clone(),
        resume_secret: record.resume_secret.clone(),
        server_x25519_pub: record.server_x25519_pub,
        host_key_fingerprint: record.host_key_fingerprint.clone(),
    });

    let mut restore_argv = strip_restore_args(&record.args);
    // Insert `--wait-for-network` and `--attach <sid>` BEFORE positional destination/command
    // so CLI option parsing always accepts them even if trailing args existed.
    let mut final_argv = Vec::with_capacity(restore_argv.len() + 3);
    final_argv.push("--wait-for-network".to_owned());
    final_argv.push("--attach".to_owned());
    final_argv.push(record.session_id.to_string());
    final_argv.append(&mut restore_argv);

    let mut parsed = CliArgs::parse_from(final_argv)?;
    // Preserve clean user args so subsequent reboots also keep the exact original flags.
    parsed.raw_argv = strip_restore_args(&record.args);
    Box::pin(run_cli(parsed)).await
}

fn saved_sessions_file_path() -> PathBuf {
    // Store in persistent `config_dir()` (survives reboots on macOS/Linux/Windows).
    paths::config_dir().join("client_sessions.json")
}

fn legacy_saved_sessions_file_path() -> PathBuf {
    paths::runtime_dir().join("client_sessions.json")
}

fn load_all_saved_sessions() -> Vec<SavedSessionRecord> {
    let path = saved_sessions_file_path();
    let bytes = match crate::private_state::read(&path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let Ok(bytes) = crate::private_state::read(&legacy_saved_sessions_file_path()) else {
                return Vec::new();
            };
            bytes
        }
        Err(_) => return Vec::new(),
    };
    serde_json::from_slice(&bytes).unwrap_or_default()
}

fn write_all_saved_sessions(records: &[SavedSessionRecord]) {
    let path = saved_sessions_file_path();
    if let Some(parent) = path.parent()
        && oxssh_platform::privsep::create_private_dir(parent).is_ok()
        && let Ok(bytes) = serde_json::to_vec(records)
    {
        let _ = crate::private_state::write(&path, &Zeroizing::new(bytes));
    }
}

fn save_session_record(rec: &SavedSessionRecord) {
    let mut records = load_all_saved_sessions();
    records.retain(|r| {
        !(r.host == rec.host && r.quic_port == rec.quic_port && r.session_id == rec.session_id)
    });
    records.push(rec.clone());
    // Keep file bounded to most recent 128 sessions.
    if records.len() > 128 {
        let excess = records.len() - 128;
        records.drain(..excess);
    }
    write_all_saved_sessions(&records);
}

fn remove_saved_session(host: &str, quic_port: u16, session_id: SessionId) {
    let mut records = load_all_saved_sessions();
    let before = records.len();
    records.retain(|r| !(r.host == host && r.quic_port == quic_port && r.session_id == session_id));
    if records.len() != before {
        write_all_saved_sessions(&records);
    }
}

fn load_saved_session(host: &str, quic_port: u16, user: &str, query: &str) -> Option<SavedSessionRecord> {
    select_saved_session(load_all_saved_sessions(), host, quic_port, user, query)
}

fn select_saved_session(
    records: Vec<SavedSessionRecord>, host: &str, quic_port: u16, user: &str, query: &str,
) -> Option<SavedSessionRecord> {
    let matching_host: Vec<SavedSessionRecord> = records
        .into_iter()
        .filter(|r| {
            r.host == host && r.quic_port == quic_port
                && r.host_key_fingerprint.is_some()
                && match r.remote_user.as_deref() {
                    Some(owner) => owner == user,
                    // Before account binding, only select by the full random ID.
                    None => parse_session_id_hex(query) == Some(r.session_id),
                }
        })
        .collect();

    if query.eq_ignore_ascii_case("auto") {
        return matching_host.into_iter().last();
    }
    if let Some(wanted_id) = parse_session_id_hex(query) {
        return matching_host
            .into_iter()
            .find(|r| r.session_id == wanted_id);
    }
    matching_host
        .into_iter()
        .rev()
        .find(|r| r.name.as_deref() == Some(query) || r.session_id.to_string().starts_with(query))
}

fn resolve_session_id_by_name_or_hex(
    query: &str,
    sessions: &[SessionSummary],
) -> Result<SessionId> {
    if let Some(id) = parse_session_id_hex(query) {
        return Ok(id);
    }
    let matches: Vec<&SessionSummary> = sessions
        .iter()
        .filter(|s| {
            s.name.as_deref() == Some(query) || s.session_id.to_string().starts_with(query)
        })
        .collect();
    match matches.as_slice() {
        [only] => Ok(only.session_id),
        [] => Err(OxError::SessionNotFound(format!(
            "no remote session matching '{query}'"
        ))),
        _ => Err(OxError::Config(format!(
            "session selector '{query}' is ambiguous ({} matches)",
            matches.len()
        ))),
    }
}

fn format_session_table(sessions: &[SessionSummary]) -> String {
    if sessions.is_empty() {
        return "No active or detached sessions on remote host.\n".to_owned();
    }
    let mut out = String::from("SESSION ID                        NAME            STATE     IDLE(s)  COMMAND\n");
    for s in sessions {
        let name = s.name.as_deref().unwrap_or("-");
        let state = if s.attached { "attached" } else { "detached" };
        out.push_str(&format!(
            "{}  {:<14}  {:<8}  {:>7}  {}\n",
            s.session_id, visible(name), state, s.idle_secs, visible(&s.command)
        ));
    }
    out
}

// ============================================================================
// Interactive Prompt Callbacks (Host Key, Password, Passphrase, KbdInteractive)
// ============================================================================

fn make_quic_host_key_prompt() -> HostKeyPromptCallback {
    std::sync::Arc::new(|info| {
        prompt_yes_no(&format!(
            "The authenticity of host '[{}]:{}' can't be established.\n\
             {} key fingerprint is {}.\n\
             Are you sure you want to continue connecting (yes/no)? ",
            visible(&info.host), info.port, visible(&info.key_type), visible(&info.fingerprint_sha256)
        ))
    })
}

fn make_ssh2_host_key_prompt() -> HostKeyPromptFn {
    std::sync::Arc::new(|info| {
        Box::pin(async move {
            Prompt::run(move |prompt| {
                prompt.yes_no(&format!(
                    "The authenticity of host '[{}]:{}' can't be established.\n\
                     {} key fingerprint is {}.\n\
                     Are you sure you want to continue connecting (yes/no)? ",
                    visible(&info.host), info.port, visible(&info.key_type), visible(&info.fingerprint_sha256)
                ))
            })
            .await
            .unwrap_or(false)
        })
    })
}

fn make_password_callback() -> PasswordCallback {
    std::sync::Arc::new(|user, host| {
        Box::pin(async move {
            Prompt::run(move |prompt| {
                prompt.secret(&format!("{}@{}'s password: ", visible(&user), visible(&host)))
            })
            .await
        })
    })
}

fn make_passphrase_callback() -> PassphraseCallback {
    std::sync::Arc::new(|path| {
        Box::pin(async move {
            Prompt::run(move |prompt| {
                prompt.secret(&format!("Enter passphrase for key '{}': ", visible(&path.to_string_lossy())))
            })
            .await
        })
    })
}

fn make_kbd_interactive_callback() -> KbdInteractiveCallback {
    std::sync::Arc::new(|challenge| {
        Box::pin(async move {
            Prompt::run(move |prompt| {
                if !challenge.name.is_empty() {
                    eprintln!("{}", visible(&challenge.name));
                }
                if !challenge.instructions.is_empty() {
                    eprintln!("{}", visible(&challenge.instructions));
                }
                let mut responses = Zeroizing::new(Vec::with_capacity(challenge.prompts.len()));
                for p in &challenge.prompts {
                    if p.echo {
                        let resp = prompt.line(&visible(&p.prompt))?;
                        responses.push(resp);
                    } else {
                        let mut resp = prompt.secret(&visible(&p.prompt))?;
                        responses.push(std::mem::take(&mut *resp));
                    }
                }
                Some(std::mem::take(&mut *responses))
            })
            .await
        })
    })
}

fn prompt_yes_no(msg: &str) -> bool {
    Prompt::acquire()
        .and_then(|prompt| prompt.yes_no(msg))
        .unwrap_or(false)
}

// ============================================================================
// ProxyCommand Subprocess Stream & Misc Helpers
// ============================================================================

struct ProxyCommandStream {
    stdin: tokio::process::ChildStdin,
    stdout: tokio::process::ChildStdout,
    _child: tokio::process::Child,
}

impl AsyncRead for ProxyCommandStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stdout).poll_read(cx, buf)
    }
}

impl AsyncWrite for ProxyCommandStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stdin).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stdin).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stdin).poll_shutdown(cx)
    }
}

fn spawn_proxy_command(cmd: &str) -> Result<ProxyCommandStream> {
    #[cfg(unix)]
    let mut command = {
        let mut c = tokio::process::Command::new("/bin/sh");
        c.args(["-c", cmd]);
        c
    };
    #[cfg(windows)]
    let mut command = {
        let mut c = tokio::process::Command::new("cmd.exe");
        c.args(["/C", cmd]);
        c
    };

    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .map_err(OxError::Io)?;

    let stdin = child
        .stdin
        .take()
        .ok_or_else(|| OxError::Transport("ProxyCommand stdin unavailable".into()))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| OxError::Transport("ProxyCommand stdout unavailable".into()))?;

    Ok(ProxyCommandStream {
        stdin,
        stdout,
        _child: child,
    })
}

fn spawn_local_command(cmd: &str) {
    #[cfg(unix)]
    let _ = std::process::Command::new("/bin/sh")
        .args(["-c", cmd])
        .status();
    #[cfg(windows)]
    let _ = std::process::Command::new("cmd.exe")
        .args(["/C", cmd])
        .status();
}

/// Signal the `-f` background launcher (if present) that auth/forwards succeeded and detach.
fn notify_bg_ready_and_detach(fork_after_auth: bool) {
    if !fork_after_auth {
        return;
    }
    if let Ok(ready_path) = std::env::var(BG_READY_PATH_ENV)
        && !ready_path.is_empty()
        && let Ok(mut file) = std::fs::File::create_new(ready_path)
    {
        let _ = file.write_all(b"OK\n");
    }
    let _ = detach_daemon_session();
}

fn decide_allocate_pty(
    request_tty: RequestTty,
    stdin_is_tty: bool,
    has_command: bool,
    session_type: SessionType,
    stdin_null: bool,
) -> bool {
    if session_type != SessionType::Default || stdin_null {
        return false;
    }
    match request_tty {
        RequestTty::No => false,
        RequestTty::Force => true,
        RequestTty::Yes => {
            if !stdin_is_tty {
                eprintln!(
                    "Pseudo-terminal will not be allocated because stdin is not a terminal."
                );
                false
            } else {
                true
            }
        }
        RequestTty::Auto => stdin_is_tty && !has_command,
    }
}

fn build_chaff_config(setting: ObscureKeystrokeTiming) -> Option<ChaffConfig> {
    match setting {
        ObscureKeystrokeTiming::No => None,
        ObscureKeystrokeTiming::Yes => Some(ChaffConfig {
            enabled: true,
            interval: DEFAULT_CHAFF_INTERVAL,
            ..ChaffConfig::default()
        }),
        ObscureKeystrokeTiming::IntervalMs(ms) => Some(ChaffConfig {
            enabled: true,
            interval: Duration::from_millis(u64::from(ms.max(1))),
            ..ChaffConfig::default()
        }),
    }
}

fn map_control_persist(p: ConfigControlPersist) -> MuxControlPersist {
    match p {
        ConfigControlPersist::No => MuxControlPersist::No,
        ConfigControlPersist::Yes => MuxControlPersist::Yes,
        ConfigControlPersist::Seconds(s) => MuxControlPersist::Seconds(s),
    }
}

fn collect_forwarded_env(resolved: &ResolvedHostConfig) -> Vec<(String, String)> {
    let mut env_map: HashMap<String, String> = HashMap::new();
    if !resolved.send_env.is_empty() {
        for (k, v) in std::env::vars() {
            if resolved
                .send_env
                .iter()
                .any(|pat| match_wildcard(&k, pat, false))
            {
                env_map.insert(k, v);
            }
        }
    }
    for (k, v) in &resolved.set_env {
        env_map.insert(k.clone(), v.clone());
    }
    let mut out: Vec<(String, String)> = env_map.into_iter().collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn filter_addrs_by_family(addrs: Vec<SocketAddr>, family: AddressFamily) -> Vec<SocketAddr> {
    match family {
        AddressFamily::Any => addrs,
        AddressFamily::Inet => addrs.into_iter().filter(|a| a.is_ipv4()).collect(),
        AddressFamily::Inet6 => addrs.into_iter().filter(|a| a.is_ipv6()).collect(),
    }
}

fn write_local_stdout(data: &[u8]) -> Result<()> {
    let mut out = io::stdout();
    out.write_all(data)?;
    out.flush()?;
    Ok(())
}

fn format_setup_error(err: &OxError) -> String {
    match err {
        OxError::Io(io_err) => io_err.to_string(),
        other => other.to_string(),
    }
}

fn emit_pre_session_error(msg: &str) {
    if diag::current_level() != diag::DiagLevel::Quiet {
        diag::emit_error(msg);
    }
}

fn write_local_stderr(data: &[u8]) -> Result<()> {
    let mut err = io::stderr();
    err.write_all(data)?;
    err.flush()?;
    Ok(())
}

// These session-local notices must not affect persistent replay offsets.
// Allow one bounded printable line and supply all terminal escapes locally.
fn format_login_notice(message: &str) -> Vec<u8> {
    let line: String = message.chars().take(512)
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .collect();
    format!("\x1b[31m{line}\x1b[0m\r\n").into_bytes()
}

/// Format a server-broadcast [`SystemNoticeEvent`] cleanly for raw-mode stderr display,
/// sanitizing stray terminal control bytes while preserving newlines as CRLF.
pub fn format_system_notice(host: &str, notice: &SystemNoticeEvent) -> String {
    let mut clean = String::with_capacity(notice.message.len() + 8);
    for ch in notice.message.chars() {
        match ch {
            '\r' => {}
            '\n' => clean.push_str("\r\n"),
            '\t' => clean.push('\t'),
            c if c.is_control() => {}
            c => clean.push(c),
        }
    }
    format!(
        "\r\nBroadcast message from {host} ({}): {clean}\r\n",
        notice.kind
    )
}

async fn recv_opt<T>(rx: &mut Option<mpsc::Receiver<T>>) -> Option<T> {
    match rx.as_mut() {
        Some(r) => r.recv().await,
        None => std::future::pending().await,
    }
}

fn signal_exit_code(signal: &str) -> i32 {
    let norm = signal
        .trim()
        .strip_prefix("SIG")
        .unwrap_or(signal.trim())
        .to_ascii_uppercase();
    let num = match norm.as_str() {
        "HUP" => 1,
        "INT" => 2,
        "QUIT" => 3,
        "ILL" => 4,
        "ABRT" => 6,
        "FPE" => 8,
        "KILL" => 9,
        "SEGV" => 11,
        "PIPE" => 13,
        "ALRM" => 14,
        "TERM" => 15,
        _ => 15,
    };
    128 + num
}

fn russh_sig_name(sig: &oxssh_ssh2::Sig) -> String {
    match sig {
        oxssh_ssh2::Sig::ABRT => "ABRT".to_owned(),
        oxssh_ssh2::Sig::ALRM => "ALRM".to_owned(),
        oxssh_ssh2::Sig::FPE => "FPE".to_owned(),
        oxssh_ssh2::Sig::HUP => "HUP".to_owned(),
        oxssh_ssh2::Sig::ILL => "ILL".to_owned(),
        oxssh_ssh2::Sig::INT => "INT".to_owned(),
        oxssh_ssh2::Sig::KILL => "KILL".to_owned(),
        oxssh_ssh2::Sig::PIPE => "PIPE".to_owned(),
        oxssh_ssh2::Sig::QUIT => "QUIT".to_owned(),
        oxssh_ssh2::Sig::SEGV => "SEGV".to_owned(),
        oxssh_ssh2::Sig::TERM => "TERM".to_owned(),
        oxssh_ssh2::Sig::USR1 => "USR1".to_owned(),
        oxssh_ssh2::Sig::Custom(name) => name.clone(),
    }
}

fn parse_russh_sig(sig: &str) -> oxssh_ssh2::Sig {
    let norm = sig
        .trim()
        .strip_prefix("SIG")
        .unwrap_or(sig.trim())
        .to_ascii_uppercase();
    match norm.as_str() {
        "ABRT" => oxssh_ssh2::Sig::ABRT,
        "ALRM" => oxssh_ssh2::Sig::ALRM,
        "FPE" => oxssh_ssh2::Sig::FPE,
        "HUP" => oxssh_ssh2::Sig::HUP,
        "ILL" => oxssh_ssh2::Sig::ILL,
        "INT" => oxssh_ssh2::Sig::INT,
        "KILL" => oxssh_ssh2::Sig::KILL,
        "PIPE" => oxssh_ssh2::Sig::PIPE,
        "QUIT" => oxssh_ssh2::Sig::QUIT,
        "SEGV" => oxssh_ssh2::Sig::SEGV,
        "TERM" => oxssh_ssh2::Sig::TERM,
        "USR1" => oxssh_ssh2::Sig::USR1,
        other => oxssh_ssh2::Sig::Custom(other.to_owned()),
    }
}

fn run_query_option(query: &str) -> Result<i32> {
    match query.trim().to_ascii_lowercase().as_str() {
        "kex" => {
            for k in OXSSH_KEX_ORDER {
                println!("{}", k.as_ref());
            }
            Ok(0)
        }
        "cipher" | "ciphers" => {
            for c in OXSSH_CIPHER_ORDER {
                println!("{}", c.as_ref());
            }
            Ok(0)
        }
        "mac" | "macs" => {
            for m in OXSSH_MAC_ORDER {
                println!("{}", m.as_ref());
            }
            Ok(0)
        }
        "key" | "sig" | "key-sig" => {
            for k in OXSSH_KEY_ORDER {
                println!("{k}");
            }
            Ok(0)
        }
        "oxssh-rich" => {
            println!("oxssh-rich 1 splice,objects,fdpass");
            Ok(0)
        }
        other => Err(OxError::Config(format!(
            "unsupported query option '-Q {other}' (supported: kex, cipher, mac, key, sig, oxssh-rich)"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxssh_term::ScreenDiffEngine;

    #[test]
    fn login_notice_cannot_inject_terminal_controls_or_extend_the_line() {
        let notice = format_login_notice("warn\x1b]52;title\x07\r\n\u{009b}!");
        assert_eq!(notice, b"\x1b[31mwarn]52;title!\x1b[0m\r\n");
        assert_eq!(format_login_notice(&"x".repeat(4096)).len(), 512 + 11);
    }

    #[test]
    fn saved_session_selectors_respect_account_and_pin() {
        let mut record = SavedSessionRecord {
            remote_user: Some("alice".into()),
            host: "test".into(),
            quic_port: 22,
            session_id: SessionId([1; 16]),
            name: Some("work".into()),
            resume_secret: ResumeSecret([2; 32]),
            server_x25519_pub: None,
            host_key_fingerprint: Some("SHA256:test".into()),
        };
        let select = |r: &SavedSessionRecord, user: &str, query: &str| {
            select_saved_session(vec![r.clone()], "test", 22, user, query)
        };
        let id = record.session_id.to_string();
        for query in ["auto", "work", &id] {
            assert!(select(&record, "alice", query).is_some());
            assert!(select(&record, "bob", query).is_none());
        }
        record.remote_user = None;
        assert!(select(&record, "alice", "auto").is_none());
        assert!(select(&record, "alice", &id).is_some());
        record.host_key_fingerprint = None;
        assert!(select(&record, "alice", &id).is_none());
    }

    #[test]
    fn shell_assist_status_resyncs_prompt_from_screen_decoder_when_frame_arrives_first() {
        let size = WindowSize {
            cols: 120,
            rows: 24,
            pixel_width: 0,
            pixel_height: 0,
        };
        let opts = PrimarySessionOptions {
            command: None,
            is_subsystem: false,
            allocate_pty: true,
            stdin_null: false,
            escape_char: EscapeChar::default(),
            obscure_keystroke_timing: ObscureKeystrokeTiming::No,
            env_vars: Vec::new(),
            forward_agent: false,
            agent_override: None,
            x11: None,
            persist_session: true,
            attach_name: None,
            saved_attach: None,
            zero_rtt: false,
            host: "tspapa".to_owned(),
            quic_port: 2323,
            screen_diff: ScreenDiffMode::Yes,
            predictive_echo: PredictiveEchoConfigMode::Auto,
            predict_underline: true,
            predict_threshold_ms: 30,
            shell_assist: true,
            shell_assist_max_history: 1000,
            nested_terminal_passthrough: false,
            tcp_companion: TcpCompanionMode::No,
        };

        let mut enhance = InteractiveEnhanceState::new(&opts, size);
        enhance.screen_diff_active = true;
        if let Some(ref mut rl) = enhance.local_readline {
            rl.set_server_confirmed(true);
            rl.set_screen_diff_active(true);
            // Simulate suspended during nixos-rebuild with stale shorter prompt.
            rl.set_host_shell_active(false);
        }

        // Server sends ScreenDiffFrame containing Done. line + full prompt BEFORE
        // `ShellAssistStatus { active: true }`.
        let mut server = ScreenDiffEngine::new(size);
        server.feed_pty_output(
            b"Done. The new configuration is /nix/store/7x8ssqk1gi9ws1469x8xx3lkb27dgclc-nixos-system-papa-nixos-desktop2026-26.11.20261111.d4f25a3\r\n",
        );
        let ps1 = concat!(
            "\x1b]0;sirati@papa-nixos-desktop2026: ~/sirati-nixos\x07",
            "@\x1b[32;1mpapa-nixos-desktop2026\x1b[0m:",
            "\x1b[34;1m~\x1b[0m\x1b[34;1m/\x1b[0m\x1b[33;1msirati-nixos/\x1b[0m\x1b[0m ",
            "\x1b[31m\u{25cf}10\x1b[0m",
            "\x1b[34m\u{271a}24\x1b[0m",
            "\x1b[36m\u{2026}2\x1b[0m",
            "\x1b[34;1m\u{2691}1\x1b[0m$ ",
        )
        .as_bytes();
        server.feed_pty_output(ps1);
        let frame = server.render_motion_frame().expect("frame").encode();

        // Decode frame directly into `screen_decoder` and sync `local_readline`
        // (avoiding writing ANSI escape codes to test stdout).
        let dec = enhance.screen_decoder.as_mut().expect("screen_decoder");
        let _ = dec.decode_bytes(&frame).expect("decode");
        assert!(dec.is_initialized());
        if let Some(ref mut rl) = enhance.local_readline {
            rl.sync_from_snapshot(dec.snapshot());
            assert!(!rl.is_active(), "still suspended before ShellAssistStatus active=true");
            assert_eq!(rl.prompt_col(), Some(52));
            // Also verify `on_shell_assist_message` explicitly re-syncs from `screen_decoder`
            // even if `prompt_col` had been cleared while suspended.
            rl.set_host_shell_active(false);
            assert_eq!(rl.prompt_col(), None);
        }

        // Now `ShellAssistStatus { active: true }` arrives via `on_shell_assist_message`.
        let wire = enhance
            .on_shell_assist_message(&AnsiExtMessage::ShellAssistStatus {
                active: true,
                shell: oxssh_shell::ShellKind::Bash,
            })
            .expect("on_shell_assist_message");
        assert!(wire.is_empty());

        let rl = enhance.local_readline.as_ref().expect("local_readline");
        assert!(rl.is_active());
        assert_eq!(rl.prompt_col(), Some(52));
        assert_eq!(
            rl.prompt_display(),
            "@papa-nixos-desktop2026:~/sirati-nixos/ ●10✚24…2⚑1$ "
        );
    }

    #[tokio::test]
    async fn reconnect_attempt_aborts_immediately_on_tilde_dot() {
        let (_res_tx, res_rx) = oneshot::channel::<Result<()>>();
        let dial_task = tokio::spawn(async {
            tokio::time::sleep(Duration::from_secs(60)).await;
        });
        let (stdin_tx, stdin_rx_inner) = mpsc::channel::<StdinChunk>(8);
        let mut stdin_rx = Some(stdin_rx_inner);
        let mut escape_proc = EscapeProcessor::new(EscapeChar::default());

        stdin_tx
            .send(StdinChunk::Data(b"\r~.".to_vec()))
            .await
            .expect("send ~.");

        let started = Instant::now();
        let outcome = wait_reconnect_attempt_or_cancel(
            res_rx,
            &dial_task,
            &mut stdin_rx,
            &mut escape_proc,
            true,
            true,
        )
        .await;
        dial_task.abort();

        assert!(matches!(outcome, AttemptWaitOutcome::UserDisconnect));
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "~.` must abort stalled reconnect immediately"
        );
    }

    #[tokio::test]
    async fn reconnect_attempt_detaches_on_tty_revoked_when_persistent() {
        let (_res_tx, res_rx) = oneshot::channel::<Result<()>>();
        let dial_task = tokio::spawn(async {
            tokio::time::sleep(Duration::from_secs(60)).await;
        });
        let (stdin_tx, stdin_rx_inner) = mpsc::channel::<StdinChunk>(8);
        let mut stdin_rx = Some(stdin_rx_inner);
        let mut escape_proc = EscapeProcessor::new(EscapeChar::default());

        stdin_tx
            .send(StdinChunk::TtyRevoked)
            .await
            .expect("send TtyRevoked");

        let outcome = wait_reconnect_attempt_or_cancel(
            res_rx,
            &dial_task,
            &mut stdin_rx,
            &mut escape_proc,
            true,
            true,
        )
        .await;
        dial_task.abort();

        assert!(matches!(outcome, AttemptWaitOutcome::LocalDetached));
    }

    #[tokio::test]
    async fn reconnect_wait_does_not_livelock_when_stdin_is_closed() {
        let (res_tx, res_rx) = oneshot::channel::<Result<u32>>();
        let dial_task = tokio::spawn(async {
            tokio::time::sleep(Duration::from_millis(30)).await;
            let _ = res_tx.send(Ok(42));
        });
        let (stdin_tx, stdin_rx_inner) = mpsc::channel::<StdinChunk>(4);
        drop(stdin_tx); // Closed immediately (e.g. `</dev/null`).
        let mut stdin_rx = Some(stdin_rx_inner);
        let mut escape_proc = EscapeProcessor::new(EscapeChar::default());

        let outcome = tokio::time::timeout(
            Duration::from_secs(2),
            wait_reconnect_attempt_or_cancel(
                res_rx,
                &dial_task,
                &mut stdin_rx,
                &mut escape_proc,
                false,
                true,
            ),
        )
        .await
        .expect("closed stdin must not starve res_rx");
        assert!(matches!(outcome, AttemptWaitOutcome::Finished(Ok(42))));
        assert!(stdin_rx.is_none());

        // Same check for `wait_reconnect_backoff` when stdin is already closed!
        let (stdin_tx2, stdin_rx_inner2) = mpsc::channel::<StdinChunk>(4);
        drop(stdin_tx2);
        let mut stdin_rx2 = Some(stdin_rx_inner2);
        let backoff_out = tokio::time::timeout(
            Duration::from_secs(2),
            wait_reconnect_backoff(
                Duration::from_millis(25),
                &mut stdin_rx2,
                &mut escape_proc,
                false,
                true,
            ),
        )
        .await
        .expect("closed stdin must not starve backoff sleep");
        assert!(matches!(backoff_out, BackoffWaitOutcome::Elapsed));
        assert!(stdin_rx2.is_none());
    }

    #[test]
    fn live_escape_toggles_disable_and_reenable_features_and_emit_control_frames() {
        let opts = PrimarySessionOptions {
            command: None,
            is_subsystem: false,
            allocate_pty: true,
            stdin_null: false,
            escape_char: EscapeChar::default(),
            obscure_keystroke_timing: ObscureKeystrokeTiming::No,
            env_vars: Vec::new(),
            forward_agent: false,
            agent_override: None,
            x11: None,
            persist_session: true,
            attach_name: None,
            saved_attach: None,
            zero_rtt: false,
            host: "test".into(),
            quic_port: 22,
            screen_diff: ScreenDiffMode::Yes,
            predictive_echo: PredictiveEchoConfigMode::Yes,
            predict_underline: false,
            predict_threshold_ms: 40,
            shell_assist: true,
            shell_assist_max_history: 1000,
            nested_terminal_passthrough: true,
            tcp_companion: TcpCompanionMode::No,
        };
        let mut enhance = InteractiveEnhanceState::new(&opts, WindowSize::default());
        enhance.screen_diff_active = true;
        let caps = oxssh_proto::Capabilities {
            screen_diff: true,
            shell_assist: true,
            ..oxssh_proto::Capabilities::default()
        };
        let (writer_tx, mut writer_rx) = mpsc::channel::<SessionWriteCmd>(16);
        let mut pending_writes = VecDeque::new();
        let mut pending_tab_gen = 0u64;

        // `~D`: disable screen-diff buffering live.
        let msg = enhance.apply_live_feature_toggle(
            EscapeFeature::ScreenDiff,
            None,
            caps,
            &writer_tx,
            &mut pending_writes,
            &mut pending_tab_gen,
            false,
        );
        assert!(msg.contains("OFF"));
        assert!(!enhance.screen_diff_active);
        assert_eq!(enhance.screen_diff_mode, ScreenDiffMode::No);
        assert!(matches!(
            writer_rx.try_recv(),
            Ok(SessionWriteCmd::ScreenDiffControl { enabled: false, .. })
        ));

        // `~P`: disable predictive echo live.
        let msg = enhance.apply_live_feature_toggle(
            EscapeFeature::PredictiveEcho,
            None,
            caps,
            &writer_tx,
            &mut pending_writes,
            &mut pending_tab_gen,
            false,
        );
        assert!(msg.contains("OFF"));
        assert!(enhance.predictor.is_none());
        assert_eq!(enhance.predict_mode, PredictiveEchoConfigMode::No);

        // `~H`: disable shell-assist history/completion live.
        let msg = enhance.apply_live_feature_toggle(
            EscapeFeature::ShellAssist,
            None,
            caps,
            &writer_tx,
            &mut pending_writes,
            &mut pending_tab_gen,
            false,
        );
        assert!(msg.contains("OFF"));
        assert!(!enhance.shell_assist_enabled);
        assert!(enhance.local_readline.is_none());
        assert!(matches!(
            writer_rx.try_recv(),
            Ok(SessionWriteCmd::ShellAssistConfig { enabled: false, .. })
        ));

        // Re-enable all three via `~D`, `~P`, `~H`, then kill all at once with `~0`!
        let _ = enhance.apply_live_feature_toggle(
            EscapeFeature::ScreenDiff,
            Some(true),
            caps,
            &writer_tx,
            &mut pending_writes,
            &mut pending_tab_gen,
            false,
        );
        let _ = enhance.apply_live_feature_toggle(
            EscapeFeature::PredictiveEcho,
            Some(true),
            caps,
            &writer_tx,
            &mut pending_writes,
            &mut pending_tab_gen,
            false,
        );
        let _ = enhance.apply_live_feature_toggle(
            EscapeFeature::ShellAssist,
            Some(true),
            caps,
            &writer_tx,
            &mut pending_writes,
            &mut pending_tab_gen,
            false,
        );
        assert!(enhance.screen_diff_active);
        assert!(enhance.predictor.is_some());
        assert!(enhance.shell_assist_enabled);
        while writer_rx.try_recv().is_ok() {}

        let msg = enhance.apply_live_feature_toggle(
            EscapeFeature::All,
            Some(false),
            caps,
            &writer_tx,
            &mut pending_writes,
            &mut pending_tab_gen,
            false,
        );
        assert!(msg.contains("raw passthrough"));
        assert!(!enhance.screen_diff_active);
        assert_eq!(enhance.screen_diff_mode, ScreenDiffMode::No);
        assert!(enhance.predictor.is_none());
        assert!(!enhance.shell_assist_enabled);
        assert!(enhance.local_readline.is_none());
        assert!(matches!(
            writer_rx.try_recv(),
            Ok(SessionWriteCmd::ScreenDiffControl { enabled: false, .. })
        ));
        assert!(matches!(
            writer_rx.try_recv(),
            Ok(SessionWriteCmd::ShellAssistConfig { enabled: false, .. })
        ));
    }

    #[test]
    fn emergency_disconnect_scanner_matches_openssh_rules() {
        // Immediate `~.` at session start triggers.
        let mut sc = EmergencyDisconnectScanner::new(b'~');
        assert!(sc.feed(b"~."));

        // Split across reads after `\r` or `\n` triggers.
        let mut sc = EmergencyDisconnectScanner::new(b'~');
        assert!(!sc.feed(b"ls -la"));
        assert!(!sc.feed(b"~."));
        assert!(!sc.feed(b"\r"));
        assert!(!sc.feed(b"~"));
        assert!(sc.feed(b"."));

        // `~~.` must NOT trigger so nested SSH hops still receive `~.`.
        let mut sc = EmergencyDisconnectScanner::new(b'~');
        assert!(!sc.feed(b"~~."));
        assert!(!sc.feed(b"foo\n~~."));
        assert!(sc.feed(b"\n~."));

        // Recognized escapes (`~?`, `~D`, `~P`, `~H`, `~0`) keep line-start state.
        let mut sc = EmergencyDisconnectScanner::new(b'~');
        assert!(!sc.feed(b"~?"));
        assert!(!sc.feed(b"~D~P~H~0"));
        assert!(sc.feed(b"~."));

        // Unrecognized `~x` leaves line-start state unless followed by `\r`/`\n`.
        let mut sc = EmergencyDisconnectScanner::new(b'~');
        assert!(!sc.feed(b"~x~."));
        assert!(sc.feed(b"~\r~."));

        // RAII `EscapePauseGuard` toggles `paused` and arms `reset_line_start` on drop.
        let ctrl = StdinEscapeControl::new();
        assert!(!ctrl.paused.load(Ordering::Acquire));
        {
            let _guard = EscapePauseGuard::enter(&ctrl);
            assert!(ctrl.paused.load(Ordering::Acquire));
        }
        assert!(!ctrl.paused.load(Ordering::Acquire));
        assert!(ctrl.reset_line_start.swap(false, Ordering::AcqRel));
    }

    #[tokio::test]
    async fn race_with_user_disconnect_aborts_stalled_future_immediately() {
        // Pre-triggered signal returns immediately without blocking.
        let (tx, rx) = watch::channel(true);
        let outcome = race_with_user_disconnect(rx, std::future::pending::<()>()).await;
        assert!(matches!(outcome, DisconnectRace::UserDisconnect));
        drop(tx);

        // Signal fired while inner future is permanently stalled aborts immediately.
        let (tx, rx) = watch::channel(false);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(15)).await;
            tx.send_replace(true);
        });
        let started = Instant::now();
        let outcome = tokio::time::timeout(
            Duration::from_secs(2),
            race_with_user_disconnect(rx, std::future::pending::<()>()),
        )
        .await
        .expect("race_with_user_disconnect must abort stalled future promptly");
        assert!(matches!(outcome, DisconnectRace::UserDisconnect));
        assert!(started.elapsed() < Duration::from_millis(500));
    }

    #[test]
    fn format_connection_status_includes_protocol_paths_quic_support_and_drops() {
        let primary_addr: SocketAddr = "100.64.0.10:23".parse().unwrap();
        let sibling_udp_addr: SocketAddr = "192.168.1.10:23".parse().unwrap();
        let snap = OxConnectionStatusSnapshot {
            host: "tspapa".into(),
            port: 23,
            remote_addr: primary_addr,
            alpn: "oxssh/1".into(),
            direct_holder: false,
            used_zero_rtt: true,
            persist_session: true,
            server_banner: Some("OxSSH-0.1.0".into()),
            jump_chain: Some("bastion:22 -> tspapa:23".into()),
            primary_kind: OxTransportKind::DirectUdp,
            primary_qmux_links: None,
            primary_rtt_ms: 42,
            primary_tx_dgrams: 200,
            primary_rx_dgrams: 195,
            primary_lost_pkts: 6,
            flaky: FlakyMetrics {
                srtt_ms: 42.0,
                raw_loss_rate: 0.03,
                redundancy_factor: 2,
                ..FlakyMetrics::default()
            },
            siblings: vec![
                BondedPathInfo {
                    path_id: oxssh_multipath::PathId(2),
                    transport_kind: OxTransportKind::TcpQmux,
                    remote_addr: primary_addr,
                    is_tcp_companion: true,
                    qmux_links: Some(2),
                    rtt_ms: 48,
                    lost_packets: 0,
                    tx_datagrams: 20,
                    rx_datagrams: 20,
                },
                BondedPathInfo {
                    path_id: oxssh_multipath::PathId(3),
                    transport_kind: OxTransportKind::DirectUdp,
                    remote_addr: sibling_udp_addr,
                    is_tcp_companion: false,
                    qmux_links: None,
                    rtt_ms: 19,
                    lost_packets: 1,
                    tx_datagrams: 50,
                    rx_datagrams: 49,
                },
            ],
            multipath_policy: SplitPolicy::Auto,
            handoff: Some(SessionHandoffInfo {
                session_id: SessionId([1u8; 16]),
                direct_udp_port: 41234,
                direct_tcp_port: 41235,
                holder_cert_sha256: [0u8; 32],
            }),
        };

        let text = format_ox_quic_status_snapshot(&snap);
        assert!(text.contains("Protocol: QuicOxSSH (alpn=oxssh/1, 0-RTT=yes, persist=yes)"));
        assert!(text.contains("Server supports QuicOxSSH: yes (OxSSH-0.1.0)"));
        assert!(text.contains("ProxyJump route: bastion:22 -> tspapa:23"));
        assert!(text.contains("Active paths (3, multipath policy=auto):"));
        assert!(text.contains("primary: direct UDP QUIC -> 100.64.0.10:23"));
        assert!(text.contains("drops=6 (3.0%)"));
        assert!(text.contains("loss_ewma=3.0%"));
        assert!(text.contains("redundancy=2x"));
        assert!(text.contains("sibling #2 (warm TCP companion): TCP QMUX (2 TCP links)"));
        assert!(text.contains("sibling #3 (multipath): direct UDP QUIC -> 192.168.1.10:23"));
        assert!(text.contains("Survival handoff ports: UDP :41234, TCP :41235"));

        // SSHv2 to an OxSSH server detects QuicOxSSH support from banner.
        let ssh2_ox = format_ssh2_status_details(
            "tspapa",
            Some("100.64.0.10:22".parse().unwrap()),
            None,
            Some("SSH-2.0-OxSSH_0.1.0"),
            Some(("mlkem768x25519-sha256", "chacha20-poly1305@openssh.com", true)),
            PredictiveEchoConfigMode::Auto,
            true,
        );
        assert!(ssh2_ox.contains("Protocol: SSHv2 over TCP"));
        assert!(ssh2_ox.contains("PQ=yes"));
        assert!(ssh2_ox.contains("Server supports QuicOxSSH: yes (banner: SSH-2.0-OxSSH_0.1.0"));

        // SSHv2 to a plain OpenSSH server reports QuicOxSSH unsupported.
        let ssh2_open = format_ssh2_status_details(
            "hetzner1",
            Some("1.2.3.4:22".parse().unwrap()),
            None,
            Some("SSH-2.0-OpenSSH_9.9"),
            None,
            PredictiveEchoConfigMode::No,
            false,
        );
        assert!(ssh2_open.contains("Server supports QuicOxSSH: no (banner: SSH-2.0-OpenSSH_9.9)"));

        // ControlMaster mux slave reports socket path and master info.
        let mux = format_mux_slave_connection_status(
            "tspapa",
            Path::new("/tmp/oxssh-ctl.sock"),
            Some(&MasterCheckInfo {
                master_pid: 4242,
                active_sessions: 3,
                forwards: 1,
                supports_subsystems: true,
            }),
        );
        assert!(mux.contains("master PID 4242, sessions=3, forwards=1"));
        assert!(mux.contains("local IPC -> /tmp/oxssh-ctl.sock"));
    }
}
