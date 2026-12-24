//! End-to-end tests for zero-drop client survival across `oxsshd` stop/restart,
//! always-on dual UDP + TCP (`QMUX`) companion failover, and non-disruptive SSHv2 drain.
//!
//! Covers:
//! 1. `oxsshd` Complete Stop Survival & Rediscovery:
//!    - Start `oxsshd` #1 with real detached `--session-holder` subprocess.
//!    - Connect client, open persistent PTY shell (`HISTFILE=/dev/null`), verify `SessionHandoff`
//!      (ephemeral direct UDP + TCP ports + pinned `holder_cert_sha256`).
//!    - Run `export SURVIVE=YES_42`.
//!    - **Completely STOP `oxsshd` #1** (zero `oxsshd` daemons running!).
//!    - Verify wrong `holder_cert_sha256` pin and wrong `resume_secret` are strictly rejected.
//!    - Connect directly to detached `--session-holder` over BOTH direct UDP QUIC and direct
//!      TCP `QMUX` while NO `oxsshd` daemon runs -> verify `echo $SURVIVE` prints `YES_42`!
//!    - Start `oxsshd` #2 on the SAME port & `sessions_dir` -> verify rediscovery preserves
//!      `direct_endpoint` -> reconnect via `oxsshd` #2 -> `echo $SURVIVE` still prints `YES_42`!
//! 2. UDP Blackhole -> TCP `QMUX` Auto Upgrade & Mid-Session Failover + UDP Recovery:
//!    - Lock-free local TCP+UDP proxy with an `AtomicBool` UDP blackhole kill-switch.
//!    - Part A: Initial `TransportMode::Auto` connect with UDP blackholed upgrades to
//!      `RacedConnection::OxQuic` over TCP `QMUX` (`is_tcp_qmux() == true`, NOT plain SSHv2!).
//!    - Part B: Initial `TransportMode::Auto` (`TcpCompanionMode::Auto`) connect with UDP open
//!      wins Direct UDP and opens ZERO TCP `QMUX` sockets while UDP is healthy
//!      (`has_tcp_companion() == false`), runs `export FAILOVER=OK_99`, then flips `drop_udp = true`
//!      mid-session -> detects ~2s UDP stall -> dials TCP `QMUX` on demand
//!      (`has_tcp_companion() == true`) -> fails over seamlessly to TCP `QMUX` via 1-RTT
//!      `SessionResume` -> `echo $FAILOVER` prints `OK_99` -> un-blackholes UDP (`drop_udp = false`)
//!      -> non-destructive UDP probe succeeds without disturbing live TCP `QMUX` -> upgrades
//!      seamlessly back to Direct UDP!
//! 3. Non-Disruptive SSHv2 Drain & Immediate Port Rebind:
//!    - Active SSHv2 session on `oxsshd` #1 -> `graceful_restart_with_drain` immediately frees
//!      listening sockets -> `oxsshd` #2 binds the EXACT same port while #1 drains -> existing
//!      SSHv2 session on #1 continues serving commands until it disconnects cleanly!

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use oxssh_config::{ServerConfig, TcpCompanionMode};
use oxssh_core::{SessionId, TCP_MAGIC_QMUX, TransportMode, WindowSize};
use oxssh_crypto::{AuthorizedKeysVerifier, HostKeyPair, HostKeyPolicy, KnownHostsStore};
use oxssh_proto::OxMessage;
use oxssh_server::{RunningServer, RunningServerOptions, ServerAuthOverrides};
use oxssh_transport::{
    ConnectParams, DirectHolderConnectParams, HandshakeRacer, OxQuicClient, OxSessionStream,
    RacedConnection, SessionHandoffInfo, UnifiedAuthConfig,
};
use rand::RngCore;
use ssh_key::getrandom::SysRng;
use ssh_key::rand_core::UnwrapErr;
use ssh_key::{Algorithm, PrivateKey};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::time::timeout;

// ============================================================================
// Shared Zero-Lock Test Helpers
// ============================================================================

struct TempDirGuard {
    path: PathBuf,
}

fn gen_ed25519_key() -> PrivateKey {
    let mut rng = UnwrapErr(SysRng);
    PrivateKey::random(&mut rng, Algorithm::Ed25519).expect("gen ed25519 key")
}

fn verifier_for_keys(keys: &[&PrivateKey]) -> AuthorizedKeysVerifier {
    let lines: Vec<String> = keys
        .iter()
        .map(|k| k.public_key().to_openssh().unwrap())
        .collect();
    AuthorizedKeysVerifier::parse(&lines.join("\n"))
}

fn base_test_server_config(port: u16) -> ServerConfig {
    let mut cfg = ServerConfig {
        listen_addrs: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)],
        udp_enabled: true,
        tcp_enabled: true,
        print_motd: false,
        accept_env: vec![
            "LANG".to_owned(),
            "LC_*".to_owned(),
            "HISTFILE".to_owned(),
            "HISTFILESIZE".to_owned(),
            "SAVEHIST".to_owned(),
        ],
        ..Default::default()
    };
    cfg.set_env
        .insert("HISTFILE".to_owned(), "/dev/null".to_owned());
    cfg.set_env
        .insert("HISTFILESIZE".to_owned(), "0".to_owned());
    cfg.set_env.insert("SAVEHIST".to_owned(), "0".to_owned());
    cfg.per_source_penalties.enabled = false;
    cfg
}

fn make_server_options(
    cfg: ServerConfig,
    host_key: HostKeyPair,
    base_dir: &Path,
    user_keys: &[&PrivateKey],
) -> RunningServerOptions {
    let mut opts = RunningServerOptions::new(
        cfg,
        host_key,
        base_dir.join("data"),
        base_dir.join("sessions"),
    );
    opts.strict_modes = false;
    opts.auth_overrides = ServerAuthOverrides {
        static_authorized_keys: Some(Arc::new(verifier_for_keys(user_keys))),
        allow_virtual_users: true,
        ..ServerAuthOverrides::default()
    };
    opts
}

fn make_connect_params(
    port: u16,
    username: &str,
    key: PrivateKey,
    mode: TransportMode,
) -> ConnectParams {
    let mut p = ConnectParams::new(
        "localhost",
        port,
        UnifiedAuthConfig::with_private_key(username, key),
    );
    p.connect_host = Some("127.0.0.1".to_owned());
    p.transport_mode = mode;
    p.tcp_companion = TcpCompanionMode::Auto;
    p.host_key_policy = HostKeyPolicy::AcceptNew;
    p.known_hosts = KnownHostsStore::default();
    p.connect_timeout = Duration::from_secs(10);
    p
}

async fn wait_for_handoff(client: &OxQuicClient, session_id: SessionId) -> SessionHandoffInfo {
    if let Some(h) = client.session_handoff(session_id) {
        return h;
    }
    let mut rx = client.session_handoff_rx();
    timeout(Duration::from_secs(5), async {
        loop {
            if let Some(h) = client.session_handoff(session_id) {
                return h;
            }
            rx.changed().await.expect("handoff watch channel closed");
        }
    })
    .await
    .expect("timed out waiting for SessionHandoff")
}

/// Zero-lock local TCP+UDP proxy on a single loopback port with a live UDP blackhole switch.
struct UdpBlackholeProxy {
    proxy_port: u16,
    drop_udp: Arc<AtomicBool>,
    qmux_tcp_accepts: Arc<AtomicUsize>,
    stop_tx: watch::Sender<bool>,
}

#[path = "survival_e2e/read_until_marker.rs"]
mod read_until_marker;
use read_until_marker::*;
#[cfg(unix)]
#[path = "survival_e2e/concurrent_resume_across_oxsshd_and_tests.rs"]
mod concurrent_resume_across_oxsshd_and_tests;
#[cfg(unix)]
#[path = "survival_e2e/oxsshd_complete_stop_survival_and_tests.rs"]
mod oxsshd_complete_stop_survival_and_tests;
#[cfg(unix)]
#[path = "survival_e2e/ssh2_non_disruptive_shutdown_drain_tests.rs"]
mod ssh2_non_disruptive_shutdown_drain_tests;
#[cfg(unix)]
#[path = "survival_e2e/udp_blackhole_auto_tcp_qmux_tests.rs"]
mod udp_blackhole_auto_tcp_qmux_tests;
#[path = "survival_e2e/udp_blackhole_proxy.rs"]
mod udp_blackhole_proxy;
