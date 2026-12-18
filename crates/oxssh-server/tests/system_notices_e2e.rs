//! End-to-end integration tests for system broadcast notices (`Shutdown`, `Reboot`,
//! `Sleep`, `Hibernate`, `Resume`, `Wall`, `NoLogin`, scheduled shutdown cancellation,
//! Linux `systemd-logind` D-Bus signals, and `/run/nologin` enforcement) across both
//! `oxssh/1` QUIC and `SSH-2.0` TCP clients.

#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use oxssh_config::{PermitRootLogin, ServerConfig};
use oxssh_core::{OxError, TransportMode};
use oxssh_crypto::{AuthorizedKeysVerifier, HostKeyPair, HostKeyPolicy, KnownHostsStore};
use oxssh_platform::{CANCELLED_SHUTDOWN_MESSAGE, SystemNoticeMonitorConfig};
use oxssh_proto::{SystemNoticeEvent, SystemNoticeKind};
use oxssh_server::{RunningServer, RunningServerOptions, ServerAuthOverrides};
use oxssh_ssh2::{SessionChannelEvent, Ssh2AuthConfig, Ssh2Client, Ssh2ClientConfig};
use oxssh_transport::{ConnectParams, HandshakeRacer, RacedConnection, UnifiedAuthConfig};
use rand::RngCore;
use ssh_key::getrandom::SysRng;
use ssh_key::rand_core::UnwrapErr;
use ssh_key::{Algorithm, PrivateKey};
use tokio::time::timeout;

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
    p.host_key_policy = HostKeyPolicy::AcceptNew;
    p.known_hosts = KnownHostsStore::default();
    p.connect_timeout = Duration::from_secs(10);
    p
}

fn base_server_config() -> ServerConfig {
    let mut cfg = ServerConfig {
        listen_addrs: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)],
        udp_enabled: true,
        tcp_enabled: true,
        print_motd: false,
        permit_root_login: PermitRootLogin::Yes,
        ..Default::default()
    };
    cfg.per_source_penalties.enabled = false;
    cfg
}

fn make_server_options(
    cfg: ServerConfig,
    host_key: HostKeyPair,
    base_dir: &Path,
    user_keys: &[&PrivateKey],
    notice_cfg: SystemNoticeMonitorConfig,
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
    // Map all virtual fixture names to the test process. A production
    // unprivileged daemon cannot log in as the actual system root account.
    opts.single_user = true;
    opts.system_notice_config = notice_cfg;
    opts
}

#[path = "system_notices_e2e/e2e_injected_system_notices_delivered_tests.rs"]
mod e2e_injected_system_notices_delivered_tests;
#[cfg(unix)]
#[path = "system_notices_e2e/e2e_mock_dbus_logind_signals_tests.rs"]
mod e2e_mock_dbus_logind_signals_tests;
#[path = "system_notices_e2e/e2e_scheduled_shutdown_cancel_and_tests.rs"]
mod e2e_scheduled_shutdown_cancel_and_tests;
#[path = "system_notices_e2e/temp_dir_guard.rs"]
mod temp_dir_guard;
