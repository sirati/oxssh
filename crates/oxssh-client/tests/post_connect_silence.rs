//! Integration tests for strict post-connect stderr silence and pre-session setup errors.
//!
//! Verifies:
//! 1. Pre-session `-L` bind failures (e.g. occupied local port) without `-v` print a clean
//!    OpenSSH-style `oxssh: forward ...` error (never `WARN` / `Warning:`) strictly BEFORE
//!    remote stdout arrives, and are suppressed cleanly under `-q`.
//! 2. Active `oxssh` sessions without `-v` remain 100% silent on stderr across background
//!    QUIC disconnects, failed reconnect retries, and truncated replay notifications, while
//!    `-v` and `-E <log_file>` still capture those diagnostics.
//! 3. `OpenSshDiagLayer` + `SessionEstablishedGuard` drop every background `oxssh_*`
//!    `warn!`/`error!` event while the guard is held without `-v`/`-E`/`RUST_LOG`.

#![forbid(unsafe_code)]

use std::fs::OpenOptions;
use std::net::{Ipv4Addr, SocketAddr};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use oxssh_client::diag::{
    self, OpenSshDiagLayer, SessionEstablishedGuard, has_explicit_rust_log, has_log_file,
};
use oxssh_config::LogLevel;
use oxssh_core::{ResumeSecret, SessionId};
use oxssh_crypto::{AuthorizedKeysVerifier, AuthorizedPermissions, HostKeyPair};
use oxssh_proto::{OxMessage, read_message, write_message};
use oxssh_ssh2::russh::keys::ssh_key::{Algorithm, LineEnding, PrivateKey};
use oxssh_transport::{
    DdosConfig, DualServer, DualServerConfig, OxQuicServerConfig, OxServerAuth, OxServerEvent,
};
use rand::RngCore;
use tokio::net::TcpListener;
use tokio::process::Command;
use tracing::{Event, Metadata, Subscriber};
use tracing_subscriber::Layer;
use tracing_subscriber::layer::{Context, SubscriberExt};

struct CountingDiagLayer {
    inner: OpenSshDiagLayer,
    emitted: Arc<AtomicUsize>,
}

fn setup_test_keys_and_dir(
    prefix: &str,
) -> (PathBuf, PathBuf, Arc<HostKeyPair>, AuthorizedKeysVerifier) {
    let mut rng_key = oxssh_ssh2::russh::keys::ssh_key::rand_core::UnwrapErr(
        oxssh_ssh2::russh::keys::ssh_key::getrandom::SysRng,
    );
    let user_key = PrivateKey::random(&mut rng_key, Algorithm::Ed25519).expect("gen ed25519 key");
    let host_key = Arc::new(HostKeyPair::generate_ed25519(prefix).expect("gen host key"));
    let pub_line = user_key.public_key().to_openssh().expect("openssh pubkey");
    let verifier = AuthorizedKeysVerifier::parse(&pub_line);

    let mut rnd = [0u8; 8];
    rand::rng().fill_bytes(&mut rnd);
    let tmp_dir = std::env::temp_dir().join(format!("oxssh-{prefix}-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&tmp_dir).expect("create temp dir");
    let key_path = tmp_dir.join("id_ed25519");
    std::fs::write(
        &key_path,
        user_key
            .to_openssh(LineEnding::LF)
            .expect("format key")
            .as_bytes(),
    )
    .expect("write key");
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).expect("chmod key");

    (tmp_dir, key_path, host_key, verifier)
}

fn base_oxssh_command(tmp_dir: &std::path::Path, key_path: &std::path::Path, port: u16) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_oxssh"));
    cmd.env_remove("RUST_LOG")
        .env_remove("SSH_AUTH_SOCK")
        .env("HISTFILE", "/dev/null")
        .env("OXSSH_CONFIG_DIR", tmp_dir)
        .args([
            "-F",
            "none",
            "-p",
            &port.to_string(),
            "-i",
            &key_path.to_string_lossy(),
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "BatchMode=yes",
            "-o",
            "TcpCompanion=no",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "TransportMode=quic",
        ]);
    cmd
}

#[cfg(unix)]
#[path = "post_connect_silence/active_session_suppresses_reconnect_warnings_tests.rs"]
mod active_session_suppresses_reconnect_warnings_tests;
#[path = "post_connect_silence/counting_diag_layer.rs"]
mod counting_diag_layer;
#[cfg(unix)]
#[path = "post_connect_silence/occupied_local_forward_prints_clean_tests.rs"]
mod occupied_local_forward_prints_clean_tests;
#[path = "post_connect_silence/session_established_guard_suppresses_live_tests.rs"]
mod session_established_guard_suppresses_live_tests;
