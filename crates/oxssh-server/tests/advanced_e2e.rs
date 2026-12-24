//! Advanced end-to-end integration tests for `oxssh-server` (`oxsshd`):
//!
//! 1. Default client (`screen_diff: false`, `shell_assist: false`, `nested_passthrough: false`)
//!    receives 100% raw byte-exact PTY passthrough with zero `ScreenDiffFrame`, zero
//!    `ShellAssistPayload`, zero APC stripping, and zero server-side PTY probing.
//! 2. Opt-in double-sided `ScreenDiff`: client sending `ScreenDiffControl { enabled: true,
//!    request_full_resync: true }` receives `OxMessage::ScreenDiffFrame` that decodes via
//!    `oxssh_term::ClientScreenDecoder` to match live PTY output, plus capability-negotiated
//!    opt-in on session open and resume.
//! 3. Opt-in `ShellAssist` + `NestedTerminalPassthrough`: verifies `ShellAssistConfig` +
//!    `ShellHookHello` recent history delivery, strict rejection of untrusted user-owned
//!    `shell_binary_path` (temp script is NEVER executed!), dual-opt-in nested relay gate
//!    (blocked if either outer or inner declines), and grid viewport discovery via
//!    `att.snapshot_terminal()` + `detect_viewport_in_snapshot`.
//! 4. Forward-secret single-use 0-RTT challenge pool end-to-end against `RunningServer`:
//!    1-RTT replenish -> RAM-only server pool (zero disk writes) ->
//!    2-spearhead 0-RTT reconnect -> replay rejected!

#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use oxssh_config::ServerConfig;
use oxssh_core::{TransportMode, WindowSize};
use oxssh_crypto::{
    AuthorizedKeysVerifier, ClientChallengeVault, HostKeyPair, HostKeyPolicy, IssuedChallenge,
    KnownHostsStore, MAX_ZERO_RTT_ENVELOPE_BYTES, SERVER_CHALLENGE_VAULT_FILENAME,
};
use oxssh_proto::{OxMessage, ZeroRttIntent};
use oxssh_server::{
    RunningServer, RunningServerOptions, ServerAuthOverrides, decode_shell_assist_payload,
};
use oxssh_session::{DEFAULT_MAX_DECOMPRESSED_BYTES, ScreenDiffChunk};
use oxssh_shell::{
    ANSI_EXT_PROTOCOL_VERSION, AnsiExtMessage, AnsiExtStreamParser, CompletionCandidate,
    NestedViewport, ShellKind, encode_apc_frame, encode_nested_screen_diff, render_discovery_grid,
};
use oxssh_term::ClientScreenDecoder;
use oxssh_transport::{ConnectParams, HandshakeRacer, OxQuicClient, UnifiedAuthConfig};
use rand::RngCore;
use ssh_key::getrandom::SysRng;
use ssh_key::rand_core::UnwrapErr;
use ssh_key::{Algorithm, PrivateKey};
use tokio::time::timeout;

// ============================================================================
// Helpers (Zero Locks)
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

fn base_test_server_config() -> ServerConfig {
    let mut cfg = ServerConfig {
        listen_addrs: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)],
        udp_enabled: true,
        tcp_enabled: false,
        print_motd: false,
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

fn make_connect_params(port: u16, username: &str, key: PrivateKey) -> ConnectParams {
    let mut p = ConnectParams::new(
        "localhost",
        port,
        UnifiedAuthConfig::with_private_key(username, key),
    );
    p.connect_host = Some("127.0.0.1".to_owned());
    p.transport_mode = TransportMode::Quic;
    p.host_key_policy = HostKeyPolicy::AcceptNew;
    p.known_hosts = KnownHostsStore::default();
    p.connect_timeout = Duration::from_secs(10);
    p
}

async fn ox_exec_collect(client: &OxQuicClient, cmd: &str) -> (Vec<u8>, i32) {
    let (_sid, _secret, mut session) = client
        .open_session(None, false)
        .await
        .expect("open_session");
    session.request_exec(cmd).await.expect("request_exec");
    session.finish().expect("finish send");

    let mut stdout = Vec::new();
    let mut exit_code = -1;

    timeout(Duration::from_secs(10), async {
        while let Some(msg) = session.recv_message().await.expect("recv_message") {
            match msg {
                OxMessage::SessionData {
                    is_stderr: false,
                    compressed_zstd,
                    payload,
                    ..
                } => {
                    let bytes = if compressed_zstd {
                        oxssh_session::decompress_output(&payload, DEFAULT_MAX_DECOMPRESSED_BYTES)
                            .expect("decompress")
                    } else {
                        payload
                    };
                    stdout.extend_from_slice(&bytes);
                }
                OxMessage::ExitStatus { code } => {
                    exit_code = code;
                    break;
                }
                _ => {}
            }
        }
    })
    .await
    .expect("exec timeout");

    (stdout, exit_code)
}

fn snapshot_all_text(snap: &oxssh_term::ScreenSnapshot) -> String {
    let mut out = String::new();
    for r in 0..snap.rows {
        out.push_str(&snap.row_text(r));
        out.push('\n');
    }
    out
}

#[cfg(unix)]
#[path = "advanced_e2e/default_client_raw_pty_passthrough_tests.rs"]
mod default_client_raw_pty_passthrough_tests;
#[path = "advanced_e2e/forward_secret_zero_rtt_challenge_tests.rs"]
mod forward_secret_zero_rtt_challenge_tests;
#[cfg(unix)]
#[path = "advanced_e2e/nested_hop_screen_diff_tests.rs"]
mod nested_hop_screen_diff_tests;
#[cfg(unix)]
#[path = "advanced_e2e/opt_in_screen_diff_decodes_tests.rs"]
mod opt_in_screen_diff_decodes_tests;
#[cfg(unix)]
#[path = "advanced_e2e/opt_in_shell_assist_hook_tests.rs"]
mod opt_in_shell_assist_hook_tests;
#[path = "advanced_e2e/temp_dir_guard.rs"]
mod temp_dir_guard;
