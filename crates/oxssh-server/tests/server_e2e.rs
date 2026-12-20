//! End-to-end integration tests for `oxssh-server` (`oxsshd`).
//!
//! Covers:
//! 1. `oxsshd -t` and `oxsshd -T -C user=alice,addr=127.0.0.1` real binary CLI modes.
//! 2. Full `RunningServer` serving QUIC (`oxssh/1`), SSH2 (`SSH-2.0-`), SSH3 (`h3`), and
//!    `QMUX` simultaneously on one UDP+TCP port.
//! 3. End-to-end `exec`, interactive PTY shell + resize, `AcceptEnv` / `SetEnv`,
//!    `ForceCommand` (`SSH_ORIGINAL_COMMAND`), and `Banner`.
//! 4. Built-in `internal-sftp` read/write/chroot jail escape rejection + `-R` read-only
//!    mode over both `oxssh/1` and `SSH-2.0`.
//! 5. Local & remote TCP forwarding, stdio forwarding (`-W`), local & remote UDP forwarding,
//!    Unix domain socket forwarding (`StreamLocalOpen`/`Listen`/`Cancel`), SSH agent
//!    forwarding (`SSH_AUTH_SOCK` + `SO_PEERCRED`), X11 forwarding, and policy denials.
//! 6. Full server restart survival with real detached `oxsshd --session-holder` subprocess:
//!    Server #1 -> `GracefulRestartNotice { retry_after_ms: 500 }` -> stop #1 -> missed
//!    output buffered while down -> Server #2 on same `sessions_dir` + `stateless_reset.key`
//!    -> 0-RTT resume -> exact missed output replayed -> live input/output continues!
//! 7. Live config reload without dropping active sessions + two-process privsep IPC
//!    (`PrivsepParentServer` <-> `run_privsep_net_child` with zero host private key in child).

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::sync::Arc;
use std::time::Duration;

use bytes::{BufMut, BytesMut};
use oxssh_config::{AllowForwarding, PermitTunnel, ServerConfig, ServerMatchBlock};
use oxssh_core::{TransportMode, WindowSize};
use oxssh_crypto::{AuthorizedKeysVerifier, HostKeyPair, HostKeyPolicy, KnownHostsStore};
use oxssh_proto::OxMessage;
use oxssh_server::{
    InProcessPrivsepConfig, PrivsepAuthHandle, PrivsepParentServer, RunningServer,
    RunningServerOptions, ServerAuthOverrides, run_privsep_net_child,
};
use oxssh_session::sftp::{
    SSH_FX_OK, SSH_FX_PERMISSION_DENIED, SSH_FXF_CREAT, SSH_FXF_READ, SSH_FXF_TRUNC, SSH_FXF_WRITE,
    SSH_FXP_CLOSE, SSH_FXP_DATA, SSH_FXP_HANDLE, SSH_FXP_INIT, SSH_FXP_NAME, SSH_FXP_OPEN,
    SSH_FXP_READ, SSH_FXP_REALPATH, SSH_FXP_STATUS, SSH_FXP_VERSION, SSH_FXP_WRITE,
};
use oxssh_transport::{
    ConnectParams, HandshakeRacer, OxQuicClient, UnifiedAuthConfig, ZeroRttClientIntent,
    ZeroRttClientSpec,
};
use rand::RngCore;
use ssh_key::getrandom::SysRng;
use ssh_key::rand_core::UnwrapErr;
use ssh_key::{Algorithm, PrivateKey};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::watch;
use tokio::time::timeout;

// ============================================================================
// Shared Test Helpers (Zero Locks)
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

fn base_test_server_config() -> ServerConfig {
    let mut cfg = ServerConfig {
        listen_addrs: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)],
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

async fn ox_exec_collect(client: &OxQuicClient, cmd: &str) -> (Vec<u8>, Vec<u8>, i32) {
    let (_sid, _secret, mut session) = client
        .open_session(None, false)
        .await
        .expect("open_session");
    session.request_exec(cmd).await.expect("request_exec");
    session.finish().expect("finish send");

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut exit_code = -1;

    timeout(Duration::from_secs(10), async {
        while let Some(msg) = session.recv_message().await.expect("recv_message") {
            match msg {
                OxMessage::SessionData {
                    is_stderr, payload, ..
                } => {
                    if is_stderr {
                        stderr.extend_from_slice(&payload);
                    } else {
                        stdout.extend_from_slice(&payload);
                    }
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
    .expect("exec collect timeout");

    (stdout, stderr, exit_code)
}

// ============================================================================
// Minimal SFTP v3 Wire Client Helpers (for Testing `internal-sftp`)
// ============================================================================

async fn sftp_write_pkt<W: AsyncWrite + Unpin>(w: &mut W, pkt_type: u8, body: &[u8]) {
    let mut frame = BytesMut::with_capacity(5 + body.len());
    frame.put_u32((1 + body.len()) as u32);
    frame.put_u8(pkt_type);
    frame.put_slice(body);
    w.write_all(&frame).await.expect("sftp write");
    w.flush().await.expect("sftp flush");
}

async fn sftp_read_pkt<R: AsyncRead + Unpin>(r: &mut R) -> (u8, Vec<u8>) {
    let mut len_buf = [0u8; 4];
    r.read_exact(&mut len_buf).await.expect("sftp read len");
    let len = u32::from_be_bytes(len_buf) as usize;
    assert!(len >= 1, "empty sftp packet");
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await.expect("sftp read body");
    (buf[0], buf[1..].to_vec())
}

fn sftp_put_str(out: &mut BytesMut, s: &[u8]) {
    out.put_u32(s.len() as u32);
    out.put_slice(s);
}

fn sftp_read_u32(buf: &[u8], pos: &mut usize) -> u32 {
    let v = u32::from_be_bytes(buf[*pos..*pos + 4].try_into().unwrap());
    *pos += 4;
    v
}

fn sftp_read_bytes(buf: &[u8], pos: &mut usize) -> Vec<u8> {
    let len = sftp_read_u32(buf, pos) as usize;
    let slice = buf[*pos..*pos + len].to_vec();
    *pos += len;
    slice
}

#[path = "server_e2e/all_forwarding_modes_and_policy_tests.rs"]
mod all_forwarding_modes_and_policy_tests;
#[path = "server_e2e/auth_policy_no_password_prompt_tests.rs"]
mod auth_policy_no_password_prompt_tests;
#[path = "server_e2e/cli_test_mode_and_dump_tests.rs"]
mod cli_test_mode_and_dump_tests;
#[cfg(unix)]
#[path = "server_e2e/exec_pty_shell_accept_env_tests.rs"]
mod exec_pty_shell_accept_env_tests;
#[path = "server_e2e/internal_sftp_read_write_jail_tests.rs"]
mod internal_sftp_read_write_jail_tests;
#[cfg(unix)]
#[path = "server_e2e/legacy_key_login_warning_tests.rs"]
mod legacy_key_login_warning_tests;
#[cfg(unix)]
#[path = "server_e2e/live_config_reload_and_privsep_tests.rs"]
mod live_config_reload_and_privsep_tests;
#[cfg(unix)]
#[path = "server_e2e/server_restart_survival_with_graceful_tests.rs"]
mod server_restart_survival_with_graceful_tests;
#[path = "server_e2e/single_port_serves_quic_ssh2_tests.rs"]
mod single_port_serves_quic_ssh2_tests;
#[path = "server_e2e/temp_dir_guard.rs"]
mod temp_dir_guard;
#[path = "server_e2e/trusted_relay_checks_forwarding_before_tests.rs"]
mod trusted_relay_checks_forwarding_before_tests;
