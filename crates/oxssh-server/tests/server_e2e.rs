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
use oxssh_config::{
    AllowForwarding, PermitTunnel, ServerConfig, ServerMatchBlock,
};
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

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let mut rnd = [0u8; 8];
        rand::rng().fill_bytes(&mut rnd);
        let path = std::env::temp_dir().join(format!("{prefix}-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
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

// ============================================================================
// Test 1: `oxsshd -t` and `oxsshd -T -C user=alice,addr=127.0.0.1` CLI Modes
// ============================================================================

#[test]
fn test1_cli_test_mode_and_dump_effective() {
    let tmp = TempDirGuard::new("oxsshd-cli-e2e");
    let host_key_path = tmp.path().join("ssh_host_ed25519_key");
    let _kp = HostKeyPair::load_or_generate(&host_key_path).expect("generate host key");

    let cfg_path = tmp.path().join("oxsshd.toml");
    std::fs::write(
        &cfg_path,
        format!(
            r#"
listen_addrs = ["127.0.0.1:2222"]
host_keys = ["{}"]
allow_tcp_forwarding = "yes"
x11_forwarding = false
permit_root_login = "no"

[[match]]
user = "alice"
address = "127.0.0.1"
allow_tcp_forwarding = "local"
x11_forwarding = true
force_command = "internal-sftp -R"
"#,
            host_key_path.display()
        ),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_oxsshd");

    // 1a. `oxsshd -t` succeeds with valid config + host key.
    let out_t = StdCommand::new(bin)
        .args(["-f", cfg_path.to_str().unwrap(), "-t"])
        .output()
        .expect("run oxsshd -t");
    assert!(
        out_t.status.success(),
        "oxsshd -t failed: stderr={}",
        String::from_utf8_lossy(&out_t.stderr)
    );

    // 1b. `oxsshd -t` rejects invalid host key path.
    let missing_key = tmp.path().join("does_not_exist_key");
    let out_bad = StdCommand::new(bin)
        .args([
            "-f",
            cfg_path.to_str().unwrap(),
            "-h",
            missing_key.to_str().unwrap(),
            "-t",
        ])
        .output()
        .expect("run oxsshd -t bad key");
    assert!(
        !out_bad.status.success(),
        "oxsshd -t must fail when configured host key is missing"
    );

    // 1c. `oxsshd -T -C user=alice,addr=127.0.0.1` dumps matched effective config + `-o` override.
    let out_cap_t = StdCommand::new(bin)
        .args([
            "-f",
            cfg_path.to_str().unwrap(),
            "-o",
            "MaxAuthTries=3",
            "-T",
            "-C",
            "user=alice,addr=127.0.0.1",
        ])
        .output()
        .expect("run oxsshd -T -C");
    assert!(
        out_cap_t.status.success(),
        "oxsshd -T failed: stderr={}",
        String::from_utf8_lossy(&out_cap_t.stderr)
    );
    let dumped = String::from_utf8_lossy(&out_cap_t.stdout);
    assert!(dumped.contains("allowtcpforwarding local\n"), "dumped={dumped}");
    assert!(dumped.contains("x11forwarding yes\n"), "dumped={dumped}");
    assert!(
        dumped.contains("forcecommand internal-sftp -R\n"),
        "dumped={dumped}"
    );
    assert!(dumped.contains("maxauthtries 3\n"), "dumped={dumped}");
    assert!(dumped.contains("permitrootlogin no\n"), "dumped={dumped}");
}

// ============================================================================
// Test 2: Single `RunningServer` Serving QUIC + SSH2 + SSH3 + QMUX on ONE Port
// ============================================================================

#[tokio::test]
async fn test2_single_port_serves_quic_ssh2_ssh3_and_qmux_simultaneously() {
    let tmp = TempDirGuard::new("oxsshd-quad-proto");
    let host_key = HostKeyPair::generate_ed25519("quad-proto-host").unwrap();
    let user_key = gen_ed25519_key();

    let mut cfg = base_test_server_config();
    cfg.ssh3_enabled = true;
    cfg.match_blocks.push(ServerMatchBlock {
        user: Some(vec!["ssh3-restricted".into()]),
        force_command: Some("printf restricted".into()),
        ..ServerMatchBlock::default()
    });
    let server = RunningServer::start(make_server_options(
        cfg,
        host_key,
        tmp.path(),
        &[&user_key],
    ))
    .await
    .expect("start RunningServer");

    let addr = server.local_addr();
    assert_eq!(server.udp_addr(), Some(addr));
    assert_eq!(server.tcp_addr(), Some(addr));
    let port = addr.port();

    // 2a. Native QUIC (`oxssh/1`)
    let quic_client = HandshakeRacer::connect(make_connect_params(
        port,
        "alice",
        user_key.clone(),
        TransportMode::Quic,
    ))
    .await
    .expect("QUIC connect")
    .into_ox_quic()
    .expect("OxQuic variant");
    // A reconnect must retain the original server identity even when a
    // newly loaded known_hosts database would allow first-use trust.
    let mut wrong_pin = make_connect_params(port, "alice", user_key.clone(), TransportMode::Quic);
    wrong_pin.auth.resume_host_fingerprint = Some("SHA256:wrong".into());
    assert!(HandshakeRacer::connect(wrong_pin).await.is_err());
    let mut pinned = make_connect_params(port, "alice", user_key.clone(), TransportMode::Quic);
    pinned.auth.resume_host_fingerprint = Some(
        oxssh_transport::peer_host_key_binding(quic_client.connection()).unwrap().fingerprint_sha256,
    );
    HandshakeRacer::connect(pinned).await.unwrap().into_ox_quic().unwrap().close();

    let (stdout, _stderr, code) = ox_exec_collect(&quic_client, "printf 'ok-quic'").await;
    assert_eq!(stdout, b"ok-quic");
    assert_eq!(code, 0);
    quic_client.close();

    // 2b. Standard TCP SSHv2 (`SSH-2.0-`)
    let ssh2_client = HandshakeRacer::connect(make_connect_params(
        port,
        "alice",
        user_key.clone(),
        TransportMode::Ssh2Tcp,
    ))
    .await
    .expect("SSH2 connect")
    .into_ssh2()
    .expect("Ssh2 variant");
    let out2 = ssh2_client
        .exec_capture("printf 'ok-ssh2'")
        .await
        .expect("ssh2 exec");
    assert_eq!(out2.stdout, b"ok-ssh2");
    assert_eq!(out2.exit_status, Some(0));
    let _ = ssh2_client.disconnect().await;

    // 2c. SSH3 over HTTP/3 (`h3`)
    let ssh3_client = HandshakeRacer::connect(make_connect_params(
        port,
        "alice",
        user_key.clone(),
        TransportMode::Ssh3,
    ))
    .await
    .expect("SSH3 connect")
    .into_ssh3()
    .expect("Ssh3 variant");
    // Independent QUIC connections reuse control stream IDs. Their session
    // policy must remain isolated even when both conversations are active.
    let restricted = HandshakeRacer::connect(make_connect_params(
        port,
        "ssh3-restricted",
        user_key.clone(),
        TransportMode::Ssh3,
    ))
    .await
    .expect("second SSH3 connect")
    .into_ssh3()
    .expect("Ssh3 variant");
    let restricted_out = restricted.exec("printf ignored").await.expect("forced exec");
    assert_eq!(restricted_out.stdout, b"restricted");
    let out3 = ssh3_client
        .exec("printf 'ok-ssh3'")
        .await
        .expect("ssh3 exec");
    assert_eq!(out3.stdout, b"ok-ssh3");
    assert_eq!(out3.exit_status, Some(0));
    restricted.close();
    // Closing a second connection as the same user must not retire the first.
    let other_alice = HandshakeRacer::connect(make_connect_params(
        port, "alice", user_key.clone(), TransportMode::Ssh3,
    )).await.unwrap().into_ssh3().unwrap();
    other_alice.close();
    let still_live = ssh3_client.exec("printf 'still-live'").await.unwrap();
    assert_eq!(still_live.stdout, b"still-live");
    ssh3_client.close();

    // 2d. QUIC over `QMUX` TCP->UDP multiplexer on the exact same TCP port!
    let mut qmux_params = make_connect_params(
        port,
        "alice",
        user_key.clone(),
        TransportMode::QuicOverUdpMux,
    );
    qmux_params.udpmux_links = 4;
    let qmux_client = HandshakeRacer::connect(qmux_params)
        .await
        .expect("QMUX connect")
        .into_ox_quic()
        .expect("OxQuic over QMUX");
    let (stdout_q, _stderr_q, code_q) = ox_exec_collect(&qmux_client, "printf 'ok-qmux'").await;
    assert_eq!(stdout_q, b"ok-qmux");
    assert_eq!(code_q, 0);
    qmux_client.close();

    server.shutdown().await;
}

// ============================================================================
// Test 3: `exec`, PTY Shell + Resize, `AcceptEnv`, `ForceCommand`, `Banner`
// ============================================================================

#[cfg(unix)]
#[tokio::test]
async fn test3_exec_pty_shell_accept_env_force_command_and_banner() {
    let tmp = TempDirGuard::new("oxsshd-shell-pty");
    let host_key = HostKeyPair::generate_ed25519("pty-test-host").unwrap();
    let user_key = gen_ed25519_key();

    let banner_path = tmp.path().join("banner.txt");
    std::fs::write(&banner_path, "Welcome to OxSSH Test Server\n").unwrap();

    let mut cfg = base_test_server_config();
    cfg.banner = Some(banner_path);
    cfg.accept_env = vec!["OX_ALLOW_*".into()];
    cfg.set_env.insert("OX_SERVER_SET".into(), "server42".into());
    cfg.match_blocks.push(ServerMatchBlock {
        user: Some(vec!["forced".into()]),
        force_command: Some("printf 'FORCED:%s' \"$SSH_ORIGINAL_COMMAND\"".into()),
        ..ServerMatchBlock::default()
    });

    let server = RunningServer::start(make_server_options(
        cfg,
        host_key,
        tmp.path(),
        &[&user_key],
    ))
    .await
    .expect("start server");
    let port = server.local_addr().port();

    // 3a. Banner + AcceptEnv allowlist + SetEnv
    let client = HandshakeRacer::connect(make_connect_params(
        port,
        "alice",
        user_key.clone(),
        TransportMode::Quic,
    ))
    .await
    .expect("connect")
    .into_ox_quic()
    .unwrap();
    assert_eq!(client.server_banner(), Some("Welcome to OxSSH Test Server\n"));

    let (_sid, _sec, mut sess) = client.open_session(None, false).await.unwrap();
    sess.set_env("OX_ALLOW_FOO", "permitted").await.unwrap();
    sess.set_env("OX_BLOCKED_BAR", "must_not_pass").await.unwrap();
    sess.request_exec("printf '%s|%s|%s' \"$OX_ALLOW_FOO\" \"$OX_BLOCKED_BAR\" \"$OX_SERVER_SET\"")
        .await
        .unwrap();
    sess.finish().unwrap();

    let mut env_out = Vec::new();
    let mut env_code = -1;
    while let Some(msg) = timeout(Duration::from_secs(5), sess.recv_message())
        .await
        .unwrap()
        .unwrap()
    {
        match msg {
            OxMessage::SessionData { payload, .. } => env_out.extend_from_slice(&payload),
            OxMessage::ExitStatus { code } => {
                env_code = code;
                break;
            }
            _ => {}
        }
    }
    assert_eq!(env_code, 0);
    assert_eq!(String::from_utf8_lossy(&env_out), "permitted||server42");

    // 3b. Interactive PTY shell + window resize + exit
    let (_sid, _sec, mut pty_sess) = client.open_session(None, false).await.unwrap();
    pty_sess.set_env("HISTFILE", "/dev/null").await.unwrap();
    pty_sess.set_env("HISTFILESIZE", "0").await.unwrap();
    pty_sess.set_env("SAVEHIST", "0").await.unwrap();
    pty_sess
        .request_pty(
            "xterm-256color",
            WindowSize {
                cols: 90,
                rows: 30,
                pixel_width: 0,
                pixel_height: 0,
            },
            Vec::new(),
        )
        .await
        .unwrap();
    pty_sess.request_shell().await.unwrap();
    pty_sess
        .window_change(WindowSize {
            cols: 120,
            rows: 40,
            pixel_width: 0,
            pixel_height: 0,
        })
        .await
        .unwrap();
    pty_sess
        .send_input(1, b" unset HISTFILE; echo PTY_HELLO:$TERM; exit 7\n".to_vec())
        .await
        .unwrap();

    let mut pty_out = Vec::new();
    let mut pty_exit = -1;
    timeout(Duration::from_secs(10), async {
        while let Some(msg) = pty_sess.recv_message().await.unwrap() {
            match msg {
                OxMessage::SessionData { payload, .. } => pty_out.extend_from_slice(&payload),
                OxMessage::ExitStatus { code } => {
                    pty_exit = code;
                    break;
                }
                _ => {}
            }
        }
    })
    .await
    .expect("PTY shell timeout");

    let pty_text = String::from_utf8_lossy(&pty_out);
    assert!(
        pty_text.contains("PTY_HELLO:xterm-256color"),
        "unexpected PTY output: {pty_text:?}"
    );
    assert_eq!(pty_exit, 7);
    client.close();

    // 3c. ForceCommand sets SSH_ORIGINAL_COMMAND
    let forced_client = HandshakeRacer::connect(make_connect_params(
        port,
        "forced",
        user_key,
        TransportMode::Quic,
    ))
    .await
    .expect("connect forced user")
    .into_ox_quic()
    .unwrap();
    let (f_out, _, f_code) = ox_exec_collect(&forced_client, "original-arg-123").await;
    assert_eq!(f_code, 0);
    assert_eq!(String::from_utf8_lossy(&f_out), "FORCED:original-arg-123");
    forced_client.close();

    server.shutdown().await;
}

// ============================================================================
// Test 4: `internal-sftp` Read/Write, Chroot Jail Escape Denial, Read-Only `-R`
// ============================================================================

#[tokio::test]
async fn test4_internal_sftp_read_write_jail_and_readonly() {
    let tmp = TempDirGuard::new("oxsshd-sftp");
    let jail_dir = tmp.path().join("jail");
    std::fs::create_dir_all(&jail_dir).unwrap();
    let outside_secret = tmp.path().join("outside_secret.txt");
    std::fs::write(&outside_secret, b"TOP_SECRET_OUTSIDE").unwrap();

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&outside_secret, jail_dir.join("escape_link"))
            .expect("create escape symlink");
    }

    let host_key = HostKeyPair::generate_ed25519("sftp-test-host").unwrap();
    let user_key = gen_ed25519_key();

    let mut cfg = base_test_server_config();
    cfg.chroot_directory = Some(jail_dir.clone());
    cfg.subsystems
        .insert("sftp".into(), "internal-sftp".into());
    cfg.match_blocks.push(ServerMatchBlock {
        user: Some(vec!["rouser".into()]),
        force_command: Some("internal-sftp -R".into()),
        ..ServerMatchBlock::default()
    });

    let server = RunningServer::start(make_server_options(
        cfg,
        host_key,
        tmp.path(),
        &[&user_key],
    ))
    .await
    .expect("start sftp server");
    let port = server.local_addr().port();

    // 4a. Read/write + jail escape rejection over QUIC (`oxssh/1`)
    let client = HandshakeRacer::connect(make_connect_params(
        port,
        "alice",
        user_key.clone(),
        TransportMode::Quic,
    ))
    .await
    .unwrap()
    .into_ox_quic()
    .unwrap();

    let (_sid, _sec, mut sess) = client.open_session(None, false).await.unwrap();
    sess.request_subsystem("sftp").await.unwrap();
    let (mut send, mut recv) = sess.into_raw_streams();

    // SSH_FXP_INIT (version 3)
    sftp_write_pkt(&mut send, SSH_FXP_INIT, &3u32.to_be_bytes()).await;
    let (ty, body) = sftp_read_pkt(&mut recv).await;
    assert_eq!(ty, SSH_FXP_VERSION);
    let mut pos = 0;
    assert_eq!(sftp_read_u32(&body, &mut pos), 3);

    // REALPATH "." -> "/" inside jail
    let mut rp = BytesMut::new();
    rp.put_u32(1);
    sftp_put_str(&mut rp, b".");
    sftp_write_pkt(&mut send, SSH_FXP_REALPATH, &rp).await;
    let (ty, body) = sftp_read_pkt(&mut recv).await;
    assert_eq!(ty, SSH_FXP_NAME);
    let mut pos = 0;
    assert_eq!(sftp_read_u32(&body, &mut pos), 1);
    assert_eq!(sftp_read_u32(&body, &mut pos), 1); // count = 1
    assert_eq!(sftp_read_bytes(&body, &mut pos), b"/");

    // OPEN /hello.txt for write + create + trunc
    let mut open_w = BytesMut::new();
    open_w.put_u32(2);
    sftp_put_str(&mut open_w, b"/hello.txt");
    open_w.put_u32(SSH_FXF_WRITE | SSH_FXF_CREAT | SSH_FXF_TRUNC);
    open_w.put_u32(0); // empty attrs
    sftp_write_pkt(&mut send, SSH_FXP_OPEN, &open_w).await;
    let (ty, body) = sftp_read_pkt(&mut recv).await;
    assert_eq!(ty, SSH_FXP_HANDLE);
    let mut pos = 0;
    assert_eq!(sftp_read_u32(&body, &mut pos), 2);
    let handle = sftp_read_bytes(&body, &mut pos);

    // WRITE payload
    let mut wr = BytesMut::new();
    wr.put_u32(3);
    sftp_put_str(&mut wr, &handle);
    wr.put_u64(0);
    sftp_put_str(&mut wr, b"oxssh-sftp-payload-123");
    sftp_write_pkt(&mut send, SSH_FXP_WRITE, &wr).await;
    let (ty, body) = sftp_read_pkt(&mut recv).await;
    assert_eq!(ty, SSH_FXP_STATUS);
    let mut pos = 0;
    assert_eq!(sftp_read_u32(&body, &mut pos), 3);
    assert_eq!(sftp_read_u32(&body, &mut pos), SSH_FX_OK);

    // CLOSE write handle
    let mut cl = BytesMut::new();
    cl.put_u32(4);
    sftp_put_str(&mut cl, &handle);
    sftp_write_pkt(&mut send, SSH_FXP_CLOSE, &cl).await;
    let (ty, _) = sftp_read_pkt(&mut recv).await;
    assert_eq!(ty, SSH_FXP_STATUS);

    assert_eq!(
        std::fs::read(jail_dir.join("hello.txt")).unwrap(),
        b"oxssh-sftp-payload-123"
    );

    // OPEN + READ back
    let mut open_r = BytesMut::new();
    open_r.put_u32(5);
    sftp_put_str(&mut open_r, b"/hello.txt");
    open_r.put_u32(SSH_FXF_READ);
    open_r.put_u32(0);
    sftp_write_pkt(&mut send, SSH_FXP_OPEN, &open_r).await;
    let (ty, body) = sftp_read_pkt(&mut recv).await;
    assert_eq!(ty, SSH_FXP_HANDLE);
    let mut pos = 0;
    assert_eq!(sftp_read_u32(&body, &mut pos), 5);
    let r_handle = sftp_read_bytes(&body, &mut pos);

    let mut rd = BytesMut::new();
    rd.put_u32(6);
    sftp_put_str(&mut rd, &r_handle);
    rd.put_u64(0);
    rd.put_u32(1024);
    sftp_write_pkt(&mut send, SSH_FXP_READ, &rd).await;
    let (ty, body) = sftp_read_pkt(&mut recv).await;
    assert_eq!(ty, SSH_FXP_DATA);
    let mut pos = 0;
    assert_eq!(sftp_read_u32(&body, &mut pos), 6);
    assert_eq!(sftp_read_bytes(&body, &mut pos), b"oxssh-sftp-payload-123");

    // Attempt `..` jail escape -> MUST return SSH_FX_PERMISSION_DENIED!
    let mut esc1 = BytesMut::new();
    esc1.put_u32(7);
    sftp_put_str(&mut esc1, b"/../../outside_secret.txt");
    esc1.put_u32(SSH_FXF_READ);
    esc1.put_u32(0);
    sftp_write_pkt(&mut send, SSH_FXP_OPEN, &esc1).await;
    let (ty, body) = sftp_read_pkt(&mut recv).await;
    assert_eq!(ty, SSH_FXP_STATUS);
    let mut pos = 0;
    assert_eq!(sftp_read_u32(&body, &mut pos), 7);
    assert_eq!(sftp_read_u32(&body, &mut pos), SSH_FX_PERMISSION_DENIED);

    // Attempt symlink jail escape -> MUST return SSH_FX_PERMISSION_DENIED!
    #[cfg(unix)]
    {
        let mut esc2 = BytesMut::new();
        esc2.put_u32(8);
        sftp_put_str(&mut esc2, b"/escape_link");
        esc2.put_u32(SSH_FXF_READ);
        esc2.put_u32(0);
        sftp_write_pkt(&mut send, SSH_FXP_OPEN, &esc2).await;
        let (ty, body) = sftp_read_pkt(&mut recv).await;
        assert_eq!(ty, SSH_FXP_STATUS);
        let mut pos = 0;
        assert_eq!(sftp_read_u32(&body, &mut pos), 8);
        assert_eq!(sftp_read_u32(&body, &mut pos), SSH_FX_PERMISSION_DENIED);
    }

    let _ = send.finish();
    client.close();

    // 4b. Read-only `-R` mode via `ForceCommand internal-sftp -R`
    let ro_client = HandshakeRacer::connect(make_connect_params(
        port,
        "rouser",
        user_key,
        TransportMode::Quic,
    ))
    .await
    .unwrap()
    .into_ox_quic()
    .unwrap();

    let (_sid, _sec, mut ro_sess) = ro_client.open_session(None, false).await.unwrap();
    ro_sess.request_subsystem("sftp").await.unwrap();
    let (mut ro_send, mut ro_recv) = ro_sess.into_raw_streams();
    sftp_write_pkt(&mut ro_send, SSH_FXP_INIT, &3u32.to_be_bytes()).await;
    let (ty, _) = sftp_read_pkt(&mut ro_recv).await;
    assert_eq!(ty, SSH_FXP_VERSION);

    let mut ro_wr = BytesMut::new();
    ro_wr.put_u32(1);
    sftp_put_str(&mut ro_wr, b"/blocked.txt");
    ro_wr.put_u32(SSH_FXF_WRITE | SSH_FXF_CREAT);
    ro_wr.put_u32(0);
    sftp_write_pkt(&mut ro_send, SSH_FXP_OPEN, &ro_wr).await;
    let (ty, body) = sftp_read_pkt(&mut ro_recv).await;
    assert_eq!(ty, SSH_FXP_STATUS);
    let mut pos = 0;
    assert_eq!(sftp_read_u32(&body, &mut pos), 1);
    assert_eq!(sftp_read_u32(&body, &mut pos), SSH_FX_PERMISSION_DENIED);

    ro_client.close();
    server.shutdown().await;
}

// ============================================================================
// Test 5: TCP, UDP, Unix Socket, Agent, and X11 Forwarding + Policy Checks
// ============================================================================

#[tokio::test]
async fn test5_all_forwarding_modes_and_policy_enforcement() {
    let tmp = TempDirGuard::new("oxsshd-fwd");
    let host_key = HostKeyPair::generate_ed25519("fwd-test-host").unwrap();
    let user_key = gen_ed25519_key();

    // Local TCP echo server
    let tcp_echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp_echo_port = tcp_echo.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = tcp_echo.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    // Local UDP echo server
    let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_echo_port = udp_echo.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = udp_echo.recv_from(&mut buf).await {
            let _ = udp_echo.send_to(&buf[..n], peer).await;
        }
    });

    let mut cfg = base_test_server_config();
    cfg.allow_tcp_forwarding = AllowForwarding::Yes;
    cfg.allow_udp_forwarding = AllowForwarding::Yes;
    cfg.allow_stream_local_forwarding = AllowForwarding::Yes;
    cfg.allow_agent_forwarding = true;
    cfg.x11_forwarding = true;
    cfg.x11_display_offset = 40;
    cfg.permit_tunnel = PermitTunnel::No;

    let server = RunningServer::start(make_server_options(
        cfg,
        host_key,
        tmp.path(),
        &[&user_key],
    ))
    .await
    .expect("start fwd server");
    let port = server.local_addr().port();

    let client = HandshakeRacer::connect(make_connect_params(
        port,
        "alice",
        user_key,
        TransportMode::Quic,
    ))
    .await
    .unwrap()
    .into_ox_quic()
    .unwrap();

    // 5a. Direct TCP forwarding (`-L`) & Stdio forwarding (`-W`)
    let mut tcp_ch = client
        .open_direct_tcp("127.0.0.1", tcp_echo_port, "127.0.0.1", 5555)
        .await
        .expect("open_direct_tcp");
    tcp_ch.write_all(b"tcp-direct-ping").await.unwrap();
    let mut buf = [0u8; 32];
    let n = tcp_ch.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"tcp-direct-ping");
    drop(tcp_ch);

    let mut stdio_ch = client
        .open_stdio("127.0.0.1", tcp_echo_port)
        .await
        .expect("open_stdio");
    stdio_ch.write_all(b"stdio-ping").await.unwrap();
    let n = stdio_ch.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"stdio-ping");
    drop(stdio_ch);

    // 5b. Reverse TCP forwarding (`-R`) + Cancel
    let mut rev_tcp = client
        .listen_reverse_tcp("127.0.0.1", 0)
        .await
        .expect("listen_reverse_tcp");
    let rev_port = rev_tcp.bound_port();
    assert!(rev_port > 0);

    let rev_client_task = tokio::spawn(async move {
        let mut s = tokio::net::TcpStream::connect(("127.0.0.1", rev_port))
            .await
            .unwrap();
        s.write_all(b"rev-tcp-req").await.unwrap();
        let mut r = [0u8; 32];
        let n = s.read(&mut r).await.unwrap();
        r[..n].to_vec()
    });
    let mut incoming = timeout(Duration::from_secs(5), rev_tcp.accept())
        .await
        .unwrap()
        .expect("accept reverse tcp");
    let n = incoming.stream.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"rev-tcp-req");
    incoming.stream.write_all(b"rev-tcp-resp").await.unwrap();
    let reply = rev_client_task.await.unwrap();
    assert_eq!(reply, b"rev-tcp-resp");
    rev_tcp.cancel().await.expect("cancel reverse tcp");

    // 5c. Direct UDP forwarding (`-L udp:...`)
    let mut udp_ch = client
        .open_direct_udp("127.0.0.1", udp_echo_port)
        .await
        .expect("open_direct_udp");
    udp_ch
        .send("", b"udp-direct-hello".to_vec())
        .await
        .unwrap();
    let (_peer, payload) = timeout(Duration::from_secs(5), udp_ch.recv())
        .await
        .unwrap()
        .expect("udp recv");
    assert_eq!(payload, b"udp-direct-hello");
    drop(udp_ch);

    // 5d. Reverse UDP forwarding (`-R udp:...`) + Cancel
    let mut rev_udp = client
        .listen_reverse_udp("127.0.0.1", 0)
        .await
        .expect("listen_reverse_udp");
    let rev_udp_port = rev_udp.bound_port().expect("bound UDP port");
    let rev_udp_ch_id = rev_udp.channel_id();

    let ext_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    ext_udp
        .send_to(b"rev-udp-q", ("127.0.0.1", rev_udp_port))
        .await
        .unwrap();
    let (peer_str, q_payload) = timeout(Duration::from_secs(5), rev_udp.recv())
        .await
        .unwrap()
        .expect("rev udp recv");
    assert_eq!(q_payload, b"rev-udp-q");
    rev_udp
        .send(peer_str, b"rev-udp-a".to_vec())
        .await
        .unwrap();
    let mut rbuf = [0u8; 64];
    let (rn, _) = timeout(Duration::from_secs(5), ext_udp.recv_from(&mut rbuf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&rbuf[..rn], b"rev-udp-a");
    client
        .cancel_reverse_udp(rev_udp_ch_id)
        .await
        .expect("cancel reverse udp");

    // 5e. Unix domain socket forwarding (`StreamLocalOpen`, `StreamLocalListen` + mask/unlink, `Cancel`)
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let local_uds_path = tmp.path().join("echo.sock");
        let uds_listener = tokio::net::UnixListener::bind(&local_uds_path).unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = uds_listener.accept().await {
                let mut b = [0u8; 64];
                if let Ok(n) = s.read(&mut b).await {
                    let _ = s.write_all(&b[..n]).await;
                }
            }
        });

        let mut sl_open = client
            .open_streamlocal(local_uds_path.to_str().unwrap())
            .await
            .expect("open_streamlocal");
        sl_open.write_all(b"uds-direct").await.unwrap();
        let n = sl_open.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"uds-direct");

        // Remote StreamLocalListen with bind_mask=0o177 -> mode 0o600
        let rev_uds_path = tmp.path().join("rev.sock");
        let mut rev_sl = client
            .listen_streamlocal(rev_uds_path.to_str().unwrap(), 0o177, true)
            .await
            .expect("listen_streamlocal");
        let mode = std::fs::metadata(&rev_uds_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);

        let rev_uds_clone = rev_uds_path.clone();
        let uds_peer = tokio::spawn(async move {
            let mut s = tokio::net::UnixStream::connect(&rev_uds_clone)
                .await
                .unwrap();
            s.write_all(b"uds-rev-in").await.unwrap();
            let mut r = [0u8; 32];
            let n = s.read(&mut r).await.unwrap();
            r[..n].to_vec()
        });
        let mut accepted_sl = timeout(Duration::from_secs(5), rev_sl.accept())
            .await
            .unwrap()
            .expect("accept streamlocal");
        let n = accepted_sl.stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"uds-rev-in");
        accepted_sl.stream.write_all(b"uds-rev-out").await.unwrap();
        assert_eq!(uds_peer.await.unwrap(), b"uds-rev-out");

        rev_sl.cancel().await.expect("cancel streamlocal");
        assert!(!rev_uds_path.exists(), "socket must be unlinked on cancel");
    }

    // 5f. Agent forwarding (`SSH_AUTH_SOCK` + `SO_PEERCRED` -> `AgentChannelOpen`)
    #[cfg(unix)]
    {
        let mut agent_rx = client
            .request_agent_forwarding()
            .await
            .expect("request_agent_forwarding");

        // Run a tiny command inside the server session that prints $SSH_AUTH_SOCK!
        let (sock_out, _, sock_code) = ox_exec_collect(&client, "printf '%s' \"$SSH_AUTH_SOCK\"").await;
        assert_eq!(sock_code, 0);
        let agent_sock_path = PathBuf::from(String::from_utf8(sock_out).unwrap());
        assert!(
            agent_sock_path.exists(),
            "SSH_AUTH_SOCK path {} must exist",
            agent_sock_path.display()
        );

        let agent_client_task = tokio::spawn(async move {
            let mut s = tokio::net::UnixStream::connect(&agent_sock_path)
                .await
                .expect("connect to forwarded SSH_AUTH_SOCK");
            s.write_all(b"agent-identities-req").await.unwrap();
            let mut r = [0u8; 64];
            let n = s.read(&mut r).await.unwrap();
            r[..n].to_vec()
        });

        let mut agent_ch = timeout(Duration::from_secs(5), agent_rx.recv())
            .await
            .unwrap()
            .expect("receive AgentChannelOpen");
        let n = agent_ch.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"agent-identities-req");
        agent_ch.write_all(b"agent-identities-ok").await.unwrap();
        assert_eq!(agent_client_task.await.unwrap(), b"agent-identities-ok");
    }

    // 5g. X11 forwarding (`DISPLAY` bound -> `X11ChannelOpen`)
    #[cfg(unix)]
    {
        let cookie = oxssh_platform::generate_mit_magic_cookie().unwrap();
        let mut x11_rx = client
            .request_x11_forwarding(true, oxssh_platform::X11_AUTH_PROTOCOL, &cookie, 0)
            .await
            .expect("request_x11_forwarding");

        let (disp_out, _, disp_code) = ox_exec_collect(&client, "printf '%s' \"$DISPLAY\"").await;
        assert_eq!(disp_code, 0);
        let disp_str = String::from_utf8(disp_out).unwrap();
        let parsed = oxssh_platform::parse_display(&disp_str).expect("parse remote DISPLAY");
        let x11_port = oxssh_platform::X11_TCP_BASE_PORT + parsed.display_number;

        let x11_peer = tokio::spawn(async move {
            let mut s = tokio::net::TcpStream::connect(("127.0.0.1", x11_port))
                .await
                .unwrap();
            s.write_all(b"x11-setup").await.unwrap();
            let mut r = [0u8; 32];
            let n = s.read(&mut r).await.unwrap();
            r[..n].to_vec()
        });
        let mut x11_ch = timeout(Duration::from_secs(5), x11_rx.recv())
            .await
            .unwrap()
            .expect("receive X11ChannelOpen");
        let n = x11_ch.stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"x11-setup");
        x11_ch.stream.write_all(b"x11-ok").await.unwrap();
        assert_eq!(x11_peer.await.unwrap(), b"x11-ok");
    }

    // 5h. Policy enforcement: PermitTunnel=no rejects TunnelOpen
    let tun_err = client
        .open_tunnel(oxssh_core::TunnelMode::PointToPoint, None)
        .await;
    assert!(tun_err.is_err(), "PermitTunnel=no must reject TunnelOpen");

    client.close();
    server.shutdown().await;
}

// ============================================================================
// Test 6: Server Restart Survival (GracefulRestartNotice + Detached
//         `--session-holder` Subprocess + Shared `stateless_reset.key` + 0-RTT Resume)
// ============================================================================

#[cfg(unix)]
#[tokio::test]
async fn test6_server_restart_survival_with_graceful_notice_and_0rtt_resume() {
    let tmp = TempDirGuard::new("oxsshd-restart");
    let host_key = HostKeyPair::generate_ed25519("restart-survival-host").unwrap();
    let user_key = gen_ed25519_key();

    // Use the REAL compiled `oxsshd` binary as `--session-holder` so the persistent session
    // actually lives in a detached OS subprocess surviving full server restart!
    let oxsshd_bin = PathBuf::from(env!("CARGO_BIN_EXE_oxsshd"));

    let mut opts1 = make_server_options(
        base_test_server_config(),
        host_key.clone(),
        tmp.path(),
        &[&user_key],
    );
    opts1.use_subprocess_holders = true;
    opts1.holder_executable = Some(oxsshd_bin.clone());

    let server1 = RunningServer::start(opts1).await.expect("start server #1");
    let port1 = server1.local_addr().port();

    // Verify persistent stateless reset key was created in data_dir!
    let reset_key_path = tmp.path().join("data").join("quic_stateless_reset.key");
    assert!(
        reset_key_path.exists(),
        "quic_stateless_reset.key must be persisted on disk"
    );
    let reset_key_bytes_1 = std::fs::read(&reset_key_path).unwrap();

    // 1. Connect Client #1 and open a persistent session.
    let client1 = HandshakeRacer::connect(make_connect_params(
        port1,
        "alice",
        user_key.clone(),
        TransportMode::Quic,
    ))
    .await
    .expect("client1 connect")
    .into_ox_quic()
    .unwrap();
    let server_x25519_pub = client1
        .server_x25519_pub()
        .expect("server_x25519_pub advertised");
    let mut restart_rx = client1.graceful_restart_rx();

    let (session_id, resume_secret, mut sess1) = client1
        .open_session(Some("survive-me".into()), true)
        .await
        .expect("open persistent session");

    // Script outputs BEFORE_RESTART, sleeps briefly while server #1 shuts down, outputs
    // MISSED_DURING_RESTART while server is down, then waits for one line of input!
    sess1
        .request_exec(
            "printf 'BEFORE_RESTART\\n'; sleep 0.4; printf 'MISSED_DURING_RESTART\\n'; read line; printf 'AFTER_RESUME:%s\\n' \"$line\"",
        )
        .await
        .unwrap();

    // Read BEFORE_RESTART and ack exact byte offset!
    let mut before_buf = Vec::new();
    let mut last_offset: u64 = 0;
    timeout(Duration::from_secs(5), async {
        while !String::from_utf8_lossy(&before_buf).contains("BEFORE_RESTART\n") {
            match sess1.recv_message().await.unwrap() {
                Some(OxMessage::SessionData {
                    offset, payload, ..
                }) => {
                    assert_eq!(offset, last_offset);
                    last_offset = offset + payload.len() as u64;
                    before_buf.extend_from_slice(&payload);
                }
                other => panic!("unexpected msg before restart: {other:?}"),
            }
        }
    })
    .await
    .expect("waiting for BEFORE_RESTART");
    sess1.send_ack(last_offset).await.unwrap();
    assert_eq!(before_buf, b"BEFORE_RESTART\n");

    // 2. Stop Server #1 with `GracefulRestartNotice { retry_after_ms: 500 }`!
    server1
        .graceful_restart(500)
        .await
        .expect("graceful_restart server #1");

    // Verify Client #1 received GracefulRestartNotice(500)!
    timeout(Duration::from_secs(2), async {
        while *restart_rx.borrow() != Some(500) {
            restart_rx.changed().await.expect("restart_rx watch");
        }
    })
    .await
    .expect("client1 must receive GracefulRestartNotice(500)");
    drop(sess1);
    client1.close();

    // Wait while NO server is running so the detached `--session-holder` subprocess writes
    // `MISSED_DURING_RESTART\n` into its OutputRingBuffer!
    tokio::time::sleep(Duration::from_millis(700)).await;

    // 3. Start Server #2 on the SAME host_key + SAME data_dir (same stateless_reset.key) + SAME sessions_dir!
    let mut opts2 = make_server_options(
        base_test_server_config(),
        host_key.clone(),
        tmp.path(),
        &[&user_key],
    );
    opts2.use_subprocess_holders = true;
    opts2.holder_executable = Some(oxsshd_bin);

    let server2 = RunningServer::start(opts2).await.expect("start server #2");
    let port2 = server2.local_addr().port();

    // Confirm stateless_reset.key is identical across restart!
    assert_eq!(std::fs::read(&reset_key_path).unwrap(), reset_key_bytes_1);

    // Confirm Server #2 rediscovered the surviving detached session on startup!
    let discovered = server2.sessions().list_sessions().await.unwrap();
    assert!(
        discovered.iter().any(|s| s.session_id == session_id),
        "Server #2 must rediscover surviving session {session_id}, got: {discovered:?}"
    );

    // 4. Reconnect Client #2 via 0-RTT `ResumeSession` (disable all 1-RTT fallback auth to PROVE 0-RTT!)
    let mut zero_rtt_auth = UnifiedAuthConfig::new("alice");
    zero_rtt_auth.pubkey_auth = false;
    zero_rtt_auth.password_auth = false;
    zero_rtt_auth.kbd_interactive_auth = false;

    let mut p2 = ConnectParams::new("localhost", port2, zero_rtt_auth);
    p2.connect_host = Some("127.0.0.1".to_owned());
    p2.transport_mode = TransportMode::Quic;
    p2.host_key_policy = HostKeyPolicy::AcceptNew;
    p2.zero_rtt = Some(ZeroRttClientSpec {
        server_x25519_pub,
        intent: ZeroRttClientIntent::ResumeSession {
            session_id,
            resume_secret: resume_secret.clone(),
            last_acked_offset: last_offset,
        },
    });

    let client2 = HandshakeRacer::connect(p2)
        .await
        .expect("0-RTT ResumeSession reconnect to Server #2 must succeed")
        .into_ox_quic()
        .unwrap();
    assert_eq!(client2.resumed_session(), Some(session_id));

    // 5. Resume the session stream and verify EXACT missed bytes are replayed!
    let (resumed_info, mut sess2) = client2
        .resume_session(session_id, resume_secret, last_offset)
        .await
        .expect("resume_session on Server #2");
    assert_eq!(resumed_info.session_id, session_id);
    assert_eq!(resumed_info.replay_from_offset, last_offset);
    assert!(!resumed_info.truncated);

    let mut replayed = Vec::new();
    let mut cur_offset = last_offset;
    timeout(Duration::from_secs(5), async {
        while !String::from_utf8_lossy(&replayed).contains("MISSED_DURING_RESTART\n") {
            match sess2.recv_message().await.unwrap() {
                Some(OxMessage::SessionData {
                    offset, payload, ..
                }) => {
                    assert_eq!(
                        offset, cur_offset,
                        "replayed bytes must continue seamlessly from last_acked_offset"
                    );
                    cur_offset = offset + payload.len() as u64;
                    replayed.extend_from_slice(&payload);
                }
                other => panic!("unexpected msg during replay: {other:?}"),
            }
        }
    })
    .await
    .expect("waiting for replayed MISSED_DURING_RESTART");
    assert_eq!(replayed, b"MISSED_DURING_RESTART\n");

    // 6. Send live input to the surviving process and verify live response + exit 0!
    sess2
        .send_input(1, b"still-alive-42\n".to_vec())
        .await
        .unwrap();

    let mut live_out = Vec::new();
    let mut final_exit = -1;
    timeout(Duration::from_secs(5), async {
        while let Some(msg) = sess2.recv_message().await.unwrap() {
            match msg {
                OxMessage::SessionData {
                    offset, payload, ..
                } => {
                    assert_eq!(offset, cur_offset);
                    cur_offset = offset + payload.len() as u64;
                    live_out.extend_from_slice(&payload);
                }
                OxMessage::ExitStatus { code } => {
                    final_exit = code;
                    break;
                }
                _ => {}
            }
        }
    })
    .await
    .expect("waiting for live output after resume");

    assert_eq!(live_out, b"AFTER_RESUME:still-alive-42\n");
    assert_eq!(final_exit, 0);

    client2.close();
    server2.shutdown().await;
}

// ============================================================================
// Test 7: Live Config Reload (Zero Locks) + Two-Process Privsep IPC Server
// ============================================================================

#[cfg(unix)]
#[tokio::test]
async fn test7_live_config_reload_and_privsep_child_without_host_key() {
    let tmp = TempDirGuard::new("oxsshd-reload-privsep");
    let host_key = Arc::new(HostKeyPair::generate_ed25519("privsep-e2e-host").unwrap());
    let user_key = gen_ed25519_key();

    // 7a. Live config reload without dropping active session!
    let mut cfg = base_test_server_config();
    cfg.allow_users = vec!["alice".into(), "bob".into()];
    let server = RunningServer::start(make_server_options(
        cfg.clone(),
        (*host_key).clone(),
        tmp.path(),
        &[&user_key],
    ))
    .await
    .unwrap();
    let port = server.local_addr().port();

    // Connect as alice and keep connection open across reload.
    let alice_conn = HandshakeRacer::connect(make_connect_params(
        port,
        "alice",
        user_key.clone(),
        TransportMode::Quic,
    ))
    .await
    .unwrap()
    .into_ox_quic()
    .unwrap();

    // Reload config to deny bob while keeping alice active!
    let mut updated_cfg = cfg;
    updated_cfg.deny_users = vec!["bob".into()];
    server.reload_config(updated_cfg).expect("reload_config");

    // Existing alice connection continues working uninterrupted!
    let (out, _, code) = ox_exec_collect(&alice_conn, "printf 'alice-still-active'").await;
    assert_eq!(out, b"alice-still-active");
    assert_eq!(code, 0);

    // New connection as bob MUST now be rejected!
    let bob_res = HandshakeRacer::connect(make_connect_params(
        port,
        "bob",
        user_key.clone(),
        TransportMode::Quic,
    ))
    .await;
    assert!(bob_res.is_err(), "bob must be denied after live reload");

    alice_conn.close();
    server.shutdown().await;

    // 7b. Two-process privsep IPC (`PrivsepParentServer` <-> `run_privsep_net_child`):
    //     Network child has ZERO access to `host_key.private_key()`!
    let mut child_cfg = base_test_server_config();
    child_cfg.listen_addrs = vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)];
    let (_cfg_tx, cfg_rx) = watch::channel(Arc::new(child_cfg.clone()));

    let parent_auth = PrivsepAuthHandle::in_process(InProcessPrivsepConfig {
        host_key: Arc::clone(&host_key),
        config_rx: cfg_rx,
        sessions_dir: tmp.path().join("privsep-sessions"),
        single_user: false,
        strict_modes: false,
        use_subprocess_holders: false,
        holder_executable: None,
        overrides: ServerAuthOverrides {
            static_authorized_keys: Some(Arc::new(verifier_for_keys(&[&user_key]))),
            allow_virtual_users: true,
            ..ServerAuthOverrides::default()
        },
    });

    let (p_sock, c_sock) = tokio::net::UnixStream::pair().unwrap();
    let (p_read, p_write) = p_sock.into_split();
    let (c_read, c_write) = c_sock.into_split();

    let parent_task = tokio::spawn(async move {
        let _ = PrivsepParentServer::serve(p_read, p_write, parent_auth).await;
    });

    let child_ipc = PrivsepAuthHandle::over_ipc(c_read, c_write);

    // Pick a free UDP port for the privsep child.
    let probe_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let privsep_addr = probe_udp.local_addr().unwrap();
    drop(probe_udp);
    child_cfg.listen_addrs = vec![privsep_addr];

    let (stop_tx, stop_rx) = watch::channel(false);
    let data_dir = tmp.path().join("privsep-data");
    let sessions_dir = tmp.path().join("privsep-sessions");
    let child_task = tokio::spawn(async move {
        run_privsep_net_child(child_cfg, data_dir, sessions_dir, child_ipc, stop_rx)
            .await
            .unwrap()
    });

    // Give child listener a moment to bind.
    tokio::time::sleep(Duration::from_millis(150)).await;

    // Connect a real OxQuicClient (verifying parent-signed TLS host binding + parent VerifyAuth + parent SpawnSession!).
    let known = KnownHostsStore::parse(&format!(
        "[localhost]:{} {}",
        privsep_addr.port(),
        host_key.openssh_public_key().unwrap()
    ));
    let mut privsep_params = make_connect_params(
        privsep_addr.port(),
        "alice",
        user_key,
        TransportMode::Quic,
    );
    privsep_params.known_hosts = known;
    privsep_params.host_key_policy = HostKeyPolicy::Yes; // STRICT known_hosts check!

    let p_client = HandshakeRacer::connect(privsep_params)
        .await
        .expect("client must authenticate against privsep child with strict known_hosts")
        .into_ox_quic()
        .unwrap();

    let (p_out, _, p_code) = ox_exec_collect(&p_client, "printf 'privsep-child-ok'").await;
    assert_eq!(p_out, b"privsep-child-ok");
    assert_eq!(p_code, 0);

    p_client.close();
    let _ = stop_tx.send(true);
    let _ = child_task.await;
    let _ = parent_task.await;
}

#[tokio::test]
async fn bulk_groups_are_single_use_and_scoped_to_the_authenticated_connection() {
    use oxssh_core::{
        EXT_APP_TRANSPORT_V1, EXT_BULK_TRANSPORT_V1, EXT_SFTP_BULK_V1, EXT_TRUSTED_PROXY_V1,
        bulk_session_name,
    };
    let tmp = TempDirGuard::new("oxsshd-bulk-binding");
    let key = gen_ed25519_key();
    let mut cfg = base_test_server_config();
    cfg.permit_rich_transport = false;
    let server = RunningServer::start(make_server_options(
        cfg,
        HostKeyPair::generate_ed25519("bulk-binding").unwrap(),
        tmp.path(),
        &[&key],
    ))
    .await
    .unwrap();
    let connect = || {
        HandshakeRacer::connect(make_connect_params(
            server.local_addr().port(),
            "alice",
            key.clone(),
            TransportMode::Quic,
        ))
    };
    let first = connect().await.unwrap().into_ox_quic().unwrap();
    let other = connect().await.unwrap().into_ox_quic().unwrap();
    let extensions = first.negotiate_extensions(&[
        EXT_BULK_TRANSPORT_V1,
        EXT_APP_TRANSPORT_V1,
        EXT_SFTP_BULK_V1,
        EXT_TRUSTED_PROXY_V1,
        "unknown",
    ]).await.unwrap();
    assert!(extensions.supports(EXT_SFTP_BULK_V1));
    assert!(extensions.supports_bulk());
    assert!(!extensions.supports_app_transport());
    assert!(!extensions.supports_trusted_proxy());
    assert!(!extensions.supports("unknown"));
    let grant = extensions.bulk_grant.unwrap();
    let sidecar = first.open_bulk_sidecar(&grant, 4 << 20, true, false).await.unwrap();
    assert_eq!(sidecar.server_max_rx_ram_bytes(), 4 << 20);
    let id = &grant.grant_token[..16];
    let name = bulk_session_name(false, id);
    assert!(other.open_session(Some(name.clone()), false).await.is_err());
    assert!(first.open_session(Some(bulk_session_name(true, id)), false).await.is_err());
    let (_, _, mut session) = first.open_session(Some(name.clone()), false).await.unwrap();
    session.request_subsystem("sftp").await.unwrap();
    assert!(first.open_session(Some(name), false).await.is_err());
    assert!(first.open_bulk_sidecar(&grant, 4 << 20, true, false).await.is_err());
    let (stdout, _, code) = ox_exec_collect(&first, "printf ok").await;
    assert_eq!((stdout, code), (b"ok".to_vec(), 0));
    sidecar.close();
    first.close();
    other.close();
    server.shutdown().await;
}

#[tokio::test]
async fn trusted_relay_checks_forwarding_before_any_udp_or_qmux_dial() {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for (enabled, restrict_destination) in [(false, false), (true, true), (true, false)] {
        let tmp = TempDirGuard::new("oxsshd-custody-policy");
        let key = gen_ed25519_key();
        let mut cfg = base_test_server_config();
        cfg.permit_bulk_relay = enabled;
        cfg.allow_udp_forwarding = AllowForwarding::Yes;
        cfg.allow_tcp_forwarding = AllowForwarding::Yes;
        if restrict_destination {
            cfg.permit_open = vec!["127.0.0.1:1".into()];
        } else if enabled {
            cfg.allow_udp_forwarding = AllowForwarding::Remote;
            cfg.allow_tcp_forwarding = AllowForwarding::Remote;
        }
        let server = RunningServer::start(make_server_options(
            cfg,
            HostKeyPair::generate_ed25519("relay-policy").unwrap(),
            tmp.path(),
            &[&key],
        ))
        .await
        .unwrap();
        let client = HandshakeRacer::connect(make_connect_params(
            server.local_addr().port(),
            "alice",
            key,
            TransportMode::Quic,
        ))
        .await
        .unwrap()
        .into_ox_quic()
        .unwrap();
        for (links, port) in [
            (0, udp.local_addr().unwrap().port()),
            (2, tcp.local_addr().unwrap().port()),
        ] {
            let mut ticket = vec![0; 98];
            ticket[0] = links;
            let response = timeout(
                Duration::from_secs(2),
                client.open_trusted_relay(1, "127.0.0.1", port, ticket, 1 << 20),
            )
            .await
            .expect("denial must occur before waiting on a downstream handshake");
            assert!(matches!(
                response,
                Err(oxssh_core::OxError::PermissionDenied(_))
            ));
        }
        let mut buffer = [0; 1536];
        assert!(
            timeout(Duration::from_millis(50), udp.recv(&mut buffer))
                .await
                .is_err()
        );
        assert!(
            timeout(Duration::from_millis(50), tcp.accept())
                .await
                .is_err()
        );
        client.ping().await.unwrap();
        client.close();
        server.shutdown().await;
    }
}
