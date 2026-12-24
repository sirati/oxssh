//! End-to-end regression tests for QUIC stream half-close (`STOP_SENDING(0)`),
//! graceful server `send` drain before dropping `recv`, non-deadlocking piped stdin
//! in `ephemeral_ox_piped_exec`, and client resilience against peers that stop `recv` early.

#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use oxssh_config::ServerConfig;
use oxssh_core::{ResumeSecret, SessionId, TransportMode};
use oxssh_crypto::{AuthorizedKeysVerifier, HostKeyPair, HostKeyPolicy, KnownHostsStore};
use oxssh_proto::{OxMessage, read_message, write_message};
use oxssh_server::{RunningServer, RunningServerOptions, ServerAuthOverrides};
use oxssh_transport::{
    ConnectParams, DdosConfig, DualServer, DualServerConfig, HandshakeRacer, OxQuicClient,
    OxQuicServerConfig, OxServerAuth, OxServerEvent, OxSessionReader, OxSessionWriter,
    UnifiedAuthConfig,
};
use rand::RngCore;
use ssh_key::getrandom::SysRng;
use ssh_key::rand_core::UnwrapErr;
use ssh_key::{Algorithm, PrivateKey};
use tokio::time::timeout;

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

fn verifier_for_key(key: &PrivateKey) -> AuthorizedKeysVerifier {
    AuthorizedKeysVerifier::parse(&key.public_key().to_openssh().expect("openssh pubkey"))
}

async fn start_test_server(tmp: &Path, user_key: &PrivateKey) -> RunningServer {
    let host_key = HostKeyPair::generate_ed25519("half-close-e2e").expect("gen host key");
    let mut cfg = ServerConfig {
        listen_addrs: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)],
        udp_enabled: true,
        tcp_enabled: false,
        print_motd: false,
        ..Default::default()
    };
    cfg.per_source_penalties.enabled = false;
    let mut opts = RunningServerOptions::new(cfg, host_key, tmp.join("data"), tmp.join("sessions"));
    opts.strict_modes = false;
    opts.auth_overrides = ServerAuthOverrides {
        static_authorized_keys: Some(Arc::new(verifier_for_key(user_key))),
        allow_virtual_users: true,
        ..ServerAuthOverrides::default()
    };
    RunningServer::start(opts).await.expect("start RunningServer")
}

async fn connect_client(port: u16, key: PrivateKey) -> OxQuicClient {
    let mut p = ConnectParams::new("localhost", port, UnifiedAuthConfig::with_private_key("alice", key));
    p.connect_host = Some("127.0.0.1".to_owned());
    p.transport_mode = TransportMode::Quic;
    p.host_key_policy = HostKeyPolicy::AcceptNew;
    p.known_hosts = KnownHostsStore::default();
    p.connect_timeout = Duration::from_secs(10);
    HandshakeRacer::connect(p).await.expect("connect").into_ox_quic().expect("ox_quic")
}

async fn collect_output(reader: &mut OxSessionReader, label: &str) -> (Vec<u8>, Vec<u8>, Option<i32>) {
    let (mut stdout, mut stderr, mut exit_code) = (Vec::new(), Vec::new(), None);
    timeout(Duration::from_secs(15), async {
        while let Some(msg) = reader.recv_message().await.expect("recv_message") {
            match msg {
                OxMessage::SessionData { is_stderr, payload, .. } => {
                    if is_stderr {
                        stderr.extend_from_slice(&payload);
                    } else {
                        stdout.extend_from_slice(&payload);
                    }
                }
                OxMessage::ExitStatus { code } => {
                    exit_code = Some(code);
                    break;
                }
                _ => {}
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{label} timed out"));
    (stdout, stderr, exit_code)
}

#[cfg(unix)]
#[tokio::test]
async fn test1_large_command_open_stdin_512k_stdout_completes_cleanly() {
    let tmp = TempDirGuard::new("oxsshd-halfclose-t1");
    let user_key = gen_ed25519_key();
    let server = start_test_server(&tmp.path, &user_key).await;
    let client = connect_client(server.local_addr().port(), user_key).await;

    let (_sid, _sec, mut sess) = client.open_session(None, false).await.expect("open_session");
    let pad = "# ".to_owned() + &"x".repeat(20 * 1024) + "\n";
    let cmd = format!("{pad}dd if=/dev/zero bs=4096 count=128 2>/dev/null | tr '\\0' 'A'");
    sess.request_exec(&cmd).await.expect("request_exec");
    // Keep client stdin open (no `sess.finish()`), reproducing commands without `-n`.

    let (mut writer, mut reader) = sess.split();
    let (mut stdout, mut exit_code, mut acked) = (Vec::with_capacity(512 * 1024), None, 0u64);
    timeout(Duration::from_secs(15), async {
        while let Some(msg) = reader.recv_message().await.expect("recv_message") {
            match msg {
                OxMessage::SessionData { offset, is_stderr, payload, .. } => {
                    assert!(!is_stderr, "unexpected stderr: {}", String::from_utf8_lossy(&payload));
                    stdout.extend_from_slice(&payload);
                    let end = offset + payload.len() as u64;
                    if end.saturating_sub(acked) >= 4096 {
                        // Even if a legacy client sends `SessionAck` mid-stdout, server drains
                        // `send` before dropping `recv` so no premature STOP_SENDING occurs.
                        writer.send_ack(end).await.expect("send_ack should not fail mid-stdout");
                        acked = end;
                    }
                }
                OxMessage::ExitStatus { code } => {
                    exit_code = Some(code);
                    break;
                }
                _ => {}
            }
        }
    })
    .await
    .expect("large command 512 KiB stdout timeout");

    assert_eq!(exit_code, Some(0));
    assert_eq!(stdout.len(), 512 * 1024);
    assert!(stdout.iter().all(|&b| b == b'A'));
    client.close();
    server.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn test2_early_exit_piped_4mib_stdin_delivers_stdout_stderr_and_exit_7() {
    let tmp = TempDirGuard::new("oxsshd-halfclose-t2");
    let user_key = gen_ed25519_key();
    let server = start_test_server(&tmp.path, &user_key).await;
    let client = connect_client(server.local_addr().port(), user_key).await;

    let (_sid, _sec, mut sess) = client.open_session(None, false).await.expect("open_session");
    let cmd = "n=$(head -c 64 | wc -c); printf 'STDOUT_BYTES:%s\\n' \"$n\"; printf 'STDERR_EARLY_EXIT\\n' >&2; exit 7";
    sess.request_exec(cmd).await.expect("request_exec");

    let (mut writer, mut reader) = sess.split();
    let conn = client.connection().clone();
    let pump = tokio::spawn(async move {
        let chunk = vec![b'Z'; 64 * 1024];
        for seq in 1..=64u64 {
            if let Err(err) = writer.send_input(seq, chunk.clone()).await {
                assert!(
                    OxSessionWriter::stopped_by_peer_code(&err).is_some()
                        && conn.close_reason().is_none(),
                    "expected clean peer STOP_SENDING on early exit, got: {err}"
                );
                return;
            }
        }
        let _ = writer.finish();
    });

    let (stdout, stderr, exit_code) = collect_output(&mut reader, "early-exit 4 MiB piped stdin").await;
    assert_eq!(exit_code, Some(7));
    assert_eq!(String::from_utf8_lossy(&stdout).trim(), "STDOUT_BYTES:64");
    assert_eq!(String::from_utf8_lossy(&stderr).trim(), "STDERR_EARLY_EXIT");
    let _ = timeout(Duration::from_secs(5), pump).await;
    client.close();
    server.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn test3_full_duplex_large_stdout_while_child_ignores_2mib_stdin_never_deadlocks() {
    let tmp = TempDirGuard::new("oxsshd-halfclose-t3");
    let user_key = gen_ed25519_key();
    let server = start_test_server(&tmp.path, &user_key).await;
    let client = connect_client(server.local_addr().port(), user_key).await;

    let (_sid, _sec, mut sess) = client.open_session(None, false).await.expect("open_session");
    let cmd = "dd if=/dev/zero bs=4096 count=256 2>/dev/null | tr '\\0' 'B'";
    sess.request_exec(cmd).await.expect("request_exec");

    let (mut writer, mut reader) = sess.split();
    let pump = tokio::spawn(async move {
        let chunk = vec![b'X'; 64 * 1024];
        for seq in 1..=48u64 {
            if writer.send_input(seq, chunk.clone()).await.is_err() {
                return;
            }
        }
        let _ = writer.finish();
    });

    let (stdout, stderr, exit_code) = collect_output(&mut reader, "full-duplex >2 MiB ignored stdin").await;
    assert!(stderr.is_empty(), "unexpected stderr: {}", String::from_utf8_lossy(&stderr));
    assert_eq!(exit_code, Some(0));
    assert_eq!(stdout.len(), 1024 * 1024);
    assert!(stdout.iter().all(|&b| b == b'B'));
    pump.abort();
    client.close();
    server.shutdown().await;
}

#[tokio::test]
async fn test4_peer_drops_recv_before_session_data_and_exit_status() {
    let user_key = gen_ed25519_key();
    let host_key = Arc::new(HostKeyPair::generate_ed25519("unpatched-peer").unwrap());
    let mut ox_cfg = OxQuicServerConfig::new(Arc::clone(&host_key), OxServerAuth::authorized_keys(verifier_for_key(&user_key)));
    ox_cfg.auth_failure_floor = Duration::ZERO;
    let mut srv_cfg = DualServerConfig::new(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), host_key, Some(ox_cfg), None, None);
    srv_cfg.ddos = DdosConfig::default();
    srv_cfg.ddos.penalties.enabled = false;

    let (server, mut backends) = DualServer::start(srv_cfg).await.expect("start DualServer");
    let driver = tokio::spawn(async move {
        while let Some(ev) = backends.ox_quic_rx.recv().await {
            if let OxServerEvent::SessionOpen { mut send, mut recv, .. } = ev {
                tokio::spawn(async move {
                    let _ = write_message(&mut send, &OxMessage::SessionOpened {
                        session_id: SessionId([0x11; 16]),
                        resume_secret: ResumeSecret([0x22; 32]),
                    }).await;
                    let _ = read_message(&mut recv).await;
                    // Simulate unpatched peer dropping `recv` (STOP_SENDING(0)) BEFORE output.
                    drop(recv);
                    tokio::time::sleep(Duration::from_millis(30)).await;
                    let _ = write_message(&mut send, &OxMessage::SessionData { offset: 0, is_stderr: false, compressed_zstd: false, payload: vec![b'Q'; 512 * 1024] }).await;
                    let _ = write_message(&mut send, &OxMessage::ExitStatus { code: 13 }).await;
                    let _ = send.finish();
                });
            }
        }
    });

    let client = connect_client(server.local_addr().port(), user_key).await;
    let (_sid, _sec, mut sess) = client.open_session(None, false).await.expect("open_session");
    sess.request_exec("unpatched-sim").await.expect("request_exec");
    let (mut writer, mut reader) = sess.split();
    let conn = client.connection().clone();
    let mut saw_stopped = false;
    for seq in 1..=32u64 {
        match writer.send_input(seq, vec![b'A'; 4096]).await {
            Ok(()) => tokio::time::sleep(Duration::from_millis(5)).await,
            Err(err) => {
                assert_eq!(OxSessionWriter::stopped_by_peer_code(&err), Some(quinn::VarInt::from_u32(0)));
                assert!(conn.close_reason().is_none());
                saw_stopped = true;
                break;
            }
        }
    }
    assert!(saw_stopped, "expected WriteError::Stopped(0) from dropped peer recv");

    let (stdout, _, exit_code) = collect_output(&mut reader, "read after peer STOP_SENDING").await;
    assert_eq!(exit_code, Some(13));
    assert_eq!(stdout.len(), 512 * 1024);
    assert!(stdout.iter().all(|&b| b == b'Q'));
    client.close();
    driver.abort();
    server.shutdown().await;
}

#[path = "half_close_e2e/audit7a_tests.rs"]
mod audit7a_tests;
