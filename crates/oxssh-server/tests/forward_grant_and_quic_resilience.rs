//! End-to-end integration tests for RAM-only `ForwardGrant` zero-interaction reauthentication,
//! strict permission preservation on `ForwardGrantBind` and `AuthFrame::ForwardResume`,
//! bare `SessionResume` forwarding rejection, and strict `TransportMode::Quic` TCP non-dialing.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use oxssh_config::{ServerConfig, TcpCompanionMode};
use oxssh_core::{ForwardEndpoint, ResumeSecret, SessionId, TransportMode};
use oxssh_crypto::{AuthorizedKeysVerifier, HostKeyPair, HostKeyPolicy, KnownHostsStore};
use oxssh_proto::{
    FORWARD_RESUME_V1, ForwardLease, LeaseKind, OxMessage, read_message, write_forward_lease,
};
use oxssh_server::{RunningServer, RunningServerOptions, ServerAuthOverrides};
use oxssh_transport::{
    ConnectParams, DirectHolderConnectParams, HandshakeRacer, OxByteStream, OxQuicClient,
    SessionHandoffInfo, UnifiedAuthConfig,
};
use ssh_key::getrandom::SysRng;
use ssh_key::rand_core::UnwrapErr;
use ssh_key::{Algorithm, PrivateKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::timeout;

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let path = std::env::temp_dir().join(format!(
            "{prefix}-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::create_dir_all(&path).expect("create test tempdir");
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

fn make_server_options(
    host_key: HostKeyPair,
    base_dir: &Path,
    authorized_keys_text: &str,
) -> RunningServerOptions {
    let mut cfg = ServerConfig {
        listen_addrs: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)],
        udp_enabled: true,
        tcp_enabled: true,
        print_motd: false,
        ..Default::default()
    };
    cfg.per_source_penalties.enabled = false;

    let mut opts = RunningServerOptions::new(
        cfg,
        host_key,
        base_dir.join("data"),
        base_dir.join("sessions"),
    );
    opts.strict_modes = false;
    opts.auth_overrides = ServerAuthOverrides {
        static_authorized_keys: Some(Arc::new(AuthorizedKeysVerifier::parse(
            authorized_keys_text,
        ))),
        allow_virtual_users: true,
        ..ServerAuthOverrides::default()
    };
    opts
}

fn pubkey_params(port: u16, username: &str, key: PrivateKey) -> ConnectParams {
    let mut p = ConnectParams::new(
        "localhost",
        port,
        UnifiedAuthConfig::with_private_key(username, key),
    );
    p.connect_host = Some("127.0.0.1".to_owned());
    p.transport_mode = TransportMode::Quic;
    p.tcp_companion = TcpCompanionMode::No;
    p.host_key_policy = HostKeyPolicy::AcceptNew;
    p.known_hosts = KnownHostsStore::default();
    p.connect_timeout = Duration::from_secs(10);
    p
}

fn session_resume_params(
    port: u16,
    username: &str,
    session_id: SessionId,
    resume_secret: ResumeSecret,
) -> ConnectParams {
    let mut auth = UnifiedAuthConfig::new(username);
    auth.pubkey_auth = false;
    auth.try_agent = false;
    auth.identity_files.clear();
    auth.in_memory_keys.clear();
    auth.password_auth = false;
    auth.kbd_interactive_auth = false;
    auth.session_resume = Some((session_id, resume_secret));
    let mut p = ConnectParams::new("localhost", port, auth);
    p.connect_host = Some("127.0.0.1".to_owned());
    p.transport_mode = TransportMode::Quic;
    p.tcp_companion = TcpCompanionMode::No;
    p.host_key_policy = HostKeyPolicy::AcceptNew;
    p.known_hosts = KnownHostsStore::default();
    p.connect_timeout = Duration::from_secs(10);
    p
}

fn forward_resume_params(
    port: u16,
    username: &str,
    grant_id: SessionId,
    grant_secret: ResumeSecret,
) -> ConnectParams {
    let mut auth = UnifiedAuthConfig::new(username);
    auth.pubkey_auth = false;
    auth.try_agent = false;
    auth.identity_files.clear();
    auth.in_memory_keys.clear();
    auth.password_auth = false;
    auth.kbd_interactive_auth = false;
    auth.forward_grant = Some((grant_id, grant_secret));
    let mut p = ConnectParams::new("localhost", port, auth);
    p.connect_host = Some("127.0.0.1".to_owned());
    p.transport_mode = TransportMode::Quic;
    p.tcp_companion = TcpCompanionMode::No;
    p.host_key_policy = HostKeyPolicy::AcceptNew;
    p.known_hosts = KnownHostsStore::default();
    p.connect_timeout = Duration::from_secs(10);
    p
}

async fn spawn_echo_tcp_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
    let addr = listener.local_addr().expect("echo addr");
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

async fn verify_echo_stream(mut stream: OxByteStream, payload: &[u8]) {
    stream.write_all(payload).await.expect("write echo");
    let mut buf = vec![0u8; payload.len()];
    timeout(Duration::from_secs(5), stream.read_exact(&mut buf))
        .await
        .expect("echo timeout")
        .expect("read echo");
    assert_eq!(buf, payload);
}

async fn verify_lease_echo(mut wire: OxByteStream, payload: &[u8]) {
    let (mut client_end, mut pump_end) = tokio::io::duplex(64 * 1024);
    let pump = tokio::spawn(async move {
        let mut replay = oxssh_transport::replay_stream::ReplayStream::default();
        let _ = replay.attach(&mut pump_end, &mut wire).await;
    });
    client_end.write_all(payload).await.expect("write lease echo");
    let mut buf = vec![0u8; payload.len()];
    timeout(Duration::from_secs(5), client_end.read_exact(&mut buf))
        .await
        .expect("lease echo timeout")
        .expect("read lease echo");
    assert_eq!(buf, payload);
    drop(client_end);
    let _ = timeout(Duration::from_secs(2), pump).await;
}

async fn open_connect_lease(client: &OxQuicClient, target: SocketAddr) -> oxssh_core::Result<OxByteStream> {
    let (send, recv) = client
        .connection()
        .open_bi()
        .await
        .map_err(|e| oxssh_core::OxError::Transport(e.to_string()))?;
    let mut wire = OxByteStream::new(send, recv);
    let lease = ForwardLease {
        id: SessionId(rand::random()),
        secret: ResumeSecret(rand::random()),
        generation: 0,
        endpoint: ForwardEndpoint::Tcp {
            host: target.ip().to_string(),
            port: target.port(),
        },
        kind: LeaseKind::Connect,
    };
    write_forward_lease(&mut wire, &lease).await?;
    match timeout(Duration::from_secs(5), read_message(&mut wire))
        .await
        .map_err(|_| oxssh_core::OxError::Timeout("lease reply timeout".into()))??
    {
        OxMessage::ChannelResponse { ok: true, .. } => Ok(wire),
        OxMessage::ChannelResponse {
            ok: false, message, ..
        } => Err(oxssh_core::OxError::PermissionDenied(message)),
        _ => Err(oxssh_core::OxError::Protocol("unexpected lease reply".into())),
    }
}

async fn start_persistent_sleep_session(
    client: &OxQuicClient,
    name: &str,
) -> (SessionId, ResumeSecret, oxssh_transport::OxSessionStream) {
    let (sid, secret, mut sess) = client
        .open_session(Some(name.into()), true)
        .await
        .expect("open persistent session");
    sess.request_exec("printf 'READY\\n'; sleep 30")
        .await
        .expect("exec");
    timeout(Duration::from_secs(5), async {
        loop {
            match sess.recv_message().await.expect("recv ready") {
                Some(OxMessage::SessionData { payload, .. })
                    if payload.windows(5).any(|w| w == b"READY") =>
                {
                    break;
                }
                Some(OxMessage::ErrorNotice { code, message }) => {
                    panic!("unexpected session start error {code}: {message}");
                }
                Some(_) => {}
                None => panic!("session stream closed before READY"),
            }
        }
    })
    .await
    .expect("timed out waiting for persistent session READY");
    (sid, secret, sess)
}

#[path = "forward_grant_and_quic_resilience/grants_e2e.rs"]
mod grants_e2e;
#[path = "forward_grant_and_quic_resilience/quic_only.rs"]
mod quic_only;
#[path = "forward_grant_and_quic_resilience/security_hardening.rs"]
mod security_hardening;
#[path = "forward_grant_and_quic_resilience/revocation_lifecycle.rs"]
mod revocation_lifecycle;
