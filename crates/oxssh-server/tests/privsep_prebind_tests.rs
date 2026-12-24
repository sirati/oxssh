//! Deterministic integration tests for pre-bound UDP/TCP socket adoption,
//! `SCM_RIGHTS` socket transfer across privsep boundaries, and end-to-end
//! `--privsep-net-child` QUIC serving without calling `bind(2)` after privilege drop.

#[cfg(unix)]
use std::net::Ipv6Addr;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
#[cfg(unix)]
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

#[cfg(unix)]
use oxssh_config::ServerConfig;
use oxssh_core::TransportMode;
use oxssh_crypto::{AuthorizedKeysVerifier, HostKeyPair, HostKeyPolicy, KnownHostsStore};
#[cfg(unix)]
use oxssh_proto::OxMessage;
#[cfg(unix)]
use oxssh_server::{
    InProcessPrivsepConfig, PrivsepAuthHandle, PrivsepParentServer, ServerAuthOverrides,
};
#[cfg(unix)]
use oxssh_transport::OxQuicClient;
use oxssh_transport::{
    ConnectParams, DualServer, DualServerConfig, HandshakeRacer, OxQuicServerConfig, OxServerAuth,
    OxServerEvent, UnifiedAuthConfig,
};
#[cfg(unix)]
use rand::RngCore;
use ssh_key::getrandom::SysRng;
use ssh_key::rand_core::UnwrapErr;
use ssh_key::{Algorithm, PrivateKey};
#[cfg(unix)]
use tokio::sync::watch;
use tokio::time::timeout;

#[cfg(unix)]
struct TempDirGuard {
    path: PathBuf,
}

#[cfg(unix)]
impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let mut suffix = [0u8; 8];
        rand::rng().fill_bytes(&mut suffix);
        let path = std::env::temp_dir().join(format!("{prefix}-{}", hex::encode(suffix)));
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(unix)]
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
    let line = key.public_key().to_openssh().unwrap();
    AuthorizedKeysVerifier::parse(&line)
}

#[cfg(unix)]
fn base_udp_only_config(listen_addrs: Vec<SocketAddr>) -> ServerConfig {
    let mut cfg = ServerConfig {
        listen_addrs,
        udp_enabled: true,
        tcp_enabled: false,
        print_motd: false,
        ..Default::default()
    };
    cfg.per_source_penalties.enabled = false;
    cfg
}

fn make_connect_params(
    port: u16,
    username: &str,
    key: PrivateKey,
    host_key: &HostKeyPair,
) -> ConnectParams {
    let known = KnownHostsStore::parse(&format!(
        "[localhost]:{port} {}",
        host_key.openssh_public_key().unwrap()
    ));
    let mut p = ConnectParams::new(
        "localhost",
        port,
        UnifiedAuthConfig::with_private_key(username, key),
    );
    p.connect_host = Some("127.0.0.1".to_owned());
    p.transport_mode = TransportMode::Quic;
    p.host_key_policy = HostKeyPolicy::Yes;
    p.known_hosts = known;
    p.connect_timeout = Duration::from_secs(10);
    p
}

#[cfg(unix)]
async fn ox_exec_collect(client: &OxQuicClient, command: &str) -> (Vec<u8>, Vec<u8>, i32) {
    let (_sid, _secret, mut session) = client
        .open_session(None, false)
        .await
        .expect("open_session");
    session.request_exec(command).await.expect("request_exec");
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

#[cfg(unix)]
fn pick_distinct_loopback_ports(count: usize) -> Vec<SocketAddr> {
    let mut sockets = Vec::with_capacity(count);
    let mut addrs = Vec::with_capacity(count);
    for _ in 0..count {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("probe bind");
        addrs.push(sock.local_addr().unwrap());
        sockets.push(sock);
    }
    drop(sockets);
    addrs
}

#[path = "privsep_prebind_tests/dual_server_prebound.rs"]
mod dual_server_prebound;
#[cfg(unix)]
#[path = "privsep_prebind_tests/privsep_child_e2e.rs"]
mod privsep_child_e2e;
#[cfg(unix)]
#[path = "privsep_prebind_tests/privsep_zero_rtt_reject.rs"]
mod privsep_zero_rtt_reject;
#[cfg(unix)]
#[path = "privsep_prebind_tests/scm_rights_transfer.rs"]
mod scm_rights_transfer;
