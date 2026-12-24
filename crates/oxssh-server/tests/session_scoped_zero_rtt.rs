//! End-to-end integration tests for pubkey-free, in-memory-only, pre-prepared
//! session-scoped forward-secret 0-RTT reconnect and strict server-side session scoping.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use oxssh_config::ServerConfig;
use oxssh_core::{ResumeSecret, SessionId, TransportMode};
use oxssh_crypto::{
    AuthorizedKeysVerifier, HostKeyPair, HostKeyPolicy, KnownHostsStore, SealedSpearheadBatch,
    seal_session_reconnect_spearhead_batch,
};
use oxssh_proto::OxMessage;
use oxssh_server::{RunningServer, RunningServerOptions, ServerAuthOverrides};
use oxssh_transport::{
    ConnectParams, HandshakeRacer, OxQuicClient, OxSessionStream, UnifiedAuthConfig,
};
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

fn make_server_options(
    host_key: HostKeyPair,
    base_dir: &Path,
    user_keys: &[&PrivateKey],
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
        static_authorized_keys: Some(Arc::new(verifier_for_keys(user_keys))),
        allow_virtual_users: true,
        ..ServerAuthOverrides::default()
    };
    opts
}

fn pubkey_connect_params(port: u16, username: &str, key: PrivateKey) -> ConnectParams {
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

fn pubkey_free_reconnect_params(
    port: u16,
    username: &str,
    session_id: SessionId,
    resume_secret: ResumeSecret,
    zero_rtt_batch: Option<&SealedSpearheadBatch>,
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
    p.host_key_policy = HostKeyPolicy::AcceptNew;
    p.known_hosts = KnownHostsStore::default();
    p.connect_timeout = Duration::from_secs(10);
    if let Some(batch) = zero_rtt_batch {
        p.set_forward_secret_zero_rtt(batch);
    }
    p
}

async fn read_until_marker(
    sess: &mut OxSessionStream,
    last_offset: &mut u64,
    marker: &str,
) -> String {
    let mut acc = String::new();
    timeout(Duration::from_secs(8), async {
        while !acc.contains(marker) {
            match sess.recv_message().await.expect("recv_message") {
                Some(OxMessage::SessionData {
                    offset, payload, ..
                }) => {
                    *last_offset = offset + payload.len() as u64;
                    acc.push_str(&String::from_utf8_lossy(&payload));
                }
                Some(OxMessage::ExitStatus { .. }) | None => break,
                Some(_) => {}
            }
        }
    })
    .await
    .expect("timed out waiting for marker");
    acc
}

async fn replenish_batches(
    client: &OxQuicClient,
    username: &str,
    session_id: SessionId,
    resume_secret: &ResumeSecret,
    device_binding: [u8; 32],
    count: u8,
) -> Vec<SealedSpearheadBatch> {
    let (host_fp, server_x25519_pub, wire_challenges) = client
        .request_session_zero_rtt_challenges(session_id, resume_secret, device_binding, count)
        .await
        .expect("request_session_zero_rtt_challenges must succeed");
    assert_eq!(wire_challenges.len(), count as usize);

    wire_challenges
        .into_iter()
        .map(|w| {
            let issued = oxssh_crypto::IssuedChallenge::from(w);
            seal_session_reconnect_spearhead_batch(
                &issued,
                &server_x25519_pub,
                &host_fp,
                &device_binding,
                username,
                session_id,
                resume_secret,
                8,
            )
            .expect("seal session reconnect spearhead batch")
        })
        .collect()
}

#[path = "session_scoped_zero_rtt/audit8a_detach_revocation_tests.rs"]
mod audit8a_detach_revocation_tests;
#[path = "session_scoped_zero_rtt/clean_detach_revocation_tests.rs"]
mod clean_detach_revocation_tests;
#[path = "session_scoped_zero_rtt/pubkey_free_zero_rtt_and_tests.rs"]
mod pubkey_free_zero_rtt_and_tests;
#[path = "session_scoped_zero_rtt/temp_dir_guard.rs"]
mod temp_dir_guard;
