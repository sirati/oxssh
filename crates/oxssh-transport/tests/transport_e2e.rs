//! End-to-end async integration tests for `oxssh-transport` running live on loopback.
//!
//! Verifies:
//! 1. Dual-UDP + TCP race against `DualServer`: UDP wins (`OxQuic`), sibling UDP attempt 1
//!    is deduplicated as `BenignDuplicate` (zero penalty), and replay of attempt 0 or 1 is
//!    rejected as `ReplayAttack` (with DDoS penalty).
//! 2. 0-RTT pre-encrypted `ResumeSession` and `FreshConnect` sealed to the server's static
//!    X25519 host key (and anti-replay rejection of a captured 0-RTT envelope).
//! 3. Graceful TCP fallback when UDP is unreachable (only TCP `Ssh2Server` listening).
//! 4. ALPN `"h3"` interoperability against a vanilla `Ssh3ServerHandler`-only QUIC endpoint.
//! 5. All 4 ProxyJump topologies (QUIC->QUIC UDP relay, QUIC->SSH2 TCP stream, plain SSH2->
//!    8-link `oxssh-udpmux`->QUIC target, and plain SSH2->plain SSH2 automatic fallback).
//! 6. DDoS penalty actor (repeated failed auths trigger block, IPv6 `/64` bucketing, exempt
//!    CIDRs bypass penalties, QUIC stateless Retry under startup load) + live socket migration,
//!    UDP datagram + reliable stream fallback, reverse TCP, agent forwarding, and restart notices.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use oxssh_config::{AddressFamily, MaxStartups, MultipathMode, PenaltyConfig, resolve_from_str};
use oxssh_core::{
    ALPN_HTTP3, HandshakeId, OxError, ResumeSecret, SessionId, TransportMode, WindowSize,
};
use oxssh_crypto::{
    AuthorizedKeysVerifier, ClientChallengeVault, HostKeyPair, HostKeyPolicy, IssuedChallenge,
    KnownHostsStore, ServerChallengePool, ServerChallengePoolConfig, ServerTlsOptions,
    build_server_tls_config,
};
use oxssh_multipath::{MultipathJoinPacket, PathId, SplitPolicy, TrafficClass};
use oxssh_proto::{Capabilities, OxMessage, ZeroRttIntent, read_message, write_message};
use oxssh_ssh2::{
    ChannelOpenFailure, SessionRequestReply, Ssh2Server, Ssh2ServerAuth, Ssh2ServerBackend,
    Ssh2ServerConfig, Ssh2ServerEvent,
};
use oxssh_ssh3::{
    Ssh3ChannelMessage, Ssh3ChannelRequest, Ssh3ServerConfig, Ssh3ServerEvent, Ssh3ServerHandler,
    default_ssh3_transport_config,
};
use oxssh_transport::{
    ConnectParams, DdosConfig, DualServer, DualServerConfig, HandshakeRacer, JumpConnectSpec,
    OxControlReply, OxKbdStep, OxMultipathHub, OxQuicServerConfig, OxResumeVerifier, OxServerAuth,
    OxServerEvent, UnifiedAuthConfig, ZeroRttClientIntent, ZeroRttClientSpec, now_unix_ms,
    send_raw_multipath_join, serve_direct_tcp_relay, serve_udp_relay, unrestricted_permissions,
};
use rand::RngCore;
use ssh_key::getrandom::SysRng;
use ssh_key::rand_core::UnwrapErr;
use ssh_key::{Algorithm, PrivateKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};

// ============================================================================
// Shared Test Helpers (Zero Locks)
// ============================================================================

fn gen_ed25519_key() -> PrivateKey {
    let mut rng = UnwrapErr(SysRng);
    PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap()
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

type AuthObsTx = mpsc::Sender<(String, Option<String>, Option<SessionId>)>;

/// Spawn a standalone TCP-only vanilla `Ssh2Server` on `127.0.0.1:0`.
async fn spawn_tcp_only_ssh2_server(
    user_key: &PrivateKey,
    tag: &'static str,
) -> (SocketAddr, watch::Sender<bool>) {
    let host_key = HostKeyPair::generate_ed25519("ssh2-only-host").unwrap();
    let cfg = Ssh2ServerConfig::from_host_key_pair(
        &host_key,
        Ssh2ServerAuth::authorized_keys(verifier_for_keys(&[user_key])),
    );
    let (server, backend) = Ssh2Server::new(cfg).unwrap();
    spawn_ssh2_backend(backend, tag);

    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = server.serve_listener(listener, stop_rx).await;
    });
    (addr, stop_tx)
}

// ============================================================================
// Test 9: Dual-Endpoint Multipath Bonding, Single Auth, Striping & Replay Rejection
// ============================================================================

async fn dial_raw_quic_for_test(
    addr: SocketAddr,
) -> (
    quinn::Connection,
    quinn::Endpoint,
    Arc<quinn_flaky::AdaptiveRedundancySocket>,
) {
    use oxssh_crypto::{ClientTlsOptions, build_client_tls_config};
    use quinn_flaky::{
        AdaptiveRedundancySocket, RedundancyConfig, build_client_config, flaky_endpoint_config,
        flaky_transport_config,
    };

    let bind = if addr.is_ipv6() {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let sock = AdaptiveRedundancySocket::bind(bind, RedundancyConfig::client()).unwrap();
    let (client_tls, _rx) = build_client_tls_config(ClientTlsOptions {
        target_host: "localhost".to_owned(),
        target_port: addr.port(),
        known_hosts: KnownHostsStore::default(),
        policy: HostKeyPolicy::AcceptNew,
        prompt_callback: None,
        alpn_protocols: vec![oxssh_core::ALPN_OXSSH_V1.to_vec()],
        enable_zero_rtt: true,
    })
    .unwrap();
    let qcfg =
        build_client_config(client_tls, Arc::new(flaky_transport_config(true, 30, 5))).unwrap();
    let mut ep = quinn::Endpoint::new_with_abstract_socket(
        flaky_endpoint_config(),
        None,
        Arc::clone(&sock) as Arc<dyn quinn::AsyncUdpSocket>,
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();
    ep.set_default_client_config(qcfg);
    let conn = ep.connect(addr, "localhost").unwrap().await.unwrap();
    (conn, ep, sock)
}

// Delay both directions independently, preserving stream ordering per TCP
// connection. Every 50th read gets one extra RTT of head-of-line blocking.
// This models retransmission stalls; it is not kernel packet loss.
async fn delayed_tcp_half(
    mut r: tokio::net::tcp::OwnedReadHalf,
    mut w: tokio::net::tcp::OwnedWriteHalf,
) {
    let (tx, mut rx) = mpsc::channel::<(tokio::time::Instant, Bytes)>(512);
    let read = async {
        let mut seq = 0;
        let mut buf = vec![0; 1460];
        while let Ok(n) = r.read(&mut buf).await {
            if n == 0 {
                break;
            }
            seq += 1;
            let delay = if seq % 50 == 0 { 375 } else { 125 };
            if tx
                .send((
                    tokio::time::Instant::now() + Duration::from_millis(delay),
                    Bytes::copy_from_slice(&buf[..n]),
                ))
                .await
                .is_err()
            {
                break;
            }
        }
        drop(tx);
    };
    let write = async {
        while let Some((due, data)) = rx.recv().await {
            if tokio::time::Instant::now() < due {
                tokio::time::sleep_until(due).await;
            }
            if w.write_all(&data).await.is_err() {
                break;
            }
        }
    };
    tokio::join!(read, write);
}

#[path = "transport_e2e/ox_backend.rs"]
mod ox_backend;
use ox_backend::*;
#[path = "transport_e2e/dual_server.rs"]
mod dual_server;
use dual_server::*;
#[path = "transport_e2e/dial_single_ox_attempt.rs"]
mod dial_single_ox_attempt;
#[path = "transport_e2e/dual_udp_tcp_race_benign_tests.rs"]
mod dual_udp_tcp_race_benign_tests;
use dial_single_ox_attempt::*;
#[path = "transport_e2e/bastion_tests.rs"]
mod bastion_tests;
#[path = "transport_e2e/bulk_sidecar_binds_authenticated_udp_tests.rs"]
mod bulk_sidecar_binds_authenticated_udp_tests;
#[path = "transport_e2e/control_stream_reader_survives_concurrent_tests.rs"]
mod control_stream_reader_survives_concurrent_tests;
#[path = "transport_e2e/ddos_penalties_ipv6_exempt_quic_tests.rs"]
mod ddos_penalties_ipv6_exempt_quic_tests;
#[path = "transport_e2e/direct_udpmux_password_kbd_auth_tests.rs"]
mod direct_udpmux_password_kbd_auth_tests;
#[path = "transport_e2e/dual_endpoint_multipath_bonding_single_tests.rs"]
mod dual_endpoint_multipath_bonding_single_tests;
#[path = "transport_e2e/forward_grant_burst_tests.rs"]
mod forward_grant_burst_tests;
#[cfg(unix)]
#[path = "transport_e2e/forward_secret_challenge_pool_zero_tests.rs"]
mod forward_secret_challenge_pool_zero_tests;
#[path = "transport_e2e/multi_target_alias_dialing_bypasses_tests.rs"]
mod multi_target_alias_dialing_bypasses_tests;
#[path = "transport_e2e/relay_fixture.rs"]
mod relay_fixture;
#[path = "transport_e2e/session_wire_helpers_screen_diff_tests.rs"]
mod session_wire_helpers_screen_diff_tests;
#[path = "transport_e2e/zero_rtt_fresh_connect_and_tests.rs"]
mod zero_rtt_fresh_connect_and_tests;
use relay_fixture::*;
#[path = "transport_e2e/login_policy.rs"]
mod login_policy;
#[path = "transport_e2e/tcp_companion_policy_proxy.rs"]
mod tcp_companion_policy_proxy;
#[path = "transport_e2e/tcp_companion_policy_tests.rs"]
mod tcp_companion_policy_tests;
#[path = "transport_e2e/tcp_companion_resilience_tests.rs"]
mod tcp_companion_resilience_tests;
#[path = "transport_e2e/audit8a_racer_tests.rs"]
mod audit8a_racer_tests;
#[path = "transport_e2e/audit9a_racer_helpers.rs"]
mod audit9a_racer_helpers;
#[path = "transport_e2e/audit9a_racer_tests.rs"]
mod audit9a_racer_tests;
#[path = "transport_e2e/audit10_racer_helpers.rs"]
mod audit10_racer_helpers;
#[path = "transport_e2e/audit10_racer_tests.rs"]
mod audit10_racer_tests;
#[path = "transport_e2e/audit11_racer_helpers.rs"]
mod audit11_racer_helpers;
#[path = "transport_e2e/audit11_racer_tests.rs"]
mod audit11_racer_tests;
#[path = "transport_e2e/audit11_zero_rtt_and_hop_tests.rs"]
mod audit11_zero_rtt_and_hop_tests;
#[path = "transport_e2e/racer_fallback_and_qmux_proxy.rs"]
mod racer_fallback_and_qmux_proxy;
#[path = "transport_e2e/racer_fallback_and_qmux_tests.rs"]
mod racer_fallback_and_qmux_tests;
