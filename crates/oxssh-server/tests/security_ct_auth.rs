//! Security & constant-time authentication integration tests:
//!
//! (a) Unknown-user vs valid-user auth failure timing is within tight variance & emits identical
//!     generic wire error (`"authentication failed"` / `"0-RTT authentication rejected"`), and
//!     unsigned `PublicKeyProbe` rejections do not burn `max_auth_tries`.
//! (b) `ResumeSecret` CT comparison, zeroization, and unified `SessionResume` error (`code: 403`,
//!     `"session resume rejected"`).
//! (c) Default `ssh3_enabled = false` rejects SSH3 `h3` while allowing QUIC `oxssh/1` + SSHv2
//!     (and `DualServerConfig::new(..., None, None, None)` does not advertise `h3`).
//! (d) `require_post_quantum = true` enforces PQ-only TLS 1.3 (including privsep TLS config)
//!     and PQ-only SSHv2 KEX, and propagates from `RequirePostQuantum yes` client config.
//! (e) SSHv2 `TrustedUserCAKeys` eliminates the unsigned CA-presence username oracle and enforces
//!     resolved user groups (`AllowGroups` / `DenyGroups`).

#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use oxssh_config::{ClientConfigLoader, ServerConfig};
use oxssh_core::{ALPN_HTTP3, ALPN_OXSSH_V1, HandshakeId, ResumeSecret, SessionId, TransportMode};
use oxssh_crypto::{
    AuthorizedKeysVerifier, ClientTlsOptions, HostKeyPair, HostKeyPolicy, KnownHostsStore,
    ServerTlsOptions, build_client_tls_config_with_pq, sign_tls_binding,
};
use oxssh_proto::{
    AuthMethodPayload, Capabilities, OXSSH_PROTO_VERSION, OxMessage, read_message, write_message,
};
use oxssh_server::{
    InProcessPrivsepConfig, PrivsepAuthHandle, PrivsepAuthMethod, RunningServer,
    RunningServerOptions, ServerAuthOverrides, build_privsep_server_tls_config,
};
use oxssh_ssh2::russh::{self, Preferred};
use oxssh_ssh2::{
    AuthOutcome, Ssh2AuthConfig, Ssh2Client, Ssh2ClientConfig, Ssh2Server, Ssh2ServerAuth,
    Ssh2ServerConfig, is_post_quantum_kex_name,
};
use oxssh_transport::{
    ConnectParams, DualServerConfig, GENERIC_AUTH_FAILED_MSG, GENERIC_ZERO_RTT_REJECTED_MSG,
    HandshakeRacer, UnifiedAuthConfig, export_oxssh_auth_secret,
};
use quinn_flaky::{
    AdaptiveRedundancySocket, RedundancyConfig, build_client_config, flaky_endpoint_config,
    flaky_transport_config,
};
use rand::RngCore;
use ssh_key::getrandom::SysRng;
use ssh_key::rand_core::UnwrapErr;
use ssh_key::{Algorithm, PrivateKey};
use tokio::net::TcpListener;
use tokio::sync::watch;
use zeroize::{Zeroize, ZeroizeOnDrop};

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

fn base_server_config() -> ServerConfig {
    let mut cfg = ServerConfig {
        listen_addrs: vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)],
        udp_enabled: true,
        tcp_enabled: true,
        print_motd: false,
        max_auth_tries: 6,
        ..Default::default()
    };
    cfg.per_source_penalties.enabled = false;
    cfg
}

fn make_server_opts(
    cfg: ServerConfig,
    host_key: HostKeyPair,
    dir: &Path,
    overrides: ServerAuthOverrides,
) -> RunningServerOptions {
    let mut opts = RunningServerOptions::new(cfg, host_key, dir.join("data"), dir.join("sessions"));
    opts.strict_modes = false;
    opts.auth_overrides = overrides;
    opts
}

async fn connect_raw_ox_quic(
    addr: SocketAddr,
    require_post_quantum: bool,
) -> (quinn::Endpoint, quinn::Connection) {
    let sock = AdaptiveRedundancySocket::bind(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        RedundancyConfig::disabled(),
    )
    .unwrap();
    let (client_tls, _rx) = build_client_tls_config_with_pq(
        ClientTlsOptions {
            target_host: "localhost".into(),
            target_port: addr.port(),
            known_hosts: KnownHostsStore::new(),
            policy: HostKeyPolicy::AcceptNew,
            prompt_callback: None,
            alpn_protocols: vec![ALPN_OXSSH_V1.to_vec()],
            enable_zero_rtt: false,
        },
        require_post_quantum,
    )
    .unwrap();
    let transport = Arc::new(flaky_transport_config(true, 60, 15));
    let quic_cfg = build_client_config(client_tls, transport).unwrap();
    let mut ep = quinn::Endpoint::new_with_abstract_socket(
        flaky_endpoint_config(),
        None,
        Arc::clone(&sock) as Arc<dyn quinn::AsyncUdpSocket>,
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();
    ep.set_default_client_config(quic_cfg);
    let conn = ep.connect(addr, "localhost").unwrap().await.unwrap();
    (ep, conn)
}

#[derive(Debug)]
struct AcceptAnyCertVerifierForTest;

#[path = "security_ct_auth/probe_raw_pubkey_auth_attempt.rs"]
mod probe_raw_pubkey_auth_attempt;
use probe_raw_pubkey_auth_attempt::*;
#[path = "security_ct_auth/accept_any_cert_verifier_for_test.rs"]
mod accept_any_cert_verifier_for_test;
#[path = "security_ct_auth/require_post_quantum_enforces_pq_tests.rs"]
mod require_post_quantum_enforces_pq_tests;
#[path = "security_ct_auth/resume_secret_ct_zeroize_and_tests.rs"]
mod resume_secret_ct_zeroize_and_tests;
#[path = "security_ct_auth/ssh2_trusted_ca_uniform_probe_tests.rs"]
mod ssh2_trusted_ca_uniform_probe_tests;
#[path = "security_ct_auth/unknown_vs_valid_user_auth_tests.rs"]
mod unknown_vs_valid_user_auth_tests;
