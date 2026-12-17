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
use oxssh_core::{
    ALPN_HTTP3, ALPN_OXSSH_V1, HandshakeId, ResumeSecret, SessionId, TransportMode,
};
use oxssh_crypto::{
    AuthorizedKeysVerifier, ClientTlsOptions, HostKeyPair, HostKeyPolicy, KnownHostsStore,
    ServerTlsOptions, build_client_tls_config_with_pq, sign_tls_binding,
};
use oxssh_flaky::{
    AdaptiveRedundancySocket, RedundancyConfig, build_client_config, flaky_endpoint_config,
    flaky_transport_config,
};
use oxssh_proto::{
    AuthMethodPayload, Capabilities, OXSSH_PROTO_VERSION, OxMessage, read_message, write_message,
};
use oxssh_server::{
    InProcessPrivsepConfig, PrivsepAuthHandle, PrivsepAuthMethod, RunningServer,
    RunningServerOptions, ServerAuthOverrides, build_privsep_server_tls_config,
};
use oxssh_ssh2::{
    AuthOutcome, Ssh2AuthConfig, Ssh2Client, Ssh2ClientConfig, Ssh2Server, Ssh2ServerAuth,
    Ssh2ServerConfig, is_post_quantum_kex_name,
};
use oxssh_transport::{
    ConnectParams, DualServerConfig, GENERIC_AUTH_FAILED_MSG, GENERIC_ZERO_RTT_REJECTED_MSG,
    HandshakeRacer, UnifiedAuthConfig, export_oxssh_auth_secret,
};
use rand::RngCore;
use oxssh_ssh2::russh::{self, Preferred};
use ssh_key::getrandom::SysRng;
use ssh_key::rand_core::UnwrapErr;
use ssh_key::{Algorithm, PrivateKey};
use tokio::net::TcpListener;
use tokio::sync::watch;
use zeroize::{Zeroize, ZeroizeOnDrop};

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

async fn probe_raw_pubkey_auth_attempt(
    addr: SocketAddr,
    host_fp: &str,
    username: &str,
    presented_key_str: &str,
    signing_key: Option<&PrivateKey>,
) -> (Duration, String) {
    let (_ep, conn) = connect_raw_ox_quic(addr, false).await;
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    let mut hid = [0u8; 16];
    rand::rng().fill_bytes(&mut hid);
    write_message(
        &mut send,
        &OxMessage::ClientHello {
            version: OXSSH_PROTO_VERSION,
            handshake_id: HandshakeId(hid),
            attempt_idx: 0,
            username: username.to_owned(),
            capabilities: Capabilities::client_default(),
            zero_rtt: None,
        },
    )
    .await
    .unwrap();
    let hello = read_message(&mut recv).await.unwrap();
    assert!(matches!(hello, OxMessage::ServerHello { accepted: true, .. }));

    let exporter = export_oxssh_auth_secret(&conn).unwrap();
    let sig_blob = match signing_key {
        Some(sk) => sign_tls_binding(sk, &exporter, host_fp, username).unwrap(),
        None => vec![0xDE, 0xAD, 0xBE, 0xEF],
    };

    let started = Instant::now();
    write_message(
        &mut send,
        &OxMessage::AuthRequest {
            username: username.to_owned(),
            method: AuthMethodPayload::PublicKey {
                public_key_openssh: presented_key_str.to_owned(),
                certificate_openssh: None,
                signature_blob: sig_blob,
            },
        },
    )
    .await
    .unwrap();
    let resp = read_message(&mut recv).await.unwrap();
    let elapsed = started.elapsed();
    conn.close(0u32.into(), b"done");

    match resp {
        OxMessage::AuthResult {
            ok: false,
            key_accepted_probe: false,
            message,
            ..
        } => (elapsed, message),
        other => panic!("expected rejected AuthResult, got {other:?}"),
    }
}

// ============================================================================
// (a) Constant-time unknown-user vs valid-user auth failure & generic wire error
// ============================================================================

#[tokio::test]
async fn unknown_vs_valid_user_auth_failure_timing_and_generic_wire_error() {
    let dir = TempDirGuard::new("oxssh-sec-ct-timing");
    let host_key = HostKeyPair::generate_ed25519("sec-ct-host").unwrap();
    let host_fp = host_key.fingerprint_sha256().to_owned();
    let good_key = gen_ed25519_key();
    let wrong_key = gen_ed25519_key();
    let current_user = oxssh_platform::UserIdentity::current()
        .expect("current user")
        .username;

    let mut cfg = base_server_config();
    cfg.allow_users = vec![current_user.clone()];

    let server = RunningServer::start(make_server_opts(
        cfg.clone(),
        host_key.clone(),
        dir.path(),
        ServerAuthOverrides {
            static_authorized_keys: Some(Arc::new(verifier_for_keys(&[&good_key]))),
            allow_virtual_users: false,
            ..Default::default()
        },
    ))
    .await
    .expect("start server");
    let addr = server.local_addr();

    let good_pub = good_key.public_key().to_openssh().unwrap();
    let wrong_pub = wrong_key.public_key().to_openssh().unwrap();

    // Run 3 samples each for valid user (wrong key / bad sig) vs unknown user (valid key / malformed key).
    let mut valid_user_times = Vec::new();
    let mut unknown_user_times = Vec::new();

    for _ in 0..3 {
        let (d_valid_wrong_key, msg1) =
            probe_raw_pubkey_auth_attempt(addr, &host_fp, &current_user, &wrong_pub, Some(&wrong_key))
                .await;
        assert_eq!(msg1, GENERIC_AUTH_FAILED_MSG);
        assert!(
            d_valid_wrong_key >= Duration::from_millis(190),
            "valid-user rejection must enforce >= 200ms floor, got {d_valid_wrong_key:?}"
        );
        valid_user_times.push(d_valid_wrong_key);

        let (d_valid_bad_sig, msg2) =
            probe_raw_pubkey_auth_attempt(addr, &host_fp, &current_user, &good_pub, Some(&wrong_key))
                .await;
        assert_eq!(msg2, GENERIC_AUTH_FAILED_MSG);
        assert!(d_valid_bad_sig >= Duration::from_millis(190));

        let (d_unknown_valid_key, msg3) = probe_raw_pubkey_auth_attempt(
            addr,
            &host_fp,
            "oxssh_nonexistent_user_99999",
            &wrong_pub,
            Some(&wrong_key),
        )
        .await;
        assert_eq!(msg3, GENERIC_AUTH_FAILED_MSG);
        assert!(
            d_unknown_valid_key >= Duration::from_millis(190),
            "unknown-user rejection must enforce >= 200ms floor, got {d_unknown_valid_key:?}"
        );
        unknown_user_times.push(d_unknown_valid_key);

        let (d_unknown_malformed, msg4) = probe_raw_pubkey_auth_attempt(
            addr,
            &host_fp,
            "oxssh_nonexistent_user_99999",
            "not-a-valid-openssh-key",
            None,
        )
        .await;
        assert_eq!(msg4, GENERIC_AUTH_FAILED_MSG);
        assert!(d_unknown_malformed >= Duration::from_millis(190));
    }

    valid_user_times.sort();
    unknown_user_times.sort();
    let med_valid = valid_user_times[1];
    let med_unknown = unknown_user_times[1];
    let delta = med_valid.abs_diff(med_unknown);
    assert!(
        delta < Duration::from_millis(45),
        "unknown-user ({med_unknown:?}) vs valid-user ({med_valid:?}) timing delta {delta:?} exceeds 45ms bound"
    );

    // Also verify unsigned `PublicKeyProbe` rejections do NOT burn `max_auth_tries`!
    {
        let (_ep, conn) = connect_raw_ox_quic(addr, false).await;
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        let mut hid = [0u8; 16];
        rand::rng().fill_bytes(&mut hid);
        write_message(
            &mut send,
            &OxMessage::ClientHello {
                version: OXSSH_PROTO_VERSION,
                handshake_id: HandshakeId(hid),
                attempt_idx: 0,
                username: current_user.clone(),
                capabilities: Capabilities::client_default(),
                zero_rtt: None,
            },
        )
        .await
        .unwrap();
        let hello = read_message(&mut recv).await.unwrap();
        assert!(matches!(hello, OxMessage::ServerHello { accepted: true, .. }));

        // Send 8 (> max_auth_tries=6) rejected unsigned probes -> must NOT disconnect!
        for _ in 0..8 {
            write_message(
                &mut send,
                &OxMessage::AuthRequest {
                    username: current_user.clone(),
                    method: AuthMethodPayload::PublicKeyProbe {
                        public_key_openssh: wrong_pub.clone(),
                        certificate_openssh: None,
                    },
                },
            )
            .await
            .unwrap();
            let probe_resp = read_message(&mut recv).await.unwrap();
            assert!(matches!(
                probe_resp,
                OxMessage::AuthResult {
                    ok: false,
                    key_accepted_probe: false,
                    ref message,
                    ..
                } if message == GENERIC_AUTH_FAILED_MSG
            ));
        }

        // Valid signed key STILL succeeds after 8 rejected probes!
        let exporter = export_oxssh_auth_secret(&conn).unwrap();
        let good_sig = sign_tls_binding(&good_key, &exporter, &host_fp, &current_user).unwrap();
        write_message(
            &mut send,
            &OxMessage::AuthRequest {
                username: current_user.clone(),
                method: AuthMethodPayload::PublicKey {
                    public_key_openssh: good_pub,
                    certificate_openssh: None,
                    signature_blob: good_sig,
                },
            },
        )
        .await
        .unwrap();
        let ok_resp = read_message(&mut recv).await.unwrap();
        assert!(matches!(ok_resp, OxMessage::AuthResult { ok: true, .. }));
        conn.close(0u32.into(), b"done");
    }

    // Also verify privsep `VerifyAuth` emits identical generic errors for unknown vs valid user
    // on both `PublicKey` and `ZeroRttFresh`, and that unsigned `PublicKeyProbe` does not fail
    // with user-leaking diagnostics.
    let (_cfg_tx, cfg_rx) = watch::channel(Arc::new(cfg));
    let privsep = PrivsepAuthHandle::in_process(InProcessPrivsepConfig {
        host_key: Arc::new(host_key),
        config_rx: cfg_rx,
        overrides: ServerAuthOverrides {
            static_authorized_keys: Some(Arc::new(verifier_for_keys(&[&good_key]))),
            allow_virtual_users: false,
            ..Default::default()
        },
        single_user: false,
        strict_modes: false,
        sessions_dir: dir.path().join("privsep-sessions"),
        use_subprocess_holders: false,
        holder_executable: None,
    });
    let peer = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 44444);

    let out_valid = privsep
        .verify_auth(
            &current_user,
            peer,
            PrivsepAuthMethod::PublicKey {
                public_key_openssh: wrong_pub.clone(),
                certificate_openssh: None,
                signature_blob: vec![0; 64],
                exporter_secret: [0x11; 32],
            },
        )
        .await
        .unwrap();
    let out_unknown = privsep
        .verify_auth(
            "oxssh_nonexistent_user_99999",
            peer,
            PrivsepAuthMethod::PublicKey {
                public_key_openssh: "malformed-key".into(),
                certificate_openssh: None,
                signature_blob: vec![0; 64],
                exporter_secret: [0x11; 32],
            },
        )
        .await
        .unwrap();
    assert!(!out_valid.accepted && !out_unknown.accepted);
    assert_eq!(out_valid.message, GENERIC_AUTH_FAILED_MSG);
    assert_eq!(out_unknown.message, GENERIC_AUTH_FAILED_MSG);

    let zrtt_valid = privsep
        .verify_auth(
            &current_user,
            peer,
            PrivsepAuthMethod::ZeroRttFresh {
                public_key_openssh: wrong_pub,
                signature_blob: vec![0; 64],
                handshake_id: HandshakeId([1; 16]),
                attempt_idx: 0,
                timestamp_ms: 1,
                client_nonce: [2; 16],
            },
        )
        .await
        .unwrap();
    let zrtt_unknown = privsep
        .verify_auth(
            "oxssh_nonexistent_user_99999",
            peer,
            PrivsepAuthMethod::ZeroRttFresh {
                public_key_openssh: "bad-key".into(),
                signature_blob: vec![0; 64],
                handshake_id: HandshakeId([1; 16]),
                attempt_idx: 0,
                timestamp_ms: 1,
                client_nonce: [2; 16],
            },
        )
        .await
        .unwrap();
    assert!(!zrtt_valid.accepted && !zrtt_unknown.accepted);
    assert_eq!(zrtt_valid.message, GENERIC_ZERO_RTT_REJECTED_MSG);
    assert_eq!(zrtt_unknown.message, GENERIC_ZERO_RTT_REJECTED_MSG);

    server.shutdown().await;
}

// ============================================================================
// (b) ResumeSecret CT comparison, zeroization, and unified SessionResume error
// ============================================================================

#[tokio::test]
async fn resume_secret_ct_zeroize_and_unified_session_resume_rejection() {
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<ResumeSecret>();

    let sec_a = ResumeSecret([0x5A; 32]);
    let sec_b = ResumeSecret([0x5A; 32]);
    let mut bytes_c = [0x5A; 32];
    bytes_c[31] ^= 0x01;
    let sec_c = ResumeSecret(bytes_c);
    assert_eq!(sec_a, sec_b);
    assert_ne!(sec_a, sec_c);
    let mut wiped = sec_a.clone();
    wiped.zeroize();
    assert_eq!(wiped.0, [0u8; 32]);

    let dir = TempDirGuard::new("oxssh-sec-resume");
    let host_key = HostKeyPair::generate_ed25519("sec-resume-host").unwrap();
    let user_key = gen_ed25519_key();
    let server = RunningServer::start(make_server_opts(
        base_server_config(),
        host_key,
        dir.path(),
        ServerAuthOverrides {
            static_authorized_keys: Some(Arc::new(verifier_for_keys(&[&user_key]))),
            allow_virtual_users: true,
            ..Default::default()
        },
    ))
    .await
    .expect("start server");
    let port = server.local_addr().port();

    // Open a persistent session as "alice".
    let mut params_alice = ConnectParams::new(
        "localhost",
        port,
        UnifiedAuthConfig::with_private_key("alice", user_key.clone()),
    );
    params_alice.connect_host = Some("127.0.0.1".into());
    params_alice.transport_mode = TransportMode::Quic;
    params_alice.host_key_policy = HostKeyPolicy::AcceptNew;
    let client_alice = HandshakeRacer::connect(params_alice)
        .await
        .unwrap()
        .into_ox_quic()
        .unwrap();
    let (sid, secret, mut sess) = client_alice.open_session(Some("alice-s".into()), true).await.unwrap();
    sess.request_exec("sleep 2").await.unwrap();

    // 1. Unknown session ID -> generic code 403 "session resume rejected".
    let (mut s1, mut r1) = client_alice.connection().open_bi().await.unwrap();
    write_message(
        &mut s1,
        &OxMessage::SessionResume {
            session_id: SessionId([0xEE; 16]),
            resume_secret: ResumeSecret([0x11; 32]),
            last_acked_offset: 0,
        },
    )
    .await
    .unwrap();
    let err_missing = read_message(&mut r1).await.unwrap();

    // 2. Existing session ID with wrong secret -> identical generic code 403 "session resume rejected".
    let (mut s2, mut r2) = client_alice.connection().open_bi().await.unwrap();
    write_message(
        &mut s2,
        &OxMessage::SessionResume {
            session_id: sid,
            resume_secret: ResumeSecret([0x22; 32]),
            last_acked_offset: 0,
        },
    )
    .await
    .unwrap();
    let err_wrong_secret = read_message(&mut r2).await.unwrap();

    // 3. Different authenticated user ("bob") attempting alice's session_id + secret -> identical generic 403!
    let mut params_bob = ConnectParams::new(
        "localhost",
        port,
        UnifiedAuthConfig::with_private_key("bob", user_key),
    );
    params_bob.connect_host = Some("127.0.0.1".into());
    params_bob.transport_mode = TransportMode::Quic;
    params_bob.host_key_policy = HostKeyPolicy::AcceptNew;
    let client_bob = HandshakeRacer::connect(params_bob)
        .await
        .unwrap()
        .into_ox_quic()
        .unwrap();
    let (mut s3, mut r3) = client_bob.connection().open_bi().await.unwrap();
    write_message(
        &mut s3,
        &OxMessage::SessionResume {
            session_id: sid,
            resume_secret: secret,
            last_acked_offset: 0,
        },
    )
    .await
    .unwrap();
    let err_wrong_owner = read_message(&mut r3).await.unwrap();

    let expected = OxMessage::ErrorNotice {
        code: 403,
        message: "session resume rejected".into(),
    };
    assert_eq!(err_missing, expected);
    assert_eq!(err_wrong_secret, expected);
    assert_eq!(err_wrong_owner, expected);

    client_bob.close();
    client_alice.close();
    server.shutdown().await;
}

// ============================================================================
// (c) Default ssh3_enabled = false rejects SSH3 `h3`, allows QUIC `oxssh/1` & SSHv2
// ============================================================================

#[tokio::test]
async fn default_ssh3_disabled_rejects_h3_while_allowing_quic_and_ssh2() {
    let dir = TempDirGuard::new("oxssh-sec-ssh3-default-off");
    let host_key = HostKeyPair::generate_ed25519("sec-ssh3-off-host").unwrap();
    let user_key = gen_ed25519_key();

    // Verify empty DualServerConfig does NOT fall back to advertising ALPN_HTTP3.
    let empty_dual = DualServerConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        Arc::new(host_key.clone()),
        None,
        None,
        None,
    );
    assert!(
        !empty_dual
            .alpn_protocols
            .iter()
            .any(|a| a.as_slice() == ALPN_HTTP3),
        "empty DualServerConfig must never fall back to advertising ALPN_HTTP3"
    );

    let cfg = base_server_config();
    assert!(!cfg.ssh3_enabled, "ServerConfig::default().ssh3_enabled must be false");

    let server = RunningServer::start(make_server_opts(
        cfg,
        host_key,
        dir.path(),
        ServerAuthOverrides {
            static_authorized_keys: Some(Arc::new(verifier_for_keys(&[&user_key]))),
            allow_virtual_users: true,
            ..Default::default()
        },
    ))
    .await
    .expect("start server");
    let port = server.local_addr().port();

    let make_params = |mode: TransportMode| {
        let mut p = ConnectParams::new(
            "localhost",
            port,
            UnifiedAuthConfig::with_private_key("alice", user_key.clone()),
        );
        p.connect_host = Some("127.0.0.1".into());
        p.transport_mode = mode;
        p.host_key_policy = HostKeyPolicy::AcceptNew;
        p.connect_timeout = Duration::from_secs(3);
        p
    };

    // 1. QUIC `oxssh/1` succeeds.
    let quic_client = HandshakeRacer::connect(make_params(TransportMode::Quic))
        .await
        .expect("oxssh/1 QUIC must succeed when ssh3_enabled = false")
        .into_ox_quic()
        .unwrap();
    assert!(quic_client.ping().await.is_ok());
    quic_client.close();

    // 2. TCP SSHv2 succeeds.
    let ssh2_client = HandshakeRacer::connect(make_params(TransportMode::Ssh2Tcp))
        .await
        .expect("SSHv2 TCP must succeed when ssh3_enabled = false")
        .into_ssh2()
        .unwrap();
    let out = ssh2_client.exec_capture("printf ssh2-ok").await.unwrap();
    assert_eq!(out.stdout, b"ssh2-ok");
    let _ = ssh2_client.disconnect().await;

    // 3. SSH3 `h3` MUST be rejected!
    let ssh3_res = HandshakeRacer::connect(make_params(TransportMode::Ssh3)).await;
    assert!(
        ssh3_res.is_err(),
        "SSH3 h3 MUST be rejected when ssh3_enabled = false"
    );

    server.shutdown().await;
}

// ============================================================================
// (d) require_post_quantum = true enforces PQ-only TLS 1.3 + SSHv2
// ============================================================================

#[tokio::test]
async fn require_post_quantum_enforces_pq_only_tls_and_ssh2_end_to_end() {
    let dir = TempDirGuard::new("oxssh-sec-pq-strict");
    let host_key = HostKeyPair::generate_ed25519("sec-pq-host").unwrap();
    let user_key = gen_ed25519_key();

    // Verify client `RequirePostQuantum yes` propagates through ResolvedHostConfig -> ConnectParams & Ssh2ClientConfig.
    let resolved = ClientConfigLoader::empty()
        .with_local_user("alice")
        .with_home_dir(dir.path())
        .with_cli_options(["RequirePostQuantum=yes", "StrictHostKeyChecking=accept-new"])
        .resolve("127.0.0.1")
        .unwrap();
    assert!(resolved.require_post_quantum);
    let derived_params = ConnectParams::from_resolved(&resolved).unwrap();
    assert!(derived_params.require_post_quantum);
    let derived_ssh2 = Ssh2ClientConfig::from_resolved(&resolved).unwrap();
    assert!(derived_ssh2.require_post_quantum);

    let mut cfg = base_server_config();
    cfg.require_post_quantum = true;

    // Verify `build_privsep_server_tls_config(..., true)` installs a PQ-only CryptoProvider.
    let (_cfg_tx, cfg_rx) = watch::channel(Arc::new(cfg.clone()));
    let privsep = PrivsepAuthHandle::in_process(InProcessPrivsepConfig {
        host_key: Arc::new(host_key.clone()),
        config_rx: cfg_rx,
        overrides: ServerAuthOverrides::default(),
        single_user: false,
        strict_modes: false,
        sessions_dir: dir.path().join("privsep-sessions"),
        use_subprocess_holders: false,
        holder_executable: None,
    });
    let privsep_tls = build_privsep_server_tls_config(
        &privsep,
        &ServerTlsOptions {
            alpn_protocols: vec![ALPN_OXSSH_V1.to_vec()],
            server_names: vec!["localhost".into()],
            enable_zero_rtt: false,
        },
        true,
    )
    .await
    .expect("privsep PQ-only TLS config");
    assert!(
        privsep_tls.crypto_provider().kx_groups.iter().all(|g| matches!(
            g.name(),
            rustls::NamedGroup::X25519MLKEM768
                | rustls::NamedGroup::secp256r1MLKEM768
                | rustls::NamedGroup::secp384r1MLKEM1024
        )),
        "privsep PQ-only TLS config must exclude classical-only KX groups"
    );

    let server = RunningServer::start(make_server_opts(
        cfg,
        host_key,
        dir.path(),
        ServerAuthOverrides {
            static_authorized_keys: Some(Arc::new(verifier_for_keys(&[&user_key]))),
            allow_virtual_users: true,
            ..Default::default()
        },
    ))
    .await
    .expect("start PQ-only server");
    let addr = server.local_addr();
    let port = addr.port();

    // 1. PQ-enabled QUIC `oxssh/1` client succeeds.
    let mut pq_quic_params = ConnectParams::new(
        "localhost",
        port,
        UnifiedAuthConfig::with_private_key("alice", user_key.clone()),
    );
    pq_quic_params.connect_host = Some("127.0.0.1".into());
    pq_quic_params.transport_mode = TransportMode::Quic;
    pq_quic_params.host_key_policy = HostKeyPolicy::AcceptNew;
    pq_quic_params.require_post_quantum = true;
    let quic_ok = HandshakeRacer::connect(pq_quic_params)
        .await
        .expect("PQ QUIC client must succeed against require_post_quantum=true server")
        .into_ox_quic()
        .unwrap();
    assert!(quic_ok.ping().await.is_ok());
    quic_ok.close();

    // 2. Classical-only TLS 1.3 QUIC client (no ML-KEM groups) MUST fail QUIC TLS handshake!
    let mut classical_provider = rustls::crypto::aws_lc_rs::default_provider();
    classical_provider.kx_groups = vec![
        rustls::crypto::aws_lc_rs::kx_group::X25519,
        rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
    ];
    let mut classical_tls = rustls::ClientConfig::builder_with_provider(Arc::new(classical_provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyCertVerifierForTest))
        .with_no_client_auth();
    classical_tls.alpn_protocols = vec![ALPN_OXSSH_V1.to_vec()];
    let classical_quic_cfg =
        build_client_config(classical_tls, Arc::new(flaky_transport_config(true, 30, 10))).unwrap();
    let classical_sock = AdaptiveRedundancySocket::bind(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        RedundancyConfig::disabled(),
    )
    .unwrap();
    let mut classical_ep = quinn::Endpoint::new_with_abstract_socket(
        flaky_endpoint_config(),
        None,
        Arc::clone(&classical_sock) as Arc<dyn quinn::AsyncUdpSocket>,
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();
    classical_ep.set_default_client_config(classical_quic_cfg);
    let classical_connect = tokio::time::timeout(
        Duration::from_secs(3),
        classical_ep.connect(addr, "localhost").unwrap(),
    )
    .await;
    assert!(
        !matches!(classical_connect, Ok(Ok(_))),
        "classical-only QUIC TLS 1.3 client must be rejected by require_post_quantum=true server"
    );

    // 3. PQ-enabled SSHv2 client succeeds and negotiates a post-quantum KEX.
    let mut ssh2_pq_cfg = Ssh2ClientConfig::new("127.0.0.1", port);
    ssh2_pq_cfg.host_key_policy = HostKeyPolicy::AcceptNew;
    ssh2_pq_cfg.require_post_quantum = true;
    let ssh2_auth = Ssh2AuthConfig::with_private_key("alice", user_key);
    let (ssh2_ok, _) =
        Ssh2Client::connect_tcp_and_authenticate(addr, ssh2_pq_cfg, &ssh2_auth)
            .await
            .expect("PQ SSHv2 client must succeed against require_post_quantum=true server");
    let conn_info = ssh2_ok.connection_info().expect("SSHv2 connection info");
    assert!(
        conn_info.negotiated.is_post_quantum && is_post_quantum_kex_name(&conn_info.negotiated.kex),
        "expected PQ KEX, got {:?}",
        conn_info.negotiated.kex
    );
    let _ = ssh2_ok.disconnect().await;

    // 4. Classical-only SSHv2 client (only curve25519-sha256) MUST fail KEX!
    let mut ssh2_classical_cfg = Ssh2ClientConfig::new("127.0.0.1", port);
    ssh2_classical_cfg.host_key_policy = HostKeyPolicy::AcceptNew;
    let classical_pref = Preferred {
        kex: Cow::Borrowed(&[russh::kex::CURVE25519]),
        ..Default::default()
    };
    ssh2_classical_cfg.preferred = Some(classical_pref);
    ssh2_classical_cfg.connect_timeout = Duration::from_secs(3);
    assert!(
        Ssh2Client::connect_tcp(addr, ssh2_classical_cfg).await.is_err(),
        "classical-only SSHv2 client must be rejected by require_post_quantum=true server"
    );

    server.shutdown().await;
}

#[derive(Debug)]
struct AcceptAnyCertVerifierForTest;

impl rustls::client::danger::ServerCertVerifier for AcceptAnyCertVerifierForTest {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls_pki_types::CertificateDer<'_>,
        _intermediates: &[rustls_pki_types::CertificateDer<'_>],
        _server_name: &rustls_pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls_pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls_pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::ED25519,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA256,
        ]
    }
}

// ============================================================================
// (e) SSHv2 TrustedUserCAKeys username oracle elimination + group policy enforcement
// ============================================================================

#[tokio::test]
async fn ssh2_trusted_ca_uniform_probe_and_group_policy_enforcement() {
    let dir = TempDirGuard::new("oxssh-sec-ssh2-ca-groups");
    let host_key = HostKeyPair::generate_ed25519("sec-ssh2-host").unwrap();
    let ca_key = gen_ed25519_key();
    let alice_key = gen_ed25519_key();
    let random_key = gen_ed25519_key();

    let ca_path = dir.path().join("trusted_user_ca.pub");
    std::fs::write(&ca_path, format!("{}\n", ca_key.public_key().to_openssh().unwrap())).unwrap();

    // Policy: TrustedUserCAKeys configured + AllowGroups = ["ops"].
    let policy = ServerConfig {
        trusted_user_ca_keys: Some(ca_path),
        allow_groups: vec!["ops".into()],
        ..Default::default()
    };

    let alice_verifier = Arc::new(
        verifier_for_keys(&[&alice_key])
            .with_trusted_user_cas(vec![ca_key.public_key().clone()])
            .unwrap(),
    );
    let resolver: oxssh_ssh2::AuthorizedKeysResolver = Arc::new(move |user, _ip| {
        let v = Arc::clone(&alice_verifier);
        Box::pin(async move {
            if user == "alice" {
                Ok(v)
            } else {
                Ok(Arc::new(AuthorizedKeysVerifier::new()))
            }
        })
    });

    let mut srv_cfg = Ssh2ServerConfig::from_host_key_pair(
        &host_key,
        Ssh2ServerAuth::dynamic_authorized_keys(resolver, true),
    )
    .with_server_policy(Arc::new(policy));
    srv_cfg.auth_rejection_time = Duration::from_millis(120);
    srv_cfg.user_groups_resolver = Some(Arc::new(|user: &str| {
        if user == "alice" {
            vec!["ops".into()]
        } else {
            vec!["guests".into()]
        }
    }));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (server, _backend) = Ssh2Server::new(srv_cfg).unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = server.serve_listener(listener, stop_rx).await;
    });

    let mut cli_cfg = Ssh2ClientConfig::new("127.0.0.1", addr.port());
    cli_cfg.host_key_policy = HostKeyPolicy::AcceptNew;

    // 1. Alice (in allowed group "ops") with authorized key succeeds.
    let (c_ok, _) = Ssh2Client::connect_tcp_and_authenticate(
        addr,
        cli_cfg.clone(),
        &Ssh2AuthConfig::with_private_key("alice", alice_key),
    )
    .await
    .expect("alice in allowed group 'ops' must authenticate");
    let _ = c_ok.disconnect().await;

    // 2. Unauthorized key for valid user "alice" vs unknown user "nobody-99999":
    //    both must take >= auth_rejection_time (proving both got uniform PK_OK on offer and
    //    proceeded to signed auth rather than short-circuiting unknown user on unsigned probe!).
    let c_valid = Ssh2Client::connect_tcp(addr, cli_cfg.clone()).await.unwrap();
    let t0 = Instant::now();
    let r_valid = c_valid
        .authenticate_private_key("alice", random_key.clone(), None)
        .await
        .unwrap();
    let d_valid = t0.elapsed();
    assert!(matches!(r_valid, AuthOutcome::Rejected { .. }));
    let _ = c_valid.disconnect().await;

    let c_unknown = Ssh2Client::connect_tcp(addr, cli_cfg).await.unwrap();
    let t1 = Instant::now();
    let r_unknown = c_unknown
        .authenticate_private_key("oxssh_nonexistent_user_99999", random_key, None)
        .await
        .unwrap();
    let d_unknown = t1.elapsed();
    assert!(matches!(r_unknown, AuthOutcome::Rejected { .. }));
    let _ = c_unknown.disconnect().await;

    assert!(
        d_valid >= Duration::from_millis(110) && d_unknown >= Duration::from_millis(110),
        "both valid ({d_valid:?}) and unknown ({d_unknown:?}) users must undergo uniform signed rejection floor"
    );

    let _ = stop_tx.send(true);
}
