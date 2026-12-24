//! Regression tests for Audit 9A Findings #1 and #2:
//! 1. Multi-target `TransportMode::Auto` + `TcpCompanionMode::No` with blackholed UDP must
//!    immediately retry remaining TCP endpoints after a failed SSHv2 promotion instead of
//!    stalling for the full `connect_timeout`.
//! 2. `forward_secret_zero_rtt_builder` is consumed strictly once across sequential QUIC sibling
//!    and TCP QMUX fallbacks, and `OxError::ReplayRejected` is fatal in `race_auto` and
//!    `race_multi_target`.

use super::*;
use audit9a_racer_helpers::*;
use oxssh_config::TcpCompanionMode;
use std::sync::atomic::{AtomicUsize, Ordering};

async fn start_dual_server_with_vault(
    tag: &'static str,
) -> (
    DualServer,
    oxssh_crypto::ServerChallengePoolHandle,
    Arc<HostKeyPair>,
    PrivateKey,
    std::path::PathBuf,
) {
    let host_key = Arc::new(HostKeyPair::generate_ed25519(tag).unwrap());
    let user_key = gen_ed25519_key();
    let verifier = verifier_for_keys(&[&user_key]);
    let pool = ServerChallengePool::spawn(
        &host_key,
        ServerChallengePoolConfig { data_dir: None, ..Default::default() },
    )
    .unwrap();
    let mut ox_cfg = OxQuicServerConfig::new(
        Arc::clone(&host_key),
        OxServerAuth::authorized_keys(verifier.clone()),
    )
    .with_challenge_pool(pool.clone())
    .with_multipath_hub(OxMultipathHub::spawn_default());
    ox_cfg.auth_failure_floor = Duration::ZERO;
    let ssh2_cfg =
        Ssh2ServerConfig::from_host_key_pair(&host_key, Ssh2ServerAuth::authorized_keys(verifier));
    let mut srv_cfg = DualServerConfig::new(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        Arc::clone(&host_key),
        Some(ox_cfg),
        None,
        Some(ssh2_cfg),
    );
    srv_cfg.ddos.exempt_list = vec!["127.0.0.0/8".into()];
    let (server, backends) = DualServer::start(srv_cfg).await.unwrap();
    spawn_ox_backend(backends.ox_quic_rx, tag, None);

    let cli_dir =
        std::env::temp_dir().join(format!("oxssh-audit9a-{tag}-{}", rand::random::<u64>()));
    std::fs::create_dir_all(&cli_dir).unwrap();
    let mut vault = ClientChallengeVault::open_default(&cli_dir).unwrap();
    let binding = vault.device_binding_for_host(host_key.fingerprint_sha256());
    let issued = pool
        .issue_challenges("alice", user_key.public_key().to_openssh().unwrap(), binding, 8)
        .await
        .unwrap();
    vault
        .store_challenges_plain(
            host_key.fingerprint_sha256(),
            host_key.x25519_public_bytes(),
            issued,
            16,
        )
        .unwrap();
    (server, pool, host_key, user_key, cli_dir)
}

#[tokio::test]
async fn audit9a_1_multi_target_tcp_ssh2_fallback_retries_without_connect_timeout_stall() {
    let user_key = gen_ed25519_key();
    let host_key = HostKeyPair::generate_ed25519("audit9a-ssh2-host").unwrap();
    let ssh2_cfg = Ssh2ServerConfig::from_host_key_pair(
        &host_key,
        Ssh2ServerAuth::authorized_keys(verifier_for_keys(&[&user_key])),
    );
    let (ssh2_server, backend) = Ssh2Server::new(ssh2_cfg).unwrap();
    spawn_ssh2_backend(backend, "audit9a-ssh2");

    let (stop_tx, stop_rx) = watch::channel(false);
    let (bad_tcp, bad_udp, bad_addr) = bind_shared_tcp_udp().await;
    let (good_tcp_sock, good_udp, good_addr) = bind_blackhole_udp_and_reserved_tcp().await;
    spawn_udp_blackhole_drain(bad_udp, stop_rx.clone());
    spawn_udp_blackhole_drain(good_udp, stop_rx.clone());

    let bad_accepts = Arc::new(AtomicUsize::new(0));
    let (bad_accepts_bg, ssh2_stop) = (Arc::clone(&bad_accepts), stop_rx.clone());
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = bad_tcp.accept().await {
            bad_accepts_bg.fetch_add(1, Ordering::SeqCst);
            let good_listener = good_tcp_sock.listen(128).unwrap();
            tokio::spawn(async move {
                let _ = ssh2_server.serve_listener(good_listener, ssh2_stop).await;
            });
            let _ = stream.write_all(b"NOT-SSH2-BANNER\r\n").await;
            let _ = stream.shutdown().await;
        }
    });

    let mut params = make_connect_params(bad_addr.port(), "alice", user_key, TransportMode::Auto);
    params.alt_targets = vec![format!("127.0.0.1:{}", good_addr.port())];
    params.tcp_companion = TcpCompanionMode::No;
    params.connect_timeout = Duration::from_secs(6);

    let started = tokio::time::Instant::now();
    let ssh2 = HandshakeRacer::connect(params)
        .await
        .expect("multi-target SSHv2 fallback must succeed via good_addr")
        .into_ssh2()
        .expect("expected SSHv2 connection when UDP is blackholed");
    let elapsed = started.elapsed();

    assert_eq!(bad_accepts.load(Ordering::SeqCst), 1);
    assert!(
        elapsed < Duration::from_secs(2),
        "multi-target SSHv2 retry stalled for {elapsed:?} instead of retrying good_addr immediately"
    );
    assert_eq!(ssh2.exec_capture("ok").await.unwrap().stdout, b"audit9a-ssh2:ssh2:ok");
    let _ = ssh2.disconnect().await;
    let _ = stop_tx.send(true);
}

#[tokio::test]
async fn audit9a_2_failed_primary_consumes_zero_rtt_builder_once_across_qmux_and_sibling() {
    let (server, pool, host_key, user_key, cli_dir) =
        start_dual_server_with_vault("audit9a-once").await;

    // 1. `race_auto`: UDP primary drops after ALPN oxssh/1 -> TCP QMUX fallback signs ONCE.
    for mode in [TcpCompanionMode::Yes, TcpCompanionMode::Auto] {
        let hello_seen = Arc::new(AtomicUsize::new(0));
        let (front_addr, stop_front) = spawn_mock_alpn_quic_server(
            Arc::clone(&host_key),
            MockQuicBehavior::DropAfterHello,
            Some(server.local_addr()),
            Arc::clone(&hello_seen),
            None,
        )
        .await;
        let sign_count = Arc::new(AtomicUsize::new(0));
        let mut params =
            make_connect_params(front_addr.port(), "alice", user_key.clone(), TransportMode::Auto);
        params.tcp_companion = mode;
        params.udp_preference_grace = Duration::from_millis(500);
        params.forward_secret_zero_rtt_builder = Some(make_counting_bound_builder(
            cli_dir.clone(),
            user_key.clone(),
            Arc::clone(&sign_count),
        ));
        let client = HandshakeRacer::connect(params)
            .await
            .unwrap_or_else(|e| panic!("QMUX fallback failed for {mode:?}: {e}"))
            .into_ox_quic()
            .expect("TCP QMUX fallback must return OxQuic");
        assert!(client.is_tcp_qmux(), "{mode:?} must fall back to TCP QMUX");
        assert!(!client.used_zero_rtt(), "{mode:?} fallback must use 1-RTT");
        assert_eq!(hello_seen.load(Ordering::SeqCst), 1);
        assert_eq!(sign_count.load(Ordering::SeqCst), 1);
        client.close();
        let _ = stop_front.send(true);
    }

    // 2. `race_multi_target`: QUIC endpoint 1 drops after ALPN oxssh/1 -> sibling signs ONCE.
    let (release_tx, release_rx) = watch::channel(false);
    let hello_seen = Arc::new(AtomicUsize::new(0));
    let (bad_quic_addr, stop_bad) = spawn_mock_alpn_quic_server(
        Arc::clone(&host_key),
        MockQuicBehavior::DropAfterHello,
        None,
        Arc::clone(&hello_seen),
        Some(release_tx),
    )
    .await;
    let (good_udp_addr, stop_proxy) =
        spawn_gated_udp_proxy(server.local_addr(), release_rx).await;
    let sign_count = Arc::new(AtomicUsize::new(0));
    let mut params =
        make_connect_params(bad_quic_addr.port(), "alice", user_key.clone(), TransportMode::Quic);
    params.alt_targets = vec![format!("127.0.0.1:{}", good_udp_addr.port())];
    params.tcp_companion = TcpCompanionMode::No;
    params.forward_secret_zero_rtt_builder =
        Some(make_counting_bound_builder(cli_dir.clone(), user_key, Arc::clone(&sign_count)));
    let client = HandshakeRacer::connect(params)
        .await
        .expect("multi-target sibling QUIC fallback must succeed")
        .into_ox_quic()
        .unwrap();
    assert!(!client.used_zero_rtt());
    assert_eq!(hello_seen.load(Ordering::SeqCst), 1);
    assert_eq!(sign_count.load(Ordering::SeqCst), 1);
    client.close();
    let _ = stop_bad.send(true);
    let _ = stop_proxy.send(true);
    server.shutdown().await;
    let _ = pool.shutdown().await;
    let _ = std::fs::remove_dir_all(&cli_dir);
}

#[tokio::test]
async fn audit9a_2_replay_rejected_is_fatal_in_race_auto_and_race_multi_target() {
    let (server, pool, host_key, user_key, cli_dir) =
        start_dual_server_with_vault("audit9a-replay").await;

    // 1. `race_auto`: ReplayRejected on UDP primary MUST fail fatally without QMUX/SSHv2 fallback.
    let auto_hellos = Arc::new(AtomicUsize::new(0));
    let (front_addr, stop_front) = spawn_mock_alpn_quic_server(
        Arc::clone(&host_key),
        MockQuicBehavior::RejectReplay,
        Some(server.local_addr()),
        Arc::clone(&auto_hellos),
        None,
    )
    .await;
    let auto_signs = Arc::new(AtomicUsize::new(0));
    let mut auto_params =
        make_connect_params(front_addr.port(), "alice", user_key.clone(), TransportMode::Auto);
    auto_params.tcp_companion = TcpCompanionMode::Yes;
    auto_params.udp_preference_grace = Duration::from_millis(500);
    auto_params.forward_secret_zero_rtt_builder = Some(make_counting_bound_builder(
        cli_dir.clone(),
        user_key.clone(),
        Arc::clone(&auto_signs),
    ));
    let auto_err = HandshakeRacer::connect(auto_params)
        .await
        .expect_err("race_auto must treat ReplayRejected as fatal");
    assert!(matches!(auto_err, OxError::ReplayRejected(_)), "got {auto_err:?}");
    assert_eq!(auto_hellos.load(Ordering::SeqCst), 1);
    assert_eq!(auto_signs.load(Ordering::SeqCst), 1);
    let _ = stop_front.send(true);

    // 2. `race_multi_target`: ReplayRejected on primary MUST fail fatally without sibling/TCP fallback.
    let (release_tx, release_rx) = watch::channel(false);
    let multi_hellos = Arc::new(AtomicUsize::new(0));
    let (replay_addr, stop_replay) = spawn_mock_alpn_quic_server(
        Arc::clone(&host_key),
        MockQuicBehavior::RejectReplay,
        Some(server.local_addr()),
        Arc::clone(&multi_hellos),
        Some(release_tx),
    )
    .await;
    let (good_udp_addr, stop_proxy) =
        spawn_gated_udp_proxy(server.local_addr(), release_rx).await;
    let multi_signs = Arc::new(AtomicUsize::new(0));
    let mut multi_params =
        make_connect_params(replay_addr.port(), "alice", user_key.clone(), TransportMode::Auto);
    multi_params.alt_targets = vec![format!("127.0.0.1:{}", good_udp_addr.port())];
    multi_params.tcp_companion = TcpCompanionMode::No;
    multi_params.udp_preference_grace = Duration::from_millis(500);
    multi_params.forward_secret_zero_rtt_builder =
        Some(make_counting_bound_builder(cli_dir.clone(), user_key, Arc::clone(&multi_signs)));
    let multi_err = HandshakeRacer::connect(multi_params)
        .await
        .expect_err("race_multi_target must treat ReplayRejected as fatal");
    assert!(matches!(multi_err, OxError::ReplayRejected(_)), "got {multi_err:?}");
    assert_eq!(multi_hellos.load(Ordering::SeqCst), 1);
    assert_eq!(multi_signs.load(Ordering::SeqCst), 1);

    let _ = stop_replay.send(true);
    let _ = stop_proxy.send(true);
    server.shutdown().await;
    let _ = pool.shutdown().await;
    let _ = std::fs::remove_dir_all(&cli_dir);
}
