//! Regression tests for Audit 10 Findings #1, #3, and #4:
//! 1. Multi-target SSHv2 fallback removes the exact dialed address (`0.0.0.0:<port>` + immediate
//!    TCP `RST` during the grace window) and falls back to the healthy SSHv2 target without looping.
//! 3. Multi-target `TransportMode::QuicOverUdpMux` consumes `forward_secret_zero_rtt_builder`
//!    strictly once across 2 targets and aborts immediately on `ReplayRejected` / `HostKeyMismatch`.
//! 4. `race_dual_quic` aborts immediately on `ReplayRejected` / `HostKeyMismatch` without waiting
//!    for a stalled sibling UDP attempt.

use super::*;
use audit9a_racer_helpers::{
    MockQuicBehavior, bind_blackhole_udp_and_reserved_tcp, make_counting_bound_builder,
    spawn_mock_alpn_quic_server, spawn_udp_blackhole_drain,
};
use audit10_racer_helpers::*;
use oxssh_config::TcpCompanionMode;
use std::sync::atomic::{AtomicUsize, Ordering};

#[tokio::test]
async fn audit10_1_multi_target_ssh2_unspecified_and_rst_fallback_without_loop() {
    let user_key = gen_ed25519_key();
    let host_key = HostKeyPair::generate_ed25519("audit10-ssh2-host").unwrap();
    let ssh2_cfg = Ssh2ServerConfig::from_host_key_pair(
        &host_key,
        Ssh2ServerAuth::authorized_keys(verifier_for_keys(&[&user_key])),
    );
    let (ssh2_server, backend) = Ssh2Server::new(ssh2_cfg).unwrap();
    spawn_ssh2_backend(backend, "audit10-ssh2");

    let (stop_tx, stop_rx) = watch::channel(false);
    let (bad_tcp, bad_udp, bad_port) = bind_shared_unspecified_tcp_udp().await;
    let (good_tcp_sock, good_udp, good_addr) = bind_blackhole_udp_and_reserved_tcp().await;
    spawn_udp_blackhole_drain(bad_udp, stop_rx.clone());
    spawn_udp_blackhole_drain(good_udp, stop_rx.clone());

    let bad_accepts = Arc::new(AtomicUsize::new(0));
    let (bad_accepts_bg, mut bad_stop) = (Arc::clone(&bad_accepts), stop_rx.clone());
    let ssh2_stop = stop_rx.clone();
    tokio::spawn(async move {
        let mut good_slot = Some((good_tcp_sock, ssh2_server, ssh2_stop));
        loop {
            let accepted = tokio::select! {
                biased;
                _ = bad_stop.changed() => break,
                res = bad_tcp.accept() => res,
            };
            let Ok((stream, _)) = accepted else { break };
            bad_accepts_bg.fetch_add(1, Ordering::SeqCst);
            if let Some((sock, srv, stop)) = good_slot.take() {
                let good_listener = sock.listen(128).unwrap();
                tokio::spawn(async move {
                    let _ = srv.serve_listener(good_listener, stop).await;
                });
            }
            // Send TCP RST during the 60ms grace window (after client connect() finishes);
            // peer_addr() also resolves to 127.0.0.1 rather than the dialed 0.0.0.0 address.
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(15)).await;
                let _ = socket2::SockRef::from(&stream).set_linger(Some(Duration::ZERO));
                drop(stream);
            });
        }
    });

    let mut params = make_connect_params(bad_port, "alice", user_key, TransportMode::Auto);
    params.connect_host = Some("0.0.0.0".to_owned());
    params.alt_targets = vec![format!("127.0.0.1:{}", good_addr.port())];
    params.tcp_companion = TcpCompanionMode::No;
    params.udp_preference_grace = Duration::from_millis(60);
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
        "multi-target SSHv2 retry looped or stalled for {elapsed:?}"
    );
    assert_eq!(ssh2.exec_capture("ok").await.unwrap().stdout, b"audit10-ssh2:ssh2:ok");
    let _ = ssh2.disconnect().await;
    let _ = stop_tx.send(true);
}

#[tokio::test]
async fn audit10_3_multi_target_udpmux_builder_once_and_aborts_on_fatal() {
    let (server, pool, host_key, user_key, cli_dir) =
        start_audit10_dual_server_with_vault("udpmux").await;
    let (stop_tx, stop_rx) = watch::channel(false);

    // 1. Target 1 drops after ClientHello -> builder consumed strictly ONCE; target 2 uses 1-RTT.
    let drop_hellos = Arc::new(AtomicUsize::new(0));
    let (drop_udp_addr, stop_drop) = spawn_mock_alpn_quic_server(
        Arc::clone(&host_key),
        MockQuicBehavior::DropAfterHello,
        None,
        Arc::clone(&drop_hellos),
        None,
    )
    .await;
    let drop_mux_addr = spawn_qmux_bridge_listener(drop_udp_addr, stop_rx.clone()).await;
    let sign_count = Arc::new(AtomicUsize::new(0));
    let mut params = make_connect_params(
        drop_mux_addr.port(),
        "alice",
        user_key.clone(),
        TransportMode::QuicOverUdpMux,
    );
    params.udpmux_links = 1;
    params.alt_targets = vec![format!("127.0.0.1:{}", server.local_addr().port())];
    params.forward_secret_zero_rtt_builder = Some(make_counting_bound_builder(
        cli_dir.clone(),
        user_key.clone(),
        Arc::clone(&sign_count),
    ));
    let client = HandshakeRacer::connect(params)
        .await
        .expect("multi-target QuicOverUdpMux must succeed on target 2")
        .into_ox_quic()
        .unwrap();
    assert!(!client.used_zero_rtt(), "target 2 fallback must use 1-RTT");
    assert_eq!(drop_hellos.load(Ordering::SeqCst), 1);
    assert_eq!(sign_count.load(Ordering::SeqCst), 1);
    client.close();
    let _ = stop_drop.send(true);

    // 2. Target 1 returns ReplayRejected -> immediate fatal abort, target 2 never dialed.
    let replay_hellos = Arc::new(AtomicUsize::new(0));
    let (replay_udp_addr, stop_replay) = spawn_mock_alpn_quic_server(
        Arc::clone(&host_key),
        MockQuicBehavior::RejectReplay,
        None,
        Arc::clone(&replay_hellos),
        None,
    )
    .await;
    let replay_mux_addr = spawn_qmux_bridge_listener(replay_udp_addr, stop_rx.clone()).await;
    let (sink_addr, sink_accepts) = spawn_counting_tcp_sink(stop_rx.clone()).await;
    let replay_signs = Arc::new(AtomicUsize::new(0));
    let mut replay_params = make_connect_params(
        replay_mux_addr.port(),
        "alice",
        user_key.clone(),
        TransportMode::QuicOverUdpMux,
    );
    replay_params.udpmux_links = 1;
    replay_params.alt_targets = vec![format!("127.0.0.1:{}", sink_addr.port())];
    replay_params.forward_secret_zero_rtt_builder = Some(make_counting_bound_builder(
        cli_dir.clone(),
        user_key.clone(),
        Arc::clone(&replay_signs),
    ));
    let replay_err = HandshakeRacer::connect(replay_params)
        .await
        .expect_err("multi-target QuicOverUdpMux must abort on ReplayRejected");
    assert!(matches!(replay_err, OxError::ReplayRejected(_)), "got {replay_err:?}");
    assert_eq!(replay_hellos.load(Ordering::SeqCst), 1);
    assert_eq!(replay_signs.load(Ordering::SeqCst), 1);
    assert_eq!(sink_accepts.load(Ordering::SeqCst), 0);
    let _ = stop_replay.send(true);

    // 3. Target 1 fails HostKeyMismatch -> immediate fatal abort, target 2 never dialed.
    let wrong_host_key = Arc::new(HostKeyPair::generate_ed25519("audit10-wrong-host").unwrap());
    let wrong_hellos = Arc::new(AtomicUsize::new(0));
    let (wrong_udp_addr, stop_wrong) = spawn_mock_alpn_quic_server(
        wrong_host_key,
        MockQuicBehavior::DropAfterHello,
        None,
        Arc::clone(&wrong_hellos),
        None,
    )
    .await;
    let wrong_mux_addr = spawn_qmux_bridge_listener(wrong_udp_addr, stop_rx.clone()).await;
    let (hk_sink_addr, hk_sink_accepts) = spawn_counting_tcp_sink(stop_rx).await;
    let mut hk_params = make_connect_params(
        wrong_mux_addr.port(),
        "alice",
        user_key,
        TransportMode::QuicOverUdpMux,
    );
    hk_params.udpmux_links = 1;
    hk_params.alt_targets = vec![format!("127.0.0.1:{}", hk_sink_addr.port())];
    hk_params.host_key_policy = HostKeyPolicy::Yes;
    hk_params.known_hosts = KnownHostsStore::parse(&format!(
        "[localhost]:{} {}",
        wrong_mux_addr.port(),
        host_key.private_key().public_key().to_openssh().unwrap()
    ));
    let hk_err = HandshakeRacer::connect(hk_params)
        .await
        .expect_err("multi-target QuicOverUdpMux must abort on HostKeyMismatch");
    assert!(matches!(hk_err, OxError::HostKeyMismatch(_)), "got {hk_err:?}");
    assert_eq!(hk_sink_accepts.load(Ordering::SeqCst), 0);

    let _ = stop_wrong.send(true);
    let _ = stop_tx.send(true);
    server.shutdown().await;
    let _ = pool.shutdown().await;
    let _ = std::fs::remove_dir_all(&cli_dir);
}

#[tokio::test]
async fn audit10_4_race_dual_quic_aborts_immediately_on_replay_and_host_key_mismatch() {
    let user_key = gen_ed25519_key();
    let host_key = Arc::new(HostKeyPair::generate_ed25519("audit10-dual-quic").unwrap());

    // 1. ReplayRejected on attempt #0 aborts immediately even while sibling attempt #1 stalls.
    let (replay_addr, stop_replay) = spawn_replay_plus_stall_quic_server(Arc::clone(&host_key)).await;
    let mut replay_params =
        make_connect_params(replay_addr.port(), "alice", user_key.clone(), TransportMode::Quic);
    replay_params.connect_timeout = Duration::from_secs(5);
    let started = tokio::time::Instant::now();
    let err = HandshakeRacer::connect(replay_params)
        .await
        .expect_err("race_dual_quic must abort immediately on ReplayRejected");
    assert!(matches!(err, OxError::ReplayRejected(_)), "got {err:?}");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "race_dual_quic waited {:?} for stalled sibling after ReplayRejected",
        started.elapsed()
    );
    let _ = stop_replay.send(true);

    // 2. HostKeyMismatch on first UDP socket aborts immediately while sibling UDP is blackholed.
    let wrong_host_key = Arc::new(HostKeyPair::generate_ed25519("audit10-dual-wrong").unwrap());
    let wrong_hellos = Arc::new(AtomicUsize::new(0));
    let (wrong_addr, stop_wrong) = spawn_mock_alpn_quic_server(
        wrong_host_key,
        MockQuicBehavior::DropAfterHello,
        None,
        wrong_hellos,
        None,
    )
    .await;
    let (front_addr, stop_front) = spawn_first_client_only_udp_proxy(wrong_addr).await;
    let mut hk_params =
        make_connect_params(front_addr.port(), "alice", user_key, TransportMode::Quic);
    hk_params.connect_timeout = Duration::from_secs(5);
    hk_params.host_key_policy = HostKeyPolicy::Yes;
    hk_params.known_hosts = KnownHostsStore::parse(&format!(
        "[localhost]:{} {}",
        front_addr.port(),
        host_key.private_key().public_key().to_openssh().unwrap()
    ));
    let started = tokio::time::Instant::now();
    let hk_err = HandshakeRacer::connect(hk_params)
        .await
        .expect_err("race_dual_quic must abort immediately on HostKeyMismatch");
    assert!(matches!(hk_err, OxError::HostKeyMismatch(_)), "got {hk_err:?}");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "race_dual_quic waited {:?} for blackholed sibling after HostKeyMismatch",
        started.elapsed()
    );
    let _ = stop_front.send(true);
    let _ = stop_wrong.send(true);
}
