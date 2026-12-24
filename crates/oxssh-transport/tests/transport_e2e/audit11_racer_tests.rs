//! Regression tests for Audit 11 Finding #1:
//! Phase-1 TLS `HostKeyMismatch` aborts immediately across `race_auto`, `race_multi_target`,
//! `start_auto_qmux_multi`, and `hop_through_ox_quic` without falling back to SSHv2 or waiting
//! on blackholed targets, while a non-OxSSH TLS certificate missing the OxSSH extension returns
//! `OxError::Protocol` and still falls back cleanly to TCP SSHv2 in `TransportMode::Auto`.

use super::*;
use audit9a_racer_helpers::{
    MockQuicBehavior, bind_blackhole_udp_and_reserved_tcp, spawn_mock_alpn_quic_server,
    spawn_udp_blackhole_drain,
};
use audit10_racer_helpers::{spawn_counting_tcp_sink, spawn_qmux_bridge_listener};
use audit11_racer_helpers::*;
use oxssh_config::TcpCompanionMode;
use std::sync::atomic::{AtomicUsize, Ordering};

#[tokio::test]
async fn audit11_1_phase1_tls_host_key_mismatch_fatal_in_race_auto_and_multi_target() {
    let real_key = Arc::new(HostKeyPair::generate_ed25519("audit11-real").unwrap());
    let mitm_key = Arc::new(HostKeyPair::generate_ed25519("audit11-mitm").unwrap());
    let user_key = gen_ed25519_key();
    let (stop_tx, stop_rx) = watch::channel(false);

    // 1. `race_auto` (Auto + live trusted SSHv2 fallback): MITM UDP aborts immediately, 0 SSHv2 auths.
    let (mitm_addr, ssh2_auths, stop_mitm) =
        spawn_mitm_quic_with_ssh2_tcp(&mitm_key, &real_key, &user_key, "auto-mitm").await;
    for mode in [TcpCompanionMode::No, TcpCompanionMode::Auto] {
        let mut p =
            make_connect_params(mitm_addr.port(), "alice", user_key.clone(), TransportMode::Auto);
        p.tcp_companion = mode;
        p.host_key_policy = HostKeyPolicy::Yes;
        p.known_hosts = known_hosts_for(mitm_addr.port(), &real_key);
        p.connect_timeout = Duration::from_secs(5);
        let started = tokio::time::Instant::now();
        let err = HandshakeRacer::connect(p)
            .await
            .expect_err("race_auto must abort on Phase-1 TLS HostKeyMismatch");
        assert!(matches!(err, OxError::HostKeyMismatch(_)), "got {err:?}");
        assert!(started.elapsed() < Duration::from_secs(2), "stalled {:?}", started.elapsed());
        assert_eq!(ssh2_auths.load(Ordering::SeqCst), 0, "must not downgrade to SSHv2 ({mode:?})");
    }
    // 1b. `race_auto` with `HostKeyPolicy::Ask` prompt rejection also aborts without SSHv2 fallback.
    let mut p_reject =
        make_connect_params(mitm_addr.port(), "alice", user_key.clone(), TransportMode::Auto);
    p_reject.tcp_companion = TcpCompanionMode::No;
    p_reject.host_key_policy = HostKeyPolicy::Ask;
    p_reject.known_hosts = KnownHostsStore::default();
    p_reject.quic_host_key_prompt = Some(Arc::new(|_| false));
    p_reject.connect_timeout = Duration::from_secs(5);
    let rej_err = HandshakeRacer::connect(p_reject)
        .await
        .expect_err("race_auto must abort when user rejects unknown host key");
    assert!(matches!(rej_err, OxError::HostKeyMismatch(_)), "got {rej_err:?}");
    assert_eq!(ssh2_auths.load(Ordering::SeqCst), 0);

    // 2. `race_auto` (`TcpCompanionMode::Yes`): blackholed UDP + MITM TCP QMUX aborts immediately.
    let (mitm_udp_only, stop_qmux_mitm) = spawn_mock_alpn_quic_server(
        Arc::clone(&mitm_key),
        MockQuicBehavior::DropAfterHello,
        None,
        Arc::new(AtomicUsize::new(0)),
        None,
    )
    .await;
    let qmux_mitm_addr = spawn_qmux_bridge_listener(mitm_udp_only, stop_rx.clone()).await;
    if let Ok(u) = UdpSocket::bind(qmux_mitm_addr).await {
        spawn_udp_blackhole_drain(u, stop_rx.clone());
    }
    let mut p_qmux =
        make_connect_params(qmux_mitm_addr.port(), "alice", user_key.clone(), TransportMode::Auto);
    p_qmux.tcp_companion = TcpCompanionMode::Yes;
    p_qmux.host_key_policy = HostKeyPolicy::Yes;
    p_qmux.known_hosts = known_hosts_for(qmux_mitm_addr.port(), &real_key);
    p_qmux.connect_timeout = Duration::from_secs(5);
    let started = tokio::time::Instant::now();
    let err = HandshakeRacer::connect(p_qmux)
        .await
        .expect_err("race_auto qmux_task must abort on Phase-1 TLS HostKeyMismatch");
    assert!(matches!(err, OxError::HostKeyMismatch(_)), "got {err:?}");
    assert!(started.elapsed() < Duration::from_secs(2), "stalled {:?}", started.elapsed());

    // 3. `race_multi_target` (`TransportMode::Quic`): MITM IP + blackholed IP aborts immediately.
    let (_bh_tcp, bh_udp, bh_addr) = bind_blackhole_udp_and_reserved_tcp().await;
    spawn_udp_blackhole_drain(bh_udp, stop_rx.clone());
    let mut p_mq =
        make_connect_params(mitm_addr.port(), "alice", user_key.clone(), TransportMode::Quic);
    p_mq.alt_targets = vec![format!("127.0.0.1:{}", bh_addr.port())];
    p_mq.host_key_policy = HostKeyPolicy::Yes;
    p_mq.known_hosts = known_hosts_for(mitm_addr.port(), &real_key);
    p_mq.connect_timeout = Duration::from_secs(5);
    let started = tokio::time::Instant::now();
    let err = HandshakeRacer::connect(p_mq)
        .await
        .expect_err("race_multi_target Quic must abort immediately on HostKeyMismatch");
    assert!(matches!(err, OxError::HostKeyMismatch(_)), "got {err:?}");
    assert!(started.elapsed() < Duration::from_secs(2), "stalled {:?}", started.elapsed());

    // 4. `race_multi_target` (`TransportMode::Auto`): MITM IP + live SSHv2 fallback aborts fatally.
    let mut p_ma =
        make_connect_params(mitm_addr.port(), "alice", user_key.clone(), TransportMode::Auto);
    p_ma.alt_targets = vec![format!("127.0.0.1:{}", bh_addr.port())];
    p_ma.tcp_companion = TcpCompanionMode::No;
    p_ma.host_key_policy = HostKeyPolicy::Yes;
    p_ma.known_hosts = known_hosts_for(mitm_addr.port(), &real_key);
    p_ma.connect_timeout = Duration::from_secs(5);
    let started = tokio::time::Instant::now();
    let err = HandshakeRacer::connect(p_ma)
        .await
        .expect_err("race_multi_target Auto must abort immediately on HostKeyMismatch");
    assert!(matches!(err, OxError::HostKeyMismatch(_)), "got {err:?}");
    assert!(started.elapsed() < Duration::from_secs(2), "stalled {:?}", started.elapsed());
    assert_eq!(ssh2_auths.load(Ordering::SeqCst), 0);

    // 5. `start_auto_qmux_multi`: target 1 QMUX HostKeyMismatch aborts; target 2 sink gets 0 accepts.
    let (sink_addr, sink_accepts) = spawn_counting_tcp_sink(stop_rx.clone()).await;
    if let Ok(u) = UdpSocket::bind(sink_addr).await {
        spawn_udp_blackhole_drain(u, stop_rx.clone());
    }
    let mut p_mqmux =
        make_connect_params(qmux_mitm_addr.port(), "alice", user_key.clone(), TransportMode::Auto);
    p_mqmux.alt_targets = vec![format!("127.0.0.1:{}", sink_addr.port())];
    p_mqmux.tcp_companion = TcpCompanionMode::Yes;
    p_mqmux.host_key_policy = HostKeyPolicy::Yes;
    p_mqmux.known_hosts = known_hosts_for(qmux_mitm_addr.port(), &real_key);
    p_mqmux.connect_timeout = Duration::from_secs(5);
    let started = tokio::time::Instant::now();
    let err = HandshakeRacer::connect(p_mqmux)
        .await
        .expect_err("start_auto_qmux_multi must abort immediately on HostKeyMismatch");
    assert!(matches!(err, OxError::HostKeyMismatch(_)), "got {err:?}");
    assert!(started.elapsed() < Duration::from_secs(2), "stalled {:?}", started.elapsed());
    assert_eq!(sink_accepts.load(Ordering::SeqCst), 0);

    // 6. `hop_through_ox_quic` (Auto): UDP relay Phase-1 TLS HostKeyMismatch aborts without SSHv2.
    let bastion_key = Arc::new(HostKeyPair::generate_ed25519("audit11-bastion").unwrap());
    let bastion = spawn_dual_server(
        bastion_key,
        &[&user_key],
        DdosConfig::default(),
        None,
        "audit11-bastion",
        None,
    )
    .await;
    let hop = JumpConnectSpec::new(make_connect_params(
        bastion.local_addr().port(),
        "alice",
        user_key.clone(),
        TransportMode::Quic,
    ));
    let mut hop_target =
        make_connect_params(mitm_addr.port(), "alice", user_key, TransportMode::Auto);
    hop_target.host_key_policy = HostKeyPolicy::Yes;
    hop_target.known_hosts = known_hosts_for(mitm_addr.port(), &real_key);
    hop_target.connect_timeout = Duration::from_secs(5);
    let err = HandshakeRacer::connect_with_proxy_jump(&[hop], hop_target)
        .await
        .expect_err("hop_through_ox_quic must abort on Phase-1 TLS HostKeyMismatch");
    assert!(matches!(err, OxError::HostKeyMismatch(_)), "got {err:?}");
    assert_eq!(ssh2_auths.load(Ordering::SeqCst), 0);

    bastion.shutdown().await;
    let _ = stop_mitm.send(true);
    let _ = stop_qmux_mitm.send(true);
    let _ = stop_tx.send(true);
}

#[tokio::test]
async fn audit11_1_non_oxssh_h3_cert_returns_protocol_and_falls_back_to_ssh2() {
    let ssh2_host_key = HostKeyPair::generate_ed25519("audit11-h3-ssh2").unwrap();
    let user_key = gen_ed25519_key();
    let (addr, stop_tx) = spawn_non_oxssh_h3_and_ssh2_server(&ssh2_host_key, &user_key).await;

    // Direct QUIC/SSH3 dial against a non-OxSSH TLS cert returns Protocol (NOT HostKeyMismatch).
    let mut h3_params =
        make_connect_params(addr.port(), "alice", user_key.clone(), TransportMode::Ssh3);
    h3_params.connect_timeout = Duration::from_secs(4);
    let h3_err = HandshakeRacer::connect(h3_params)
        .await
        .expect_err("non-OxSSH TLS cert must fail QUIC handshake");
    assert!(
        matches!(h3_err, OxError::Protocol(_)),
        "missing OxSSH extension must map to OxError::Protocol, got {h3_err:?}"
    );

    // `TransportMode::Auto` (like `oxssh -p 443`) falls back cleanly to TCP SSHv2.
    for mode in [TcpCompanionMode::No, TcpCompanionMode::Auto, TcpCompanionMode::Yes] {
        let mut auto_params =
            make_connect_params(addr.port(), "alice", user_key.clone(), TransportMode::Auto);
        auto_params.tcp_companion = mode;
        auto_params.host_key_policy = HostKeyPolicy::Yes;
        auto_params.known_hosts = known_hosts_for(addr.port(), &ssh2_host_key);
        auto_params.connect_timeout = Duration::from_secs(4);
        let ssh2 = HandshakeRacer::connect(auto_params)
            .await
            .unwrap_or_else(|e| panic!("Auto fallback failed for {mode:?}: {e}"))
            .into_ssh2()
            .expect("must fall back cleanly to TCP SSHv2");
        assert_eq!(ssh2.exec_capture("port443").await.unwrap().stdout, b"audit11-h3fb:ssh2:port443");
        let _ = ssh2.disconnect().await;
    }
    let _ = stop_tx.send(true);
}
