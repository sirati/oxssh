//! Deterministic E2E regression tests for:
//! 1. Fast plain-SSHv2 fallback (~300ms vs 2000ms) in `Auto` mode with blackholed UDP, while
//!    healthy UDP `oxsshd` still opens 0 TCP sockets.
//! 2. 20-link (> 8 permits) `ProbeGatedTcpMuxConnector` scaling without semaphore deadlock.
//! 3. Fast-fail on unconfirmed slot-0 `ECONNREFUSED` (multi-target `Auto` + direct holder).
//! 4. Confirmed slot-0 mid-session drop + transient EOF reconnect in warm standby (`Yes`).

use super::*;
use audit9a_racer_helpers::{
    bind_blackhole_udp_and_reserved_tcp, bind_shared_tcp_udp, spawn_udp_blackhole_drain,
};
use oxssh_config::TcpCompanionMode;
use oxssh_transport::{DirectHolderConnectParams, SessionHandoffInfo};
use racer_fallback_and_qmux_proxy::Slot0FaultInjectProxy;
use tcp_companion_policy_proxy::{
    UdpBlackholeTcpSpyProxy, send_and_expect_stripes, spawn_policy_server, wait_until,
};

/// Bind TCP and UDP on the same loopback port via `bind_shared_tcp_udp`, serve plain SSHv2
/// on TCP, and silently blackhole all UDP packets on that port.
async fn spawn_ssh2_with_blackholed_udp(
    user_key: &PrivateKey,
    tag: &'static str,
) -> (SocketAddr, watch::Sender<bool>) {
    let (listener, blackhole_udp, addr) = bind_shared_tcp_udp().await;
    let host_key = HostKeyPair::generate_ed25519("ssh2-only-host").unwrap();
    let cfg = Ssh2ServerConfig::from_host_key_pair(
        &host_key,
        Ssh2ServerAuth::authorized_keys(verifier_for_keys(&[user_key])),
    );
    let (server, backend) = Ssh2Server::new(cfg).unwrap();
    spawn_ssh2_backend(backend, tag);

    let (stop_tx, stop_rx) = watch::channel(false);
    spawn_udp_blackhole_drain(blackhole_udp, stop_rx.clone());
    tokio::spawn(async move {
        let _ = server.serve_listener(listener, stop_rx).await;
    });
    (addr, stop_tx)
}

#[tokio::test]
async fn auto_mode_plain_ssh2_with_blackholed_udp_falls_back_fast_and_healthy_udp_stays_zero_tcp() {
    let user_key = gen_ed25519_key();
    let (tcp_addr, stop_ssh2) = spawn_ssh2_with_blackholed_udp(&user_key, "fast-fb").await;

    let mut params = make_connect_params(
        tcp_addr.port(),
        "alice",
        user_key.clone(),
        TransportMode::Auto,
    );
    params.tcp_companion = TcpCompanionMode::Auto;
    params.connect_timeout = Duration::from_secs(10);

    let started = tokio::time::Instant::now();
    let ssh2 = HandshakeRacer::connect(params)
        .await
        .expect("Auto fallback to plain SSHv2 with blackholed UDP must succeed")
        .into_ssh2()
        .expect("must select RacedConnection::Ssh2");
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(1200),
        "plain SSHv2 fallback took {elapsed:?} (expected well under 1200ms instead of 2000ms stall)"
    );
    assert_eq!(
        ssh2.exec_capture("ping").await.unwrap().stdout,
        b"fast-fb:ssh2:ping"
    );
    let _ = ssh2.disconnect().await;
    let _ = stop_ssh2.send(true);

    // Healthy UDP oxsshd in Auto mode must still open 0 TCP QMUX sockets.
    let (server, _hub) = spawn_policy_server(&user_key).await;
    let proxy = UdpBlackholeTcpSpyProxy::start(server.local_addr(), false).await;
    let mut udp_params =
        make_connect_params(proxy.addr.port(), "alice", user_key, TransportMode::Auto);
    udp_params.tcp_companion = TcpCompanionMode::Auto;
    let client = HandshakeRacer::connect(udp_params)
        .await
        .unwrap()
        .into_ox_quic()
        .unwrap();
    assert!(!client.is_tcp_qmux());
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(proxy.qmux_tcp_accepts(), 0);
    client.close();
    proxy.stop();
    server.shutdown().await;
}

#[tokio::test]
async fn auto_mode_twenty_link_qmux_completes_without_semaphore_deadlock() {
    let key = gen_ed25519_key();
    let (server, _hub) = spawn_policy_server(&key).await;
    let proxy = UdpBlackholeTcpSpyProxy::start(server.local_addr(), true).await;

    let mut params = make_connect_params(proxy.addr.port(), "alice", key, TransportMode::Auto);
    params.tcp_companion = TcpCompanionMode::Auto;
    params.tcp_companion_links = 20;
    params.connect_timeout = Duration::from_secs(10);

    let started = tokio::time::Instant::now();
    let client = HandshakeRacer::connect(params)
        .await
        .expect("20-link TCP QMUX Auto fallback must not deadlock on Semaphore(8)")
        .into_ox_quic()
        .expect("must promote OxQuic over TCP QMUX");
    assert!(client.is_tcp_qmux());
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "20-link QMUX connect stalled for {:?}",
        started.elapsed()
    );
    client.ping().await.unwrap();
    wait_until(Duration::from_secs(5), || proxy.qmux_tcp_accepts() == 20).await;

    client.close();
    proxy.stop();
    server.shutdown().await;
}

#[tokio::test]
async fn auto_mode_closed_tcp_port_fast_fails_slot0_probe() {
    let user_key = gen_ed25519_key();
    let (stop_tx, stop_rx) = watch::channel(false);

    // 1) Multi-target Auto: target 1 has closed TCP (ECONNREFUSED) + blackholed UDP, target 2 is
    //    plain SSHv2 + blackholed UDP. Slot-0 ECONNREFUSED on target 1 must fast-fail (<1.2s)
    //    rather than blocking connect_timeout (10s).
    let (closed_tcp, closed_udp, closed_addr) = bind_blackhole_udp_and_reserved_tcp().await;
    drop(closed_tcp);
    spawn_udp_blackhole_drain(closed_udp, stop_rx);

    let (ssh2_addr, stop_ssh2) = spawn_ssh2_with_blackholed_udp(&user_key, "econn-fb").await;

    for mode in [TcpCompanionMode::Auto, TcpCompanionMode::Yes] {
        let mut params = make_connect_params(
            closed_addr.port(),
            "alice",
            user_key.clone(),
            TransportMode::Auto,
        );
        params.alt_targets = vec![format!("127.0.0.1:{}", ssh2_addr.port())];
        params.tcp_companion = mode;
        params.connect_timeout = Duration::from_secs(10);

        let started = tokio::time::Instant::now();
        let ssh2 = HandshakeRacer::connect(params)
            .await
            .unwrap_or_else(|e| panic!("multi-target fallback failed ({mode:?}): {e}"))
            .into_ssh2()
            .expect("must fall back to alt target SSHv2");
        assert!(
            started.elapsed() < Duration::from_millis(1200),
            "{mode:?} stalled {:?} on closed TCP port instead of fast-failing slot 0",
            started.elapsed()
        );
        assert_eq!(
            ssh2.exec_capture("ok").await.unwrap().stdout,
            b"econn-fb:ssh2:ok"
        );
        let _ = ssh2.disconnect().await;
    }

    // 2) Direct holder TCP-only QMUX against closed TCP port with 10s timeout fast-fails (<1s).
    let closed_port = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let base = make_connect_params(closed_port, "alice", user_key, TransportMode::Auto);
    let hp = DirectHolderConnectParams::from_connect_params(
        &base,
        SessionHandoffInfo {
            session_id: SessionId([0x11; 16]),
            direct_udp_port: 0,
            direct_tcp_port: closed_port,
            holder_cert_sha256: [0x22; 32],
        },
        ResumeSecret([0x33; 32]),
    );
    let started = tokio::time::Instant::now();
    assert!(
        HandshakeRacer::connect_direct_holder_tcp_only(hp)
            .await
            .is_err()
    );
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "direct holder TCP QMUX hung {:?} on ECONNREFUSED",
        started.elapsed()
    );

    let _ = stop_ssh2.send(true);
    let _ = stop_tx.send(true);
}

#[tokio::test]
async fn warm_standby_slot0_mid_session_drop_and_transient_eof_reconnects_cleanly() {
    let key = gen_ed25519_key();
    let (server, hub) = spawn_policy_server(&key).await;
    let proxy = Slot0FaultInjectProxy::start(server.local_addr()).await;

    let mut params = make_connect_params(proxy.addr.port(), "alice", key, TransportMode::Auto);
    params.tcp_companion = TcpCompanionMode::Yes;
    params.tcp_companion_links = 4;

    let client = HandshakeRacer::connect(params)
        .await
        .unwrap()
        .into_ox_quic()
        .unwrap();
    let mut comp_rx = client.tcp_companion_rx();
    tokio::time::timeout(Duration::from_secs(5), comp_rx.wait_for(|ready| *ready))
        .await
        .unwrap()
        .unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(proxy.tcp_accepts(), 1, "warm standby must open only slot 0");

    let group_id = client.multipath_group_id().unwrap();
    let bond = client.multipath_bond().await.unwrap().unwrap();
    let srv_bond = hub.get_bond(group_id).await.unwrap();
    let mut srv_delivered = hub.take_delivered_rx(group_id).await.unwrap();

    // Drop slot 0 mid-session while expand_links_tx is still false; the first reconnect receives
    // an immediate 0-byte EOF (seq == 1), which must NOT brick qmux_rejected_tx; seq == 2 works!
    proxy.drop_first_tcp();
    wait_until(Duration::from_secs(5), || proxy.tcp_accepts() >= 3).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        proxy.tcp_accepts(),
        3,
        "slots 1..3 must remain gated in warm standby after slot-0 reconnect"
    );

    // Now blackhole UDP -> warm standby must still scale slots 1..3 and carry failover stripes!
    proxy.set_drop_udp(true);
    wait_until(Duration::from_secs(6), || {
        bond.is_standby_failover_active()
            && srv_bond.is_standby_failover_active()
            && proxy.tcp_accepts() == 6
    })
    .await;
    send_and_expect_stripes(&client, &mut srv_delivered, 4, "recovered-slot0", 5, true).await;

    client.close();
    proxy.stop();
    server.shutdown().await;
}
