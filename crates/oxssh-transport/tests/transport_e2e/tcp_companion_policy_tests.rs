//! Deterministic E2E tests for the QMUX TCP companion default & standby policy:
//! - `TcpCompanionMode::Auto` + healthy UDP opens ZERO TCP `QMUX` connections.
//! - `TcpCompanionMode::Auto` + initial UDP blackhole falls back cleanly to TCP `QMUX`.
//! - `TcpCompanionMode::Auto` + ~2s mid-session UDP stall opens TCP `QMUX` on demand (scaling up
//!   parallel links) and tears it down when direct UDP recovers.
//! - `TcpCompanionMode::Yes` + healthy UDP opens EXACTLY 1 warm TCP connection in strict standby
//!   (0 user frames routed to TCP), and scales up extra parallel links ONLY when ~2s UDP failover
//!   activates.

use super::*;
use oxssh_config::TcpCompanionMode;
use tcp_companion_policy_proxy::{
    UdpBlackholeTcpSpyProxy, path_frames_and_bytes_sent, send_and_expect_stripes,
    spawn_policy_server, wait_until,
};

#[tokio::test]
async fn auto_mode_healthy_udp_opens_zero_tcp_qmux_connections() {
    let key = gen_ed25519_key();
    let (server, hub) = spawn_policy_server(&key).await;
    let proxy = UdpBlackholeTcpSpyProxy::start(server.local_addr(), false).await;

    let mut params = make_connect_params(proxy.addr.port(), "alice", key, TransportMode::Auto);
    params.tcp_companion = TcpCompanionMode::Auto;
    params.tcp_companion_links = 4;

    let client = HandshakeRacer::connect(params)
        .await
        .expect("Auto connect on healthy UDP must succeed")
        .into_ox_quic()
        .expect("must negotiate OxQuic");

    assert!(
        !client.is_tcp_qmux(),
        "healthy UDP must not use TCP QMUX primary"
    );
    let (group_id, _, _) = client.request_multipath_group().await.unwrap();
    let mut srv_delivered = hub.take_delivered_rx(group_id).await.unwrap();

    // Give background monitors ample time to run and prove zero TCP QMUX dials happen.
    tokio::time::sleep(Duration::from_millis(300)).await;
    client.ping().await.unwrap();
    send_and_expect_stripes(&client, &mut srv_delivered, 1, "udp", 5, false).await;

    assert!(
        !client.has_tcp_companion(),
        "Auto must open 0 TCP companion paths on healthy UDP"
    );
    assert!(client.bonded_sibling_paths().is_empty());
    assert_eq!(
        proxy.qmux_tcp_accepts(),
        0,
        "Auto + healthy UDP MUST open ZERO TCP QMUX sockets"
    );

    client.close();
    proxy.stop();
    server.shutdown().await;
}

#[tokio::test]
async fn auto_mode_initial_udp_blackhole_falls_back_to_tcp_qmux() {
    let key = gen_ed25519_key();
    let (server, _hub) = spawn_policy_server(&key).await;
    let proxy = UdpBlackholeTcpSpyProxy::start(server.local_addr(), true).await;

    let mut params = make_connect_params(proxy.addr.port(), "alice", key, TransportMode::Auto);
    params.tcp_companion = TcpCompanionMode::Auto;
    params.tcp_companion_links = 4;

    let client = HandshakeRacer::connect(params)
        .await
        .expect("Auto connect with initial UDP blackhole must fail over to TCP QMUX")
        .into_ox_quic()
        .expect("must upgrade to OxQuic over TCP QMUX instead of plain SSH2");

    assert!(
        client.is_tcp_qmux(),
        "initial UDP blackhole must promote TCP QMUX primary"
    );
    client.ping().await.unwrap();
    wait_until(Duration::from_secs(4), || proxy.qmux_tcp_accepts() == 4).await;

    client.close();
    proxy.stop();
    server.shutdown().await;
}

#[tokio::test]
async fn auto_mode_mid_session_udp_stall_opens_tcp_qmux_on_demand_and_recovers() {
    let key = gen_ed25519_key();
    let (server, hub) = spawn_policy_server(&key).await;
    let proxy = UdpBlackholeTcpSpyProxy::start(server.local_addr(), false).await;

    let mut params = make_connect_params(proxy.addr.port(), "alice", key, TransportMode::Auto);
    params.tcp_companion = TcpCompanionMode::Auto;
    params.tcp_companion_links = 4;

    let client = HandshakeRacer::connect(params)
        .await
        .unwrap()
        .into_ox_quic()
        .unwrap();
    assert!(!client.is_tcp_qmux());

    let (group_id, _, _) = client.request_multipath_group().await.unwrap();
    let bond = client.multipath_bond().await.unwrap().unwrap();
    let srv_bond = hub.get_bond(group_id).await.unwrap();
    let mut srv_delivered = hub.take_delivered_rx(group_id).await.unwrap();
    let mut cli_delivered = client.take_multipath_receiver().await.unwrap().unwrap();

    send_and_expect_stripes(&client, &mut srv_delivered, 2, "pre", 3, false).await;
    assert_eq!(proxy.qmux_tcp_accepts(), 0);
    assert!(!client.has_tcp_companion());

    // Blackhole UDP mid-session -> ~2s FAILOVER_STALL opens TCP QMUX on demand & scales to 4 links.
    proxy.set_drop_udp(true);
    wait_until(Duration::from_secs(6), || {
        client.has_tcp_companion()
            && bond.is_standby_failover_active()
            && srv_bond.is_standby_failover_active()
            && proxy.qmux_tcp_accepts() == 4
            && client
                .bonded_sibling_paths()
                .first()
                .and_then(|p| p.qmux_links)
                == Some(4)
    })
    .await;

    // Bidirectional delivery during mid-session UDP blackhole (Finding 2):
    send_and_expect_stripes(&client, &mut srv_delivered, 2, "failover-c2s", 5, true).await;
    for i in 0..5u32 {
        let payload = Bytes::from(format!("failover-s2c-{i}"));
        srv_bond.send(2, TrafficClass::Interactive, payload.clone()).await.unwrap();
        let got = tokio::time::timeout(Duration::from_secs(3), cli_delivered.recv())
            .await
            .expect("server->client failover stripe timed out")
            .unwrap();
        assert_eq!(got.payload, payload);
    }

    // >16 MiB sustained client->server burst during UDP blackhole proves StripeAcks return over
    // TCP QMUX instead of filling the 16 MiB inflight backlog!
    const CHUNKS: usize = 272; // 272 * 64 KiB = 17 MiB > 16 MiB cap
    let chunk = Bytes::from(vec![0x5Au8; 64 * 1024]);
    let recv_task = tokio::spawn(async move {
        let mut total = 0usize;
        for idx in 0..CHUNKS {
            let f = tokio::time::timeout(Duration::from_secs(10), srv_delivered.recv())
                .await
                .unwrap_or_else(|_| panic!("burst stripe recv timed out at chunk {idx}/{CHUNKS}"))
                .unwrap();
            total += f.payload.len();
        }
        (total, srv_delivered)
    });
    for idx in 0..CHUNKS {
        tokio::time::timeout(
            Duration::from_secs(10),
            client.send_multipath_stripe(2, TrafficClass::Bulk, chunk.clone()),
        )
        .await
        .unwrap_or_else(|_| panic!("send_multipath_stripe timed out at chunk {idx}/{CHUNKS}"))
        .expect(">16 MiB failover burst must not fail with multipath send backlog full");
    }
    let (total_bytes, mut srv_delivered) = recv_task.await.unwrap();
    assert_eq!(total_bytes, CHUNKS * 64 * 1024);

    // Restore UDP -> direct UDP recovers, server reverts off standby, and TCP QMUX tears down.
    proxy.set_drop_udp(false);
    wait_until(Duration::from_secs(6), || {
        !bond.is_standby_failover_active()
            && !srv_bond.is_standby_failover_active()
            && !client.has_tcp_companion()
    })
    .await;

    send_and_expect_stripes(&client, &mut srv_delivered, 2, "post-c2s", 3, false).await;
    for i in 0..3u32 {
        let payload = Bytes::from(format!("post-s2c-{i}"));
        srv_bond.send(2, TrafficClass::Interactive, payload.clone()).await.unwrap();
        let got = tokio::time::timeout(Duration::from_secs(3), cli_delivered.recv())
            .await
            .expect("server->client post-recovery stripe timed out")
            .unwrap();
        assert_eq!(got.payload, payload);
    }
    assert_eq!(
        proxy.qmux_tcp_accepts(),
        4,
        "no new TCP QMUX connections may open after UDP recovers"
    );

    client.close();
    proxy.stop();
    server.shutdown().await;
}

#[tokio::test]
async fn explicit_tcp_companion_yes_opens_one_standby_link_zero_traffic_and_scales_on_failover() {
    let key = gen_ed25519_key();
    let (server, hub) = spawn_policy_server(&key).await;
    let proxy = UdpBlackholeTcpSpyProxy::start(server.local_addr(), false).await;

    let mut params = make_connect_params(proxy.addr.port(), "alice", key, TransportMode::Auto);
    params.tcp_companion = TcpCompanionMode::Yes;
    params.tcp_companion_links = 4;

    let client = HandshakeRacer::connect(params)
        .await
        .unwrap()
        .into_ox_quic()
        .unwrap();
    assert!(!client.is_tcp_qmux());

    let mut comp_rx = client.tcp_companion_rx();
    tokio::time::timeout(Duration::from_secs(5), comp_rx.wait_for(|ready| *ready))
        .await
        .unwrap()
        .unwrap();
    // Wait briefly to guarantee slots 1..4 remain strictly gated while UDP is healthy.
    tokio::time::sleep(Duration::from_millis(250)).await;

    assert_eq!(
        proxy.qmux_tcp_accepts(),
        1,
        "explicit --tcp-companion yes must open ONLY 1 warm TCP link initially, not 4"
    );
    let siblings = client.bonded_sibling_paths();
    assert_eq!(siblings.len(), 1);
    let companion_pid = siblings[0].path_id;
    assert_eq!(siblings[0].qmux_links, Some(1));

    let group_id = client.multipath_group_id().unwrap();
    let bond = client.multipath_bond().await.unwrap().unwrap();
    let srv_bond = hub.get_bond(group_id).await.unwrap();
    assert!(!bond.is_standby_failover_active());
    let mut srv_delivered = hub.take_delivered_rx(group_id).await.unwrap();
    let mut cli_delivered = client.take_multipath_receiver().await.unwrap().unwrap();

    // Send 20 interactive + bulk frames over healthy UDP: standby TCP must carry ZERO frames.
    send_and_expect_stripes(&client, &mut srv_delivered, 3, "healthy", 20, true).await;
    let (frames_healthy, bytes_healthy) = path_frames_and_bytes_sent(&bond, companion_pid).await;
    assert_eq!(
        frames_healthy, 0,
        "0 user frames may route over standby TCP while UDP is healthy"
    );
    assert_eq!(bytes_healthy, 0);
    assert_eq!(proxy.qmux_tcp_accepts(), 1);

    // Blackhole UDP mid-session -> ~2s FAILOVER_STALL activates failover and spawns slots 1..4.
    proxy.set_drop_udp(true);
    wait_until(Duration::from_secs(6), || {
        bond.is_standby_failover_active()
            && srv_bond.is_standby_failover_active()
            && proxy.qmux_tcp_accepts() == 4
            && client
                .bonded_sibling_paths()
                .first()
                .and_then(|p| p.qmux_links)
                == Some(4)
    })
    .await;

    send_and_expect_stripes(&client, &mut srv_delivered, 3, "scaled", 10, true).await;
    srv_bond.send(3, TrafficClass::Interactive, Bytes::from_static(b"yes-s2c")).await.unwrap();
    let s2c = tokio::time::timeout(Duration::from_secs(3), cli_delivered.recv()).await.unwrap().unwrap();
    assert_eq!(s2c.payload, Bytes::from_static(b"yes-s2c"));
    let (frames_failover, _) = path_frames_and_bytes_sent(&bond, companion_pid).await;
    assert!(frames_failover >= 10);

    // Restore UDP -> traffic returns to direct UDP and standby TCP receives 0 new user frames.
    proxy.set_drop_udp(false);
    wait_until(Duration::from_secs(6), || {
        !bond.is_standby_failover_active() && !srv_bond.is_standby_failover_active()
    })
    .await;
    let (frames_before_post, _) = path_frames_and_bytes_sent(&bond, companion_pid).await;

    send_and_expect_stripes(&client, &mut srv_delivered, 3, "recovered", 10, false).await;
    let (frames_after_post, _) = path_frames_and_bytes_sent(&bond, companion_pid).await;
    assert_eq!(
        frames_after_post, frames_before_post,
        "standby TCP must receive 0 user frames once direct UDP recovers"
    );

    client.close();
    proxy.stop();
    server.shutdown().await;
}
