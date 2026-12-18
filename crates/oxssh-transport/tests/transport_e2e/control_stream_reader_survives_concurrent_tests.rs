use super::*;

#[tokio::test]
async fn test_ox_quic_server_broadcast_system_notice_reaches_active_clients() {
    use oxssh_proto::SystemNoticeKind;

    let host_key = Arc::new(HostKeyPair::generate_ed25519("notice-host").unwrap());
    let user_key = gen_ed25519_key();
    let mut ddos_cfg = DdosConfig::default();
    ddos_cfg.penalties.enabled = false;

    let server = spawn_dual_server(
        Arc::clone(&host_key),
        &[&user_key],
        ddos_cfg,
        None,
        "notice",
        None,
    )
    .await;
    let port = server.local_addr().port();

    let client = HandshakeRacer::connect(make_connect_params(
        port,
        "alice",
        user_key,
        TransportMode::Quic,
    ))
    .await
    .unwrap()
    .into_ox_quic()
    .unwrap();
    let mut rx = client.system_notice_rx();

    // Ensure server control writer task has subscribed by completing one roundtrip ping.
    assert!(client.ping().await.is_ok());

    let ox_srv = server.ox_quic_server().expect("ox_quic_server");
    let reached = ox_srv.broadcast_system_notice(
        SystemNoticeKind::Wall,
        "Direct OxQuicServer broadcast test",
        None,
    );
    assert_eq!(reached, 1);

    let ev = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("notice timeout")
        .expect("notice recv");
    assert_eq!(ev.kind, SystemNoticeKind::Wall);
    assert_eq!(ev.message, "Direct OxQuicServer broadcast test");
    assert_eq!(ev.scheduled_unix_secs, None);

    client.close();
    server.shutdown().await;
}

#[test]
fn flaky_mtu_upper_bound_fits_qmux_single_segment_budget() {
    use oxssh_proto::redundancy::REDUNDANCY_HEADER_LEN;
    use oxssh_udpmux::{DEFAULT_MAX_FRAME_BYTES, Frame, HEADER_LEN};
    use quinn_flaky::FLAKY_MTU_UPPER_BOUND;

    let mtu = usize::from(FLAKY_MTU_UPPER_BOUND);
    assert!(
        mtu + HEADER_LEN <= DEFAULT_MAX_FRAME_BYTES,
        "FLAKY_MTU_UPPER_BOUND ({mtu}) + QMUX HEADER_LEN ({HEADER_LEN}) must fit inside DEFAULT_MAX_FRAME_BYTES ({DEFAULT_MAX_FRAME_BYTES})"
    );
    assert!(
        mtu + REDUNDANCY_HEADER_LEN <= DEFAULT_MAX_FRAME_BYTES,
        "FLAKY_MTU_UPPER_BOUND ({mtu}) + REDUNDANCY_HEADER_LEN ({REDUNDANCY_HEADER_LEN}) must fit inside DEFAULT_MAX_FRAME_BYTES ({DEFAULT_MAX_FRAME_BYTES})"
    );

    let max_frame = Frame::data(0, bytes::Bytes::from(vec![0xAB; mtu]), false)
        .encode()
        .expect("encode max MTU QMUX frame");
    assert!(
        max_frame.len() <= DEFAULT_MAX_FRAME_BYTES,
        "encoded max-MTU QMUX frame ({}) must fit inside single-segment budget ({DEFAULT_MAX_FRAME_BYTES})",
        max_frame.len()
    );
}

#[tokio::test]
async fn control_stream_reader_survives_concurrent_metrics_and_bulk_traffic_with_tcp_companion() {
    let host_key = Arc::new(HostKeyPair::generate_ed25519("cancel-safe-ctrl").unwrap());
    let user_key = gen_ed25519_key();
    let mut ddos_cfg = DdosConfig::default();
    ddos_cfg.penalties.enabled = false;

    let server = spawn_dual_server(
        Arc::clone(&host_key),
        &[&user_key],
        ddos_cfg,
        None,
        "cancel-safe",
        None,
    )
    .await;
    let port = server.local_addr().port();

    let mut params = make_connect_params(port, "alice", user_key, TransportMode::Auto);
    params.tcp_companion = oxssh_config::TcpCompanionMode::Auto;
    let client = HandshakeRacer::connect(params)
        .await
        .expect("connect with warm TCP companion")
        .into_ox_quic()
        .expect("OxQuic");
    assert!(!client.is_tcp_qmux());

    // Wait for warm TCP QMUX companion to bond.
    let mut comp_rx = client.tcp_companion_rx();
    tokio::time::timeout(Duration::from_secs(5), async {
        while !*comp_rx.borrow() {
            comp_rx.changed().await.expect("tcp_companion_rx");
        }
    })
    .await
    .expect("warm TCP companion must bond");
    assert!(client.has_tcp_companion());

    // Hammer concurrent control RPCs while pumping bulk session frames (which rapidly trigger
    // `sock_metrics_rx.changed()` on the client control actor and `accept_bi()` on the server).
    let ctrl_client = client.clone();
    let ctrl_task = tokio::spawn(async move {
        for _ in 0..25 {
            ctrl_client.ping().await.expect("control ping must succeed");
        }
    });

    let (_sid, _sec, mut stream) = client
        .open_session(None, false)
        .await
        .expect("open_session");
    stream.request_exec("echo-bulk").await.expect("exec");
    let chunk = vec![0x7Au8; 16 * 1024];
    for seq in 1..=64u64 {
        stream
            .send_input(seq, chunk.clone())
            .await
            .expect("send_input");
    }

    tokio::time::timeout(Duration::from_secs(5), ctrl_task)
        .await
        .expect("control RPCs timed out")
        .expect("control RPCs panicked");
    assert!(
        client.has_tcp_companion(),
        "warm TCP companion must stay bonded without control-stream framing corruption"
    );

    drop(stream);
    client.close();
    server.shutdown().await;
}
