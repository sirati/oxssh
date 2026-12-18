use super::*;

#[tokio::test]
async fn direct_attachment_validates_slots_before_allocating_a_session() {
    let bridge = MuxServerBridge::spawn(MuxServerConfig::new("127.0.0.1:1234".parse().unwrap()));
    let hello = Hello {
        session_token: random_session_token(),
        slot_idx: 1,
        total_slots: 1,
    };
    let result = bridge
        .attach_link(
            hello,
            Box::new(tokio::io::empty()),
            Box::new(tokio::io::sink()),
        )
        .await;
    assert!(result.is_err());
    assert_eq!(bridge.active_sessions().await.unwrap(), 0);
    bridge.shutdown().await.unwrap();
}

#[tokio::test]
async fn end_to_end_quinn_quic_handshake_and_bi_stream_over_20_tcp_links() {
    const LINKS: usize = 20;
    let (server_cfg, client_cfg) = build_quinn_configs();

    // 1. Real Quinn server endpoint bound on loopback UDP.
    let server_endpoint =
        quinn::Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
    let quic_udp_addr = server_endpoint.local_addr().unwrap();

    // Echo server task accepting one QUIC connection + bidirectional stream.
    let srv_ep_task = server_endpoint.clone();
    let server_task = tokio::spawn(async move {
        let incoming = srv_ep_task.accept().await.expect("incoming QUIC conn");
        let conn = incoming.await.expect("server QUIC handshake");
        let (mut send, mut recv) = conn.accept_bi().await.expect("accept bi stream");
        let data = recv.read_to_end(1024 * 1024).await.expect("read bi data");
        send.write_all(&data).await.expect("write bi echo");
        send.finish().expect("finish bi echo");
        // Keep connection alive briefly until client closes cleanly.
        let _ = conn.closed().await;
        data.len()
    });

    // 2. Server-side MuxServerBridge listening on TCP -> local Quinn UDP endpoint.
    let (bridge_tcp_addr, bridge_handle, bridge_accept_task) = MuxServerBridge::listen(
        "127.0.0.1:0".parse().unwrap(),
        MuxServerConfig::new(quic_udp_addr),
    )
    .await
    .unwrap();

    // 3. Client-side 20-link MuxPool + supervisors dialing the MuxServerBridge.
    let token = random_session_token();
    let (client_pool, client_inbound_rx) = MuxPool::spawn(MuxPoolConfig {
        num_links: LINKS,
        ..Default::default()
    })
    .unwrap();
    let connector = Arc::new(TcpLinkConnector::new(bridge_tcp_addr, token, LINKS as u16));
    let supervisors = spawn_link_supervisors(client_pool.clone(), connector, LINKS);

    assert_eq!(
        client_pool
            .wait_for_links(LINKS, Duration::from_secs(5))
            .await,
        LINKS
    );

    // 4. Wrap MuxPool in lock-free VirtualUdpSocket -> real Quinn Client Endpoint!
    // Use a synthetic logical peer address (doesn't even need to match quic_udp_addr!).
    let logical_remote: SocketAddr = "127.0.0.1:4433".parse().unwrap();
    let virtual_sock = Arc::new(
        VirtualUdpSocket::new(client_pool.clone(), client_inbound_rx, logical_remote)
            .await
            .unwrap(),
    );
    let mut client_endpoint = virtual_sock
        .into_quinn_endpoint(quinn::EndpointConfig::default(), None)
        .unwrap();
    client_endpoint.set_default_client_config(client_cfg);

    // 5. Full QUIC TLS 1.3 handshake + 256 KiB bidirectional stream roundtrip!
    let conn = tokio::time::timeout(
        Duration::from_secs(10),
        client_endpoint
            .connect(logical_remote, "localhost")
            .unwrap(),
    )
    .await
    .expect("QUIC handshake timed out")
    .expect("QUIC handshake failed");

    let payload: Vec<u8> = (0..(256 * 1024))
        .map(|i| ((i * 31 + 17) & 0xff) as u8)
        .collect();

    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    let write_payload = payload.clone();
    let write_task = tokio::spawn(async move {
        send.write_all(&write_payload).await.unwrap();
        send.finish().unwrap();
    });

    let echoed = tokio::time::timeout(Duration::from_secs(10), recv.read_to_end(1024 * 1024))
        .await
        .expect("QUIC bi read timed out")
        .expect("QUIC bi read failed");
    write_task.await.unwrap();

    assert_eq!(echoed.len(), payload.len());
    assert_eq!(echoed, payload);

    // Verify bridge tracked the session and saw real bidirectional traffic.
    assert_eq!(bridge_handle.active_sessions().await.unwrap(), 1);
    let srv_stats = bridge_handle
        .session_stats(token)
        .await
        .unwrap()
        .expect("session stats present");
    assert_eq!(srv_stats.up_count, LINKS);
    assert!(srv_stats.sent > 0 && srv_stats.recv > 0);

    conn.close(0u32.into(), b"done");
    let server_echoed_len = tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .expect("server task timed out")
        .unwrap();
    assert_eq!(server_echoed_len, payload.len());

    // Teardown cleanly.
    client_endpoint.close(0u32.into(), b"shutdown");
    server_endpoint.close(0u32.into(), b"shutdown");
    supervisors.shutdown().await;
    client_pool.shutdown().await.unwrap();
    bridge_handle.shutdown().await.unwrap();
    let _ = bridge_accept_task.await;
}

#[tokio::test]
async fn server_bridge_isolates_multiple_clients_on_distinct_udp_peers() {
    let (server_cfg, client_cfg) = build_quinn_configs();
    let server_endpoint =
        quinn::Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
    let quic_udp_addr = server_endpoint.local_addr().unwrap();

    let srv_ep = server_endpoint.clone();
    let server_task = tokio::spawn(async move {
        let mut peer_addrs = Vec::new();
        for _ in 0..2 {
            let incoming = srv_ep.accept().await.unwrap();
            let conn = incoming.await.unwrap();
            peer_addrs.push(conn.remote_address());
            let (mut s, mut r) = conn.accept_bi().await.unwrap();
            let msg = r.read_to_end(1024).await.unwrap();
            s.write_all(&msg).await.unwrap();
            s.finish().unwrap();
            let _ = conn.closed().await;
        }
        peer_addrs
    });

    let (bridge_tcp_addr, bridge_handle, bridge_accept_task) = MuxServerBridge::listen(
        "127.0.0.1:0".parse().unwrap(),
        MuxServerConfig::new(quic_udp_addr),
    )
    .await
    .unwrap();

    let mut cleanups = Vec::new();
    let mut tokens = Vec::new();

    for client_id in 0..2u8 {
        let token = random_session_token();
        tokens.push(token);
        let (pool, inbound_rx) = MuxPool::spawn(MuxPoolConfig {
            num_links: 4,
            enable_keepalives: false,
            ..Default::default()
        })
        .unwrap();
        let connector = Arc::new(TcpLinkConnector::new(bridge_tcp_addr, token, 4));
        let sup = spawn_link_supervisors(pool.clone(), connector, 4);
        assert_eq!(pool.wait_for_links(4, Duration::from_secs(5)).await, 4);

        let logical_remote: SocketAddr = "127.0.0.1:4434".parse().unwrap();
        let vsock = Arc::new(
            VirtualUdpSocket::new(pool.clone(), inbound_rx, logical_remote)
                .await
                .unwrap(),
        );
        let mut ep = vsock
            .into_quinn_endpoint(quinn::EndpointConfig::default(), None)
            .unwrap();
        ep.set_default_client_config(client_cfg.clone());

        let conn = ep
            .connect(logical_remote, "localhost")
            .unwrap()
            .await
            .unwrap();
        let (mut s, mut r) = conn.open_bi().await.unwrap();
        let msg = format!("hello-from-client-{client_id}");
        s.write_all(msg.as_bytes()).await.unwrap();
        s.finish().unwrap();
        let echoed = r.read_to_end(1024).await.unwrap();
        assert_eq!(echoed, msg.as_bytes());
        conn.close(0u32.into(), b"ok");
        cleanups.push((ep, sup, pool));
    }

    let peer_addrs = tokio::time::timeout(Duration::from_secs(5), server_task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(peer_addrs.len(), 2);
    assert_ne!(
        peer_addrs[0], peer_addrs[1],
        "each muxed client session must appear as a distinct UDP peer to oxsshd"
    );

    let udp0 = bridge_handle
        .session_udp_addr(tokens[0])
        .await
        .unwrap()
        .unwrap();
    let udp1 = bridge_handle
        .session_udp_addr(tokens[1])
        .await
        .unwrap()
        .unwrap();
    assert_ne!(udp0, udp1);

    for (ep, sup, pool) in cleanups {
        ep.close(0u32.into(), b"done");
        sup.shutdown().await;
        pool.shutdown().await.unwrap();
    }
    server_endpoint.close(0u32.into(), b"done");
    bridge_handle.shutdown().await.unwrap();
    let _ = bridge_accept_task.await;
}
