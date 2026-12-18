use super::*;

#[tokio::test]
async fn twenty_links_carry_1000_datagrams_with_zero_drops() {
    const LINKS: usize = 20;
    const COUNT: usize = 1000;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let token = random_session_token();

    let (server_pool, mut server_rx) = MuxPool::spawn(MuxPoolConfig {
        num_links: LINKS,
        enable_keepalives: false,
        ..Default::default()
    })
    .unwrap();

    // Accept server-side links.
    let srv_pool_accept = server_pool.clone();
    let accept_task = tokio::spawn(async move {
        for _ in 0..LINKS {
            let (mut stream, _) = listener.accept().await.unwrap();
            let hello = read_hello(&mut stream).await.unwrap();
            assert_eq!(hello.session_token, token);
            assert_eq!(hello.total_slots as usize, LINKS);
            let _link = srv_pool_accept
                .install_tcp_link(hello.slot_idx as usize, stream)
                .await
                .unwrap();
        }
    });

    let (client_pool, mut client_rx) = MuxPool::spawn(MuxPoolConfig {
        num_links: LINKS,
        enable_keepalives: false,
        ..Default::default()
    })
    .unwrap();

    let connector = Arc::new(TcpLinkConnector::new(addr, token, LINKS as u16));
    let supervisors = spawn_link_supervisors(client_pool.clone(), connector, LINKS);

    assert_eq!(
        client_pool
            .wait_for_links(LINKS, Duration::from_secs(5))
            .await,
        LINKS
    );
    assert_eq!(
        server_pool
            .wait_for_links(LINKS, Duration::from_secs(5))
            .await,
        LINKS
    );
    accept_task.await.unwrap();

    // Send 1,000 tagged datagrams client -> server.
    for seq in 0..COUNT as u32 {
        let mut payload = vec![0u8; 64];
        payload[0..4].copy_from_slice(&seq.to_be_bytes());
        client_pool
            .send_frame(Frame::data(0, Bytes::from(payload), false))
            .await
            .unwrap();
    }

    // Receive all 1,000 datagrams on the server side (order may vary across links)
    // and echo them back server -> client.
    let mut seen_server = HashSet::with_capacity(COUNT);
    for _ in 0..COUNT {
        let frame = tokio::time::timeout(Duration::from_secs(5), server_rx.recv())
            .await
            .expect("server recv timed out")
            .expect("server inbound closed");
        assert_eq!(frame.kind_base(), KIND_DATA);
        assert_eq!(frame.payload.len(), 64);
        let seq = u32::from_be_bytes(frame.payload[0..4].try_into().unwrap());
        assert!(seen_server.insert(seq), "duplicate seq {seq}");
        server_pool.send_frame(frame).await.unwrap();
    }
    assert_eq!(seen_server.len(), COUNT);

    // Verify all 1,000 echoes arrive back at client with 0 drops.
    let mut seen_client = HashSet::with_capacity(COUNT);
    for _ in 0..COUNT {
        let frame = tokio::time::timeout(Duration::from_secs(5), client_rx.recv())
            .await
            .expect("client recv timed out")
            .expect("client inbound closed");
        let seq = u32::from_be_bytes(frame.payload[0..4].try_into().unwrap());
        assert!(seen_client.insert(seq), "duplicate echo seq {seq}");
    }
    assert_eq!(seen_client.len(), COUNT);

    let c_stats = client_pool.flush_stats().await.unwrap();
    let s_stats = server_pool.flush_stats().await.unwrap();
    assert_eq!(c_stats.sent, COUNT as u64);
    assert_eq!(c_stats.recv, COUNT as u64);
    assert_eq!(c_stats.dropped_full, 0);
    assert_eq!(s_stats.sent, COUNT as u64);
    assert_eq!(s_stats.recv, COUNT as u64);
    assert_eq!(s_stats.dropped_full, 0);

    supervisors.shutdown().await;
    client_pool.shutdown().await.unwrap();
    server_pool.shutdown().await.unwrap();
}
