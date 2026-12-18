use super::*;

#[tokio::test]
async fn kill_5_of_20_links_mid_stream_flows_and_reconnects() {
    const LINKS: usize = 20;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let token = random_session_token();

    let (server_pool, mut server_rx) = MuxPool::spawn(MuxPoolConfig {
        num_links: LINKS,
        enable_keepalives: false,
        ..Default::default()
    })
    .unwrap();

    // Continuous server accept loop (handles initial connects + reconnects).
    let srv_pool_accept = server_pool.clone();
    let (stop_accept_tx, mut stop_accept_rx) = watch::channel(false);
    let accept_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = stop_accept_rx.changed() => break,
                res = listener.accept() => {
                    let Ok((mut stream, _)) = res else { break; };
                    let p = srv_pool_accept.clone();
                    tokio::spawn(async move {
                        if let Ok(hello) = read_hello(&mut stream).await {
                            let _ = p.install_tcp_link(hello.slot_idx as usize, stream).await;
                        }
                    });
                }
            }
        }
    });

    let (client_pool, _client_rx) = MuxPool::spawn(MuxPoolConfig {
        num_links: LINKS,
        enable_keepalives: false,
        ..Default::default()
    })
    .unwrap();

    let connect_counts = Arc::new((0..LINKS).map(|_| AtomicU64::new(0)).collect::<Vec<_>>());
    let kill_txs = Arc::new((0..LINKS).map(|_| watch::channel(0u64).0).collect::<Vec<_>>());

    let connector = Arc::new(KillableTcpConnector {
        inner: TcpLinkConnector::new(addr, token, LINKS as u16),
        connect_counts: connect_counts.clone(),
        kill_txs: kill_txs.clone(),
    });

    let supervisors = spawn_link_supervisors_with_config(
        client_pool.clone(),
        connector,
        LINKS,
        SupervisorConfig {
            backoff_min: Duration::from_millis(100),
            backoff_max: Duration::from_secs(2),
            stable_reset_after: Duration::from_secs(1),
            max_concurrent_connects: None,
        },
    );

    assert_eq!(
        client_pool.wait_for_links(LINKS, Duration::from_secs(5)).await,
        LINKS
    );
    assert_eq!(
        server_pool.wait_for_links(LINKS, Duration::from_secs(5)).await,
        LINKS
    );

    // Drain frames on server continuously and track how many arrive across phases.
    let received_total = Arc::new(AtomicUsize::new(0));
    let recv_counter = received_total.clone();
    let drain_task = tokio::spawn(async move {
        while let Some(frame) = server_rx.recv().await {
            if frame.kind_base() == KIND_DATA {
                recv_counter.fetch_add(1, Ordering::Relaxed);
            }
        }
    });

    // Phase 1: send 200 datagrams with all 20 links healthy.
    for i in 0..200u32 {
        client_pool
            .send_frame(Frame::data(0, Bytes::copy_from_slice(&i.to_be_bytes()), false))
            .await
            .unwrap();
    }

    // Wait until first 200 are received.
    tokio::time::timeout(Duration::from_secs(3), async {
        while received_total.load(Ordering::Relaxed) < 200 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("phase 1 datagrams should arrive");

    // Phase 2: kill 5 of the 20 links (slots 0..5) mid-stream while continuously sending!
    for slot in 0..5 {
        let _ = kill_txs[slot].send(1);
    }

    // Immediately push 400 datagrams across the remaining live links while the 5 killed links
    // error out and reconnect.
    for i in 200..600u32 {
        client_pool
            .send_frame(Frame::data(0, Bytes::copy_from_slice(&i.to_be_bytes()), false))
            .await
            .unwrap();
        if i % 25 == 0 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }

    // Verify substantial traffic kept flowing immediately without stalling.
    tokio::time::timeout(Duration::from_secs(3), async {
        while received_total.load(Ordering::Relaxed) < 450 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("datagrams must keep flowing over remaining 15 links");

    // Verify all 5 killed slots reconnect automatically and pool returns to 20/20 live links!
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let reconnected = (0..5).all(|s| connect_counts[s].load(Ordering::SeqCst) >= 2);
            if reconnected && client_pool.up_count() == LINKS && server_pool.up_count() == LINKS {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("all 5 killed links must reconnect cleanly");

    // Phase 3: after recovery, send another 200 datagrams and verify all 200 arrive!
    let before_phase3 = received_total.load(Ordering::Relaxed);
    for i in 600..800u32 {
        client_pool
            .send_frame(Frame::data(0, Bytes::copy_from_slice(&i.to_be_bytes()), false))
            .await
            .unwrap();
    }
    tokio::time::timeout(Duration::from_secs(3), async {
        while received_total.load(Ordering::Relaxed) < before_phase3 + 200 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("all post-recovery datagrams must arrive");

    let _ = stop_accept_tx.send(true);
    supervisors.shutdown().await;
    client_pool.shutdown().await.unwrap();
    server_pool.shutdown().await.unwrap();
    let _ = accept_task.await;
    let _ = drain_task.await;
}

#[tokio::test]
async fn staggered_keepalives_fire_on_idle_links_and_skip_active_links() {
    let (client_pool, _c_rx) = MuxPool::spawn(MuxPoolConfig {
        num_links: 2,
        keepalive_interval: Duration::from_millis(80),
        enable_keepalives: true,
        ..Default::default()
    })
    .unwrap();

    // Read directly from each peer end so we can inspect slot 0 (idle) vs slot 1 (active).
    let (c0, mut s0) = tokio::io::duplex(4096);
    let (c0r, c0w) = tokio::io::split(c0);
    let (c1, mut s1) = tokio::io::duplex(4096);
    let (c1r, c1w) = tokio::io::split(c1);

    let _d0 = client_pool
        .install_link(0, Box::new(c0r), Box::new(c0w))
        .await
        .unwrap();
    let _d1 = client_pool
        .install_link(1, Box::new(c1r), Box::new(c1w))
        .await
        .unwrap();

    // Continuously push data onto slot 1 so it is never idle.
    let p_active = client_pool.clone();
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let feeder = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                _ = stop_rx.changed() => break,
                _ = tokio::time::sleep(Duration::from_millis(10)) => {
                    let _ = p_active
                        .send_on(1, Frame::data(0, Bytes::from_static(b"data"), false))
                        .await;
                }
            }
        }
    });

    let slot1_keepalives = Arc::new(AtomicUsize::new(0));
    let slot1_ka_clone = slot1_keepalives.clone();
    let drain_s1 = tokio::spawn(async move {
        while let Ok(f) = crate::frame::read_frame(&mut s1).await {
            if f.kind_base() == KIND_KEEPALIVE {
                slot1_ka_clone.fetch_add(1, Ordering::Relaxed);
            }
        }
    });

    // Slot 0 (idle) must receive keepalives promptly.
    let mut slot0_keepalives = 0usize;
    tokio::time::timeout(Duration::from_secs(2), async {
        while slot0_keepalives < 3 {
            let f = crate::frame::read_frame(&mut s0).await.unwrap();
            if f.kind_base() == KIND_KEEPALIVE {
                slot0_keepalives += 1;
            }
        }
    })
    .await
    .expect("idle slot 0 should emit keepalives");

    let _ = stop_tx.send(true);
    let _ = feeder.await;

    assert!(slot0_keepalives >= 3);
    assert_eq!(
        slot1_keepalives.load(Ordering::Relaxed),
        0,
        "active slot 1 carrying data must skip keepalives"
    );

    client_pool.shutdown().await.unwrap();
    let _ = drain_s1.await;
}

#[tokio::test]
async fn down_and_saturated_links_drop_without_blocking() {
    let (pool, _rx) = MuxPool::spawn(MuxPoolConfig {
        num_links: 2,
        link_queue_depth: 2,
        enable_keepalives: false,
        ..Default::default()
    })
    .unwrap();

    // With 0 links installed, datagrams must drop immediately without blocking.
    for _ in 0..10 {
        pool.send_frame(Frame::data(0, Bytes::from_static(b"drop-me"), false))
            .await
            .unwrap();
    }
    let stats = pool.flush_stats().await.unwrap();
    assert_eq!(stats.sent, 0);
    assert_eq!(stats.dropped_full, 10);

    // Install a link whose peer never reads, filling both kernel duplex buffer and
    // per-link queue, and verify subsequent sends drop rather than deadlocking.
    let (c, _stalled_peer) = tokio::io::duplex(64);
    let (cr, cw) = tokio::io::split(c);
    let _d = pool.install_link(0, Box::new(cr), Box::new(cw)).await.unwrap();

    let chunk = Bytes::from(vec![0xABu8; 512]);
    for _ in 0..50 {
        pool.send_frame(Frame::data(0, chunk.clone(), false))
            .await
            .unwrap();
    }
    let stats2 = pool.flush_stats().await.unwrap();
    assert!(
        stats2.dropped_full > 10,
        "saturated link must drop excess datagrams instead of blocking"
    );

    pool.shutdown().await.unwrap();
}
