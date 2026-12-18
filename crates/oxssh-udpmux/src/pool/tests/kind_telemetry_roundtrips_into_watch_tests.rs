use super::*;

#[tokio::test]
async fn least_queued_skips_stalled_or_full_slot() {
    assert_eq!(DEFAULT_LINK_QUEUE_DEPTH, 32);
    assert_eq!(LINK_QUEUE_CAP, 32);

    let (pool, _rx) = MuxPool::spawn(MuxPoolConfig {
        num_links: 2,
        link_queue_depth: 4,
        enable_keepalives: false,
        telemetry_interval: Duration::ZERO,
        ..Default::default()
    })
    .unwrap();

    // Slot 0: peer never reads and duplex buffer is tiny (64B) -> stalls immediately!
    let (c0, _stalled_s0) = tokio::io::duplex(64);
    let (c0r, c0w) = tokio::io::split(c0);
    let _d0 = pool
        .install_link(0, Box::new(c0r), Box::new(c0w))
        .await
        .unwrap();

    // Slot 1: healthy peer continuously reading frames.
    let (c1, mut healthy_s1) = tokio::io::duplex(64 * 1024);
    let (c1r, c1w) = tokio::io::split(c1);
    let _d1 = pool
        .install_link(1, Box::new(c1r), Box::new(c1w))
        .await
        .unwrap();

    // Pre-stall slot 0 directly so it blocks inside writer.write_all with queued >= 1.
    let big = Bytes::from(vec![0xAAu8; 256]);
    assert!(
        pool.send_on(0, Frame::data(1, big.clone(), false))
            .await
            .unwrap()
    );
    assert!(
        pool.send_on(0, Frame::data(1, big.clone(), false))
            .await
            .unwrap()
    );
    tokio::time::sleep(Duration::from_millis(15)).await;

    let slot1_received = Arc::new(AtomicUsize::new(0));
    let slot1_rx_count = slot1_received.clone();
    let reader_task = tokio::spawn(async move {
        while let Ok(frame) = crate::frame::read_frame(&mut healthy_s1).await {
            if frame.kind_base() == KIND_DATA {
                slot1_rx_count.fetch_add(1, Ordering::Relaxed);
            }
        }
    });

    // Dispatch 40 bulk frames: LeastQueued MUST skip stalled slot 0 and deliver all 40 on slot 1!
    for i in 0..40u32 {
        let mut payload = vec![0u8; 64];
        payload[0..4].copy_from_slice(&i.to_be_bytes());
        pool.send_frame(Frame::data(1, Bytes::from(payload), false))
            .await
            .unwrap();
        tokio::task::yield_now().await;
    }

    tokio::time::timeout(Duration::from_secs(3), async {
        while slot1_received.load(Ordering::Relaxed) < 40 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("healthy slot 1 must carry all 40 frames while stalled slot 0 is skipped");

    let stats = pool.flush_stats().await.unwrap();
    assert_eq!(stats.dropped_full, 0);
    assert_eq!(slot1_received.load(Ordering::Relaxed), 40);

    pool.shutdown().await.unwrap();
    let _ = reader_task.await;
}

#[tokio::test]
async fn interactive_port_zero_preempts_bulk_port_one() {
    let (pool, _rx) = MuxPool::spawn(MuxPoolConfig {
        num_links: 1,
        link_queue_depth: 32,
        enable_keepalives: false,
        telemetry_interval: Duration::ZERO,
        ..Default::default()
    })
    .unwrap();

    // Install a single link with a small 128B duplex pipe so the first write blocks
    // while remaining frames queue inside the per-link `prio_rx` and `bulk_rx` channels.
    let (c0, mut s0) = tokio::io::duplex(128);
    let (c0r, c0w) = tokio::io::split(c0);
    let _d0 = pool
        .install_link(0, Box::new(c0r), Box::new(c0w))
        .await
        .unwrap();

    // Enqueue a blocker bulk frame (256B > 128B duplex cap) + 12 queued bulk frames (port_idx = 1).
    for seq in 0..13u8 {
        let mut payload = vec![seq; 256];
        payload[0] = b'B';
        payload[1] = seq;
        pool.send_frame(Frame::data(1, Bytes::from(payload), false))
            .await
            .unwrap();
    }
    // Ensure dispatcher actor has moved those bulk frames into slot 0's bulk queue.
    let _ = pool.flush_stats().await.unwrap();

    // Now enqueue 3 interactive frames on port_idx = 0!
    for seq in 0..3u8 {
        let payload = vec![b'I', seq, 0x42, 0x42];
        pool.send_frame(Frame::data(0, Bytes::from(payload), false))
            .await
            .unwrap();
    }
    let _ = pool.flush_stats().await.unwrap();

    // Now start reading from s0. After the single in-flight blocker frame (`B`, 0) finishes
    // writing, ALL 3 interactive frames (`port_idx = 0`) MUST arrive BEFORE the remaining
    // queued bulk frames (`port_idx = 1`)!
    let mut received = Vec::new();
    for _ in 0..16 {
        let frame = tokio::time::timeout(Duration::from_secs(3), crate::frame::read_frame(&mut s0))
            .await
            .expect("read frame timed out")
            .expect("read frame");
        received.push((frame.port_idx, frame.payload[0], frame.payload[1]));
    }

    // Frame 0 was already in-flight in `write_all`; frames 1, 2, 3 must be the 3 interactive frames!
    assert_eq!(received[0], (1, b'B', 0));
    assert_eq!(received[1], (0, b'I', 0));
    assert_eq!(received[2], (0, b'I', 1));
    assert_eq!(received[3], (0, b'I', 2));
    for (idx, item) in received[4..].iter().enumerate() {
        assert_eq!(*item, (1, b'B', (idx + 1) as u8));
    }

    pool.shutdown().await.unwrap();
}

#[tokio::test]
async fn kind_telemetry_roundtrips_into_watch_channel() {
    let (pool_a, _rx_a) = MuxPool::spawn(MuxPoolConfig {
        num_links: 2,
        link_queue_depth: 2,
        enable_keepalives: false,
        telemetry_interval: Duration::from_millis(40),
        ..Default::default()
    })
    .unwrap();

    let (pool_b, mut rx_b) = MuxPool::spawn(MuxPoolConfig {
        num_links: 2,
        link_queue_depth: 2,
        enable_keepalives: false,
        telemetry_interval: Duration::from_millis(40),
        ..Default::default()
    })
    .unwrap();

    // Cause 3 drops on pool_a while 0 links are installed so `dropped_full == 3`.
    for _ in 0..3 {
        pool_a
            .send_frame(Frame::data(0, Bytes::from_static(b"drop"), false))
            .await
            .unwrap();
    }
    assert_eq!(pool_a.flush_stats().await.unwrap().dropped_full, 3);

    // Connect 2 duplex links between pool_a and pool_b.
    let mut tel_rx_b = pool_b.telemetry_rx();
    let mut down_rxs = Vec::new();
    for slot in 0..2 {
        let (a, b) = tokio::io::duplex(8192);
        let (ar, aw) = tokio::io::split(a);
        let (br, bw) = tokio::io::split(b);
        down_rxs.push(
            pool_a
                .install_link(slot, Box::new(ar), Box::new(aw))
                .await
                .unwrap(),
        );
        down_rxs.push(
            pool_b
                .install_link(slot, Box::new(br), Box::new(bw))
                .await
                .unwrap(),
        );
    }

    // Wait for pool_a's periodic KIND_TELEMETRY frame to arrive and decode into pool_b's watch!
    let got = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let snap = *tel_rx_b.borrow_and_update();
            if snap.active_links == 2 && snap.dropped_full == 3 {
                return snap;
            }
            tel_rx_b.changed().await.unwrap();
        }
    })
    .await
    .expect("pool_b must receive decoded MuxTelemetry from pool_a");

    assert_eq!(got.dropped_full, 3);
    assert_eq!(got.active_links, 2);
    assert_eq!(got.stalled_slots, 0);

    // Confirm KIND_TELEMETRY frames did NOT pollute data consumer `rx_b`.
    pool_a
        .send_frame(Frame::data(0, Bytes::from_static(b"hello-data"), false))
        .await
        .unwrap();
    let data_frame = tokio::time::timeout(Duration::from_secs(2), rx_b.recv())
        .await
        .expect("data frame timeout")
        .expect("data frame");
    assert_eq!(data_frame.kind_base(), KIND_DATA);
    assert_eq!(&data_frame.payload[..], b"hello-data");

    pool_a.shutdown().await.unwrap();
    pool_b.shutdown().await.unwrap();
}
