use super::*;

// ============================================================================
// E2E Test 3: 50/50 Balanced Split-Tunneling (512 KiB + SHA-256 Reassembly)
// ============================================================================

#[tokio::test]
async fn e2e_balanced_50_50_split_tunneling_512kib_sha256_exact() {
    let payload = generate_deterministic_payload(512 * 1024);
    let expected_sha = sha256_bytes(&payload);

    let (sender, _sender_rx) = MultipathBond::spawn(MultipathBondConfig::default());
    let (receiver, mut receiver_rx) = MultipathBond::spawn(MultipathBondConfig::default());

    let balanced_metrics = PathMetrics::new_healthy(10_000, 20_000_000);
    let _link_a = attach_simulated_duplex_link(
        PathId(1),
        &sender,
        &receiver,
        balanced_metrics,
        balanced_metrics,
        SimLinkConfig {
            one_way_delay: Duration::from_millis(10),
            loss_rate: 0.0,
            seed: 101,
        },
    )
    .await;
    let _link_b = attach_simulated_duplex_link(
        PathId(2),
        &sender,
        &receiver,
        balanced_metrics,
        balanced_metrics,
        SimLinkConfig {
            one_way_delay: Duration::from_millis(10),
            loss_rate: 0.0,
            seed: 202,
        },
    )
    .await;

    let expected_len = payload.len();
    let recv_task = tokio::spawn(async move {
        let mut assembled = Vec::with_capacity(expected_len);
        let mut expected_seq = 0u64;
        while assembled.len() < expected_len {
            let frame = tokio::time::timeout(Duration::from_secs(5), receiver_rx.recv())
                .await
                .expect("receiver timed out waiting for 50/50 split frames")
                .expect("receiver channel closed prematurely");
            assert_eq!(
                frame.stripe_seq, expected_seq,
                "frames MUST be delivered in strictly monotonic order"
            );
            expected_seq += 1;
            assembled.extend_from_slice(&frame.payload);
        }
        assembled
    });

    sender
        .send_chunked(1, TrafficClass::Bulk, Bytes::from(payload.clone()), 2048)
        .await
        .unwrap();

    let assembled = recv_task.await.unwrap();
    assert_eq!(assembled.len(), payload.len());
    assert_eq!(
        sha256_bytes(&assembled),
        expected_sha,
        "SHA-256 of reassembled 512 KiB stream must match byte-for-byte"
    );

    let snap = sender.snapshot().await.unwrap();
    let bytes_p1 = snap
        .paths
        .iter()
        .find(|p| p.path_id == PathId(1))
        .unwrap()
        .bytes_sent;
    let bytes_p2 = snap
        .paths
        .iter()
        .find(|p| p.path_id == PathId(2))
        .unwrap()
        .bytes_sent;
    let total = (bytes_p1 + bytes_p2) as f64;
    let share_p1 = (bytes_p1 as f64) / total;
    let share_p2 = (bytes_p2 as f64) / total;

    assert!(
        (0.40..=0.60).contains(&share_p1) && (0.40..=0.60).contains(&share_p2),
        "expected ~50/50 split (40%..60% each), got path1={:.1}% ({bytes_p1}B), path2={:.1}% ({bytes_p2}B)",
        share_p1 * 100.0,
        share_p2 * 100.0
    );

    sender.shutdown().await.unwrap();
    receiver.shutdown().await.unwrap();
}

// ============================================================================
// E2E Test 4: Fastest-Path Preference (5ms 100MB/s vs 180ms 1MB/s -> >90% A)
// ============================================================================

#[tokio::test]
async fn e2e_dominant_fastest_path_receives_over_90_percent() {
    let payload = generate_deterministic_payload(256 * 1024);
    let expected_sha = sha256_bytes(&payload);

    let (sender, _sender_rx) = MultipathBond::spawn(MultipathBondConfig::default());
    let (receiver, mut receiver_rx) = MultipathBond::spawn(MultipathBondConfig::default());

    let fast_metrics = PathMetrics::new_healthy(5_000, 100_000_000);
    let slow_metrics = PathMetrics::new_healthy(180_000, 1_000_000);

    let _link_fast = attach_simulated_duplex_link(
        PathId(1),
        &sender,
        &receiver,
        fast_metrics,
        fast_metrics,
        SimLinkConfig {
            one_way_delay: Duration::from_millis(5),
            loss_rate: 0.0,
            seed: 301,
        },
    )
    .await;
    let _link_slow = attach_simulated_duplex_link(
        PathId(2),
        &sender,
        &receiver,
        slow_metrics,
        slow_metrics,
        SimLinkConfig {
            one_way_delay: Duration::from_millis(180),
            loss_rate: 0.0,
            seed: 302,
        },
    )
    .await;

    let expected_len = payload.len();
    let recv_task = tokio::spawn(async move {
        let mut assembled = Vec::with_capacity(expected_len);
        while assembled.len() < expected_len {
            let frame = tokio::time::timeout(Duration::from_secs(5), receiver_rx.recv())
                .await
                .expect("receiver timed out")
                .expect("receiver closed");
            assembled.extend_from_slice(&frame.payload);
        }
        assembled
    });

    sender
        .send_chunked(1, TrafficClass::Bulk, Bytes::from(payload.clone()), 2048)
        .await
        .unwrap();

    let assembled = recv_task.await.unwrap();
    assert_eq!(sha256_bytes(&assembled), expected_sha);

    let snap = sender.snapshot().await.unwrap();
    let bytes_fast = snap
        .paths
        .iter()
        .find(|p| p.path_id == PathId(1))
        .unwrap()
        .bytes_sent;
    let bytes_slow = snap
        .paths
        .iter()
        .find(|p| p.path_id == PathId(2))
        .unwrap()
        .bytes_sent;
    let fast_share = (bytes_fast as f64) / ((bytes_fast + bytes_slow) as f64);

    assert!(
        fast_share > 0.90,
        "expected dominant fast path to carry >90%, got {:.2}% (fast={bytes_fast}B, slow={bytes_slow}B)",
        fast_share * 100.0
    );

    sender.shutdown().await.unwrap();
    receiver.shutdown().await.unwrap();
}

// ============================================================================
// E2E Test 5: Mid-Transfer Live Path Kill & Instant 0-RTT Failover (512 KiB)
// ============================================================================

#[tokio::test]
async fn e2e_mid_transfer_live_path_kill_0rtt_failover_512kib_lossless() {
    let payload = generate_deterministic_payload(512 * 1024);
    let expected_sha = sha256_bytes(&payload);

    let (sender, _sender_rx) = MultipathBond::spawn(MultipathBondConfig::default());
    let (receiver, mut receiver_rx) = MultipathBond::spawn(MultipathBondConfig::default());

    let metrics = PathMetrics::new_healthy(12_000, 20_000_000);
    let link_a = attach_simulated_duplex_link(
        PathId(1),
        &sender,
        &receiver,
        metrics,
        metrics,
        SimLinkConfig {
            one_way_delay: Duration::from_millis(12),
            loss_rate: 0.0,
            seed: 501,
        },
    )
    .await;
    let _link_b = attach_simulated_duplex_link(
        PathId(2),
        &sender,
        &receiver,
        metrics,
        metrics,
        SimLinkConfig {
            one_way_delay: Duration::from_millis(12),
            loss_rate: 0.0,
            seed: 502,
        },
    )
    .await;

    let expected_len = payload.len();
    let recv_task = tokio::spawn(async move {
        let mut assembled = Vec::with_capacity(expected_len);
        let mut expected_seq = 0u64;
        while assembled.len() < expected_len {
            let frame = tokio::time::timeout(Duration::from_secs(5), receiver_rx.recv())
                .await
                .expect("failover transfer timed out")
                .expect("receiver channel closed");
            assert_eq!(frame.stripe_seq, expected_seq);
            expected_seq += 1;
            assembled.extend_from_slice(&frame.payload);
        }
        assembled
    });

    // Send first half (256 KiB) split across Path A + Path B.
    let bytes = Bytes::from(payload.clone());
    let midpoint = bytes.len() / 2;
    sender
        .send_chunked(1, TrafficClass::Bulk, bytes.slice(0..midpoint), 2048)
        .await
        .unwrap();

    // VIOLENTLY KILL Path A while frames are STILL in flight inside its 12ms propagation pipeline!
    link_a.kill();

    // Immediately keep streaming the second half (256 KiB) with zero pause!
    sender
        .send_chunked(1, TrafficClass::Bulk, bytes.slice(midpoint..), 2048)
        .await
        .unwrap();

    let assembled = recv_task.await.unwrap();
    assert_eq!(assembled.len(), payload.len());
    assert_eq!(
        sha256_bytes(&assembled),
        expected_sha,
        "0-RTT mid-transfer failover MUST deliver 100% byte-exact SHA-256 payload"
    );

    let snap = sender.snapshot().await.unwrap();
    assert!(
        snap.failover_count >= 1,
        "expected failover_count >= 1 after killing Path A, got {}",
        snap.failover_count
    );
    assert!(
        snap.retransmits_sent > 0,
        "expected in-flight frames destroyed on Path A to be retransmitted on Path B"
    );
    assert_eq!(snap.active_paths, vec![PathId(2)]);

    sender.shutdown().await.unwrap();
    receiver.shutdown().await.unwrap();
}
