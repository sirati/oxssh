use super::*;

// ============================================================================
// E2E Test 6: Path-Diverse Interactive Redundancy Under 20% Loss on BOTH Paths
// ============================================================================

#[tokio::test]
async fn e2e_path_diverse_interactive_redundancy_under_20_percent_loss_on_both_paths() {
    let cfg = MultipathBondConfig {
        policy: SplitPolicy::Auto,
        tick_interval: Duration::from_millis(5),
        min_rto_ms: 30,
        ..MultipathBondConfig::default()
    };

    let (sender, _sender_rx) = MultipathBond::spawn(cfg.clone());
    let (receiver, mut receiver_rx) = MultipathBond::spawn(cfg);

    // Both paths suffer 20% independent packet loss (loss_ppm = 200_000).
    let mut lossy_metrics = PathMetrics::new_healthy(10_000, 10_000_000);
    lossy_metrics.loss_ppm = 200_000;

    let _link_v4 = attach_simulated_duplex_link(
        PathId(1),
        &sender,
        &receiver,
        lossy_metrics,
        lossy_metrics,
        SimLinkConfig {
            one_way_delay: Duration::from_millis(10),
            loss_rate: 0.20,
            seed: 9001,
        },
    )
    .await;
    let _link_v6 = attach_simulated_duplex_link(
        PathId(2),
        &sender,
        &receiver,
        lossy_metrics,
        lossy_metrics,
        SimLinkConfig {
            one_way_delay: Duration::from_millis(10),
            loss_rate: 0.20,
            seed: 9002,
        },
    )
    .await;

    const NUM_FRAMES: usize = 80;
    let recv_task = tokio::spawn(async move {
        let mut received = Vec::with_capacity(NUM_FRAMES);
        while received.len() < NUM_FRAMES {
            let frame = tokio::time::timeout(Duration::from_secs(5), receiver_rx.recv())
                .await
                .expect("interactive redundancy receiver timed out")
                .expect("receiver closed");
            received.push((frame.stripe_seq, frame.payload, Instant::now()));
        }
        received
    });

    let mut sent_times = Vec::with_capacity(NUM_FRAMES);
    for i in 0..NUM_FRAMES {
        let msg = format!("keystroke-{i:04}");
        let sent_at = Instant::now();
        let seq = sender
            .send(1, TrafficClass::Interactive, Bytes::from(msg))
            .await
            .unwrap();
        assert_eq!(seq, i as u64);
        sent_times.push(sent_at);
        tokio::time::sleep(Duration::from_millis(3)).await;
    }

    let received = recv_task.await.unwrap();
    assert_eq!(received.len(), NUM_FRAMES);

    let mut latencies_ms = Vec::with_capacity(NUM_FRAMES);
    for (i, (seq, payload, arrived_at)) in received.into_iter().enumerate() {
        assert_eq!(
            seq, i as u64,
            "strictly monotonic delivery with zero duplicates"
        );
        assert_eq!(payload, Bytes::from(format!("keystroke-{i:04}")));
        latencies_ms.push(
            arrived_at
                .saturating_duration_since(sent_times[i])
                .as_millis(),
        );
    }

    latencies_ms.sort_unstable();
    let median_ms = latencies_ms[NUM_FRAMES / 2];

    let sender_snap = sender.snapshot().await.unwrap();
    let receiver_snap = receiver.snapshot().await.unwrap();

    // Every interactive frame should have been duplicated across BOTH distinct paths!
    assert_eq!(
        sender_snap.redundant_copies_sent, NUM_FRAMES as u64,
        "expected every interactive frame duplicated across distinct paths under 20% loss"
    );
    // Both paths deliver ~80% independently -> ~64% of frames arrive on BOTH paths and are cleanly deduplicated!
    assert!(
        receiver_snap.duplicates_dropped_rx >= (NUM_FRAMES as u64) / 3,
        "expected receiver to cleanly drop path-diverse duplicate copies, got {}",
        receiver_snap.duplicates_dropped_rx
    );
    // Median latency stays near the 10ms one-way propagation delay (far below RTO stall territory)!
    assert!(
        median_ms < 80,
        "expected low median interactive latency with path-diverse redundancy, got {median_ms}ms (latencies={latencies_ms:?})"
    );

    sender.shutdown().await.unwrap();
    receiver.shutdown().await.unwrap();
}
