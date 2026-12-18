use super::*;

#[tokio::test]
async fn bond_idle_path_detach_does_not_block_and_updates_telemetry() {
    let (bond, _rx) = MultipathBond::spawn(MultipathBondConfig::default());
    let (tx1, _rx1) = mpsc::channel(16);
    let (tx2, _rx2) = mpsc::channel(16);
    bond.add_path(PathId(1), PathMetrics::new_healthy(10_000, 10_000_000), tx1)
        .await
        .unwrap();
    bond.add_path(PathId(2), PathMetrics::new_healthy(20_000, 10_000_000), tx2)
        .await
        .unwrap();

    let snap_before = bond.snapshot().await.unwrap();
    assert_eq!(snap_before.active_paths.len(), 2);
    assert_eq!(snap_before.inflight_frames, 0);

    // Detaching an idle path updates failover_count and active paths cleanly.
    bond.mark_path_dead(PathId(2)).await.unwrap();
    let snap_after = bond.snapshot().await.unwrap();
    assert_eq!(snap_after.active_paths, vec![PathId(1)]);
    assert_eq!(snap_after.failover_count, 1);
    bond.shutdown().await.unwrap();
}
