use super::*;

#[tokio::test]
async fn auto_standby_restores_degraded_primary_when_last_standby_sibling_detaches() {
    let (bond, _delivered) = MultipathBond::spawn(MultipathBondConfig::default());
    bond.set_auto_standby_on_inbound(true).await.unwrap();

    let (tx_udp, mut rx_udp) = mpsc::channel(64);
    let (tx_tcp1, rx_tcp1) = mpsc::channel(64);
    let (tx_tcp2, mut rx_tcp2) = mpsc::channel(64);
    let udp = PathId(1);
    let tcp1 = PathId(2);
    let tcp2 = PathId(3);

    bond.add_path(udp, PathMetrics::new_healthy(15_000, 10_000_000), tx_udp)
        .await
        .unwrap();
    bond.add_standby_path(tcp1, PathMetrics::new_healthy(2_000, 100_000_000), tx_tcp1)
        .await
        .unwrap();
    bond.add_standby_path(tcp2, PathMetrics::new_healthy(2_000, 100_000_000), tx_tcp2)
        .await
        .unwrap();

    // Activate failover on server bond: primary UDP is Degraded, standby TCPs are active.
    bond.set_non_standby_stalled(true).await.unwrap();
    assert!(bond.is_standby_failover_active());

    // Detaching ONE standby sibling while tcp2 is still healthy keeps primary UDP degraded.
    bond.remove_path(tcp1).await.unwrap();
    assert!(bond.is_standby_failover_active());
    bond.send(1, TrafficClass::Interactive, Bytes::from_static(b"via-tcp2"))
        .await
        .unwrap();
    assert_eq!(rx_tcp2.try_recv().unwrap().payload.as_ref(), b"via-tcp2");
    assert!(rx_udp.try_recv().is_err());

    // Detaching the LAST standby sibling via RemovePath must immediately restore primary UDP,
    // retransmit any orphaned inflight frame, and route new sends onto primary UDP!
    bond.remove_path(tcp2).await.unwrap();
    assert!(
        !bond.is_standby_failover_active(),
        "standby_failover_active must clear when last standby sibling detaches"
    );
    bond.send(
        1,
        TrafficClass::Interactive,
        Bytes::from_static(b"fallback-after-remove"),
    )
    .await
    .expect("srv_bond.send must fall back to open primary path after RemovePath");
    let mut got_after_remove = Vec::new();
    while let Ok(f) = rx_udp.try_recv() {
        got_after_remove.push(f.payload);
    }
    assert!(
        got_after_remove
            .iter()
            .any(|p| p.as_ref() == b"fallback-after-remove"),
        "restored primary UDP must receive fallback-after-remove, got: {got_after_remove:?}"
    );
    drop(rx_tcp1);

    // Also test handle_path_failure (mark_path_dead) when last standby sibling dies unexpectedly!
    let (tx_tcp3, _rx_tcp3) = mpsc::channel(64);
    let tcp3 = PathId(4);
    bond.add_standby_path(tcp3, PathMetrics::new_healthy(2_000, 100_000_000), tx_tcp3)
        .await
        .unwrap();
    bond.set_non_standby_stalled(true).await.unwrap();
    assert!(bond.is_standby_failover_active());

    bond.mark_path_dead(tcp3).await.unwrap();
    assert!(!bond.is_standby_failover_active());
    bond.send(
        1,
        TrafficClass::Interactive,
        Bytes::from_static(b"fallback-after-failure"),
    )
    .await
    .expect("srv_bond.send must fall back to open primary path after handle_path_failure");
    let mut got_after_failure = Vec::new();
    while let Ok(f) = rx_udp.try_recv() {
        got_after_failure.push(f.payload);
    }
    assert!(
        got_after_failure
            .iter()
            .any(|p| p.as_ref() == b"fallback-after-failure"),
        "restored primary UDP must receive fallback-after-failure, got: {got_after_failure:?}"
    );

    // A genuinely Dead primary must NEVER be resurrected when standby detaches.
    let (tx_tcp4, _rx_tcp4) = mpsc::channel(64);
    let tcp4 = PathId(5);
    bond.add_standby_path(tcp4, PathMetrics::new_healthy(2_000, 100_000_000), tx_tcp4)
        .await
        .unwrap();
    bond.mark_path_dead(udp).await.unwrap();
    bond.remove_path(tcp4).await.unwrap();
    assert!(
        bond.send(1, TrafficClass::Interactive, Bytes::from_static(b"no-route"))
            .await
            .is_err(),
        "truly dead primary path must not be resurrected"
    );

    bond.shutdown().await.unwrap();
}
