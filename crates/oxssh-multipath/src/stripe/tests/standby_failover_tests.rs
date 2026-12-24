use super::*;

#[tokio::test]
async fn standby_companion_is_excluded_while_any_udp_path_is_healthy_and_fails_over_on_blackout() {
    let (bond, _rx) = MultipathBond::spawn(MultipathBondConfig::default());
    let (tx1, mut rx1) = mpsc::channel(256);
    let (tx2, mut rx2) = mpsc::channel(256);
    let (tx3, mut rx3) = mpsc::channel(256);

    let udp1 = PathId(1);
    let udp2 = PathId(2);
    let tcp_standby = PathId(3);

    // Give the standby TCP QMUX path intentionally superior RTT & bandwidth to prove
    // standby exclusion is strict, not merely metric-based.
    bond.add_path(udp1, PathMetrics::new_healthy(12_000, 10_000_000), tx1)
        .await
        .unwrap();
    bond.add_path(udp2, PathMetrics::new_healthy(12_000, 10_000_000), tx2)
        .await
        .unwrap();
    bond.add_standby_path(
        tcp_standby,
        PathMetrics::new_healthy(1_000, 100_000_000),
        tx3,
    )
    .await
    .unwrap();

    // Even with lossy UDP triggering interactive duplication, standby MUST receive 0 frames.
    let mut lossy = PathMetrics::new_healthy(12_000, 10_000_000);
    lossy.loss_ppm = 150_000;
    bond.update_path_metrics(udp1, lossy).await.unwrap();
    bond.update_path_metrics(udp2, lossy).await.unwrap();

    for i in 0..20u8 {
        bond.send(1, TrafficClass::Bulk, Bytes::from(vec![i; 1024]))
            .await
            .unwrap();
    }
    for i in 0..10u8 {
        bond.send(1, TrafficClass::Interactive, Bytes::from(vec![i; 64]))
            .await
            .unwrap();
    }

    let mut udp1_count = 0usize;
    let mut udp2_count = 0usize;
    while rx1.try_recv().is_ok() {
        udp1_count += 1;
    }
    while rx2.try_recv().is_ok() {
        udp2_count += 1;
    }
    assert!(udp1_count > 0 && udp2_count > 0, "expected dual UDP striping/duplication");
    assert!(
        rx3.try_recv().is_err(),
        "standby TCP companion must receive ZERO frames while direct UDP paths are healthy"
    );

    // Kill udp1 only: udp2 is still healthy, so standby STILL receives 0 frames.
    bond.mark_path_dead(udp1).await.unwrap();
    bond.send(1, TrafficClass::Interactive, Bytes::from_static(b"udp2-only"))
        .await
        .unwrap();
    assert!(rx2.try_recv().is_ok());
    assert!(
        rx3.try_recv().is_err(),
        "standby TCP companion must remain unused while udp2 is healthy"
    );

    // Kill udp2 as well: ZERO non-standby paths left -> immediate failover to standby!
    assert!(!bond.is_standby_failover_active());
    bond.mark_path_dead(udp2).await.unwrap();
    assert!(
        bond.is_standby_failover_active(),
        "standby_failover_active must flip true once all direct UDP paths die"
    );
    bond.send(1, TrafficClass::Interactive, Bytes::from_static(b"failover"))
        .await
        .unwrap();
    let mut standby_received = 0usize;
    while rx3.try_recv().is_ok() {
        standby_received += 1;
    }
    assert!(
        standby_received > 0,
        "standby TCP companion must take over immediately when all UDP paths die"
    );

    // Recover direct UDP: bond MUST switch back to direct UDP immediately and stop using standby!
    let (tx1_new, mut rx1_new) = mpsc::channel(256);
    bond.add_path(
        udp1,
        PathMetrics::new_healthy(20_000, 10_000_000),
        tx1_new,
    )
    .await
    .unwrap();
    assert!(
        !bond.is_standby_failover_active(),
        "standby_failover_active must flip false as soon as direct UDP recovers"
    );
    while rx3.try_recv().is_ok() {}

    bond.send(1, TrafficClass::Interactive, Bytes::from_static(b"back-to-udp"))
        .await
        .unwrap();
    let recovered_frame = rx1_new
        .try_recv()
        .expect("recovered direct UDP path must be chosen immediately");
    assert_eq!(recovered_frame.payload.as_ref(), b"back-to-udp");
    assert!(
        rx3.try_recv().is_err(),
        "standby TCP companion must stop receiving traffic immediately once direct UDP recovers"
    );

    bond.shutdown().await.unwrap();
}

#[tokio::test]
async fn reversible_udp_stall_activates_standby_and_recovers_cleanly_without_dropping_channel() {
    let (bond, _rx) = MultipathBond::spawn(MultipathBondConfig::default());
    let (tx_udp, mut rx_udp) = mpsc::channel(64);
    let (tx_tcp, mut rx_tcp) = mpsc::channel(64);
    let udp = PathId(1);
    let tcp = PathId(2);
    bond.add_path(udp, PathMetrics::new_healthy(15_000, 10_000_000), tx_udp)
        .await
        .unwrap();
    bond.add_standby_path(tcp, PathMetrics::new_healthy(2_000, 100_000_000), tx_tcp)
        .await
        .unwrap();

    let mut standby_rx = bond.standby_failover_rx();
    assert!(!*standby_rx.borrow());

    bond.send(1, TrafficClass::Interactive, Bytes::from_static(b"udp-1"))
        .await
        .unwrap();
    assert_eq!(rx_udp.try_recv().unwrap().payload.as_ref(), b"udp-1");
    assert!(rx_tcp.try_recv().is_err());

    // Stall UDP: standby watch flips true, metrics tick cannot prematurely resurrect it.
    bond.set_path_stalled(udp, true).await.unwrap();
    assert!(*standby_rx.borrow_and_update());
    bond.update_path_metrics(udp, PathMetrics::new_healthy(15_000, 10_000_000))
        .await
        .unwrap();
    assert!(bond.is_standby_failover_active());

    bond.send(1, TrafficClass::Interactive, Bytes::from_static(b"tcp-1"))
        .await
        .unwrap();
    assert!(rx_udp.try_recv().is_err());
    let mut got_tcp = false;
    while let Ok(f) = rx_tcp.try_recv() {
        if f.payload.as_ref() == b"tcp-1" {
            got_tcp = true;
        }
    }
    assert!(got_tcp, "stalled UDP must route frames to standby TCP");

    // Unstall UDP: watch flips false and original UDP channel resumes immediately.
    bond.set_path_stalled(udp, false).await.unwrap();
    assert!(!*standby_rx.borrow_and_update());
    while rx_tcp.try_recv().is_ok() {}
    bond.send(1, TrafficClass::Interactive, Bytes::from_static(b"udp-2"))
        .await
        .unwrap();
    assert_eq!(rx_udp.try_recv().unwrap().payload.as_ref(), b"udp-2");
    assert!(rx_tcp.try_recv().is_err());

    bond.shutdown().await.unwrap();
}

#[tokio::test]
async fn auto_standby_on_inbound_switches_outbound_to_standby_and_reverts_on_primary_rx() {
    let (bond, mut delivered) = MultipathBond::spawn(MultipathBondConfig::default());
    bond.set_auto_standby_on_inbound(true).await.unwrap();
    let inbound_tx = bond.inbound_sender().unwrap();

    let (tx_udp, mut rx_udp) = mpsc::channel(64);
    let (tx_tcp, mut rx_tcp) = mpsc::channel(64);
    let udp = PathId(1);
    let tcp = PathId(2);
    bond.add_path(udp, PathMetrics::new_healthy(15_000, 10_000_000), tx_udp)
        .await
        .unwrap();
    bond.add_standby_path(tcp, PathMetrics::new_healthy(2_000, 100_000_000), tx_tcp)
        .await
        .unwrap();
    assert!(!bond.is_standby_failover_active());

    // Inbound data stripe on standby TCP triggers automatic server-side failover!
    inbound_tx
        .send((
            tcp,
            StripeFrame {
                stripe_seq: 0,
                stream_id: 1,
                flags: STRIPE_FLAG_FIN,
                payload: Bytes::from_static(b"from-client-tcp"),
            },
        ))
        .await
        .unwrap();
    let rx_frame = delivered.recv().await.unwrap();
    assert_eq!(rx_frame.payload.as_ref(), b"from-client-tcp");
    assert!(
        bond.is_standby_failover_active(),
        "inbound frame on standby path must activate standby failover on server bond"
    );

    // Urgent ACK and server->client data must route over standby TCP, NOT stalled UDP!
    bond.send(1, TrafficClass::Interactive, Bytes::from_static(b"srv-over-tcp"))
        .await
        .unwrap();
    assert!(rx_udp.try_recv().is_err(), "stalled UDP must receive 0 frames");
    let mut saw_ack = false;
    let mut saw_data = false;
    while let Ok(f) = rx_tcp.try_recv() {
        if f.is_ack() {
            saw_ack = true;
        } else if f.payload.as_ref() == b"srv-over-tcp" {
            saw_data = true;
        }
    }
    assert!(saw_ack, "StripeAck must return over standby TCP");
    assert!(saw_data, "server->client stripe must route over standby TCP");

    // Inbound frame resumes on direct UDP -> automatically reverts server bond off standby!
    inbound_tx
        .send((
            udp,
            StripeFrame {
                stripe_seq: 1,
                stream_id: 1,
                flags: STRIPE_FLAG_DATA,
                payload: Bytes::from_static(b"from-client-udp"),
            },
        ))
        .await
        .unwrap();
    assert_eq!(delivered.recv().await.unwrap().payload.as_ref(), b"from-client-udp");
    assert!(
        !bond.is_standby_failover_active(),
        "inbound frame on primary UDP must restore primary path off standby"
    );
    bond.send(1, TrafficClass::Interactive, Bytes::from_static(b"srv-back-udp"))
        .await
        .unwrap();
    let mut saw_udp_data = false;
    while let Ok(f) = rx_udp.try_recv() {
        if f.payload.as_ref() == b"srv-back-udp" {
            saw_udp_data = true;
        }
    }
    assert!(saw_udp_data, "recovered primary UDP must receive server->client frames");
    assert!(rx_tcp.try_recv().is_err(), "standby TCP must receive 0 new frames after recovery");

    bond.shutdown().await.unwrap();
}

#[tokio::test]
async fn remove_path_reclaims_detached_sibling_entries_across_churn() {
    let (bond, _rx) = MultipathBond::spawn(MultipathBondConfig::default());
    let (tx_primary, _rx_primary) = mpsc::channel(32);
    bond.add_path(
        PathId(1),
        PathMetrics::new_healthy(10_000, 10_000_000),
        tx_primary,
    )
    .await
    .unwrap();

    for i in 2..=32u32 {
        let pid = PathId(i);
        let (tx, _rx) = mpsc::channel(16);
        bond.add_standby_path(pid, PathMetrics::new_healthy(5_000, 10_000_000), tx)
            .await
            .unwrap();
        assert_eq!(bond.snapshot().await.unwrap().paths.len(), 2);
        bond.remove_path(pid).await.unwrap();
        let snap = bond.snapshot().await.unwrap();
        assert_eq!(
            snap.paths.len(),
            1,
            "removed sibling {pid} must not leak in MultipathBond/MultipathScheduler"
        );
        assert_eq!(snap.paths[0].path_id, PathId(1));
    }
    bond.shutdown().await.unwrap();
}
