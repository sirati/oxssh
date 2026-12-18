use super::*;

#[test]
fn stripe_frame_zero_copy_encode_decode_roundtrip() {
    let frame = StripeFrame {
        stripe_seq: 42,
        stream_id: 7,
        flags: STRIPE_FLAG_REDUNDANT | STRIPE_FLAG_FIN,
        payload: Bytes::from_static(b"oxssh-multipath-payload"),
    };
    let encoded = frame.encode();
    assert_eq!(encoded.len(), STRIPE_HEADER_LEN + frame.payload.len());

    let decoded = StripeFrame::decode(encoded).unwrap();
    assert_eq!(decoded, frame);

    // Truncated rejected.
    assert!(StripeFrame::decode(Bytes::from_static(&[0u8; 8])).is_err());

    // Ack & Nack roundtrip.
    let ack = StripeAck {
        cumulative_seq: 99,
        echoed_seq: Some(102),
        selective_seqs: vec![100, 102],
    };
    assert_eq!(StripeAck::decode(&ack.encode()).unwrap(), ack);

    let nack = MissingSeqRequest {
        stream_id: 3,
        cumulative_ack: 10,
        missing_seqs: vec![10, 12, 13],
    };
    assert_eq!(MissingSeqRequest::decode(3, &nack.encode()).unwrap(), nack);
}

#[test]
fn reorder_buffer_reassembles_deduplicates_bounds_memory_and_emits_nack() {
    let mut buf = MultipathReorderBuffer::new(16, 1024);

    // Frame 2 arrives before 0 and 1 (out-of-order across paths).
    let f2 = StripeFrame::data(2, 1, Bytes::from_static(b"two"));
    assert!(matches!(
        buf.insert(f2.clone(), 100),
        ReorderOutcome::Buffered {
            gap_start: 0,
            buffered_frames: 1
        }
    ));

    // Duplicate frame 2 silently dropped.
    assert_eq!(buf.insert(f2, 105), ReorderOutcome::Duplicate);
    assert_eq!(buf.duplicates_dropped(), 1);

    // Frame 1 arrives; still waiting on 0.
    let f1 = StripeFrame::data(1, 1, Bytes::from_static(b"one"));
    assert!(matches!(
        buf.insert(f1, 108),
        ReorderOutcome::Buffered {
            gap_start: 0,
            buffered_frames: 2
        }
    ));

    // Before 2 * max_active_rtt (2 * 10ms = 20ms), no NACK yet.
    assert!(buf.poll_missing_requests(1, 115, 10_000).is_none());

    // At t=125ms (25ms >= 20ms), NACK triggers for missing seq 0!
    let nack = buf.poll_missing_requests(1, 125, 10_000).unwrap();
    assert_eq!(nack.cumulative_ack, 0);
    assert_eq!(nack.missing_seqs, vec![0]);

    // Frame 0 arrives -> delivers 0, 1, 2 in strictly monotonic order!
    let f0 = StripeFrame::data(0, 1, Bytes::from_static(b"zero"));
    match buf.insert(f0, 130) {
        ReorderOutcome::Delivered(ready) => {
            let seqs: Vec<u64> = ready.iter().map(|f| f.stripe_seq).collect();
            assert_eq!(seqs, vec![0, 1, 2]);
        }
        other => panic!("expected Delivered, got {other:?}"),
    }
    assert_eq!(buf.next_expected_seq(), 3);
    assert_eq!(buf.buffered_frames(), 0);
    assert_eq!(buf.buffered_bytes(), 0);

    // Late duplicate of seq 0 silently dropped.
    assert_eq!(
        buf.insert(StripeFrame::data(0, 1, Bytes::from_static(b"dup")), 135),
        ReorderOutcome::Duplicate
    );
    assert_eq!(buf.duplicates_dropped(), 2);

    // Far-future frame beyond window rejected with BufferFull (OOM protection).
    let huge_jump = StripeFrame::data(100, 1, Bytes::from_static(b"attack"));
    assert_eq!(buf.insert(huge_jump, 140), ReorderOutcome::BufferFull);
    assert_eq!(buf.overflow_drops(), 1);
}

#[test]
fn ambiguous_control_flags_are_rejected() {
    for flags in [
        STRIPE_FLAG_ACK | STRIPE_FLAG_NACK,
        STRIPE_FLAG_ACK | STRIPE_FLAG_FIN,
        0x80,
    ] {
        let mut frame = StripeFrame::data(0, 0, Bytes::new());
        frame.flags = flags;
        assert!(StripeFrame::decode(frame.encode()).is_err());
    }
    let mut ack = [0; 19];
    ack[8] = 2;
    assert!(StripeAck::decode(&ack).is_err());
}

#[tokio::test]
async fn internal_bond_ignores_removed_and_unknown_paths() {
    let (bond, mut delivered) = MultipathBond::spawn(Default::default());
    let inbound = bond.inbound_sender().unwrap();
    let (tx, _rx) = mpsc::channel(8);
    bond.add_path(PathId(1), PathMetrics::default(), tx.clone())
        .await
        .unwrap();
    bond.add_path(PathId(2), PathMetrics::default(), tx)
        .await
        .unwrap();
    bond.remove_path(PathId(1)).await.unwrap();
    for n in [1, 3, 2] {
        inbound
            .send((PathId(n), StripeFrame::data(0, n, Bytes::new())))
            .await
            .unwrap();
    }
    let frame = tokio::time::timeout(Duration::from_secs(2), delivered.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(frame.stream_id, 2);
    bond.shutdown().await.unwrap();
}

#[tokio::test]
async fn slow_reader_backpressures_inbound_until_delivery_resumes() {
    let cfg = MultipathBondConfig {
        delivered_channel_capacity: 64,
        max_buffered_bytes: 1,
        ..Default::default()
    };
    let (tx, rx) = mpsc::channel(1);
    let (bond, mut delivered) = MultipathBond::spawn_with_inbound(cfg, rx);
    for n in 0..66 {
        let frame = StripeFrame::data(n, 1, Bytes::from_static(b"x"));
        tokio::time::timeout(Duration::from_secs(2), tx.send((PathId(1), frame)))
            .await
            .unwrap()
            .unwrap();
    }
    // The channel holds 64 frames and the actor can queue one more.
    let snapshot = bond.snapshot().await.unwrap();
    assert_eq!(snapshot.next_expected_recv_seq, 65);
    for n in 0..66 {
        let frame = tokio::time::timeout(Duration::from_secs(2), delivered.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(frame.stripe_seq, n);
    }
    bond.shutdown().await.unwrap();
}

#[tokio::test]
async fn oversized_send_cannot_block_deferred_queue() {
    let cfg = MultipathBondConfig {
        max_inflight_bytes: 1,
        ..Default::default()
    };
    let (bond, _delivered) = MultipathBond::spawn(cfg);
    let (tx, _rx) = mpsc::channel(8);
    bond.add_path(PathId(1), PathMetrics::default(), tx)
        .await
        .unwrap();
    let send = bond.send(0, TrafficClass::Bulk, Bytes::from_static(b"ab"));
    let result = tokio::time::timeout(Duration::from_secs(2), send)
        .await
        .unwrap();
    assert!(matches!(result, Err(OxError::FrameTooLarge { .. })));
    assert_eq!(
        bond.send(0, TrafficClass::Bulk, Bytes::from_static(b"a"))
            .await
            .unwrap(),
        0
    );
    bond.shutdown().await.unwrap();
}

#[tokio::test]
async fn impossible_control_sequences_do_not_clear_inflight_data() {
    let (bond, mut delivered) = MultipathBond::spawn(Default::default());
    let inbound = bond.inbound_sender().unwrap();
    let (tx, _rx) = mpsc::channel(8);
    let path = PathId(1);
    bond.add_path(path, PathMetrics::default(), tx)
        .await
        .unwrap();
    bond.send(0, TrafficClass::Bulk, Bytes::from_static(b"x"))
        .await
        .unwrap();
    let ack = StripeAck {
        cumulative_seq: 2,
        echoed_seq: None,
        selective_seqs: vec![],
    };
    let nack = MissingSeqRequest {
        stream_id: 0,
        cumulative_ack: 2,
        missing_seqs: vec![],
    };
    inbound
        .send((path, ack.into_control_frame()))
        .await
        .unwrap();
    inbound
        .send((path, nack.into_control_frame()))
        .await
        .unwrap();
    inbound
        .send((path, StripeFrame::data(0, 0, Bytes::new())))
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(2), delivered.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(bond.snapshot().await.unwrap().inflight_frames, 1);
    bond.shutdown().await.unwrap();
}

#[tokio::test]
async fn bond_with_external_inbound_channel_delivers_out_of_order_frames_monotonically() {
    let (in_tx, in_rx) = mpsc::channel::<(PathId, StripeFrame)>(32);
    let (bond, mut delivered_rx) =
        MultipathBond::spawn_with_inbound(MultipathBondConfig::default(), in_rx);

    // Push frames out of order across two paths (IPv4 + IPv6) plus a duplicate.
    in_tx
        .send((PathId(2), StripeFrame::data(2, 1, Bytes::from_static(b"C"))))
        .await
        .unwrap();
    in_tx
        .send((PathId(1), StripeFrame::data(1, 1, Bytes::from_static(b"B"))))
        .await
        .unwrap();
    in_tx
        .send((PathId(2), StripeFrame::data(1, 1, Bytes::from_static(b"B"))))
        .await
        .unwrap();
    in_tx
        .send((PathId(1), StripeFrame::data(0, 1, Bytes::from_static(b"A"))))
        .await
        .unwrap();

    let mut out = Vec::new();
    for expected_seq in 0..3u64 {
        let f = tokio::time::timeout(Duration::from_secs(2), delivered_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(f.stripe_seq, expected_seq);
        out.extend_from_slice(&f.payload);
    }
    assert_eq!(out, b"ABC");

    let snap = bond.snapshot().await.unwrap();
    assert_eq!(snap.duplicates_dropped_rx, 1);
    assert_eq!(snap.next_expected_recv_seq, 3);
    bond.shutdown().await.unwrap();
}

#[tokio::test]
async fn telemetry_tick_keeps_outstanding_stripe_bytes() {
    let (bond, _rx) = MultipathBond::spawn(MultipathBondConfig::default());
    let (tx, mut outgoing) = mpsc::channel(16);
    let path = PathId(1);
    let metrics = PathMetrics::new_healthy(350_000, 10_000_000);
    bond.add_path(path, metrics, tx).await.unwrap();
    bond.send(0, TrafficClass::Bulk, Bytes::from_static(b"payload"))
        .await
        .unwrap();
    outgoing.recv().await.unwrap();
    bond.update_path_metrics(path, metrics).await.unwrap();
    assert_eq!(
        bond.snapshot().await.unwrap().paths[0]
            .metrics
            .inflight_bytes,
        7
    );
    bond.shutdown().await.unwrap();
}
