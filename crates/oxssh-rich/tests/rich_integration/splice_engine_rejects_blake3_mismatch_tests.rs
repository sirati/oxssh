use super::*;

#[test]
fn splice_engine_rejects_blake3_mismatch_and_abort_without_corrupt_output() {
    let mut engine = SpliceEngine::new(SpoolConfig::default()).unwrap();
    let payload = deterministic_bytes(16 * 1024, 999);
    let mut bad_hash = *blake3::hash(&payload).as_bytes();
    bad_hash[0] ^= 0xFF;

    engine
        .open_object(1, Some(payload.len() as u64), ObjectCodec::Raw, vec![])
        .unwrap();
    engine.push_stream_data(Bytes::from_static(b"PREFIX:"));
    engine.push_splice(1, 0, payload.len() as u64).unwrap();
    engine.push_stream_data(Bytes::from_static(b":SUFFIX"));

    // Drain prefix before object finishes.
    let prefix = engine.drain_ready(1024).unwrap();
    assert_eq!(prefix, vec![Bytes::from_static(b"PREFIX:")]);

    engine.feed_object_chunk(1, 0, payload).unwrap();
    let err = engine.finish_object(1, Some(bad_hash)).unwrap_err();
    assert!(matches!(
        err,
        RichError::IntegrityMismatch { obj_id: 1, .. }
    ));

    // Attempting to drain must immediately return IntegrityMismatch (no corrupt bytes or suffix emitted).
    let err = engine.drain_ready(64 * 1024).unwrap_err();
    assert!(matches!(
        err,
        RichError::IntegrityMismatch { obj_id: 1, .. }
    ));
    assert_eq!(engine.spool_stats().ram_used_bytes, 0);

    // Abort test on a separate engine.
    let mut engine2 = SpliceEngine::new(SpoolConfig::default()).unwrap();
    engine2
        .open_object(2, Some(1024), ObjectCodec::Raw, vec![])
        .unwrap();
    engine2.push_splice(2, 0, 1024).unwrap();
    engine2
        .feed_object_chunk(2, 0, Bytes::from(vec![7u8; 512]))
        .unwrap();
    engine2.abort_object(2, "source read error");
    assert_eq!(engine2.spool_stats().ram_used_bytes, 0);
    let err = engine2.drain_ready(4096).unwrap_err();
    assert!(matches!(
        err,
        RichError::ObjectAborted { obj_id: 2, ref reason } if reason == "source read error"
    ));
}

#[test]
fn credit_gate_unit_accounting() {
    let mut gate = CreditGate::new(1024, 4096);
    assert_eq!(gate.available(), 1024);
    assert!(gate.can_consume(1024));
    assert!(!gate.can_consume(1025));

    gate.try_consume(600).unwrap();
    assert_eq!(gate.available(), 424);
    assert_eq!(gate.total_consumed(), 600);

    let err = gate.try_consume(500).unwrap_err();
    assert!(matches!(
        err,
        RichError::InsufficientCredit {
            requested: 500,
            available: 424
        }
    ));

    // Clamp to max_credit = 4096.
    assert_eq!(gate.add_credit(10_000), 4096);
    assert_eq!(gate.available(), 4096);
}
