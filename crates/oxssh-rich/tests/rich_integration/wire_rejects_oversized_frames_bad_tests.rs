use super::*;

#[tokio::test]
async fn wire_rejects_oversized_frames_bad_dag_and_corruption() {
    // 1. Oversized StreamData rejected on encode.
    let too_big = RichRecord::StreamData {
        bytes: Bytes::from(vec![0xAA; MAX_RICH_PAYLOAD_BYTES]),
    };
    let err = encode_rich_frame(&RichFrame::new(0, too_big)).unwrap_err();
    assert!(matches!(err, RichError::RecordTooLarge { .. }));

    // 2. Oversized length prefix rejected on async read BEFORE allocating.
    let (mut tx, mut rx) = tokio::io::duplex(1024);
    let bogus_len = (MAX_RICH_RECORD_BYTES + 1) as u32;
    tx.write_all(&bogus_len.to_be_bytes()).await.unwrap();
    tx.flush().await.unwrap();
    let err = read_rich_record(&mut rx).await.unwrap_err();
    assert!(matches!(
        err,
        RichError::RecordTooLarge { len, max }
        if len == MAX_RICH_RECORD_BYTES + 1 && max == MAX_RICH_RECORD_BYTES
    ));

    // 3. Mid-frame EOF rejected with UnexpectedEof.
    let (mut tx, mut rx) = tokio::io::duplex(1024);
    tx.write_all(&[0x00, 0x00, 0x00, 0x20, 0x01, 0x01])
        .await
        .unwrap();
    tx.shutdown().await.unwrap();
    let err = read_rich_record(&mut rx).await.unwrap_err();
    assert!(matches!(err, RichError::UnexpectedEof));

    // 4. Cyclic/non-acyclic DAG dependency (`dep >= obj_id`) rejected on encode and decode.
    let bad_dep = RichRecord::ObjOpen {
        obj_id: 5,
        total_len: Some(10),
        mode: ObjectDeliveryMode::Splice,
        codec: ObjectCodec::Raw,
        prio: 0,
        deps: vec![1, 5],
        regen: false,
    };
    let err = encode_rich_frame(&RichFrame::new(1, bad_dep)).unwrap_err();
    assert!(matches!(
        err,
        RichError::InvalidDagDependency { obj_id: 5, dep: 5 }
    ));

    // Too many dependencies rejected.
    let too_many_deps = RichRecord::ObjIncoming {
        obj_id: (MAX_OBJECT_DEPS + 10) as u64,
        total_len: None,
        mode: ObjectDeliveryMode::DeliverAny,
        prio: 1,
        deps: (0..=(MAX_OBJECT_DEPS as u64)).collect(),
    };
    let err = encode_rich_frame(&RichFrame::new(2, too_many_deps)).unwrap_err();
    assert!(matches!(err, RichError::TooManyDependencies { .. }));

    // 5. Trailing bytes rejected on decode.
    let valid = encode_rich_frame(&RichFrame::new(0, RichRecord::Credit { add_bytes: 128 }))
        .expect("encode");
    let mut with_trailing = BytesMut::from(&valid[4..]);
    with_trailing.put_u8(0xFF);
    let err = decode_rich_frame(&with_trailing).unwrap_err();
    assert!(matches!(err, RichError::TrailingBytes { count: 1 }));

    // 6. Wrong version rejected on decode.
    let mut wrong_ver = BytesMut::from(&valid[4..]);
    wrong_ver[0] = 99;
    let err = decode_rich_frame(&wrong_ver).unwrap_err();
    assert!(matches!(
        err,
        RichError::UnsupportedVersion {
            got: 99,
            expected: 1
        }
    ));

    // 7. Unknown record tag rejected on decode.
    let mut bad_tag = BytesMut::from(&valid[4..]);
    bad_tag[1] = 0xFE;
    let err = decode_rich_frame(&bad_tag).unwrap_err();
    assert!(matches!(err, RichError::UnknownRecordType(0xFE)));

    // 8. Non-monotonic DAG dep forged directly on wire rejected by decode.
    let good_open = encode_rich_frame(&RichFrame::new(
        0,
        RichRecord::ObjOpen {
            obj_id: 5,
            total_len: None,
            mode: ObjectDeliveryMode::Splice,
            codec: ObjectCodec::Raw,
            prio: 0,
            deps: vec![2],
            regen: false,
        },
    ))
    .expect("encode");
    let mut forged = BytesMut::from(&good_open[4..]);
    // Last 9 bytes are dep(8) + regen(1); overwrite dep from 2 -> 7 (>= obj_id 5).
    let dep_pos = forged.len() - 9;
    forged[dep_pos..dep_pos + 8].copy_from_slice(&7u64.to_be_bytes());
    let err = decode_rich_frame(&forged).unwrap_err();
    assert!(matches!(
        err,
        RichError::InvalidDagDependency { obj_id: 5, dep: 7 }
    ));

    // 9. Async write_rich_record with oversized payload fails cleanly.
    let (mut tx, _rx) = tokio::io::duplex(1024);
    let err = write_rich_record(
        &mut tx,
        0,
        0,
        &RichRecord::ObjData {
            obj_id: 1,
            offset: 0,
            bytes: Bytes::from(vec![0u8; MAX_RICH_RECORD_BYTES]),
        },
    )
    .await
    .unwrap_err();
    assert!(matches!(err, RichError::RecordTooLarge { .. }));
}

#[test]
fn spool_ram_to_disk_spill_quota_enforcement_and_raii_cleanup() {
    let spool_dir_path;
    {
        let mut spool = BoundedObjectSpool::new(SpoolConfig {
            ram_budget_bytes: 8 * 1024,
            spool_quota_bytes: 16 * 1024,
            max_object_bytes: 64 * 1024,
            ..SpoolConfig::default()
        })
        .expect("new spool");

        // Object 1: 8 KiB written out-of-order fits completely in RAM.
        let obj1 = deterministic_bytes(8 * 1024, 1);
        spool
            .open_object(1, Some(obj1.len() as u64), ObjectCodec::Raw)
            .unwrap();
        spool.write_at(1, 4096, obj1.slice(4096..8192)).unwrap();
        spool.write_at(1, 0, obj1.slice(0..4096)).unwrap();
        assert!(!spool.is_spilled(1));
        assert_eq!(spool.stats().ram_used_bytes, 8 * 1024);
        assert_eq!(spool.stats().disk_used_bytes, 0);
        assert!(spool.spool_dir().is_none());

        // Object 2: 8 KiB triggers spill of LRU object 1 to private 0700 spool directory.
        let obj2 = deterministic_bytes(8 * 1024, 2);
        spool
            .open_object(2, Some(obj2.len() as u64), ObjectCodec::Raw)
            .unwrap();
        spool.write_at(2, 0, obj2.clone()).unwrap();
        assert!(spool.is_spilled(1));
        assert!(!spool.is_spilled(2));
        assert_eq!(spool.stats().ram_used_bytes, 8 * 1024);
        assert_eq!(spool.stats().disk_used_bytes, 8 * 1024);

        let dir = spool.spool_dir().expect("spool dir created").to_path_buf();
        assert!(dir.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700, "spool directory must be 0700");
            let file_mode = std::fs::metadata(dir.join("obj_1.spool"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(file_mode, 0o600, "spilled object file must be 0600");
        }
        spool_dir_path = dir;

        // Object 3: 8 KiB spills object 2 -> disk at exact 16 KiB cap.
        let obj3 = deterministic_bytes(8 * 1024, 3);
        spool
            .open_object(3, Some(obj3.len() as u64), ObjectCodec::Raw)
            .unwrap();
        spool.write_at(3, 0, obj3.clone()).unwrap();
        assert!(spool.is_spilled(2));
        assert_eq!(spool.stats().ram_used_bytes, 8 * 1024);
        assert_eq!(spool.stats().disk_used_bytes, 16 * 1024);

        // Object 4: 8 KiB would require spilling 8 KiB to disk -> exceeds 16 KiB quota!
        let obj4 = deterministic_bytes(8 * 1024, 4);
        spool
            .open_object(4, Some(obj4.len() as u64), ObjectCodec::Raw)
            .unwrap();
        let err = spool.write_at(4, 0, obj4.clone()).unwrap_err();
        assert!(matches!(err, RichError::SpoolQuotaExceeded { .. }));

        // Verify spilled objects 1 and 2 still read back and hash bit-for-bit identically.
        let s1 = spool
            .finish_object(1, Some(*blake3::hash(&obj1).as_bytes()))
            .unwrap();
        assert_eq!(s1.total_len, obj1.len() as u64);
        assert_eq!(
            spool.read_range(1, 1000, 5000).unwrap(),
            obj1.slice(1000..6000)
        );
        assert_eq!(spool.read_range(2, 0, 8192).unwrap(), obj2);

        // Removing object 1 immediately reclaims its 8 KiB disk quota and unlinks its file.
        assert!(spool.remove(1));
        assert!(!spool_dir_path.join("obj_1.spool").exists());
        assert_eq!(spool.stats().disk_used_bytes, 8 * 1024);

        // Now object 4 succeeds cleanly!
        spool.write_at(4, 0, obj4.clone()).unwrap();
        spool
            .finish_object(4, Some(*blake3::hash(&obj4).as_bytes()))
            .unwrap();
        assert_eq!(spool.read_range(4, 0, 8192).unwrap(), obj4);
    }

    // Automatic RAII cleanup on Drop removes the private spool directory completely.
    assert!(
        !spool_dir_path.exists(),
        "spool dir {} must be deleted on Drop",
        spool_dir_path.display()
    );
}
