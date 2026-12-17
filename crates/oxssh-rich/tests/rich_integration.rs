#![forbid(unsafe_code)]

use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use oxssh_rich::{
    APP_TRANSPORT_VERSION, AcceptInfo, BoundedObjectSpool, CreditGate, MAX_OBJECT_DEPS,
    MAX_RICH_PAYLOAD_BYTES, MAX_RICH_RECORD_BYTES, ObjectCodec, ObjectCommit, ObjectDeliveryMode,
    RICH_CAPABILITY_QUERY_LINE, RichError, RichFrame, RichIpcConfig, RichIpcSession, RichRecord,
    SessionStats, SpliceEngine, SpoolConfig, compress_zstd_frames, decode_rich_frame,
    decode_rich_frame_with_prefix, encode_rich_frame, parse_capability_query_line,
    read_rich_record, write_rich_frame, write_rich_record,
};
#[cfg(unix)]
use oxssh_rich::{bind_private_unix_socket, connect_unix_socket, unix_socketpair};
use tokio::io::AsyncWriteExt;

fn deterministic_bytes(len: usize, seed: u64) -> Bytes {
    let mut x = seed ^ 0x9e37_79b9_7f4a_7c15;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        out.push((x >> 56) as u8);
    }
    Bytes::from(out)
}

fn compressible_pattern(len: usize, seed: u8) -> Bytes {
    let mut out = Vec::with_capacity(len);
    let block: Vec<u8> = (0..256u16)
        .map(|i| ((i as u8).wrapping_mul(31)).wrapping_add(seed))
        .collect();
    while out.len() < len {
        let take = (len - out.len()).min(block.len());
        out.extend_from_slice(&block[..take]);
    }
    Bytes::from(out)
}

#[tokio::test]
async fn wire_roundtrip_all_rich_record_variants_and_async_duplex() {
    let sample_hash = *blake3::hash(b"oxssh-rich-test-digest").as_bytes();
    let records = vec![
        RichRecord::StreamData {
            bytes: Bytes::from_static(b"hello control rpc\x00\x01\xff"),
        },
        RichRecord::ObjOpen {
            obj_id: 42,
            total_len: Some(1_048_576),
            mode: ObjectDeliveryMode::Splice,
            codec: ObjectCodec::ZstdFrames {
                frame_size: 1024 * 1024,
            },
            prio: 7,
            deps: vec![1, 2, 10, 41],
            regen: true,
        },
        RichRecord::ObjOpen {
            obj_id: 0,
            total_len: None,
            mode: ObjectDeliveryMode::DeliverSeekable,
            codec: ObjectCodec::Raw,
            prio: 0,
            deps: vec![],
            regen: false,
        },
        RichRecord::ObjOpen {
            obj_id: 3,
            total_len: Some(4096),
            mode: ObjectDeliveryMode::DeliverAny,
            codec: ObjectCodec::Precompressed,
            prio: 100,
            deps: vec![0, 2],
            regen: false,
        },
        RichRecord::ObjData {
            obj_id: 42,
            offset: 65536,
            bytes: deterministic_bytes(4096, 123),
        },
        RichRecord::Splice {
            obj_id: 42,
            offset: 0,
            len: 524_288,
        },
        RichRecord::BatchHint {
            remaining_objects: 50,
            remaining_bytes: 25 * 1024 * 1024,
        },
        RichRecord::ObjEnd {
            obj_id: 42,
            blake3: Some(sample_hash),
        },
        RichRecord::ObjEnd {
            obj_id: 0,
            blake3: None,
        },
        RichRecord::ObjAbort {
            obj_id: 99,
            reason: "upstream producer cancelled".into(),
        },
        RichRecord::Accept {
            version: APP_TRANSPORT_VERSION,
            features: vec!["splice".into(), "objects".into(), "fdpass".into()],
            max_tx_ram: 16 * 1024 * 1024,
            max_rx_ram: 32 * 1024 * 1024,
            path_count: 2,
        },
        RichRecord::Decline {
            reason: "legacy sshv2 backend".into(),
        },
        RichRecord::Credit {
            add_bytes: 4 * 1024 * 1024,
        },
        RichRecord::Refill {
            obj_id: 42,
            offset: 131_072,
            len: 65_536,
        },
        RichRecord::ObjCommitted {
            obj_id: 42,
            ok: true,
            message: "committed".into(),
        },
        RichRecord::Stats {
            tx_bytes: 10_000_000,
            rx_bytes: 512_000,
            srtt_ms: 350,
            loss_ppm: 50_000,
            inflight_bytes: 2_097_152,
        },
        RichRecord::ObjIncoming {
            obj_id: 10,
            total_len: Some(987_654),
            mode: ObjectDeliveryMode::DeliverSeq,
            prio: 5,
            deps: vec![1, 9],
        },
        RichRecord::ObjComplete {
            obj_id: 10,
            blake3: sample_hash,
            total_len: 987_654,
        },
        RichRecord::Commit {
            obj_id: 10,
            ok: false,
            message: "disk full".into(),
        },
    ];

    // Synchronous encode/decode roundtrip + async duplex roundtrip.
    let (mut tx, mut rx) = tokio::io::duplex(64 * 1024);
    let expected = records.clone();
    let writer = tokio::spawn(async move {
        for (i, rec) in expected.iter().enumerate() {
            let flags = (i as u16) * 3;
            let frame = RichFrame::with_flags(i as u64, flags, rec.clone());
            let wire = encode_rich_frame(&frame).expect("encode frame");
            let decoded = decode_rich_frame_with_prefix(&wire).expect("decode with prefix");
            assert_eq!(decoded, frame);

            write_rich_frame(&mut tx, &frame).await.expect("async write");
        }
        tx.shutdown().await.expect("shutdown duplex");
    });

    for (i, expected_rec) in records.iter().enumerate() {
        let got = read_rich_record(&mut rx)
            .await
            .expect("async read")
            .expect("frame present");
        assert_eq!(got.version, APP_TRANSPORT_VERSION);
        assert_eq!(got.seq, i as u64);
        assert_eq!(got.flags, (i as u16) * 3);
        assert_eq!(&got.record, expected_rec);
    }

    // Clean EOF returns Ok(None).
    assert_eq!(read_rich_record(&mut rx).await.expect("clean eof"), None);
    writer.await.expect("writer join");

    // Verify capability banner parsing.
    let (ver, feats) = parse_capability_query_line(RICH_CAPABILITY_QUERY_LINE).expect("parse banner");
    assert_eq!(ver, APP_TRANSPORT_VERSION);
    assert_eq!(feats, vec!["splice", "objects", "fdpass"]);
}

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
    tx.write_all(&[0x00, 0x00, 0x00, 0x20, 0x01, 0x01]).await.unwrap();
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
        RichError::UnsupportedVersion { got: 99, expected: 1 }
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
        assert_eq!(spool.read_range(1, 1000, 5000).unwrap(), obj1.slice(1000..6000));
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

#[test]
fn splice_engine_interleaved_framed_zstd_objects_out_of_order_and_auto_evict() {
    // Simulate a framed multi-object batch (e.g. framed store import with <= 1 MiB frames
    // and an 8-byte zero terminator per object), with objects and compressed chunks
    // arriving completely out of order under a tight RAM budget that forces disk spilling.
    let frame_limit: usize = 64 * 1024; // 64 KiB framed chunks (<= 1 MiB limit)
    let obj1_raw = compressible_pattern(150 * 1024, 0x11); // 3 frames: 64K + 64K + 22K
    let obj2_raw = deterministic_bytes(90 * 1024, 0x2222); // 2 frames: 64K + 26K
    let obj3_raw = compressible_pattern(130 * 1024, 0x33); // 3 frames: 64K + 64K + 2K

    let obj1_zst = compress_zstd_frames(&obj1_raw, frame_limit, 3).unwrap();
    let obj2_zst = compress_zstd_frames(&obj2_raw, frame_limit, 3).unwrap();
    let obj3_zst = compress_zstd_frames(&obj3_raw, frame_limit, 3).unwrap();

    let mut engine = SpliceEngine::new(SpoolConfig {
        ram_budget_bytes: 96 * 1024,
        spool_quota_bytes: 2 * 1024 * 1024,
        max_object_bytes: 2 * 1024 * 1024,
        ..SpoolConfig::default()
    })
    .unwrap();

    // Open objects with acyclic DAG dependencies (2 depends on 1, 3 depends on 1 and 2).
    engine
        .open_object(
            1,
            Some(obj1_raw.len() as u64),
            ObjectCodec::ZstdFrames {
                frame_size: frame_limit as u32,
            },
            vec![],
        )
        .unwrap();
    engine
        .open_object(
            2,
            Some(obj2_raw.len() as u64),
            ObjectCodec::ZstdFrames {
                frame_size: frame_limit as u32,
            },
            vec![1],
        )
        .unwrap();
    engine
        .open_object(
            3,
            Some(obj3_raw.len() as u64),
            ObjectCodec::ZstdFrames {
                frame_size: frame_limit as u32,
            },
            vec![1, 2],
        )
        .unwrap();

    // Build expected byte stream and schedule interleaved StreamData + Splice directives
    // with <= frame_limit slices + 8-byte zero terminator per object.
    let mut expected = Vec::new();
    let batch_header = Bytes::from_static(b"OP_BATCH_IMPORT\x00\x03\x00\x00\x00\x00\x00\x00\x00");
    expected.extend_from_slice(&batch_header);
    engine.push_stream_data(batch_header);

    for (obj_id, raw) in [(1u64, &obj1_raw), (2u64, &obj2_raw), (3u64, &obj3_raw)] {
        let meta_hdr = Bytes::from(format!("META_OBJ_{obj_id}_LEN_{}\n", raw.len()));
        expected.extend_from_slice(&meta_hdr);
        engine.push_stream_data(meta_hdr);

        let mut off = 0usize;
        while off < raw.len() {
            let chunk_len = (raw.len() - off).min(frame_limit);
            let len_prefix = Bytes::copy_from_slice(&(chunk_len as u64).to_le_bytes());
            expected.extend_from_slice(&len_prefix);
            engine.push_stream_data(len_prefix);

            expected.extend_from_slice(&raw[off..off + chunk_len]);
            engine
                .push_splice(obj_id, off as u64, chunk_len as u64)
                .unwrap();
            off += chunk_len;
        }

        // Exact 8-byte zero terminator closing the framed object stream.
        let zero_term = Bytes::from_static(&[0u8; 8]);
        expected.extend_from_slice(&zero_term);
        engine.push_stream_data(zero_term);
    }

    let trailer = Bytes::from_static(b"OP_BATCH_DONE");
    expected.extend_from_slice(&trailer);
    engine.push_stream_data(trailer);

    // Before any object finishes, only the leading StreamData prefix (batch_header + meta_hdr 1 + frame_len 0) drains!
    let mut assembled = Vec::new();
    for chunk in engine.drain_ready(1024 * 1024).unwrap() {
        assembled.extend_from_slice(&chunk);
    }
    assert_eq!(engine.blocked_on_object(), Some(1));
    assert!(!assembled.is_empty());

    // Deliver object 3 completely FIRST (in reverse chunk order), then object 2 out of order.
    let feed_reversed = |eng: &mut SpliceEngine, obj_id: u64, zst: &Bytes, step: usize| {
        let mut chunks: Vec<(u64, Bytes)> = Vec::new();
        let mut off = 0usize;
        while off < zst.len() {
            let end = (off + step).min(zst.len());
            chunks.push((off as u64, zst.slice(off..end)));
            off = end;
        }
        chunks.reverse();
        for (o, c) in chunks {
            eng.feed_object_chunk(obj_id, o, c).unwrap();
        }
    };

    feed_reversed(&mut engine, 3, &obj3_zst, 5_000);
    engine
        .finish_object(3, Some(*blake3::hash(&obj3_raw).as_bytes()))
        .unwrap();

    feed_reversed(&mut engine, 2, &obj2_zst, 7_000);
    engine
        .finish_object(2, Some(*blake3::hash(&obj2_raw).as_bytes()))
        .unwrap();

    // Even though objects 2 and 3 are verified, head of queue is STILL blocked on object 1!
    assert!(engine.drain_ready(1024 * 1024).unwrap().is_empty());
    assert_eq!(engine.blocked_on_object(), Some(1));

    // Now feed object 1 out of order and finalize it.
    feed_reversed(&mut engine, 1, &obj1_zst, 3_000);
    engine
        .finish_object(1, Some(*blake3::hash(&obj1_raw).as_bytes()))
        .unwrap();
    assert_eq!(engine.blocked_on_object(), None);

    // Drain in small 19 KiB steps to exercise partial splice & partial stream splitting.
    loop {
        let chunks = engine.drain_ready(19 * 1024).unwrap();
        if chunks.is_empty() {
            break;
        }
        let total: usize = chunks.iter().map(|c| c.len()).sum();
        assert!(total <= 19 * 1024);
        for c in chunks {
            assembled.extend_from_slice(&c);
        }
    }

    assert_eq!(assembled.len(), expected.len());
    assert_eq!(assembled, expected);
    assert_eq!(engine.pending_queue_len(), 0);

    // All three spooled objects were automatically evicted after their splices drained!
    assert!(!engine.spool().contains(1));
    assert!(!engine.spool().contains(2));
    assert!(!engine.spool().contains(3));
    assert_eq!(engine.spool_stats().ram_used_bytes, 0);
    assert_eq!(engine.spool_stats().disk_used_bytes, 0);
    assert_eq!(engine.spool_stats().object_count, 0);
}

#[test]
fn decompression_bomb_rejected_by_max_object_bytes_and_expansion_ratio() {
    // 1. Highly compressible 2 MiB payload of zeros compressed to ~100 bytes.
    let bomb_raw = vec![0u8; 2 * 1024 * 1024];
    let bomb_zst = compress_zstd_frames(&bomb_raw, 256 * 1024, 3).unwrap();
    assert!(
        bomb_zst.len() < 1024,
        "test payload must compress to a tiny bomb (got {} bytes)",
        bomb_zst.len()
    );

    // Reject via `max_object_bytes` inside SpliceEngine.
    let mut engine = SpliceEngine::new(SpoolConfig {
        ram_budget_bytes: 512 * 1024,
        spool_quota_bytes: 512 * 1024,
        max_object_bytes: 256 * 1024,
        max_expansion_ratio: 0, // isolate max_object_bytes guard
        ..SpoolConfig::default()
    })
    .unwrap();

    engine
        .open_object(
            1,
            None,
            ObjectCodec::ZstdFrames {
                frame_size: 256 * 1024,
            },
            vec![],
        )
        .unwrap();
    engine.push_splice(1, 0, 256 * 1024).unwrap();

    let err = engine.feed_object_chunk(1, 0, bomb_zst.clone()).unwrap_err();
    assert!(
        matches!(err, RichError::DecompressionBomb { max_bytes, .. } if max_bytes == 256 * 1024),
        "expected DecompressionBomb, got {err:?}"
    );
    // Quota was immediately reclaimed on rejection.
    assert_eq!(engine.spool_stats().ram_used_bytes, 0);
    assert_eq!(engine.spool_stats().disk_used_bytes, 0);

    // Subsequent drain_ready ALSO fails cleanly rather than emitting corrupt bytes.
    let drain_err = engine.drain_ready(64 * 1024).unwrap_err();
    assert!(matches!(drain_err, RichError::DecompressionBomb { .. }));

    // 2. Reject via `max_expansion_ratio` even when `max_object_bytes` is huge.
    let mut spool = BoundedObjectSpool::new(SpoolConfig {
        ram_budget_bytes: 4 * 1024 * 1024,
        spool_quota_bytes: 4 * 1024 * 1024,
        max_object_bytes: 16 * 1024 * 1024,
        max_expansion_ratio: 50,
        min_ratio_check_bytes: 64 * 1024,
        ..SpoolConfig::default()
    })
    .unwrap();
    spool
        .open_object(
            7,
            None,
            ObjectCodec::ZstdFrames {
                frame_size: 256 * 1024,
            },
        )
        .unwrap();
    let err = spool.write_at(7, 0, bomb_zst).unwrap_err();
    assert!(
        matches!(err, RichError::DecompressionBomb { max_ratio: 50, .. }),
        "expected ratio DecompressionBomb, got {err:?}"
    );
    assert_eq!(spool.stats().ram_used_bytes, 0);
    assert_eq!(spool.stats().disk_used_bytes, 0);

    // 3. Truncated Zstd frame rejected cleanly on finish_object.
    let small_zst = compress_zstd_frames(b"hello truncated zstd frame test payload", 4096, 3).unwrap();
    spool
        .open_object(
            8,
            None,
            ObjectCodec::ZstdFrames { frame_size: 4096 },
        )
        .unwrap();
    spool
        .write_at(8, 0, small_zst.slice(..small_zst.len() - 4))
        .unwrap();
    let err = spool.finish_object(8, None).unwrap_err();
    assert!(matches!(err, RichError::DecompressionFailed(_)));
}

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
    assert!(matches!(err, RichError::IntegrityMismatch { obj_id: 1, .. }));

    // Attempting to drain must immediately return IntegrityMismatch (no corrupt bytes or suffix emitted).
    let err = engine.drain_ready(64 * 1024).unwrap_err();
    assert!(matches!(err, RichError::IntegrityMismatch { obj_id: 1, .. }));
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

#[cfg(unix)]
#[tokio::test]
async fn ipc_session_unix_socketpair_accept_credit_backpressure_and_commit() {
    let (srv_sock, cli_sock) = unix_socketpair().expect("socketpair");

    let accept_info = AcceptInfo::new(
        vec!["splice".into(), "objects".into(), "fdpass".into()],
        16 * 1024 * 1024,
        32 * 1024 * 1024,
        2,
    );

    let srv_accept = accept_info.clone();
    let (server_res, client_res) = tokio::join!(
        RichIpcSession::accept(srv_sock, srv_accept, 4096, RichIpcConfig::server()),
        RichIpcSession::connect_client(cli_sock, RichIpcConfig::client()),
    );
    let mut server = server_res.expect("server accept");
    let client = client_res.expect("client connect");
    assert_eq!(client.accept_info(), Some(&accept_info));

    // Split client so we can test concurrent backpressured ObjData + unimpeded StreamData + ObjCommitted!
    let (cli_tx, _cli_rx) = client.split();

    // Open object 1 (total 12 KiB).
    cli_tx
        .send_obj_open(
            1,
            Some(12 * 1024),
            ObjectDeliveryMode::Splice,
            ObjectCodec::Raw,
            1,
            vec![],
            true,
        )
        .await
        .unwrap();

    // First 4 KiB chunk fits within initial 4096 credit.
    let chunk0 = deterministic_bytes(4096, 10);
    let chunk1 = deterministic_bytes(8192, 11);
    cli_tx.send_obj_data(1, 0, chunk0.clone()).await.unwrap();

    // Receive ObjOpen and first ObjData on server.
    let f_open = server.recv().await.unwrap().unwrap();
    assert!(matches!(f_open.record, RichRecord::ObjOpen { obj_id: 1, .. }));
    let f_d0 = server.recv().await.unwrap().unwrap();
    assert_eq!(
        f_d0.record,
        RichRecord::ObjData {
            obj_id: 1,
            offset: 0,
            bytes: chunk0.clone(),
        }
    );

    // Second chunk (8192 bytes) exceeds remaining credit (0): MUST park under CREDIT backpressure!
    let cli_tx_bg = cli_tx.clone();
    let chunk1_bg = chunk1.clone();
    let blocked_send = tokio::spawn(async move {
        cli_tx_bg.send_obj_data(1, 4096, chunk1_bg).await
    });

    // Give actor a moment to queue the blocked ObjData.
    tokio::time::sleep(Duration::from_millis(25)).await;
    assert!(
        !blocked_send.is_finished(),
        "ObjData must stay backpressured while credit == 0"
    );

    // Meanwhile, ordered low-latency StreamData MUST NOT be blocked by bulk credit!
    cli_tx
        .send_stream_data(Bytes::from_static(b"urgent-rpc"))
        .await
        .unwrap();
    let f_rpc = server.recv().await.unwrap().unwrap();
    assert_eq!(
        f_rpc.record,
        RichRecord::StreamData {
            bytes: Bytes::from_static(b"urgent-rpc"),
        }
    );

    // Also queue ObjEnd for obj 1 while chunk1 is parked: ObjEnd MUST NOT overtake chunk1!
    let cli_tx_end = cli_tx.clone();
    let mut full = Vec::new();
    full.extend_from_slice(&chunk0);
    full.extend_from_slice(&chunk1);
    let full_hash = *blake3::hash(&full).as_bytes();
    let blocked_end = tokio::spawn(async move { cli_tx_end.send_obj_end(1, Some(full_hash)).await });

    // Partial credit grant (4096 < 8192) must keep chunk1 parked.
    server.grant_credit(4096).await.unwrap();
    tokio::time::sleep(Duration::from_millis(25)).await;
    assert!(
        !blocked_send.is_finished(),
        "ObjData (8192 B) must remain parked when credit == 4096"
    );
    assert!(
        !blocked_end.is_finished(),
        "ObjEnd must stay ordered behind parked ObjData for the same object"
    );

    // Grant remaining 4096 credit -> unblocks both chunk1 AND ObjEnd in exact order!
    server.grant_credit(4096).await.unwrap();
    blocked_send.await.unwrap().unwrap();
    blocked_end.await.unwrap().unwrap();

    let f_d1 = server.recv().await.unwrap().unwrap();
    assert_eq!(
        f_d1.record,
        RichRecord::ObjData {
            obj_id: 1,
            offset: 4096,
            bytes: chunk1,
        }
    );
    let f_end = server.recv().await.unwrap().unwrap();
    assert_eq!(
        f_end.record,
        RichRecord::ObjEnd {
            obj_id: 1,
            blake3: Some(full_hash),
        }
    );

    // Verify Stats delivery and ObjCommitted notification (both awaited-before and awaited-after).
    let stats = SessionStats {
        tx_bytes: 12 * 1024,
        rx_bytes: 128,
        srtt_ms: 45,
        loss_ppm: 1200,
        inflight_bytes: 0,
    };
    server.send_stats(stats).await.unwrap();

    let cli_tx_wait = cli_tx.clone();
    let commit_waiter = tokio::spawn(async move { cli_tx_wait.wait_obj_committed(1).await });
    tokio::time::sleep(Duration::from_millis(15)).await;
    server
        .send_obj_committed(1, true, "verified-and-stored")
        .await
        .unwrap();

    let commit = commit_waiter.await.unwrap().unwrap();
    assert_eq!(
        commit,
        ObjectCommit {
            obj_id: 1,
            ok: true,
            message: "verified-and-stored".into(),
        }
    );

    // Calling wait_obj_committed AFTER ObjCommitted arrived returns immediately from cache.
    let commit_again = cli_tx.wait_obj_committed(1).await.unwrap();
    assert_eq!(commit_again, commit);
    assert_eq!(cli_tx.latest_stats(), Some(stats));

    cli_tx.shutdown().await.unwrap();
    assert_eq!(server.recv().await.unwrap(), None);
}

#[cfg(unix)]
#[tokio::test]
async fn ipc_session_decline_handshake_over_unix_socketpair() {
    let (srv_sock, cli_sock) = unix_socketpair().expect("socketpair");

    let (srv_res, cli_res) = tokio::join!(
        RichIpcSession::decline(srv_sock, "server policy PermitRichTransport=no"),
        RichIpcSession::connect_client(cli_sock, RichIpcConfig::client()),
    );
    srv_res.expect("decline write");
    match cli_res {
        Err(RichError::HandshakeDeclined { reason }) => {
            assert_eq!(reason, "server policy PermitRichTransport=no");
        }
        Ok(_) => panic!("expected HandshakeDeclined, got Ok(session)"),
        Err(other) => panic!("expected HandshakeDeclined, got {other:?}"),
    }
}

#[cfg(unix)]
#[tokio::test]
async fn private_unix_socket_0600_end_to_end_splice_pipeline_and_cleanup() {
    use std::os::unix::fs::PermissionsExt;

    let tmp_dir = std::env::temp_dir().join(format!(
        "oxssh-rich-sock-test-{}-{}",
        std::process::id(),
        &blake3::hash(b"private-sock-test").to_hex().as_str()[..10]
    ));
    let sock_path = tmp_dir.join("app-transport.sock");

    let mut listener = bind_private_unix_socket(&sock_path)
        .await
        .expect("bind private unix socket");

    // Verify 0700 parent dir and 0600 socket permissions.
    let dir_mode = std::fs::metadata(&tmp_dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700);
    let sock_mode = std::fs::symlink_metadata(&sock_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(sock_mode, 0o600);

    let payload = compressible_pattern(100 * 1024, 0x5A);
    let compressed = compress_zstd_frames(&payload, 32 * 1024, 3).unwrap();
    let digest = *blake3::hash(&payload).as_bytes();

    let accept_task = tokio::spawn(async move {
        let srv_stream = listener.accept().await.expect("accept");
        let mut server = RichIpcSession::accept(
            srv_stream,
            AcceptInfo::new(vec!["splice".into()], 8 * 1024 * 1024, 8 * 1024 * 1024, 1),
            16 * 1024,
            RichIpcConfig::server(),
        )
        .await
        .expect("server accept");

        let mut engine = SpliceEngine::new(SpoolConfig {
            ram_budget_bytes: 32 * 1024,
            spool_quota_bytes: 512 * 1024,
            ..SpoolConfig::default()
        })
        .unwrap();

        let mut output = Vec::new();
        while let Some(frame) = server.recv().await.expect("server recv") {
            let replenish = match &frame.record {
                RichRecord::ObjData { bytes, .. } => bytes.len() as u64,
                _ => 0,
            };
            let committed_id = match &frame.record {
                RichRecord::ObjEnd { obj_id, .. } => Some(*obj_id),
                _ => None,
            };

            engine.apply_record(frame.record).expect("apply record");
            if replenish > 0 {
                server.grant_credit(replenish).await.expect("grant credit");
            }
            if let Some(id) = committed_id {
                server
                    .send_obj_committed(id, true, "ok")
                    .await
                    .expect("send commit");
            }
            for chunk in engine.drain_ready(64 * 1024).expect("drain") {
                output.extend_from_slice(&chunk);
            }
        }
        engine.finish_input();
        for chunk in engine.drain_ready(64 * 1024).expect("final drain") {
            output.extend_from_slice(&chunk);
        }
        assert_eq!(engine.spool_stats().object_count, 0);
        // Listener drops here -> socket file automatically unlinked.
        output
    });

    let cli_stream = connect_unix_socket(&sock_path)
        .await
        .expect("connect unix socket");
    let client = RichIpcSession::connect_client(cli_stream, RichIpcConfig::client())
        .await
        .expect("client handshake");

    client
        .send_stream_data(Bytes::from_static(b"BEGIN:"))
        .await
        .unwrap();
    client
        .send_obj_open(
            1,
            Some(payload.len() as u64),
            ObjectDeliveryMode::Splice,
            ObjectCodec::ZstdFrames {
                frame_size: 32 * 1024,
            },
            0,
            vec![],
            true,
        )
        .await
        .unwrap();
    client
        .send_splice(1, 0, payload.len() as u64)
        .await
        .unwrap();
    client
        .send_stream_data(Bytes::from_static(b":END"))
        .await
        .unwrap();

    // Stream compressed bytes in 4 KiB chunks (multiple CREDIT refill cycles).
    let mut off = 0usize;
    while off < compressed.len() {
        let end = (off + 4096).min(compressed.len());
        client
            .send_obj_data(1, off as u64, compressed.slice(off..end))
            .await
            .unwrap();
        off = end;
    }
    client.send_obj_end(1, Some(digest)).await.unwrap();

    let commit = client.wait_obj_committed(1).await.unwrap();
    assert!(commit.ok);
    assert_eq!(commit.obj_id, 1);

    client.shutdown().await.unwrap();
    let assembled = accept_task.await.expect("server task");

    let mut expected = Vec::new();
    expected.extend_from_slice(b"BEGIN:");
    expected.extend_from_slice(&payload);
    expected.extend_from_slice(b":END");
    assert_eq!(assembled, expected);

    // PrivateUnixListener Drop removed the socket file.
    assert!(!sock_path.exists());
    let _ = std::fs::remove_dir(&tmp_dir);
}

#[cfg(unix)]
#[tokio::test]
async fn mode2_deliver_session_over_unix_socketpair() {
    let (daemon_sock, app_sock) = unix_socketpair().expect("socketpair");

    let mut daemon = RichIpcSession::from_stream(daemon_sock, RichIpcConfig::deliver_server());
    let mut remote_app = RichIpcSession::from_stream(app_sock, RichIpcConfig::server());

    let obj = deterministic_bytes(10_000, 777);
    let digest = *blake3::hash(&obj).as_bytes();

    // Remote app grants credit to daemon for Mode 2 delivery.
    remote_app.grant_credit(16_384).await.unwrap();

    daemon
        .sender()
        .send_obj_incoming(
            5,
            Some(obj.len() as u64),
            ObjectDeliveryMode::DeliverAny,
            2,
            vec![1, 4],
        )
        .await
        .unwrap();
    daemon.send_obj_data(5, 5000, obj.slice(5000..10_000)).await.unwrap();
    daemon.send_obj_data(5, 0, obj.slice(0..5000)).await.unwrap();
    daemon
        .sender()
        .send_obj_complete(5, digest, obj.len() as u64)
        .await
        .unwrap();

    let inc = remote_app.recv().await.unwrap().unwrap();
    assert!(matches!(
        inc.record,
        RichRecord::ObjIncoming {
            obj_id: 5,
            mode: ObjectDeliveryMode::DeliverAny,
            ..
        }
    ));
    let d1 = remote_app.recv().await.unwrap().unwrap();
    let d2 = remote_app.recv().await.unwrap().unwrap();
    let comp = remote_app.recv().await.unwrap().unwrap();
    assert!(matches!(d1.record, RichRecord::ObjData { obj_id: 5, offset: 5000, .. }));
    assert!(matches!(d2.record, RichRecord::ObjData { obj_id: 5, offset: 0, .. }));
    assert_eq!(
        comp.record,
        RichRecord::ObjComplete {
            obj_id: 5,
            blake3: digest,
            total_len: 10_000,
        }
    );

    remote_app
        .sender()
        .send_commit(5, true, "unpacked")
        .await
        .unwrap();
    let commit_frame = daemon.recv().await.unwrap().unwrap();
    assert_eq!(
        commit_frame.record,
        RichRecord::Commit {
            obj_id: 5,
            ok: true,
            message: "unpacked".into(),
        }
    );
}
