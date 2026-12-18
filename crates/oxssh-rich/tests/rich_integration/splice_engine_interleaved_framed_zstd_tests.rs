use super::*;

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

    let err = engine
        .feed_object_chunk(1, 0, bomb_zst.clone())
        .unwrap_err();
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
    let small_zst =
        compress_zstd_frames(b"hello truncated zstd frame test payload", 4096, 3).unwrap();
    spool
        .open_object(8, None, ObjectCodec::ZstdFrames { frame_size: 4096 })
        .unwrap();
    spool
        .write_at(8, 0, small_zst.slice(..small_zst.len() - 4))
        .unwrap();
    let err = spool.finish_object(8, None).unwrap_err();
    assert!(matches!(err, RichError::DecompressionFailed(_)));
}
