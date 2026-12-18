use super::*;

#[test]
fn failed_zstd_output_cannot_be_committed() {
    let compressed = compress_zstd_frames(b"abcd", 4, 1).unwrap();
    for staged in [false, true] {
        let mut spool = BoundedObjectSpool::new(SpoolConfig {
            ram_budget_bytes: 1,
            spool_quota_bytes: 0,
            ..Default::default()
        })
        .unwrap();
        spool
            .open_object(1, None, ObjectCodec::ZstdFrames { frame_size: 4 })
            .unwrap();
        let split = compressed.len() - usize::from(staged);
        if staged {
            spool
                .write_at(1, split as u64, compressed.slice(split..))
                .unwrap();
        }
        assert!(matches!(
            spool.write_at(1, 0, compressed.slice(..split)),
            Err(RichError::SpoolQuotaExceeded { .. })
        ));
        assert!(matches!(
            spool.finish_object(1, None),
            Err(RichError::ObjectAborted { .. })
        ));
        assert_eq!(spool.stats().ram_used_bytes, 0);
    }
}

#[test]
fn pending_zstd_segments_share_the_ram_extent_limit() {
    let mut spool = BoundedObjectSpool::new(SpoolConfig::default()).unwrap();
    spool
        .open_object(1, None, ObjectCodec::ZstdFrames { frame_size: 4 })
        .unwrap();
    for offset in 1..=65_536 {
        spool
            .write_at(1, offset * 2, Bytes::from_static(b"x"))
            .unwrap();
    }
    assert!(spool.check_extent_limits().unwrap());
}

#[test]
fn interval_set_merges_overlaps_and_adjacent_ranges() {
    let mut set = IntervalSet::default();
    assert_eq!(set.insert(10, 20), 10);
    assert_eq!(set.insert(0, 5), 5);
    assert_eq!(set.contiguous_prefix(), 5);
    assert_eq!(set.uncovered_bytes(0, 20), 5);

    // Bridge the gap with overlap on both ends.
    assert_eq!(set.insert(3, 12), 5);
    assert_eq!(set.contiguous_prefix(), 20);
    assert_eq!(set.total_bytes(), 20);
    assert!(set.covers_full(20));

    // Duplicate insert adds zero bytes.
    assert_eq!(set.insert(2, 18), 0);
    assert_eq!(set.total_bytes(), 20);
    assert_eq!(set.uncovered_bytes(0, 25), 5);
}

#[test]
fn ram_extents_handles_overlaps_splits_and_multi_segment_reads() {
    let mut ram = RamExtents::default();
    assert_eq!(ram.insert(0, Bytes::from_static(b"abcdefghij")), 10);
    // Overwrite middle [3..7) with "XXXX".
    assert_eq!(ram.insert(3, Bytes::from_static(b"XXXX")), 0);
    assert_eq!(ram.total_bytes(), 10);
    assert_eq!(
        ram.read_range(1, 0, 10).unwrap(),
        Bytes::from_static(b"abcXXXXhij")
    );
    // Extend across boundary [8..13) with "12345".
    assert_eq!(ram.insert(8, Bytes::from_static(b"12345")), 3);
    assert_eq!(ram.total_bytes(), 13);
    assert_eq!(
        ram.read_range(1, 0, 13).unwrap(),
        Bytes::from_static(b"abcXXXXh12345")
    );
}

#[test]
fn zstd_out_of_order_pending_spills_under_tiny_ram_budget() {
    let mut x = 0x1234_5678_9abc_def1u64;
    let mut raw = Vec::with_capacity(64 * 1024);
    for _ in 0..(64 * 1024) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        raw.push((x >> 56) as u8);
    }
    let compressed = compress_zstd_frames(&raw, 32 * 1024, 3).unwrap();
    assert!(compressed.len() > 20_000);

    // RAM budget is tiny (4 KiB), forcing out-of-order compressed staging AND decompressed
    // logical bytes onto disk cleanly.
    let mut spool = BoundedObjectSpool::new(SpoolConfig {
        ram_budget_bytes: 4 * 1024,
        spool_quota_bytes: 2 * 1024 * 1024,
        max_object_bytes: 2 * 1024 * 1024,
        ..SpoolConfig::default()
    })
    .unwrap();

    spool
        .open_object(
            1,
            Some(raw.len() as u64),
            ObjectCodec::ZstdFrames {
                frame_size: 32 * 1024,
            },
        )
        .unwrap();

    // Feed tail chunks first (each > 4 KiB RAM budget).
    let mid = compressed.len() / 2;
    spool
        .write_at(1, mid as u64, compressed.slice(mid..))
        .unwrap();
    assert!(spool.stats().ram_used_bytes <= 4 * 1024);
    assert!(spool.stats().disk_used_bytes > 0);

    // Now feed prefix chunk -> drains staged disk compressed data through decoder.
    spool.write_at(1, 0, compressed.slice(..mid)).unwrap();
    let summary = spool
        .finish_object(1, Some(*blake3::hash(&raw).as_bytes()))
        .unwrap();
    assert_eq!(summary.total_len, raw.len() as u64);
    assert_eq!(
        spool.read_range(1, 0, raw.len() as u64).unwrap(),
        Bytes::from(raw)
    );
    assert!(spool.remove(1));
    assert_eq!(spool.stats().ram_used_bytes, 0);
    assert_eq!(spool.stats().disk_used_bytes, 0);
}

#[test]
fn zstd_overlapping_out_of_order_chunks_discard_stale_pending_ram() {
    let raw = b"overlapping compressed chunks test data repeated ".repeat(200);
    let compressed = compress_zstd_frames(&raw, 4096, 3).unwrap();
    assert!(compressed.len() > 40);

    let mut spool = BoundedObjectSpool::new(SpoolConfig::default()).unwrap();
    spool
        .open_object(
            1,
            Some(raw.len() as u64),
            ObjectCodec::ZstdFrames { frame_size: 4096 },
        )
        .unwrap();

    // Stage a small middle slice out of order, then send a wider prefix that completely
    // subsumes it.
    spool.write_at(1, 10, compressed.slice(10..20)).unwrap();
    spool.write_at(1, 0, compressed.slice(0..30)).unwrap();
    spool.write_at(1, 30, compressed.slice(30..)).unwrap();

    let summary = spool
        .finish_object(1, Some(*blake3::hash(&raw).as_bytes()))
        .unwrap();
    assert_eq!(summary.total_len, raw.len() as u64);
    assert_eq!(
        spool.read_range(1, 0, raw.len() as u64).unwrap(),
        Bytes::from(raw)
    );
    assert!(spool.remove(1));
    assert_eq!(spool.stats().ram_used_bytes, 0);
}
