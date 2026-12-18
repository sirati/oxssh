use super::*;

#[test]
fn ring_push_and_exact_replay_without_eviction() {
    let mut ring = OutputRingBuffer::new(64);
    assert_eq!(ring.base_offset(), 0);
    assert_eq!(ring.next_offset(), 0);
    assert!(ring.is_empty());

    let o1 = ring.push(b"hello ");
    let o2 = ring.push(b"world!");
    assert_eq!(o1, 0);
    assert_eq!(o2, 6);
    assert_eq!(ring.base_offset(), 0);
    assert_eq!(ring.next_offset(), 12);
    assert_eq!(ring.len(), 12);

    let (start, truncated, bytes) = ring.slice_from(0);
    assert_eq!(start, 0);
    assert!(!truncated);
    assert_eq!(bytes, b"hello world!");

    let (start, truncated, bytes) = ring.slice_from(6);
    assert_eq!(start, 6);
    assert!(!truncated);
    assert_eq!(bytes, b"world!");

    let (start, truncated, bytes) = ring.slice_from(12);
    assert_eq!(start, 12);
    assert!(!truncated);
    assert!(bytes.is_empty());

    // Future offset returns empty without truncation.
    let (start, truncated, bytes) = ring.slice_from(99);
    assert_eq!(start, 12);
    assert!(!truncated);
    assert!(bytes.is_empty());
}

#[test]
fn ring_wraparound_eviction_and_truncation_detection() {
    let mut ring = OutputRingBuffer::new(10);

    // Fill exactly to capacity.
    assert_eq!(ring.push(b"012345"), 0);
    assert_eq!(ring.push(b"6789"), 6);
    assert_eq!(ring.base_offset(), 0);
    assert_eq!(ring.next_offset(), 10);

    // Push 4 more bytes -> forces wraparound in VecDeque and evicts "0123".
    assert_eq!(ring.push(b"abcd"), 10);
    assert_eq!(ring.base_offset(), 4);
    assert_eq!(ring.next_offset(), 14);
    assert_eq!(ring.len(), 10);

    // Asking for offset 0 -> truncated from base_offset 4.
    let (start, truncated, bytes) = ring.slice_from(0);
    assert_eq!(start, 4);
    assert!(truncated);
    assert_eq!(bytes, b"456789abcd");

    // Asking for offset 3 -> still truncated.
    let (start, truncated, bytes) = ring.slice_from(3);
    assert_eq!(start, 4);
    assert!(truncated);
    assert_eq!(bytes, b"456789abcd");

    // Asking for exact base_offset 4 -> NOT truncated.
    let (start, truncated, bytes) = ring.slice_from(4);
    assert_eq!(start, 4);
    assert!(!truncated);
    assert_eq!(bytes, b"456789abcd");

    // Asking inside second wrapped slice.
    let (start, truncated, bytes) = ring.slice_from(9);
    assert_eq!(start, 9);
    assert!(!truncated);
    assert_eq!(bytes, b"9abcd");

    // Push a chunk larger than entire capacity.
    assert_eq!(ring.push(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ"), 14);
    assert_eq!(ring.next_offset(), 40);
    assert_eq!(ring.base_offset(), 30);
    assert_eq!(ring.len(), 10);

    let (start, truncated, bytes) = ring.slice_from(14);
    assert_eq!(start, 30);
    assert!(truncated);
    assert_eq!(bytes, b"QRSTUVWXYZ");

    // Partial slice_from_max.
    let (start, truncated, bytes) = ring.slice_from_max(32, 4);
    assert_eq!(start, 32);
    assert!(!truncated);
    assert_eq!(bytes, b"STUV");
}

#[test]
fn ring_zero_capacity_and_empty_push() {
    let mut ring = OutputRingBuffer::new(0);
    assert_eq!(ring.push(b""), 0);
    assert_eq!(ring.push(b"abcdef"), 0);
    assert_eq!(ring.base_offset(), 6);
    assert_eq!(ring.next_offset(), 6);
    let (start, truncated, bytes) = ring.slice_from(0);
    assert_eq!(start, 6);
    assert!(truncated);
    assert!(bytes.is_empty());
}

#[test]
fn zstd_roundtrip_and_zip_bomb_cap() {
    // Roundtrip normal text.
    let sample = "OxSSH persistent session output line\n".repeat(200);
    let compressed = compress_output(sample.as_bytes()).expect("compress");
    assert!(
        compressed.len() < sample.len() / 5,
        "repetitive output should compress well"
    );
    let decompressed =
        decompress_output(&compressed, DEFAULT_MAX_DECOMPRESSED_BYTES).expect("decompress");
    assert_eq!(decompressed, sample.as_bytes());

    // Roundtrip empty payload.
    let empty_comp = compress_output(b"").expect("compress empty");
    assert!(
        decompress_output(&empty_comp, 0)
            .expect("decompress empty")
            .is_empty()
    );

    // Zip-bomb DoS test: 2 MiB of zeroes compresses to ~100 bytes, must be
    // rejected when max_decompressed_bytes is capped at 64 KiB.
    let bomb_plain = vec![0u8; 2 * 1024 * 1024];
    let bomb_compressed = compress_output(&bomb_plain).expect("compress bomb");
    assert!(bomb_compressed.len() < 1024);

    let err = decompress_output(&bomb_compressed, 64 * 1024)
        .expect_err("zip bomb exceeding cap must be rejected");
    match err {
        OxError::FrameTooLarge { actual, max } => {
            assert_eq!(max, 64 * 1024);
            assert!(actual > max);
        }
        other => panic!("expected FrameTooLarge, got {other:?}"),
    }

    // Exact boundary succeeds.
    let exact = vec![b'A'; 4096];
    let exact_comp = compress_output(&exact).expect("compress exact");
    let exact_dec = decompress_output(&exact_comp, 4096).expect("exact cap should succeed");
    assert_eq!(exact_dec, exact);
    assert!(matches!(
        decompress_output(&exact_comp, 4095),
        Err(OxError::FrameTooLarge { .. })
    ));
}
