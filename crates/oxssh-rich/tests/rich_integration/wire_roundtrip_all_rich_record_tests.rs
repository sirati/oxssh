use super::*;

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

            write_rich_frame(&mut tx, &frame)
                .await
                .expect("async write");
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
    let (ver, feats) =
        parse_capability_query_line(RICH_CAPABILITY_QUERY_LINE).expect("parse banner");
    assert_eq!(ver, APP_TRANSPORT_VERSION);
    assert_eq!(feats, vec!["splice", "objects", "fdpass"]);
}
