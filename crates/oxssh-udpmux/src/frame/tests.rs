use super::*;

#[tokio::test]
async fn hello_roundtrip_and_after_magic() {
    let token = random_session_token();
    let hello = Hello::new(token, 7, 20).expect("valid hello");

    let (mut client, mut server) = tokio::io::duplex(128);
    write_hello(&mut client, &hello).await.unwrap();

    let decoded = read_hello(&mut server).await.unwrap();
    assert_eq!(decoded, hello);

    // Now verify read_hello_after_magic after manually reading 4-byte magic.
    write_hello(&mut client, &hello).await.unwrap();
    let mut magic = [0u8; 4];
    server.read_exact(&mut magic).await.unwrap();
    assert_eq!(&magic, MAGIC);
    let decoded2 = read_hello_after_magic(&mut server).await.unwrap();
    assert_eq!(decoded2, hello);
}

#[tokio::test]
async fn hello_rejects_bad_magic_and_out_of_range_slots() {
    assert!(Hello::new([1u8; 16], 0, 0).is_err());
    assert!(Hello::new([1u8; 16], 20, 20).is_err());
    assert!(Hello::new([1u8; 16], 0, MAX_SLOTS + 1).is_err());

    let mut bad = Hello::new([2u8; 16], 0, 20).unwrap().encode().unwrap();
    bad[0] = b'X';
    assert!(matches!(Hello::decode(&bad), Err(OxError::Protocol(_))));
}

#[tokio::test]
async fn frame_roundtrip_all_kinds() {
    let (mut w, mut r) = tokio::io::duplex(8192);

    let frames = vec![
        Frame::data(3, Bytes::from_static(b"hello quic"), false),
        Frame::data(9, Bytes::from_static(b"ipv6 payload"), true),
        Frame::keepalive(),
        Frame::telemetry(Bytes::from_static(b"stats-blob")),
        Frame::shutdown(),
    ];

    for f in &frames {
        write_frame(&mut w, f).await.unwrap();
    }

    for expected in &frames {
        let got = read_frame(&mut r).await.unwrap();
        assert_eq!(&got, expected);
        assert_eq!(got.kind_base(), expected.kind_base());
        assert_eq!(got.is_v6(), expected.is_v6());
    }
}

#[tokio::test]
async fn read_frame_enforces_bounds_before_allocating() {
    let (mut w, mut r) = tokio::io::duplex(256);
    // Claim 5000 bytes in header without sending body; cap at 1200.
    let hdr = [(5000u16 >> 8) as u8, (5000u16 & 0xff) as u8, 0, KIND_DATA];
    w.write_all(&hdr).await.unwrap();

    let err = read_frame_bounded(&mut r, 1200).await.unwrap_err();
    assert!(matches!(
        err,
        OxError::FrameTooLarge {
            actual: 5000,
            max: 1200
        }
    ));
}

#[tokio::test]
async fn read_frame_rejects_nonzero_keepalive_and_unknown_kind() {
    let (mut w, mut r) = tokio::io::duplex(64);
    w.write_all(&[0, 4, 0, KIND_KEEPALIVE]).await.unwrap();
    assert!(matches!(
        read_frame(&mut r).await,
        Err(OxError::Protocol(_))
    ));

    let (mut w2, mut r2) = tokio::io::duplex(64);
    w2.write_all(&[0, 0, 0, 99]).await.unwrap();
    assert!(matches!(
        read_frame(&mut r2).await,
        Err(OxError::Protocol(_))
    ));
}

#[tokio::test]
async fn mux_telemetry_encode_decode_roundtrip_and_bounds() {
    let tel = MuxTelemetry {
        dropped_full: 0x0102_0304_0506_0708,
        stalled_slots: 3,
        max_queue_depth: 29,
        active_links: 20,
    };
    let encoded = tel.encode();
    assert_eq!(encoded.len(), TELEMETRY_PAYLOAD_LEN);
    assert_eq!(MuxTelemetry::decode(&encoded).unwrap(), tel);

    // Full frame wire roundtrip.
    let (mut w, mut r) = tokio::io::duplex(128);
    write_frame(&mut w, &tel.to_frame()).await.unwrap();
    let frame = read_frame(&mut r).await.unwrap();
    assert_eq!(frame.kind_base(), KIND_TELEMETRY);
    assert_eq!(MuxTelemetry::decode(&frame.payload).unwrap(), tel);

    // Wrong lengths fail cleanly.
    assert!(matches!(
        MuxTelemetry::decode(&encoded[..13]),
        Err(OxError::Protocol(_))
    ));
    assert!(matches!(
        MuxTelemetry::decode(&[0u8; 15]),
        Err(OxError::Protocol(_))
    ));
}
