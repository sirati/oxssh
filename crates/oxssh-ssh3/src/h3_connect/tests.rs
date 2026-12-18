use super::*;

#[test]
fn rfc7541_huffman_kraft_inequality_and_official_vectors() {
    // Exact Kraft sum across 256 symbols + 30-bit EOS MUST equal 2^30.
    let mut kraft_sum: u64 = 1; // 30-bit EOS symbol contributes 2^(30-30) = 1.
    for &len in &RFC7541_HUFFMAN_BIT_LENS {
        kraft_sum += 1u64 << (30 - u32::from(len));
    }
    assert_eq!(kraft_sum, 1u64 << 30);

    // RFC 7541 Appendix C.4 / C.6 official test vectors.
    let vectors: &[(&str, &str)] = &[
        ("www.example.com", "f1e3c2e5f23a6ba0ab90f4ff"),
        ("no-cache", "a8eb10649cbf"),
        ("custom-key", "25a849e95ba97d7f"),
        ("custom-value", "25a849e95bb8e8b4bf"),
        ("302", "6402"),
        ("private", "aec3771a4b"),
        (
            "Mon, 21 Oct 2013 20:13:21 GMT",
            "d07abe941054d444a8200595040b8166e082a62d1bff",
        ),
        (
            "https://www.example.com",
            "9d29ad171863c78f0b97c8e9ae82ae43d3",
        ),
    ];

    for &(plain, hex_encoded) in vectors {
        let expected_bytes = hex::decode(hex_encoded).unwrap();
        assert_eq!(huffman_encode(plain.as_bytes()), expected_bytes);
        assert_eq!(
            huffman_decode(&expected_bytes, 1024).unwrap(),
            plain.as_bytes()
        );
    }

    // All 256 byte values roundtrip cleanly.
    let all_bytes: Vec<u8> = (0u8..=255).collect();
    let encoded = huffman_encode(&all_bytes);
    assert_eq!(huffman_decode(&encoded, 1024).unwrap(), all_bytes);

    // Invalid trailing padding rejected.
    assert!(huffman_decode(&[0x00], 64).is_err());
}

#[test]
fn qpack_never_indexes_secret_request_fields() {
    for name in [":path", "authorization", "cookie"] {
        let encoded = qpack_encode_headers(&[(name.into(), "secret".into())]).unwrap();
        // After the two-byte prefix, expect a static name reference with N set.
        assert_eq!(encoded[2] & 0xf0, 0x70);
    }
}

#[test]
fn qpack_extended_connect_ssh3_roundtrip_and_huffman_interop() {
    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_static("authorization"),
        HeaderValue::from_static("Bearer eyJhbGciOiJFZERTQSJ9.payload.sig"),
    );
    headers.insert(
        HeaderName::from_static("user-agent"),
        HeaderValue::from_static("SSH 3.0 oxssh/0.1"),
    );

    let req = ExtendedConnectRequest {
        method: "CONNECT".into(),
        protocol: Some("ssh3".into()),
        scheme: Some("https".into()),
        authority: "ssh3.example.com:443".into(),
        path: "/secret-ssh3-endpoint".into(),
        headers,
    };

    let encoded = qpack_encode_headers(&req.to_header_fields()).unwrap();
    let decoded_fields = qpack_decode_headers(&encoded, 65_536).unwrap();
    let decoded = ExtendedConnectRequest::from_header_fields(decoded_fields).unwrap();

    assert!(decoded.headers["authorization"].is_sensitive());
    for request in [&req, &decoded] {
        let debug = format!("{request:?}");
        assert!(!debug.contains("secret-ssh3-endpoint"));
        assert!(!debug.contains("payload.sig"));
    }
    let mut duplicate = req.to_header_fields();
    duplicate.push(("Authorization".into(), "Basic dTpw".into()));
    assert!(ExtendedConnectRequest::from_header_fields(duplicate).is_err());

    assert_eq!(decoded.method, "CONNECT");
    assert_eq!(decoded.protocol.as_deref(), Some("ssh3"));
    assert_eq!(decoded.scheme.as_deref(), Some("https"));
    assert_eq!(decoded.authority, "ssh3.example.com:443");
    assert_eq!(decoded.path, "/secret-ssh3-endpoint");
    assert_eq!(
        decoded.headers.get("authorization").unwrap(),
        "Bearer eyJhbGciOiJFZERTQSJ9.payload.sig"
    );
    assert_eq!(
        decoded.headers.get("user-agent").unwrap(),
        "SSH 3.0 oxssh/0.1"
    );

    // Manually construct a Huffman-encoded `:protocol = ssh3` QPACK block (like quic-go/http3).
    let mut huff_block = BytesMut::from(&[0x00u8, 0x00u8][..]);
    // Indexed static :method = CONNECT (idx 15 -> 0xc0 | 15 = 0xcf)
    huff_block.put_u8(0xc0 | 15);
    // Indexed static :scheme = https (idx 23 -> 0xc0 | 23 = 0xd7)
    huff_block.put_u8(0xc0 | 23);
    // Literal name `:protocol` (Huffman) + value `ssh3` (Huffman)
    let proto_name_huff = huffman_encode(b":protocol");
    let proto_val_huff = huffman_encode(b"ssh3");
    encode_prefix_int(
        proto_name_huff.len() as u64,
        3,
        0b0010_1000,
        &mut huff_block,
    );
    huff_block.extend_from_slice(&proto_name_huff);
    encode_prefix_int(proto_val_huff.len() as u64, 7, 0x80, &mut huff_block);
    huff_block.extend_from_slice(&proto_val_huff);

    let parsed = qpack_decode_headers(&huff_block, 4096).unwrap();
    let req2 = ExtendedConnectRequest::from_header_fields(parsed).unwrap();
    assert_eq!(req2.method, "CONNECT");
    assert_eq!(req2.protocol.as_deref(), Some("ssh3"));
    assert_eq!(req2.scheme.as_deref(), Some("https"));
}

#[test]
fn settings_encode_and_decode_roundtrip() {
    let local = LocalH3Settings::default();
    let bytes = encode_control_stream_init(&local).unwrap();
    let mut slice = bytes.as_ref();
    assert_eq!(
        crate::wire::decode_varint(&mut slice).unwrap(),
        H3_STREAM_TYPE_CONTROL
    );
    assert_eq!(
        crate::wire::decode_varint(&mut slice).unwrap(),
        H3_FRAME_SETTINGS
    );
    let len = crate::wire::decode_varint(&mut slice).unwrap() as usize;
    assert_eq!(slice.len(), len);
    let parsed = decode_settings_payload(slice).unwrap();
    assert!(parsed.enable_connect_protocol);
    assert!(parsed.h3_datagram);
    assert_eq!(parsed.qpack_max_table_capacity, 0);
    assert_eq!(parsed.qpack_blocked_streams, 0);
    assert_eq!(
        parsed.max_field_section_size,
        Some(DEFAULT_MAX_FIELD_SECTION_SIZE as u64)
    );
}

#[test]
fn qpack_rejects_dynamic_table_and_oversized_huffman() {
    // Non-zero Required Insert Count rejected when max_table_capacity = 0.
    assert!(qpack_decode_headers(&[0x01, 0x00], 4096).is_err());

    // Huffman decoding respects max_decoded_bytes cap strictly.
    let encoded = huffman_encode(b"00000000000000000000"); // 20 bytes of 5-bit symbol '0'
    let err = huffman_decode(&encoded, 10).unwrap_err();
    assert!(matches!(err, OxError::FrameTooLarge { .. }));
}
