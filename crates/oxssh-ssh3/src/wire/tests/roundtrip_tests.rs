use super::*;

#[test]
fn varint_roundtrip_all_widths_and_bounds() {
    let cases = [
        (0u64, 1usize),
        (63, 1),
        (64, 2),
        (16_383, 2),
        (16_384, 4),
        (0xaf36_27e6, 8),
        (1_073_741_823, 4),
        (1_073_741_824, 8),
        (MAX_QUIC_VARINT, 8),
    ];
    for (val, expected_len) in cases {
        let mut buf = BytesMut::new();
        encode_varint(val, &mut buf).unwrap();
        assert_eq!(buf.len(), expected_len);
        let mut slice = buf.as_ref();
        let decoded = decode_varint(&mut slice).unwrap();
        assert_eq!(decoded, val);
        assert!(slice.is_empty());
    }

    let mut buf = BytesMut::new();
    assert!(encode_varint(MAX_QUIC_VARINT + 1, &mut buf).is_err());
}

#[test]
fn bounded_varint_dos_cap_rejects_without_oom() {
    // Claim a 2^60-byte string inside a 9-byte buffer — MUST immediately return FrameTooLarge.
    let mut malicious = BytesMut::new();
    encode_varint(1u64 << 60, &mut malicious).unwrap();
    malicious.put_u8(0x41);

    let mut slice = malicious.as_ref();
    let err = decode_bytes(&mut slice, MAX_WIRE_STRING_BYTES).unwrap_err();
    assert!(matches!(err, OxError::FrameTooLarge { .. }));

    // Also test SSH3_CHANNEL_DATA claiming MAX_FRAME_BYTES + 1.
    let mut huge_data = BytesMut::new();
    encode_varint(SSH3_CHANNEL_DATA, &mut huge_data).unwrap();
    encode_varint((MAX_FRAME_BYTES + 1) as u64, &mut huge_data).unwrap();
    let mut data_slice = huge_data.as_ref();
    let err = Ssh3ChannelMessage::decode(&mut data_slice).unwrap_err();
    assert!(matches!(err, OxError::FrameTooLarge { .. }));
}

#[tokio::test]
async fn bounded_async_reader_rejects_huge_varint_immediately() {
    let mut malicious = BytesMut::new();
    encode_varint(SSH3_CHANNEL_DATA, &mut malicious).unwrap();
    encode_varint(1u64 << 50, &mut malicious).unwrap();

    let mut cursor = std::io::Cursor::new(malicious.to_vec());
    let err = Ssh3ChannelMessage::read_async(&mut cursor)
        .await
        .unwrap_err();
    assert!(matches!(err, OxError::FrameTooLarge { .. }));
}

#[test]
fn channel_header_roundtrip_all_types() {
    let headers = vec![
        Ssh3ChannelHeader {
            conversation_control_stream_id: 0,
            channel_type: Ssh3ChannelType::Session,
            max_packet_size: SSH3_DEFAULT_MAX_PACKET_SIZE,
        },
        Ssh3ChannelHeader {
            conversation_control_stream_id: 4,
            channel_type: Ssh3ChannelType::DirectTcpIp {
                target_host: "10.0.0.5".into(),
                target_port: 8080,
                originator_host: "127.0.0.1".into(),
                originator_port: 54321,
            },
            max_packet_size: 65536,
        },
        Ssh3ChannelHeader {
            conversation_control_stream_id: 8,
            channel_type: Ssh3ChannelType::DirectUdp {
                target_host: "1.1.1.1".into(),
                target_port: 53,
                originator_host: "127.0.0.1".into(),
                originator_port: 40000,
            },
            max_packet_size: 1400,
        },
        Ssh3ChannelHeader {
            conversation_control_stream_id: 12,
            channel_type: Ssh3ChannelType::ForwardedTcpIp {
                connected_host: "0.0.0.0".into(),
                connected_port: 9000,
                originator_host: "192.0.2.1".into(),
                originator_port: 50000,
            },
            max_packet_size: 32768,
        },
        Ssh3ChannelHeader {
            conversation_control_stream_id: 16,
            channel_type: Ssh3ChannelType::ForwardedUdp {
                connected_host: "::".into(),
                connected_port: 51820,
                originator_host: "2001:db8::1".into(),
                originator_port: 51821,
            },
            max_packet_size: 1280,
        },
        Ssh3ChannelHeader {
            conversation_control_stream_id: 20,
            channel_type: Ssh3ChannelType::AuthAgent,
            max_packet_size: 16384,
        },
    ];

    for header in headers {
        let encoded = header.encode_to_bytes().unwrap();
        let mut slice = encoded.as_ref();
        let decoded = Ssh3ChannelHeader::decode(&mut slice).unwrap();
        assert_eq!(decoded, header);
        assert!(slice.is_empty());
    }
}

#[test]
fn channel_messages_roundtrip_all_variants() {
    let messages = vec![
        Ssh3ChannelMessage::Data(Bytes::from_static(b"hello stdout")),
        Ssh3ChannelMessage::ExtendedData {
            data_type: SSH3_EXTENDED_DATA_STDERR,
            data: Bytes::from_static(b"err line\n"),
        },
        Ssh3ChannelMessage::Request {
            want_reply: true,
            request: Ssh3ChannelRequest::PtyReq {
                term: "xterm-256color".into(),
                cols: 120,
                rows: 40,
                pixel_width: 960,
                pixel_height: 640,
                modes: Bytes::from_static(&[0x00]),
            },
        },
        Ssh3ChannelMessage::Request {
            want_reply: true,
            request: Ssh3ChannelRequest::Shell,
        },
        Ssh3ChannelMessage::Request {
            want_reply: true,
            request: Ssh3ChannelRequest::Exec {
                command: "uname -a".into(),
            },
        },
        Ssh3ChannelMessage::Request {
            want_reply: true,
            request: Ssh3ChannelRequest::Subsystem {
                name: "sftp".into(),
            },
        },
        Ssh3ChannelMessage::Request {
            want_reply: false,
            request: Ssh3ChannelRequest::Env {
                name: "LANG".into(),
                value: "en_US.UTF-8".into(),
            },
        },
        Ssh3ChannelMessage::Request {
            want_reply: false,
            request: Ssh3ChannelRequest::WindowChange {
                cols: 160,
                rows: 50,
                pixel_width: 1280,
                pixel_height: 800,
            },
        },
        Ssh3ChannelMessage::Request {
            want_reply: false,
            request: Ssh3ChannelRequest::Signal {
                signal_name: "INT".into(),
            },
        },
        Ssh3ChannelMessage::Request {
            want_reply: false,
            request: Ssh3ChannelRequest::ExitStatus { exit_status: 42 },
        },
        Ssh3ChannelMessage::Request {
            want_reply: false,
            request: Ssh3ChannelRequest::ExitSignal {
                signal_name: "TERM".into(),
                core_dumped: false,
                error_message: "terminated".into(),
                language_tag: "en".into(),
            },
        },
        Ssh3ChannelMessage::Request {
            want_reply: true,
            request: Ssh3ChannelRequest::AuthAgentReq,
        },
    ];

    let mut combined = BytesMut::new();
    for msg in &messages {
        msg.encode(&mut combined).unwrap();
    }
    let mut slice = combined.as_ref();
    for expected in &messages {
        let decoded = Ssh3ChannelMessage::decode(&mut slice).unwrap();
        assert_eq!(&decoded, expected);
    }
    assert!(slice.is_empty());
}

#[test]
fn h3_ssh3_datagram_roundtrip() {
    let raw = encode_h3_ssh3_datagram(3, 44, b"udp-packet").unwrap();
    let (qsid, cid, payload) = decode_h3_ssh3_datagram(&raw).unwrap();
    assert_eq!(qsid, 3);
    assert_eq!(cid, 44);
    assert_eq!(payload.as_ref(), b"udp-packet");
}
