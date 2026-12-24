use super::*;
use crate::wire::{OXSSH_PROTO_VERSION, decode_payload, encode_payload};

#[test]
fn diagnostics_only_identify_the_message_kind() {
    let auth = AuthMethodPayload::Password {
        password: "sensitive".into(),
    };
    assert_eq!(format!("{auth:?}"), "Password");
    let msg = OxMessage::AuthRequest {
        username: "alice".into(),
        method: auth,
    };
    assert_eq!(format!("{msg:?}"), "AuthRequest");
    let grant = BulkSidecarGrantWire {
        handshake_id: [0; 16],
        grant_token: [99; 32],
        max_rx_ram_bytes: 4096,
        max_datagram_bytes: 1200,
    };
    assert!(!format!("{grant:?}").contains("99"));
}

#[test]
fn append_only_extension_variants_roundtrip_and_preserve_existing_tags() {
    let hello = OxMessage::ClientHello {
        version: OXSSH_PROTO_VERSION,
        handshake_id: HandshakeId([0xAB; 16]),
        attempt_idx: 0,
        username: "alice".into(),
        capabilities: Capabilities::client_default(),
        zero_rtt: None,
    };
    let hello_bytes = encode_payload(&hello).expect("encode client hello");
    // Tag 0 must remain ClientHello for strict wire backwards compatibility.
    assert_eq!(hello_bytes[0], 0);
    assert_eq!(
        decode_payload::<OxMessage>(&hello_bytes).expect("decode client hello"),
        hello
    );

    let msgs = vec![
        OxMessage::ExtensionNegotiate {
            extensions: vec![
                oxssh_core::EXT_BULK_TRANSPORT_V1.to_string(),
                oxssh_core::EXT_APP_TRANSPORT_V1.to_string(),
            ],
        },
        OxMessage::ExtensionNegotiateReply {
            supported: vec![oxssh_core::EXT_BULK_TRANSPORT_V1.to_string()],
            bulk_grant: Some(BulkSidecarGrantWire {
                handshake_id: [0x11; 16],
                grant_token: [0x22; 32],
                max_rx_ram_bytes: 16 * 1024 * 1024,
                max_datagram_bytes: 1200,
            }),
        },
        OxMessage::BulkSidecarAuth {
            is_qmux: true,
            group_id: [0x22; 16],
            max_rx_ram_bytes: 16 * 1024 * 1024,
            relay_secret: None,
            handshake_id: [0x11; 16],
            grant_token: [0x22; 32],
            binding_mac: [0x33; 32],
        },
        OxMessage::TrustedRelayOpen {
            transfer_id: 42,
            target_host: "target.internal".into(),
            target_port: 2222,
            ticket: vec![1, 2, 3, 4],
            custody_ram_bytes: 16 * 1024 * 1024,
        },
        OxMessage::TrustedRelayAck {
            accepted: true,
            custody_ram_bytes: 8 * 1024 * 1024,
            message: "ok".into(),
        },
        OxMessage::RichTransportOpen {
            mode: 1,
            max_rx_ram: 16 * 1024 * 1024,
        },
        OxMessage::RichTransportAck {
            accepted: true,
            max_rx_ram: 16 * 1024 * 1024,
            message: String::new(),
        },
    ];

    for msg in msgs {
        let encoded = encode_payload(&msg).expect("encode extension msg");
        let decoded: OxMessage = decode_payload(&encoded).expect("decode extension msg");
        assert_eq!(decoded, msg);
    }
}

#[tokio::test]
async fn negotiated_forward_lease_keeps_its_stream_tag() {
    let request = ForwardLease {
        id: SessionId([1; 16]),
        secret: ResumeSecret([99; 32]),
        generation: 1,
        endpoint: oxssh_core::ForwardEndpoint::Unix("/tmp/fixture.sock".into()),
        kind: LeaseKind::Accepted,
    };
    let mut buf = Vec::new();
    crate::write_forward_lease(&mut buf, &request)
        .await
        .unwrap();
    let last = OxMessage::RichTransportAck {
        accepted: true,
        max_rx_ram: 0,
        message: String::new(),
    };
    assert_eq!(encode_payload(&last).unwrap()[0], 75);
    assert_eq!(buf[4], 76);
    assert_eq!(buf[5..], encode_payload(&request).unwrap());
    assert!(crate::read_message(&mut &buf[..]).await.is_err());
    let crate::StreamHeader::Lease(decoded) =
        crate::read_stream_header(&mut &buf[..]).await.unwrap()
    else {
        panic!()
    };
    assert_eq!(decoded, request);
    assert!(!format!("{decoded:?}").contains("99"));
}

#[tokio::test]
async fn auth_methods_query_and_reply_roundtrip_without_colliding_with_ox_message() {
    let query = crate::AuthMethodsQuery {
        username: "alice".into(),
    };
    let mut q_buf = Vec::new();
    crate::write_auth_methods_query(&mut q_buf, &query)
        .await
        .unwrap();
    assert_eq!(q_buf[4], 77);
    assert!(crate::read_message(&mut &q_buf[..]).await.is_err());
    let crate::AuthFrame::MethodsQuery(decoded_q) =
        crate::read_auth_frame(&mut &q_buf[..]).await.unwrap()
    else {
        panic!("expected MethodsQuery");
    };
    assert_eq!(decoded_q, query);

    let reply = crate::AuthMethodsReply {
        methods: vec!["publickey".into()],
    };
    let mut r_buf = Vec::new();
    crate::write_auth_methods_reply(&mut r_buf, &reply)
        .await
        .unwrap();
    assert_eq!(r_buf[4], 78);
    assert!(crate::read_message(&mut &r_buf[..]).await.is_err());
    let crate::AuthFrame::MethodsReply(decoded_r) =
        crate::read_auth_frame(&mut &r_buf[..]).await.unwrap()
    else {
        panic!("expected MethodsReply");
    };
    assert_eq!(decoded_r, reply);
}

#[tokio::test]
async fn forward_grant_wire_tags_roundtrip_and_redact_secrets() {
    let grant_id = SessionId([0xAA; 16]);
    let grant_secret = ResumeSecret([0x5B; 32]);

    // Tag 79: ForwardGrantCtrl (Mint & Revoke)
    for ctrl in [
        crate::ForwardGrantCtrl::Mint,
        crate::ForwardGrantCtrl::Revoke {
            grant_id,
            grant_secret: grant_secret.clone(),
        },
    ] {
        let mut buf = Vec::new();
        crate::write_forward_grant_ctrl(&mut buf, &ctrl)
            .await
            .unwrap();
        assert_eq!(buf[4], 79);
        assert!(crate::read_message(&mut &buf[..]).await.is_err());
        let crate::StreamHeader::ForwardGrantCtrl(decoded) =
            crate::read_stream_header(&mut &buf[..]).await.unwrap()
        else {
            panic!("expected ForwardGrantCtrl");
        };
        assert_eq!(decoded, ctrl);
    }

    // ForwardGrantReply roundtrip + secret redaction
    let reply = crate::ForwardGrantReply {
        ok: true,
        grant_id: Some(grant_id),
        grant_secret: Some(grant_secret.clone()),
        message: String::new(),
    };
    assert!(!format!("{reply:?}").contains("91"));
    let mut rep_buf = Vec::new();
    crate::write_forward_grant_reply(&mut rep_buf, &reply)
        .await
        .unwrap();
    let decoded_rep = crate::read_forward_grant_reply(&mut &rep_buf[..])
        .await
        .unwrap();
    assert_eq!(decoded_rep, reply);

    // Tag 80: ForwardGrantBind + secret redaction
    let bind = crate::ForwardGrantBind {
        grant_id,
        grant_secret: grant_secret.clone(),
    };
    assert!(!format!("{bind:?}").contains("91"));
    let mut bind_buf = Vec::new();
    crate::write_forward_grant_bind(&mut bind_buf, &bind)
        .await
        .unwrap();
    assert_eq!(bind_buf[4], 80);
    assert!(crate::read_message(&mut &bind_buf[..]).await.is_err());
    let crate::StreamHeader::ForwardGrantBind(decoded_bind) =
        crate::read_stream_header(&mut &bind_buf[..]).await.unwrap()
    else {
        panic!("expected ForwardGrantBind");
    };
    assert_eq!(decoded_bind, bind);

    // Tag 81: AuthFrame::ForwardResume + secret redaction
    let mut auth_buf = Vec::new();
    crate::write_forward_resume_auth(&mut auth_buf, "alice", grant_id, &grant_secret)
        .await
        .unwrap();
    assert_eq!(auth_buf[4], 81);
    assert!(crate::read_message(&mut &auth_buf[..]).await.is_err());
    let frame = crate::read_auth_frame(&mut &auth_buf[..]).await.unwrap();
    assert!(!format!("{frame:?}").contains("91"));
    match frame {
        crate::AuthFrame::ForwardResume {
            username,
            grant_id: decoded_id,
            grant_secret: decoded_secret,
        } => {
            assert_eq!(username, "alice");
            assert_eq!(decoded_id, grant_id);
            assert_eq!(decoded_secret, grant_secret);
        }
        other => panic!("expected ForwardResume, got {other:?}"),
    }
}
