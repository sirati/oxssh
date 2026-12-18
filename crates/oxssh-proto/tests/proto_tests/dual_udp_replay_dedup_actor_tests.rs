use super::*;

#[test]
fn message_roundtrip_and_dos_cap() {
    let msg = OxMessage::ClientHello {
        version: OXSSH_PROTO_VERSION,
        handshake_id: HandshakeId([0xAA; 16]),
        attempt_idx: 1,
        username: "alice".into(),
        capabilities: Capabilities::all(),
        zero_rtt: None,
    };
    let encoded = encode_message(&msg).unwrap();
    let decoded: OxMessage = decode_payload(&encoded[FRAME_HEADER_LEN..]).unwrap();
    assert_eq!(msg, decoded);

    // Malicious huge varint length must fail cleanly without allocating gigabytes.
    let evil_buf = [0x01, 0xff, 0xff, 0xff, 0xff, 0x0f];
    assert!(decode_payload::<String>(&evil_buf).is_err());
}

#[test]
fn zero_rtt_seal_open_and_tamper_rejection() {
    let server_sk = [0x42u8; 32];
    let server_pk =
        *x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(server_sk)).as_bytes();

    let pt = ZeroRttPlaintext {
        handshake_id: HandshakeId([7u8; 16]),
        attempt_idx: 0,
        timestamp_ms: 1_700_000_000_000,
        client_nonce: [9u8; 16],
        username: "bob".into(),
        intent: ZeroRttIntent::ResumeSession {
            session_id: SessionId([1u8; 16]),
            resume_secret: ResumeSecret([2u8; 32]),
            last_acked_offset: 12_345,
        },
    };
    let mut env = seal_zero_rtt(&pt, &server_pk).unwrap();
    let opened = open_zero_rtt(&env, &server_sk).unwrap();
    assert_eq!(opened, pt);

    let mut oversized = env.clone();
    oversized
        .ciphertext
        .resize(oxssh_core::MAX_ZERO_RTT_TOKEN_BYTES + 17, 0);
    assert!(matches!(
        open_zero_rtt(&oversized, &server_sk),
        Err(oxssh_core::OxError::FrameTooLarge { .. })
    ));

    // Tampering attempt_idx in AAD must break authentication.
    env.attempt_idx = 1;
    assert!(open_zero_rtt(&env, &server_sk).is_err());
}

#[tokio::test]
async fn dual_udp_replay_dedup_actor() {
    let replay = ReplayHandle::spawn(30_000, 1024);
    let hid = HandshakeId([0x55; 16]);
    let now = 1_700_000_050_000u64;

    // UDP socket 0 arrives first -> AcceptFirst
    assert_eq!(
        replay
            .check_and_record(hid, 0, now - 100, now)
            .await
            .unwrap(),
        DedupOutcome::AcceptFirst
    );
    // Sibling UDP socket 1 arrives 5ms later -> BenignDuplicate (NOT an attack!)
    assert_eq!(
        replay
            .check_and_record(hid, 1, now - 100, now + 5)
            .await
            .unwrap(),
        DedupOutcome::BenignDuplicate { winning_attempt: 0 }
    );
    // Replay of attempt 0 -> ReplayAttack!
    assert_eq!(
        replay
            .check_and_record(hid, 0, now - 100, now + 10)
            .await
            .unwrap(),
        DedupOutcome::ReplayAttack
    );
    // Replay of attempt 1 -> ReplayAttack!
    assert_eq!(
        replay
            .check_and_record(hid, 1, now - 100, now + 15)
            .await
            .unwrap(),
        DedupOutcome::ReplayAttack
    );
    // Expired timestamp -> ExpiredTimestamp!
    let hid2 = HandshakeId([0x66; 16]);
    assert_eq!(
        replay
            .check_and_record(hid2, 0, now - 60_000, now)
            .await
            .unwrap(),
        DedupOutcome::ExpiredTimestamp
    );
}
