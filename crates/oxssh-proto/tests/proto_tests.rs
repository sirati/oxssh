//! Integration tests for `oxssh-proto`: bounded framing, 0-RTT sealing/unsealing,
//! anti-replay + dual-UDP deduplication, and redundancy envelope.

use oxssh_core::{HandshakeId, ResumeSecret, SessionId};
use oxssh_proto::*;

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
    let server_pk = *x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(server_sk)).as_bytes();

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
    oversized.ciphertext.resize(oxssh_core::MAX_ZERO_RTT_TOKEN_BYTES + 17, 0);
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
        replay.check_and_record(hid, 0, now - 100, now).await.unwrap(),
        DedupOutcome::AcceptFirst
    );
    // Sibling UDP socket 1 arrives 5ms later -> BenignDuplicate (NOT an attack!)
    assert_eq!(
        replay.check_and_record(hid, 1, now - 100, now + 5).await.unwrap(),
        DedupOutcome::BenignDuplicate { winning_attempt: 0 }
    );
    // Replay of attempt 0 -> ReplayAttack!
    assert_eq!(
        replay.check_and_record(hid, 0, now - 100, now + 10).await.unwrap(),
        DedupOutcome::ReplayAttack
    );
    // Replay of attempt 1 -> ReplayAttack!
    assert_eq!(
        replay.check_and_record(hid, 1, now - 100, now + 15).await.unwrap(),
        DedupOutcome::ReplayAttack
    );
    // Expired timestamp -> ExpiredTimestamp!
    let hid2 = HandshakeId([0x66; 16]);
    assert_eq!(
        replay.check_and_record(hid2, 0, now - 60_000, now).await.unwrap(),
        DedupOutcome::ExpiredTimestamp
    );
}

#[test]
fn capabilities_opt_in_defaults_and_extended_messages_roundtrip() {
    let client = Capabilities::client_default();
    let server = Capabilities::all();
    assert!(!client.screen_diff);
    assert!(!client.shell_assist);
    assert!(!client.nested_passthrough);
    assert!(client.multipath);
    assert!(server.screen_diff);
    assert!(server.shell_assist);
    assert!(server.nested_passthrough);

    let negotiated = client.intersect(server);
    assert!(!negotiated.screen_diff);
    assert!(!negotiated.shell_assist);
    assert!(!negotiated.nested_passthrough);
    assert!(negotiated.multipath);

    let samples = vec![
        OxMessage::ScreenDiffFrame {
            offset: 4096,
            generation: 7,
            full_resync: true,
            compressed_zstd: false,
            ansi_diff: b"\x1b[2J\x1b[Hhi".to_vec(),
        },
        OxMessage::ScreenDiffControl {
            enabled: true,
            request_full_resync: true,
        },
        OxMessage::ShellAssistConfig {
            enabled: true,
            nested_passthrough: true,
            max_history: 2000,
        },
        OxMessage::ShellAssistPayload {
            compressed_zstd: false,
            payload: b"{\"kind\":\"history\"}".to_vec(),
        },
        OxMessage::ShellAssistPrefetch {
            prefix: "git ch".into(),
            is_filepath: false,
            max_candidates: 10,
            max_depth: 2,
        },
        OxMessage::MultipathGroupRequest {
            handshake_id: HandshakeId([0x11; 16]),
        },
        OxMessage::MultipathGroupGrant {
            group_id: [0x22; 16],
            group_secret: [0x33; 32],
            primary_path_id: 1,
        },
        OxMessage::MultipathJoin {
            handshake_id: HandshakeId([0x11; 16]),
            group_id: [0x22; 16],
            path_id: 2,
            attempt_idx: 1,
            timestamp_ms: 1_700_000_000_123,
            join_mac: [0x44; 32],
        },
        OxMessage::MultipathJoinAck {
            accepted: true,
            group_id: [0x22; 16],
            path_id: 2,
            active_paths: 2,
            message: "ok".into(),
        },
        OxMessage::MultipathStripe {
            group_id: [0x22; 16],
            stripe_seq: 42,
            stream_id: 3,
            flags: 1,
            payload: b"chunk".to_vec(),
        },
        OxMessage::MultipathStripeAck {
            group_id: [0x22; 16],
            acked_seq: 42,
            missing_seqs: vec![40, 41],
            path_id: 2,
            observed_rtt_us: 8_500,
        },
        OxMessage::ZeroRttDeviceRegister {
            client_device_binding: [0x55; 32],
            requested_count: 16,
        },
        OxMessage::ZeroRttChallengeReplenish {
            host_key_fingerprint: "SHA256:testfp".into(),
            challenges: vec![IssuedChallengeWire {
                challenge_id: [0x66; 16],
                challenge_secret: [0x77; 32],
                server_eph_x25519_pub: [0x88; 32],
            }],
        },
        OxMessage::ZeroRttChallengeHello {
            version: OXSSH_PROTO_VERSION,
            capabilities: Capabilities::client_default(),
            envelope: vec![0x99; 210],
        },
        OxMessage::SystemNotice {
            kind: SystemNoticeKind::Shutdown,
            message: "The system is going down for shutdown/reboot NOW!".into(),
            scheduled_unix_secs: Some(1_800_000_000),
        },
        OxMessage::SystemNotice {
            kind: SystemNoticeKind::Reboot,
            message: "Scheduled reboot in 5 minutes".into(),
            scheduled_unix_secs: Some(1_800_000_300),
        },
        OxMessage::SystemNotice {
            kind: SystemNoticeKind::Sleep,
            message: "The system is going to sleep / hibernate NOW!".into(),
            scheduled_unix_secs: None,
        },
        OxMessage::SystemNotice {
            kind: SystemNoticeKind::Hibernate,
            message: "System entering hibernation".into(),
            scheduled_unix_secs: None,
        },
        OxMessage::SystemNotice {
            kind: SystemNoticeKind::Resume,
            message: "The system has resumed from sleep / hibernate.".into(),
            scheduled_unix_secs: None,
        },
        OxMessage::SystemNotice {
            kind: SystemNoticeKind::Wall,
            message: "Broadcast message from root@host".into(),
            scheduled_unix_secs: None,
        },
        OxMessage::SystemNotice {
            kind: SystemNoticeKind::NoLogin,
            message: "System maintenance in progress".into(),
            scheduled_unix_secs: None,
        },
        OxMessage::SystemNotice {
            kind: SystemNoticeKind::General,
            message: "Scheduled shutdown has been cancelled.".into(),
            scheduled_unix_secs: None,
        },
        OxMessage::SessionHandoff {
            session_id: SessionId([0xaa; 16]),
            direct_udp_port: 49_152,
            direct_tcp_port: 49_153,
            holder_cert_sha256: [0xbb; 32],
        },
        OxMessage::ZeroRttSessionChallengeRequest {
            session_id: SessionId([0xcc; 16]),
            resume_secret: ResumeSecret([0xdd; 32]),
            client_device_binding: [0xee; 32],
            requested_count: 3,
        },
        OxMessage::ZeroRttSessionChallengeReplenish {
            session_id: SessionId([0xcc; 16]),
            host_key_fingerprint: "SHA256:sessionfp".into(),
            server_x25519_pub: [0x12; 32],
            challenges: vec![IssuedChallengeWire {
                challenge_id: [0x34; 16],
                challenge_secret: [0x56; 32],
                server_eph_x25519_pub: [0x78; 32],
            }],
        },
    ];
    for msg in samples {
        let encoded = encode_message(&msg).unwrap();
        let decoded: OxMessage = decode_payload(&encoded[FRAME_HEADER_LEN..]).unwrap();
        assert_eq!(msg, decoded);
    }
}

#[test]
fn replay_cache_preserves_live_entries_under_pressure_and_at_expiry() {
    let mut table = ReplayDedupTable::new(10, 16);
    let id = |i| HandshakeId([i; 16]);
    for i in 0..16 {
        assert_eq!(table.check_and_record(id(i), 0, 10, 0), DedupOutcome::AcceptFirst);
    }
    assert_eq!(table.check_and_record(id(16), 0, 10, 10), DedupOutcome::ReplayAttack);
    assert_eq!(table.check_and_record(id(0), 0, 10, 20), DedupOutcome::ReplayAttack);
    assert_eq!(
        table.check_and_record(id(0), 1, 10, 20),
        DedupOutcome::BenignDuplicate { winning_attempt: 0 }
    );
    assert_eq!(table.check_and_record(id(16), 0, 21, 21), DedupOutcome::AcceptFirst);
    assert_eq!(table.len(), 1);

    // Rewinding time after GC cannot revive the packet accepted at time zero.
    assert_eq!(
        table.check_and_record(id(0), 0, 10, 10),
        DedupOutcome::ExpiredTimestamp
    );
    assert_eq!(table.check_and_record(id(17), 0, 11, 11), DedupOutcome::AcceptFirst);
}

#[test]
fn wire_rejects_noncanonical_lengths_and_truncated_enum_tags() {
    assert!(decode_payload::<String>(&[0x80, 0]).is_err());
    let mut overflow = [0x80; 10];
    overflow[9] = 2;
    assert!(decode_payload::<Vec<u8>>(&overflow).is_err());
    assert!(decode_payload::<Option<bool>>(&[2]).is_err());
    #[derive(serde::Deserialize)]
    enum Tag {
        First,
    }
    assert!(decode_payload::<Tag>(&[0x80, 0x80, 0x80, 0x80, 0x10]).is_err());
    assert!(decode_payload::<Tag>(&[0]).is_ok());
    let valid = "x".repeat(128);
    assert_eq!(decode_payload::<String>(&encode_payload(&valid).unwrap()).unwrap(), valid);
}
