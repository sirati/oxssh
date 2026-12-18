use super::*;
use bytes::Bytes;
use oxbulk_core::{BulkDatagramHeader, FLAG_IS_E2E_ENCRYPTED};

#[tokio::test]
async fn bulk_sidecar_registry_rejects_expired_and_disconnected_grants() {
    for ttl in [Duration::ZERO, DEFAULT_BULK_GRANT_TTL] {
        let reg = BulkSidecarRegistry::spawn_with_ttl(ttl);
        let (shutdown, rx) = tokio::sync::watch::channel(false);
        let grant = reg
            .issue_grant(
                Duration::from_millis(350),
                rx,
                OxConnectionId(42),
                [1; 16],
                [2; 32],
                "alice".into(),
                "127.0.0.1:42".parse().unwrap(),
                1 << 20,
                1200,
            )
            .await
            .unwrap();
        if !ttl.is_zero() {
            shutdown.send(true).unwrap();
        }
        let mac =
            compute_bulk_binding_mac(&[2; 32], &[3; 32], &grant.handshake_id, &grant.grant_token);
        assert!(
            reg.verify_and_consume(grant.handshake_id, grant.grant_token, [3; 32], mac,)
                .await
                .is_none()
        );
    }
}

#[tokio::test]
async fn bulk_sidecar_registry_verifies_single_use_and_rejects_tamper_or_replay() {
    let reg = BulkSidecarRegistry::spawn();
    let conn_id = OxConnectionId(7);
    let handshake_id = [0x42u8; 16];
    let exporter_main = [0x11u8; 32];
    let exporter_sidecar = [0x22u8; 32];
    let peer: SocketAddr = "127.0.0.1:44444".parse().unwrap();

    let (_shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let grant = reg
        .issue_grant(
            Duration::from_millis(350),
            shutdown_rx,
            conn_id,
            handshake_id,
            exporter_main,
            "alice".into(),
            peer,
            16 * 1024 * 1024,
            1200,
        )
        .await
        .expect("issue grant");

    let mac = compute_bulk_binding_mac(
        &exporter_main,
        &exporter_sidecar,
        &grant.handshake_id,
        &grant.grant_token,
    );

    // Wrong MAC must fail without consuming grant.
    let mut bad_mac = mac;
    bad_mac[0] ^= 0x01;
    assert!(
        reg.verify_and_consume(
            grant.handshake_id,
            grant.grant_token,
            exporter_sidecar,
            bad_mac
        )
        .await
        .is_none()
    );

    // Valid MAC succeeds once.
    let ok = reg
        .verify_and_consume(grant.handshake_id, grant.grant_token, exporter_sidecar, mac)
        .await
        .expect("valid grant must verify");
    assert_eq!(ok.conn_id, conn_id);
    assert_eq!(ok.username, "alice");
    assert_eq!(ok.max_rx_ram_bytes, 16 * 1024 * 1024);

    // Replay of the same grant token must be rejected.
    assert!(
        reg.verify_and_consume(grant.handshake_id, grant.grant_token, exporter_sidecar, mac)
            .await
            .is_none()
    );
}

#[test]
fn trusted_relay_ticket_and_e2e_tamper_detection() {
    let secret = [0x99u8; 32];
    let ticket = TrustedRelayTicket::issue(&secret, 55, "target.internal", 2222, 10_000);
    let raw = ticket.encode();
    let decoded = TrustedRelayTicket::decode(&raw).expect("decode ticket");
    assert!(decoded.verify(&secret, "target.internal", 2222, 9_999));
    assert!(!decoded.verify(&secret, "target.internal", 2222, 10_001));
    assert!(!decoded.verify(&secret, "evil.internal", 2222, 9_999));

    // Simulate A -> B (custody) -> C with E2E Encrypt-then-Code + 1-bit tamper by relay B.
    let cipher = E2eChunkCipher::from_exporter_secret(&[0x55u8; 32], 55);
    let plaintext = b"nix-store-nar-chunk-payload-verified-e2e";
    let header = BulkDatagramHeader {
        transfer_id: 55,
        object_id: 1,
        chunk_id: 0,
        path_tx_seq: 1,
        send_time_us: 100,
        flags: FLAG_IS_E2E_ENCRYPTED,
        gen_id: 0,
        reserved: 0,
    };
    let ct = cipher
        .encrypt_chunk(1, 0, plaintext.len() as u32, header.flags, plaintext)
        .expect("encrypt");

    // Custody relay B stores opaque ciphertext and forwards it verbatim.
    let mut relay =
        RelayCustodyEngine::new(relay_config(55, 4 * 1024 * 1024, 10_000, false)).unwrap();
    let outcome = relay
        .handle_upstream_datagram(1000, 0, &header, None, ct.clone())
        .unwrap();
    assert!(relay_outcome_accepted(&outcome));

    // Untampered ciphertext decrypts identically at C.
    let cipher = E2eChunkCipher::from_exporter_secret(&[0x55u8; 32], 55);
    let pt = verify_and_decrypt_relayed_chunk(&cipher, &header, &ct).expect("decrypt");
    assert_eq!(pt.as_ref(), plaintext);

    // 1-bit modification by relay B is caught immediately by Poly1305 AEAD.
    let mut tampered = ct.to_vec();
    tampered[4] ^= 0x80;
    let err = verify_and_decrypt_relayed_chunk(&cipher, &header, &Bytes::from(tampered))
        .expect_err("tampered ciphertext must fail AEAD");
    assert!(matches!(err, OxError::Crypto(_)));
}
