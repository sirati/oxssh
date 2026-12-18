use super::*;

#[test]
fn ed25519_resume_envelope_fits_well_under_380_bytes_and_single_udp_packet() {
    let host_key = HostKeyPair::generate_ed25519("srv").unwrap();
    let client_key = gen_ed25519_key("alice@laptop");
    let (_, server_eph_pub) = generate_x25519_keypair().unwrap();

    let challenge = IssuedChallenge {
        challenge_id: [0xAA; 16],
        challenge_secret: [0xBB; 32],
        server_eph_x25519_pub: server_eph_pub,
    };
    let hid = HandshakeId([0xCC; 16]);
    let device_binding = [0xDD; 32];
    let intent = sample_resume_intent();
    let sig = sign_zero_rtt_challenge_proof(
        &client_key,
        &challenge.challenge_id,
        &hid,
        host_key.fingerprint_sha256(),
        "alice",
        &intent,
    )
    .unwrap();
    assert_eq!(sig.len(), 64, "Ed25519 compact signature must be 64 bytes");

    let encoded = seal_forward_secret_zero_rtt(
        &challenge,
        &host_key.x25519_public_bytes(),
        &device_binding,
        hid,
        0,
        "alice",
        sig,
        intent,
    )
    .unwrap();

    assert_eq!(
        encoded.len(),
        252,
        "Ed25519 ResumeSession envelope size should be compact (252 B)"
    );
    assert!(
        encoded.len() <= 260,
        "expected Ed25519 ResumeSession envelope <= 260 bytes, got {} bytes",
        encoded.len()
    );
    assert!(encoded.len() <= MAX_ZERO_RTT_ENVELOPE_BYTES);
}

#[test]
fn ed25519_challenge_encryption_rejects_wrong_client_key() {
    let client_a = gen_ed25519_key("alice-a");
    let client_b = gen_ed25519_key("mallory-b");
    let secret = [0x7Au8; 32];

    let pub_a = client_a.public_key().key_data().ed25519().unwrap().as_ref();
    let priv_a = client_a.key_data().ed25519().unwrap().private.as_ref();
    let priv_b = client_b.key_data().ed25519().unwrap().private.as_ref();

    let sealed = seal_challenge_for_client_ed25519(&secret, pub_a).unwrap();

    // Correct client key A decrypts cleanly.
    let opened = unseal_challenge_with_client_ed25519(&sealed, priv_a).unwrap();
    assert_eq!(&*opened, &secret);

    // Wrong client key B MUST fail decryption!
    assert!(unseal_challenge_with_client_ed25519(&sealed, priv_b).is_err());

    // Tampered ciphertext MUST fail authentication!
    let mut tampered = sealed.clone();
    tampered.ciphertext[0] ^= 0x01;
    assert!(unseal_challenge_with_client_ed25519(&tampered, priv_a).is_err());
}
