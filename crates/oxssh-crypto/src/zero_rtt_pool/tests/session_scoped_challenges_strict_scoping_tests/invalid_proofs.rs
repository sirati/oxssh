use super::*;

pub(super) async fn check(
    pool: &ServerChallengePoolHandle,
    c_a0: &IssuedChallenge,
    host_key: &HostKeyPair,
    client_pub_str: String,
    binding: &[u8; 32],
    (sid_a, sid_b): (SessionId, SessionId),
    secret_a: &ResumeSecret,
) {
    // 1. HARD-REJECT FreshConnect with a session-scoped challenge -> InvalidEnvelope (and challenge stays unused!).
    let fresh_hid = HandshakeId([0x10; 16]);
    let fresh_intent = ZeroRttIntent::FreshConnect {
        public_key_openssh: client_pub_str,
        signature_blob: vec![0xAA; 64],
        initial_command: Some("id".into()),
        pty: None,
    };
    let fresh_proof = compute_session_reconnect_proof(
        secret_a,
        &c_a0.challenge_id,
        &fresh_hid,
        host_key.fingerprint_sha256(),
        "alice",
        &fresh_intent,
    )
    .unwrap();
    let env_fresh = seal_forward_secret_zero_rtt(
        c_a0,
        &host_key.x25519_public_bytes(),
        binding,
        fresh_hid,
        0,
        "alice",
        fresh_proof.to_vec(),
        fresh_intent,
    )
    .unwrap();
    assert_eq!(
        pool.verify_envelope(env_fresh).await.unwrap(),
        ChallengeVerifyOutcome::InvalidEnvelope
    );

    // 2. HARD-REJECT ResumeSession targeting DIFFERENT session_id -> InvalidEnvelope!
    let wrong_sid_hid = HandshakeId([0x11; 16]);
    let wrong_sid_intent = ZeroRttIntent::ResumeSession {
        session_id: sid_b,
        resume_secret: secret_a.clone(),
        last_acked_offset: 0,
    };
    let wrong_sid_proof = compute_session_reconnect_proof(
        secret_a,
        &c_a0.challenge_id,
        &wrong_sid_hid,
        host_key.fingerprint_sha256(),
        "alice",
        &wrong_sid_intent,
    )
    .unwrap();
    let env_wrong_sid = seal_forward_secret_zero_rtt(
        c_a0,
        &host_key.x25519_public_bytes(),
        binding,
        wrong_sid_hid,
        0,
        "alice",
        wrong_sid_proof.to_vec(),
        wrong_sid_intent,
    )
    .unwrap();
    assert_eq!(
        pool.verify_envelope(env_wrong_sid).await.unwrap(),
        ChallengeVerifyOutcome::InvalidEnvelope
    );

    // 3. HARD-REJECT wrong resume_secret!
    let wrong_sec_hid = HandshakeId([0x12; 16]);
    let wrong_secret = ResumeSecret([0xFF; 32]);
    let wrong_sec_intent = ZeroRttIntent::ResumeSession {
        session_id: sid_a,
        resume_secret: wrong_secret.clone(),
        last_acked_offset: 0,
    };
    let wrong_sec_proof = compute_session_reconnect_proof(
        &wrong_secret,
        &c_a0.challenge_id,
        &wrong_sec_hid,
        host_key.fingerprint_sha256(),
        "alice",
        &wrong_sec_intent,
    )
    .unwrap();
    let env_wrong_sec = seal_forward_secret_zero_rtt(
        c_a0,
        &host_key.x25519_public_bytes(),
        binding,
        wrong_sec_hid,
        0,
        "alice",
        wrong_sec_proof.to_vec(),
        wrong_sec_intent,
    )
    .unwrap();
    assert_eq!(
        pool.verify_envelope(env_wrong_sec).await.unwrap(),
        ChallengeVerifyOutcome::InvalidClientSignature
    );

    // 4. HARD-REJECT tampered session_proof!
    let tamper_hid = HandshakeId([0x13; 16]);
    let good_intent = ZeroRttIntent::ResumeSession {
        session_id: sid_a,
        resume_secret: secret_a.clone(),
        last_acked_offset: 0,
    };
    let mut tampered_proof = compute_session_reconnect_proof(
        secret_a,
        &c_a0.challenge_id,
        &tamper_hid,
        host_key.fingerprint_sha256(),
        "alice",
        &good_intent,
    )
    .unwrap();
    tampered_proof[0] ^= 0x80;
    let env_tampered = seal_forward_secret_zero_rtt(
        c_a0,
        &host_key.x25519_public_bytes(),
        binding,
        tamper_hid,
        0,
        "alice",
        tampered_proof.to_vec(),
        good_intent,
    )
    .unwrap();
    assert_eq!(
        pool.verify_envelope(env_tampered).await.unwrap(),
        ChallengeVerifyOutcome::InvalidClientSignature
    );
}
