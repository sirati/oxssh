use super::*;

#[tokio::test]
async fn sharded_blinded_tag_unlinkability_full_u8_attempts_and_intent_binding() {
    let host_key = HostKeyPair::generate_ed25519("shard-tag.example").unwrap();
    let client_key = gen_ed25519_key("alice");
    let client_pub_str = client_key.public_key().to_openssh().unwrap();
    let binding = [0x66; 32];

    let pool = ServerChallengePool::spawn(
        &host_key,
        ServerChallengePoolConfig {
            data_dir: None,
            sibling_window: Duration::from_secs(2),
            max_challenges_per_user: 16,
            max_total_challenges: 1024,
            sweep_interval: Duration::from_millis(50),
        },
    )
    .unwrap();

    let issued = pool
        .issue_challenges("alice", client_pub_str, binding, 2)
        .await
        .unwrap();
    let challenge = &issued[0];
    let challenge_revoke = &issued[1];

    let hid = HandshakeId([0x42; 16]);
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

    // Seal attempt 0, attempt 1, and high attempt 200 (plus boundary 255) across the full 0..=255 range!
    let env0 = seal_forward_secret_zero_rtt(
        challenge,
        &host_key.x25519_public_bytes(),
        &binding,
        hid,
        0,
        "alice",
        sig.clone(),
        intent.clone(),
    )
    .unwrap();
    let env1 = seal_forward_secret_zero_rtt(
        challenge,
        &host_key.x25519_public_bytes(),
        &binding,
        hid,
        1,
        "alice",
        sig.clone(),
        intent.clone(),
    )
    .unwrap();
    let env200 = seal_forward_secret_zero_rtt(
        challenge,
        &host_key.x25519_public_bytes(),
        &binding,
        hid,
        200,
        "alice",
        sig.clone(),
        intent.clone(),
    )
    .unwrap();
    let env255 = seal_forward_secret_zero_rtt(
        challenge,
        &host_key.x25519_public_bytes(),
        &binding,
        hid,
        255,
        "alice",
        sig.clone(),
        intent.clone(),
    )
    .unwrap();

    // Compact single-UDP-packet wire size: Ed25519 ResumeSession is 252 B (strictly <= 260 B)!
    assert_eq!(env0.len(), 252);
    assert!(env0.len() <= 260);
    assert_eq!(env1.len(), 252);
    assert_eq!(env200.len(), 252);
    assert_eq!(env255.len(), 252);

    // Simulate post-compromise attacker holding `server_host_priv` opening outer headers of
    // parallel routes 0, 1, and 200: `blinded_tag` MUST be completely different across every route!
    let parsed0 = ForwardSecretZeroRttEnvelope::from_bytes(&env0).unwrap();
    let parsed1 = ForwardSecretZeroRttEnvelope::from_bytes(&env1).unwrap();
    let parsed200 = ForwardSecretZeroRttEnvelope::from_bytes(&env200).unwrap();
    let (shard0, tag0, _) =
        open_forward_secret_zero_rtt_outer(&parsed0, host_key.x25519_secret_bytes()).unwrap();
    let (shard1, tag1, _) =
        open_forward_secret_zero_rtt_outer(&parsed1, host_key.x25519_secret_bytes()).unwrap();
    let (shard200, tag200, _) =
        open_forward_secret_zero_rtt_outer(&parsed200, host_key.x25519_secret_bytes()).unwrap();

    let expected_shard = challenge_shard_id(&challenge.challenge_id);
    assert_eq!(shard0, expected_shard);
    assert_eq!(shard1, expected_shard);
    assert_eq!(shard200, expected_shard);
    assert!(expected_shard < CHALLENGE_SHARD_COUNT);
    assert_ne!(tag0, tag1);
    assert_ne!(tag0, tag200);
    assert_ne!(tag1, tag200);
    assert_eq!(
        tag0,
        compute_blinded_tag(&challenge.challenge_secret, &parsed0.client_eph_x25519_pub)
    );
    assert_eq!(
        tag1,
        compute_blinded_tag(&challenge.challenge_secret, &parsed1.client_eph_x25519_pub)
    );

    // 0, 1, 200, and 255 all succeed as distinct siblings; replaying ANY of them is rejected!
    assert!(matches!(
        pool.verify_envelope(env0.clone()).await.unwrap(),
        ChallengeVerifyOutcome::AcceptPrimary { challenge_id, .. }
            if challenge_id == challenge.challenge_id
    ));
    assert!(matches!(
        pool.verify_envelope(env1.clone()).await.unwrap(),
        ChallengeVerifyOutcome::AcceptSibling { challenge_id, .. }
            if challenge_id == challenge.challenge_id
    ));
    assert!(matches!(
        pool.verify_envelope(env200.clone()).await.unwrap(),
        ChallengeVerifyOutcome::AcceptSibling { challenge_id, .. }
            if challenge_id == challenge.challenge_id
    ));
    assert!(matches!(
        pool.verify_envelope(env255.clone()).await.unwrap(),
        ChallengeVerifyOutcome::AcceptSibling { challenge_id, .. }
            if challenge_id == challenge.challenge_id
    ));
    assert_eq!(
        pool.verify_envelope(env0).await.unwrap(),
        ChallengeVerifyOutcome::ReplayRejected
    );
    assert_eq!(
        pool.verify_envelope(env1).await.unwrap(),
        ChallengeVerifyOutcome::ReplayRejected
    );
    assert_eq!(
        pool.verify_envelope(env200).await.unwrap(),
        ChallengeVerifyOutcome::ReplayRejected
    );
    assert_eq!(
        pool.verify_envelope(env255).await.unwrap(),
        ChallengeVerifyOutcome::ReplayRejected
    );

    // Intent-binding test: swapping `ResumeSession` -> `FreshConnect` OR altering `session_id`
    // with the signature generated for `intent` MUST fail verification!
    let swapped_fresh = ZeroRttIntent::FreshConnect {
        public_key_openssh: String::new(),
        signature_blob: Vec::new(),
        initial_command: Some("evil-cmd".into()),
        pty: None,
    };
    let mut altered_resume = intent.clone();
    if let ZeroRttIntent::ResumeSession {
        ref mut session_id, ..
    } = altered_resume
    {
        session_id.0[0] ^= 0xFF;
    }
    assert!(
        verify_zero_rtt_challenge_proof(
            client_key.public_key(),
            &challenge.challenge_id,
            &hid,
            host_key.fingerprint_sha256(),
            "alice",
            &swapped_fresh,
            &sig,
        )
        .is_err()
    );
    assert!(
        verify_zero_rtt_challenge_proof(
            client_key.public_key(),
            &challenge.challenge_id,
            &hid,
            host_key.fingerprint_sha256(),
            "alice",
            &altered_resume,
            &sig,
        )
        .is_err()
    );

    let env_swapped_fresh = seal_forward_secret_zero_rtt(
        challenge,
        &host_key.x25519_public_bytes(),
        &binding,
        hid,
        2,
        "alice",
        sig.clone(),
        swapped_fresh,
    )
    .unwrap();
    assert_eq!(
        pool.verify_envelope(env_swapped_fresh).await.unwrap(),
        ChallengeVerifyOutcome::InvalidClientSignature
    );

    let env_altered_sid = seal_forward_secret_zero_rtt(
        challenge,
        &host_key.x25519_public_bytes(),
        &binding,
        hid,
        3,
        "alice",
        sig,
        altered_resume,
    )
    .unwrap();
    assert_eq!(
        pool.verify_envelope(env_altered_sid).await.unwrap(),
        ChallengeVerifyOutcome::InvalidClientSignature
    );

    // Revoking the user MUST purge shard entries as well as the records.
    let hid_rev = HandshakeId([0x99; 16]);
    let sig_rev = sign_zero_rtt_challenge_proof(
        &client_key,
        &challenge_revoke.challenge_id,
        &hid_rev,
        host_key.fingerprint_sha256(),
        "alice",
        &intent,
    )
    .unwrap();
    let env_rev = seal_forward_secret_zero_rtt(
        challenge_revoke,
        &host_key.x25519_public_bytes(),
        &binding,
        hid_rev,
        0,
        "alice",
        sig_rev,
        intent,
    )
    .unwrap();
    assert_eq!(pool.revoke_user("alice").await.unwrap(), 2);
    assert_eq!(
        pool.verify_envelope(env_rev).await.unwrap(),
        ChallengeVerifyOutcome::UnknownOrBurned
    );

    pool.shutdown().await.unwrap();
}
