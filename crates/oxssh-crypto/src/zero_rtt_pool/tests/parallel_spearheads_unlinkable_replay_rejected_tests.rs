use super::*;

#[tokio::test]
async fn parallel_spearheads_unlinkable_replay_rejected_and_mandatory_live_ssh_sig() {
    let host_key = HostKeyPair::generate_ed25519("srv.example").unwrap();
    let client_key = gen_ed25519_key("alice@laptop");
    let wrong_client_key = gen_ed25519_key("attacker@evil");
    let client_pub_str = client_key.public_key().to_openssh().unwrap();

    let client_dir = unique_temp_dir("client-parallel");
    let pool = ServerChallengePool::spawn(
        &host_key,
        ServerChallengePoolConfig {
            data_dir: None,
            sibling_window: Duration::from_millis(500),
            max_challenges_per_user: 16,
            max_total_challenges: 1024,
            sweep_interval: Duration::from_millis(50),
        },
    )
    .unwrap();

    let mut vault = ClientChallengeVault::open_or_create(
        &client_dir,
        Arc::new(LocalFileSealer::open_or_create(&client_dir).unwrap()),
    )
    .unwrap();
    let binding = vault.device_binding_for_host(host_key.fingerprint_sha256());

    let issued = pool
        .issue_challenges("alice", client_pub_str.clone(), binding, 4)
        .await
        .unwrap();
    assert_eq!(issued.len(), 4);

    // Even if an attacker steals `challenge_secret` + `challenge_id`, forging or omitting
    // `ssh_signature` without possessing `client_key` MUST be rejected!
    let stolen_challenge = issued[3].clone();
    let fake_hid = HandshakeId([0x44; 16]);
    let forged_sig = sign_zero_rtt_challenge_proof(
        &wrong_client_key,
        &stolen_challenge.challenge_id,
        &fake_hid,
        host_key.fingerprint_sha256(),
        "alice",
        &sample_resume_intent(),
    )
    .unwrap();
    let forged_env = seal_forward_secret_zero_rtt(
        &stolen_challenge,
        &host_key.x25519_public_bytes(),
        &binding,
        fake_hid,
        0,
        "alice",
        forged_sig,
        sample_resume_intent(),
    )
    .unwrap();
    assert_eq!(
        pool.verify_envelope(forged_env).await.unwrap(),
        ChallengeVerifyOutcome::InvalidClientSignature
    );
    // Empty signature rejected at seal time AND if hand-crafted with garbage sig bytes:
    let garbage_env = seal_forward_secret_zero_rtt(
        &stolen_challenge,
        &host_key.x25519_public_bytes(),
        &binding,
        fake_hid,
        0,
        "alice",
        vec![0xFF; 64],
        sample_resume_intent(),
    )
    .unwrap();
    assert_eq!(
        pool.verify_envelope(garbage_env).await.unwrap(),
        ChallengeVerifyOutcome::InvalidClientSignature
    );

    // Store the issued challenges encrypted to Client's Ed25519 public key in the client vault!
    let ed_pub = client_key
        .public_key()
        .key_data()
        .ed25519()
        .unwrap()
        .as_ref();
    vault
        .store_challenges_encrypted_ed25519(
            host_key.fingerprint_sha256(),
            host_key.x25519_public_bytes(),
            issued,
            ed_pub,
            16,
        )
        .unwrap();
    assert_eq!(vault.unused_count(host_key.fingerprint_sha256()), 4);

    // Trying to pop with the wrong client key MUST fail and preserve the unused pool.
    assert!(
        vault
            .pop_and_seal_spearheads_with_key(
                host_key.fingerprint_sha256(),
                "alice",
                &sample_resume_intent(),
                2,
                &wrong_client_key,
            )
            .is_err()
    );
    assert_eq!(vault.unused_count(host_key.fingerprint_sha256()), 4);

    // Legitimate client pops ONE challenge and seals 2 parallel spearheads (UDP0 + UDP1)
    // with ONE live SSH signature!
    let batch = vault
        .pop_and_seal_spearheads_with_key(
            host_key.fingerprint_sha256(),
            "alice",
            &sample_resume_intent(),
            2,
            &client_key,
        )
        .unwrap()
        .unwrap();
    assert_eq!(batch.envelopes.len(), 2);
    assert_eq!(batch.remaining_challenges, 3);
    assert_eq!(vault.unused_count(host_key.fingerprint_sha256()), 3);

    // Verify vault persisted removal immediately (reloading vault has 3, not 4!).
    let reloaded_vault = ClientChallengeVault::open_or_create(
        &client_dir,
        Arc::new(LocalFileSealer::open_or_create(&client_dir).unwrap()),
    )
    .unwrap();
    assert_eq!(
        reloaded_vault.unused_count(host_key.fingerprint_sha256()),
        3
    );

    // Both spearhead packets MUST be completely different on the wire (unlinkable!).
    assert_ne!(batch.envelopes[0], batch.envelopes[1]);
    assert_ne!(&batch.envelopes[0][1..33], &batch.envelopes[1][1..33]); // different eph_pk
    assert_ne!(&batch.envelopes[0][33..59], &batch.envelopes[1][33..59]); // different outer_ct
    assert!(batch.envelopes[0].len() <= 260);
    assert!(batch.envelopes[1].len() <= 260);

    // Attempt 0 arrives first -> AcceptPrimary!
    let res0 = pool
        .verify_envelope(batch.envelopes[0].clone())
        .await
        .unwrap();
    assert!(matches!(
        res0,
        ChallengeVerifyOutcome::AcceptPrimary {
            ref username,
            ref ssh_pubkey_fingerprint,
            ..
        } if username == "alice" && ssh_pubkey_fingerprint == &ssh_fingerprint_sha256(client_key.public_key())
    ));

    // Attempt 1 arrives within sibling_window -> AcceptSibling!
    let res1 = pool
        .verify_envelope(batch.envelopes[1].clone())
        .await
        .unwrap();
    assert!(matches!(
        res1,
        ChallengeVerifyOutcome::AcceptSibling {
            ref username,
            ..
        } if username == "alice"
    ));

    // Replaying attempt 0 OR attempt 1 MUST be 100% ReplayRejected!
    assert_eq!(
        pool.verify_envelope(batch.envelopes[0].clone())
            .await
            .unwrap(),
        ChallengeVerifyOutcome::ReplayRejected
    );
    assert_eq!(
        pool.verify_envelope(batch.envelopes[1].clone())
            .await
            .unwrap(),
        ChallengeVerifyOutcome::ReplayRejected
    );

    // Using a DIFFERENT handshake_id against the same claimed challenge MUST be ReplayRejected!
    let other_hid = HandshakeId([0xEE; 16]);
    let other_sig = sign_zero_rtt_challenge_proof(
        &client_key,
        &batch.challenge_id,
        &other_hid,
        host_key.fingerprint_sha256(),
        "alice",
        &sample_resume_intent(),
    )
    .unwrap();
    // We don't even have the secret in vault anymore, verify using a second challenge with
    // explicit different handshake_id:
    let issued2 = pool
        .issue_challenges("alice", client_pub_str, binding, 1)
        .await
        .unwrap();
    let c2 = &issued2[0];
    let hid_a = HandshakeId([0x10; 16]);
    let hid_b = HandshakeId([0x20; 16]);
    let sig_a = sign_zero_rtt_challenge_proof(
        &client_key,
        &c2.challenge_id,
        &hid_a,
        host_key.fingerprint_sha256(),
        "alice",
        &sample_resume_intent(),
    )
    .unwrap();
    let sig_b = sign_zero_rtt_challenge_proof(
        &client_key,
        &c2.challenge_id,
        &hid_b,
        host_key.fingerprint_sha256(),
        "alice",
        &sample_resume_intent(),
    )
    .unwrap();
    let env_a = seal_forward_secret_zero_rtt(
        c2,
        &host_key.x25519_public_bytes(),
        &binding,
        hid_a,
        0,
        "alice",
        sig_a,
        sample_resume_intent(),
    )
    .unwrap();
    let env_b = seal_forward_secret_zero_rtt(
        c2,
        &host_key.x25519_public_bytes(),
        &binding,
        hid_b,
        1,
        "alice",
        sig_b,
        sample_resume_intent(),
    )
    .unwrap();
    assert!(matches!(
        pool.verify_envelope(env_a).await.unwrap(),
        ChallengeVerifyOutcome::AcceptPrimary { .. }
    ));
    assert_eq!(
        pool.verify_envelope(env_b).await.unwrap(),
        ChallengeVerifyOutcome::ReplayRejected
    );

    let _ = other_sig;
    pool.shutdown().await.unwrap();
    let _ = fs::remove_dir_all(&client_dir);
}
