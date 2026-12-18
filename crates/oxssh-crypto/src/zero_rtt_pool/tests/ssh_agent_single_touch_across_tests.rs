use super::*;

#[tokio::test]
async fn ssh_agent_single_touch_across_three_parallel_routes_and_ecdsa_rsa_support() {
    use aws_lc_rs::encoding::AsBigEndian;
    use aws_lc_rs::signature::{
        ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair as AwsEcdsaKeyPair, KeyPair as AwsKeyPair,
    };
    use ssh_key::private::{EcdsaKeypair, EcdsaPrivateKey, RsaKeypair};
    use ssh_key::public::EcdsaPublicKey;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let host_key = HostKeyPair::generate_ed25519("agent.example").unwrap();
    let dir = unique_temp_dir("agent-single-touch");

    // Test 1: ECDSA P-256 key via Plain vault + ssh-agent closure (signs ONCE for 3 parallel routes!)
    let aws_p256 = AwsEcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let priv256: [u8; 32] = aws_p256
        .private_key()
        .as_be_bytes()
        .unwrap()
        .as_ref()
        .try_into()
        .unwrap();
    let pub256 = match EcdsaPublicKey::from_sec1_bytes(aws_p256.public_key().as_ref()).unwrap() {
        EcdsaPublicKey::NistP256(p) => p,
        _ => unreachable!(),
    };
    let ec_key = PrivateKey::new(
        KeypairData::Ecdsa(EcdsaKeypair::NistP256 {
            public: pub256,
            private: EcdsaPrivateKey::from(priv256),
        }),
        "ecdsa-agent",
    )
    .unwrap();

    let pool = ServerChallengePool::spawn(&host_key, ServerChallengePoolConfig::default()).unwrap();
    let mut vault = ClientChallengeVault::open_default(&dir).unwrap();
    let binding = vault.device_binding_for_host(host_key.fingerprint_sha256());

    let issued = pool
        .issue_challenges(
            "alice",
            ec_key.public_key().to_openssh().unwrap(),
            binding,
            2,
        )
        .await
        .unwrap();
    vault
        .store_challenges_plain(
            host_key.fingerprint_sha256(),
            host_key.x25519_public_bytes(),
            issued,
            16,
        )
        .unwrap();

    // Simulate locked agent (signing returns error) -> challenge preserved, 0-RTT aborted!
    assert!(
        vault
            .pop_and_seal_spearheads_with_signer(
                host_key.fingerprint_sha256(),
                "alice",
                &sample_resume_intent(),
                3,
                None,
                |_, _, _, _, _| Err(OxError::AuthFailed("1Password locked".into())),
            )
            .is_err()
    );
    assert_eq!(vault.unused_count(host_key.fingerprint_sha256()), 2);

    // Unlocked agent signs ONCE for all 3 parallel routes!
    let sign_calls = AtomicUsize::new(0);
    let batch = vault
        .pop_and_seal_spearheads_with_signer(
            host_key.fingerprint_sha256(),
            "alice",
            &sample_resume_intent(),
            3,
            None,
            |cid, hid, fp, user, intent| {
                sign_calls.fetch_add(1, Ordering::SeqCst);
                sign_zero_rtt_challenge_proof(&ec_key, cid, hid, fp, user, intent)
            },
        )
        .unwrap()
        .unwrap();
    assert_eq!(sign_calls.load(Ordering::SeqCst), 1);
    assert_eq!(batch.envelopes.len(), 3);
    assert!(batch.envelopes[0].len() <= 380);

    assert!(matches!(
        pool.verify_envelope(batch.envelopes[0].clone())
            .await
            .unwrap(),
        ChallengeVerifyOutcome::AcceptPrimary { .. }
    ));
    assert!(matches!(
        pool.verify_envelope(batch.envelopes[1].clone())
            .await
            .unwrap(),
        ChallengeVerifyOutcome::AcceptSibling { .. }
    ));
    assert!(matches!(
        pool.verify_envelope(batch.envelopes[2].clone())
            .await
            .unwrap(),
        ChallengeVerifyOutcome::AcceptSibling { .. }
    ));

    // Test 2: RSA-2048 live SSH signature fits comfortably under MAX_ZERO_RTT_ENVELOPE_BYTES (768 B)!
    let mut rng = UnwrapErr(SysRng);
    let rsa_kp = RsaKeypair::random(&mut rng, 2048).unwrap();
    let rsa_key = PrivateKey::new(KeypairData::Rsa(rsa_kp), "rsa2048").unwrap();
    let rsa_issued = pool
        .issue_challenges(
            "bob",
            rsa_key.public_key().to_openssh().unwrap(),
            binding,
            1,
        )
        .await
        .unwrap();
    let rsa_hid = HandshakeId([0x77; 16]);
    let rsa_sig = sign_zero_rtt_challenge_proof(
        &rsa_key,
        &rsa_issued[0].challenge_id,
        &rsa_hid,
        host_key.fingerprint_sha256(),
        "bob",
        &sample_resume_intent(),
    )
    .unwrap();
    assert_eq!(rsa_sig.len(), 256);
    let rsa_env = seal_forward_secret_zero_rtt(
        &rsa_issued[0],
        &host_key.x25519_public_bytes(),
        &binding,
        rsa_hid,
        0,
        "bob",
        rsa_sig,
        sample_resume_intent(),
    )
    .unwrap();
    assert!(rsa_env.len() <= MAX_ZERO_RTT_ENVELOPE_BYTES);
    assert!(matches!(
        pool.verify_envelope(rsa_env).await.unwrap(),
        ChallengeVerifyOutcome::AcceptPrimary { .. }
    ));

    pool.shutdown().await.unwrap();
    let _ = fs::remove_dir_all(&dir);
}
