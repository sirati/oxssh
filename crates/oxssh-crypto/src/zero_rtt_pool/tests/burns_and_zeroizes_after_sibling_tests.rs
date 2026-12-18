use super::*;

#[tokio::test]
async fn burns_and_zeroizes_after_sibling_window_providing_flight0_forward_secrecy() {
    let host_key = HostKeyPair::generate_ed25519("fs.example").unwrap();
    let client_key = gen_ed25519_key("alice");
    let client_pub_str = client_key.public_key().to_openssh().unwrap();
    let binding = [0x33; 32];

    let pool = ServerChallengePool::spawn(
        &host_key,
        ServerChallengePoolConfig {
            data_dir: None,
            sibling_window: Duration::from_millis(120),
            max_challenges_per_user: 16,
            max_total_challenges: 1024,
            sweep_interval: Duration::from_millis(30),
        },
    )
    .unwrap();

    let issued = pool
        .issue_challenges("alice", client_pub_str, binding, 2)
        .await
        .unwrap();
    let c_used = &issued[0];
    let c_unused = &issued[1];

    let hid = HandshakeId([0x99; 16]);
    let sig = sign_zero_rtt_challenge_proof(
        &client_key,
        &c_used.challenge_id,
        &hid,
        host_key.fingerprint_sha256(),
        "alice",
        &sample_resume_intent(),
    )
    .unwrap();
    let env0 = seal_forward_secret_zero_rtt(
        c_used,
        &host_key.x25519_public_bytes(),
        &binding,
        hid,
        0,
        "alice",
        sig.clone(),
        sample_resume_intent(),
    )
    .unwrap();
    let env1_late = seal_forward_secret_zero_rtt(
        c_used,
        &host_key.x25519_public_bytes(),
        &binding,
        hid,
        1,
        "alice",
        sig,
        sample_resume_intent(),
    )
    .unwrap();

    // Primary accepted immediately.
    assert!(matches!(
        pool.verify_envelope(env0.clone()).await.unwrap(),
        ChallengeVerifyOutcome::AcceptPrimary { .. }
    ));

    // Wait past sibling_window + sweep so the claimed challenge is permanently burned & zeroized.
    tokio::time::sleep(Duration::from_millis(220)).await;

    // Late sibling attempt MUST fail as UnknownOrBurned!
    assert_eq!(
        pool.verify_envelope(env1_late).await.unwrap(),
        ChallengeVerifyOutcome::UnknownOrBurned
    );

    let stats = pool.stats().await.unwrap();
    assert_eq!(stats.claimed_count, 0);
    assert_eq!(stats.unused_count, 1);
    assert_eq!(stats.total_burned, 1);

    // Flight-0 Forward Secrecy check: even with the server's static host private key,
    // an adversary who recorded `env0` can open ONLY `(shard_id, blinded_tag)` (not
    // `challenge_id`, and unlinkable across parallel routes), and CANNOT decrypt the
    // inner body without the burned `server_eph_x25519_priv`!
    let parsed = ForwardSecretZeroRttEnvelope::from_bytes(&env0).unwrap();
    let (opened_shard, opened_tag, dh_static) =
        open_forward_secret_zero_rtt_outer(&parsed, host_key.x25519_secret_bytes()).unwrap();
    assert_eq!(opened_shard, challenge_shard_id(&c_used.challenge_id));
    assert_eq!(
        opened_tag,
        compute_blinded_tag(&c_used.challenge_secret, &parsed.client_eph_x25519_pub)
    );
    let wrong_eph_priv = [0x01; 32];
    assert!(
        open_forward_secret_zero_rtt_inner(
            &parsed,
            &dh_static,
            &wrong_eph_priv,
            &c_used.challenge_secret
        )
        .is_err()
    );

    // Zero-clock-timeout check: the UNUSED second challenge is STILL completely valid even
    // after multiple sibling windows elapsed!
    let hid2 = HandshakeId([0xAB; 16]);
    let sig2 = sign_zero_rtt_challenge_proof(
        &client_key,
        &c_unused.challenge_id,
        &hid2,
        host_key.fingerprint_sha256(),
        "alice",
        &sample_resume_intent(),
    )
    .unwrap();
    let env_unused = seal_forward_secret_zero_rtt(
        c_unused,
        &host_key.x25519_public_bytes(),
        &binding,
        hid2,
        0,
        "alice",
        sig2,
        sample_resume_intent(),
    )
    .unwrap();
    assert!(matches!(
        pool.verify_envelope(env_unused).await.unwrap(),
        ChallengeVerifyOutcome::AcceptPrimary { .. }
    ));

    pool.shutdown().await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn failed_vault_commit_never_accepts_primary_or_sibling() {
    let dir = unique_temp_dir("burn-failure");
    let host = HostKeyPair::generate_ed25519("host").unwrap();
    let key = gen_ed25519_key("alice");
    let cfg = ServerChallengePoolConfig {
        data_dir: Some(dir.clone()),
        ..ServerChallengePoolConfig::default()
    };
    let pool = ServerChallengePool::spawn(&host, cfg.clone()).unwrap();
    let binding = [4; 32];
    let issued = pool
        .issue_challenges("alice", key.public_key().to_openssh().unwrap(), binding, 2)
        .await
        .unwrap();
    assert!(ServerChallengePool::spawn(&host, cfg.clone()).is_err());
    let hid = HandshakeId([9; 16]);
    let seal = |intent, attempt| {
        let sig = sign_zero_rtt_challenge_proof(
            &key,
            &issued[0].challenge_id,
            &hid,
            host.fingerprint_sha256(),
            "alice",
            &intent,
        )
        .unwrap();
        seal_forward_secret_zero_rtt(
            &issued[0],
            &host.x25519_public_bytes(),
            &binding,
            hid,
            attempt,
            "alice",
            sig,
            intent,
        )
        .unwrap()
    };
    let conflicting = ZeroRttIntent::FreshConnect {
        public_key_openssh: gen_ed25519_key("other").public_key().to_openssh().unwrap(),
        signature_blob: Vec::new(),
        initial_command: None,
        pty: None,
    };
    assert_eq!(
        pool.verify_envelope(seal(conflicting, 0)).await.unwrap(),
        ChallengeVerifyOutcome::InvalidEnvelope
    );
    assert_eq!(pool.stats().await.unwrap().unused_count, 2);

    // A directory at the destination forces rename to fail even when running as root.
    let path = dir.join(SERVER_CHALLENGE_VAULT_FILENAME);
    let saved = dir.join("saved");
    fs::rename(&path, &saved).unwrap();
    fs::create_dir(&path).unwrap();
    assert!(
        pool.verify_envelope(seal(sample_resume_intent(), 0))
            .await
            .is_err()
    );
    assert_eq!(
        pool.verify_envelope(seal(sample_resume_intent(), 1))
            .await
            .unwrap(),
        ChallengeVerifyOutcome::UnknownOrBurned
    );
    assert!(pool.revoke_user("alice").await.is_err());
    assert!(pool.revoke_user("alice").await.is_err());
    fs::remove_dir(&path).unwrap();
    fs::rename(saved, &path).unwrap();
    assert_eq!(pool.revoke_user("alice").await.unwrap(), 0);
    pool.shutdown().await.unwrap();
    let restarted = ServerChallengePool::spawn(&host, cfg).unwrap();
    assert_eq!(restarted.stats().await.unwrap().unused_count, 0);
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    assert!(restarted.shutdown().await.is_err());
    assert!(
        ServerChallengePool::spawn(
            &host,
            ServerChallengePoolConfig {
                data_dir: Some(dir.clone()),
                ..ServerChallengePoolConfig::default()
            }
        )
        .is_err()
    );
    fs::remove_dir_all(dir).unwrap();
}

#[cfg(not(unix))]
#[tokio::test]
async fn unsupported_persistence_fails_closed() {
    let host = HostKeyPair::generate_ed25519("host").unwrap();
    let config = ServerChallengePoolConfig {
        data_dir: Some(std::env::temp_dir()),
        ..ServerChallengePoolConfig::default()
    };
    assert!(ServerChallengePool::spawn(&host, config).is_err());
}
