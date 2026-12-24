use super::*;

#[cfg(unix)]
#[tokio::test]
async fn host_key_rotation_invalidates_all_persisted_server_challenges() {
    let dir = unique_temp_dir("host-rotation");
    let host_a = HostKeyPair::generate_ed25519("host-a").unwrap();
    let host_b = HostKeyPair::generate_ed25519("host-b").unwrap();
    let client_key = gen_ed25519_key("alice");
    let client_pub_str = client_key.public_key().to_openssh().unwrap();
    let binding = [0x55; 32];

    // 1. Issue challenges under Host Key A and persist encrypted vault to disk.
    let pool_a = ServerChallengePool::spawn(
        &host_a,
        ServerChallengePoolConfig {
            data_dir: Some(dir.clone()),
            ..ServerChallengePoolConfig::default()
        },
    )
    .unwrap();
    let issued = pool_a
        .issue_challenges("alice", client_pub_str, binding, 2)
        .await
        .unwrap();
    pool_a.shutdown().await.unwrap();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(dir.join(SERVER_CHALLENGE_VAULT_FILENAME))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    // 2. Reload with SAME Host Key A -> unused challenges survive restart cleanly!
    let pool_a2 = ServerChallengePool::spawn(
        &host_a,
        ServerChallengePoolConfig {
            data_dir: Some(dir.clone()),
            ..ServerChallengePoolConfig::default()
        },
    )
    .unwrap();
    assert_eq!(pool_a2.stats().await.unwrap().unused_count, 2);

    // Consume challenge 0 under Host A (scrubbed from disk immediately).
    let hid0 = HandshakeId([0x01; 16]);
    let sig0 = sign_zero_rtt_challenge_proof(
        &client_key,
        &issued[0].challenge_id,
        &hid0,
        host_a.fingerprint_sha256(),
        "alice",
        &sample_resume_intent(),
    )
    .unwrap();
    let env0 = seal_forward_secret_zero_rtt(
        &issued[0],
        &host_a.x25519_public_bytes(),
        &binding,
        hid0,
        0,
        "alice",
        sig0,
        sample_resume_intent(),
    )
    .unwrap();
    assert!(matches!(
        pool_a2.verify_envelope(env0.clone()).await.unwrap(),
        ChallengeVerifyOutcome::AcceptPrimary { .. }
    ));
    // Inspect exactly what a restart would see before shutdown can flush again.
    let snapshot = unique_temp_dir("pre-shutdown");
    fs::copy(
        dir.join(SERVER_CHALLENGE_VAULT_FILENAME),
        snapshot.join(SERVER_CHALLENGE_VAULT_FILENAME),
    )
    .unwrap();
    let recovered = ServerChallengePool::spawn(
        &host_a,
        ServerChallengePoolConfig {
            data_dir: Some(snapshot.clone()),
            ..ServerChallengePoolConfig::default()
        },
    )
    .unwrap();
    assert_eq!(recovered.stats().await.unwrap().unused_count, 1);
    assert_eq!(
        recovered.verify_envelope(env0.clone()).await.unwrap(),
        ChallengeVerifyOutcome::UnknownOrBurned
    );
    recovered.shutdown().await.unwrap();
    fs::remove_dir_all(snapshot).unwrap();
    pool_a2.shutdown().await.unwrap();

    // Reload again under Host A -> claimed challenge 0 MUST NOT resurrect; only challenge 1 remains!
    let pool_a3 = ServerChallengePool::spawn(
        &host_a,
        ServerChallengePoolConfig {
            data_dir: Some(dir.clone()),
            ..ServerChallengePoolConfig::default()
        },
    )
    .unwrap();
    assert_eq!(pool_a3.stats().await.unwrap().unused_count, 1);
    assert_eq!(
        pool_a3.verify_envelope(env0).await.unwrap(),
        ChallengeVerifyOutcome::UnknownOrBurned
    );
    pool_a3.shutdown().await.unwrap();

    // 3. Rotate server host key to Host Key B -> vault decryption fails and ALL old challenges
    //    are automatically invalidated!
    let pool_b = ServerChallengePool::spawn(
        &host_b,
        ServerChallengePoolConfig {
            data_dir: Some(dir.clone()),
            ..ServerChallengePoolConfig::default()
        },
    )
    .unwrap();
    assert_eq!(pool_b.stats().await.unwrap().unused_count, 0);

    let hid1 = HandshakeId([0x02; 16]);
    let sig1 = sign_zero_rtt_challenge_proof(
        &client_key,
        &issued[1].challenge_id,
        &hid1,
        host_b.fingerprint_sha256(),
        "alice",
        &sample_resume_intent(),
    )
    .unwrap();
    let env1 = seal_forward_secret_zero_rtt(
        &issued[1],
        &host_b.x25519_public_bytes(),
        &binding,
        hid1,
        0,
        "alice",
        sig1,
        sample_resume_intent(),
    )
    .unwrap();
    assert_eq!(
        pool_b.verify_envelope(env1).await.unwrap(),
        ChallengeVerifyOutcome::UnknownOrBurned
    );

    pool_b.shutdown().await.unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pluggable_sealer_backends_and_fallback_never_fail() {
    let dir = unique_temp_dir("sealers");

    let default_sealer = default_vault_sealer(&dir).unwrap();
    assert_eq!(
        default_sealer.backend_name(),
        "local-file",
        "default_vault_sealer must report local-file and never falsely claim hardware/OS sealing"
    );
    let ct = default_sealer.seal(b"secret-vault-data").unwrap();
    assert_ne!(ct, b"secret-vault-data");
    assert_eq!(default_sealer.unseal(&ct).unwrap(), b"secret-vault-data");

    let vault = ClientChallengeVault::open_default(&dir).unwrap();
    assert_eq!(vault.backend_name(), "local-file");

    assert!(!Tpm2Sealer::is_available());
    assert!(!Tpm2Sealer::is_available_at(Path::new("/dev/tpmrm0")));
    let tpm = Tpm2Sealer::open_or_fallback(&dir).unwrap();
    assert!(!tpm.is_active());
    assert_eq!(tpm.backend_name(), "local-file");
    let ct2 = tpm.seal(b"tpm-test").unwrap();
    assert_eq!(tpm.unseal(&ct2).unwrap(), b"tpm-test");

    assert!(!MacOsKeychainSealer::is_available());
    let mac = MacOsKeychainSealer::open_or_fallback(&dir).unwrap();
    assert!(!mac.is_active());
    assert_eq!(mac.backend_name(), "local-file");
    let ct3 = mac.seal(b"mac-test").unwrap();
    assert_eq!(mac.unseal(&ct3).unwrap(), b"mac-test");

    assert!(!WindowsDpapiSealer::is_available());
    let win = WindowsDpapiSealer::open_or_fallback(&dir).unwrap();
    assert!(!win.is_active());
    assert_eq!(win.backend_name(), "local-file");
    let ct4 = win.seal(b"win-test").unwrap();
    assert_eq!(win.unseal(&ct4).unwrap(), b"win-test");

    let _ = fs::remove_dir_all(&dir);
}
