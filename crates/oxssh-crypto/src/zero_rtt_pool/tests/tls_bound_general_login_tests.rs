use super::*;

#[tokio::test]
async fn server_pool_verify_envelope_bound_blocks_presigned_and_accepts_live_tls_binding() {
    let dir = unique_temp_dir("tls-bound");
    let srv_dir = dir.join("srv");
    let cli_dir = dir.join("cli");
    fs::create_dir_all(&srv_dir).unwrap();
    fs::create_dir_all(&cli_dir).unwrap();

    let host = HostKeyPair::generate_ed25519("bound-host").unwrap();
    let user_key = gen_ed25519_key("bound-user");
    let pool = ServerChallengePool::spawn(
        &host,
        ServerChallengePoolConfig {
            data_dir: Some(srv_dir),
            sibling_window: Duration::from_secs(2),
            ..Default::default()
        },
    )
    .unwrap();

    let mut vault = ClientChallengeVault::open_default(&cli_dir).unwrap();
    let binding = vault.device_binding_for_host(host.fingerprint_sha256());
    let issued = pool
        .issue_challenges(
            "alice",
            user_key.public_key().to_openssh().unwrap(),
            binding,
            3,
        )
        .await
        .unwrap();
    vault
        .store_challenges_plain(
            host.fingerprint_sha256(),
            host.x25519_public_bytes(),
            issued,
            8,
        )
        .unwrap();

    let fresh_intent = ZeroRttIntent::FreshConnect {
        public_key_openssh: String::new(),
        signature_blob: Vec::new(),
        initial_command: Some("id".into()),
        pty: None,
    };
    let tls_secret_t0 = [0x10u8; 32];
    let tls_secret_t1 = [0x20u8; 32];

    // 1. Pre-signed UNBOUND v2 envelope (0.5.2 style) is REJECTED by `verify_envelope_bound(Some(t1))`.
    let unbound_batch = vault
        .pop_and_seal_spearheads_with_key(
            host.fingerprint_sha256(),
            "alice",
            &fresh_intent,
            1,
            &user_key,
        )
        .unwrap()
        .unwrap();
    let out_unbound = pool
        .verify_envelope_bound(unbound_batch.envelopes[0].clone(), Some(tls_secret_t1))
        .await
        .unwrap();
    assert_eq!(out_unbound, ChallengeVerifyOutcome::InvalidClientSignature);

    // 2. Pre-signed envelope bound to T0's `tls_auth_secret` is REJECTED on T1's connection!
    let wrong_conn_batch = vault
        .pop_and_seal_bound_with_key(
            host.fingerprint_sha256(),
            "alice",
            &fresh_intent,
            0,
            &tls_secret_t0,
            &user_key,
        )
        .unwrap()
        .unwrap();
    let out_wrong = pool
        .verify_envelope_bound(wrong_conn_batch.envelopes[0].clone(), Some(tls_secret_t1))
        .await
        .unwrap();
    assert_eq!(out_wrong, ChallengeVerifyOutcome::InvalidClientSignature);

    // 3. Signer failure restores the unused challenge without burning it on disk!
    let before_err = vault.unused_count(host.fingerprint_sha256());
    let err = vault
        .pop_and_seal_bound_with_async_signer(
            host.fingerprint_sha256(),
            "alice",
            &fresh_intent,
            0,
            &tls_secret_t1,
            None,
            |_cid, _hid, _fp, _u, _i, _s| async { Err(OxError::AuthFailed("agent locked".into())) },
        )
        .await;
    assert!(err.is_err());
    assert_eq!(vault.unused_count(host.fingerprint_sha256()), before_err);

    // 4. Live async signer bound to T1's `tls_auth_secret` SUCCEEDS and burns on disk!
    let key_clone = user_key.clone();
    let live_batch = vault
        .pop_and_seal_bound_with_async_signer(
            host.fingerprint_sha256(),
            "alice",
            &fresh_intent,
            0,
            &tls_secret_t1,
            None,
            move |cid, hid, fp, user, intent, secret| async move {
                sign_zero_rtt_challenge_proof_bound(
                    &key_clone, &cid, &hid, &fp, &user, &intent, &secret,
                )
            },
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(vault.unused_count(host.fingerprint_sha256()), before_err - 1);

    let out_ok = pool
        .verify_envelope_bound(live_batch.envelopes[0].clone(), Some(tls_secret_t1))
        .await
        .unwrap();
    assert!(
        matches!(out_ok, ChallengeVerifyOutcome::AcceptPrimary { ref username, .. } if username == "alice"),
        "expected AcceptPrimary for live TLS-bound GeneralLogin envelope, got {out_ok:?}"
    );

    // Replaying the same envelope on T1 or T0 MUST be rejected.
    let out_replay = pool
        .verify_envelope_bound(live_batch.envelopes[0].clone(), Some(tls_secret_t1))
        .await
        .unwrap();
    assert_eq!(out_replay, ChallengeVerifyOutcome::ReplayRejected);

    // 5. SessionReconnect challenges still verify with `verify_envelope_bound(Some(t1))`.
    let sid = SessionId([0x77; 16]);
    let secret = ResumeSecret([0x88; 32]);
    let sess_issued = pool
        .issue_session_challenges(
            "alice",
            sid,
            session_resume_secret_digest(&secret),
            binding,
            1,
        )
        .await
        .unwrap();
    let sess_batch = seal_session_reconnect_spearhead_batch(
        &sess_issued[0],
        &host.x25519_public_bytes(),
        host.fingerprint_sha256(),
        &binding,
        "alice",
        sid,
        &secret,
        2,
    )
    .unwrap();
    let sess_out_0 = pool
        .verify_envelope_bound(sess_batch.envelopes[0].clone(), Some(tls_secret_t1))
        .await
        .unwrap();
    assert!(matches!(
        sess_out_0,
        ChallengeVerifyOutcome::AcceptSessionReconnectPrimary { session_id, .. } if session_id == sid
    ));
    let sess_out_1 = pool
        .verify_envelope_bound(sess_batch.envelopes[1].clone(), Some(tls_secret_t0))
        .await
        .unwrap();
    assert!(matches!(
        sess_out_1,
        ChallengeVerifyOutcome::AcceptSessionReconnectSibling { session_id, .. } if session_id == sid
    ));

    let _ = pool.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}
