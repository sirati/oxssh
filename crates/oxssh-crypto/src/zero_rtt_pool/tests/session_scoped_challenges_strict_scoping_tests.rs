#[cfg(unix)]
mod invalid_proofs;

#[cfg(unix)]
use super::*;

#[cfg(unix)]
#[tokio::test]
async fn session_scoped_challenges_strict_scoping_siblings_no_disk_and_revoke() {
    let dir = unique_temp_dir("session-scoped-pool");
    let host_key = HostKeyPair::generate_ed25519("sess-scope.example").unwrap();
    let client_key = gen_ed25519_key("alice@laptop");
    let client_pub_str = client_key.public_key().to_openssh().unwrap();

    let sid_a = SessionId([0xA1; 16]);
    let secret_a = ResumeSecret([0xB1; 32]);
    let digest_a = *blake3::hash(&secret_a.0).as_bytes();

    let sid_b = SessionId([0xA2; 16]);
    let secret_b = ResumeSecret([0xB2; 32]);
    let digest_b = *blake3::hash(&secret_b.0).as_bytes();

    let binding = [0x77; 32];

    let pool = ServerChallengePool::spawn(
        &host_key,
        ServerChallengePoolConfig {
            data_dir: Some(dir.clone()),
            sibling_window: Duration::from_millis(500),
            max_challenges_per_user: 16,
            max_total_challenges: 1024,
            sweep_interval: Duration::from_millis(40),
        },
    )
    .unwrap();

    // Issue 2 disk-backed general login challenges + 3 RAM-only session A challenges + 2 RAM-only session B challenges.
    let general_issued = pool
        .issue_challenges("alice", client_pub_str.clone(), binding, 2)
        .await
        .unwrap();
    let sess_a_issued = pool
        .issue_session_challenges("alice", sid_a, digest_a, binding, 3)
        .await
        .unwrap();
    let sess_b_issued = pool
        .issue_session_challenges("alice", sid_b, digest_b, binding, 2)
        .await
        .unwrap();
    assert_eq!(general_issued.len(), 2);
    assert_eq!(sess_a_issued.len(), 3);
    assert_eq!(sess_b_issued.len(), 2);

    let c_a0 = &sess_a_issued[0];

    invalid_proofs::check(
        &pool,
        c_a0,
        &host_key,
        client_pub_str,
        &binding,
        (sid_a, sid_b),
        &secret_a,
    )
    .await;

    // 5. Valid session-scoped 8-route spearhead batch verifies Primary + 7 Siblings with ZERO pubkey,
    //    and rejects duplicate attempt_idx as ReplayRejected!
    let batch = seal_session_reconnect_spearhead_batch(
        c_a0,
        &host_key.x25519_public_bytes(),
        host_key.fingerprint_sha256(),
        &binding,
        "alice",
        sid_a,
        &secret_a,
        8,
    )
    .unwrap();
    assert_eq!(batch.envelopes.len(), 8);
    assert!(batch.envelopes[0].len() <= 240);

    let res0 = pool
        .verify_envelope(batch.envelopes[0].clone())
        .await
        .unwrap();
    assert!(res0.is_accepted());
    assert!(matches!(
        res0,
        ChallengeVerifyOutcome::AcceptSessionReconnectPrimary {
            ref username,
            session_id,
            challenge_id,
            ..
        } if username == "alice" && session_id == sid_a && challenge_id == c_a0.challenge_id
    ));

    for env in &batch.envelopes[1..] {
        let res_sib = pool.verify_envelope(env.clone()).await.unwrap();
        assert!(res_sib.is_accepted());
        assert!(matches!(
            res_sib,
            ChallengeVerifyOutcome::AcceptSessionReconnectSibling {
                ref username,
                session_id,
                ..
            } if username == "alice" && session_id == sid_a
        ));
    }
    // Replaying attempt 0 or attempt 7 MUST be ReplayRejected!
    assert_eq!(
        pool.verify_envelope(batch.envelopes[0].clone())
            .await
            .unwrap(),
        ChallengeVerifyOutcome::ReplayRejected
    );
    assert_eq!(
        pool.verify_envelope(batch.envelopes[7].clone())
            .await
            .unwrap(),
        ChallengeVerifyOutcome::ReplayRejected
    );

    // 6. revoke_session(sid_a) burns ALL remaining challenges for sid_a (2 unused + 1 claimed = 3)
    //    WITHOUT touching sid_b OR general login challenges!
    let revoked = pool.revoke_session(sid_a).await.unwrap();
    assert_eq!(revoked, 3);
    let batch_a1_revoked = seal_session_reconnect_spearhead_batch(
        &sess_a_issued[1],
        &host_key.x25519_public_bytes(),
        host_key.fingerprint_sha256(),
        &binding,
        "alice",
        sid_a,
        &secret_a,
        1,
    )
    .unwrap();
    assert_eq!(
        pool.verify_envelope(batch_a1_revoked.envelopes[0].clone())
            .await
            .unwrap(),
        ChallengeVerifyOutcome::UnknownOrBurned
    );

    // Session B is STILL alive in RAM before restart!
    let batch_b0 = seal_session_reconnect_spearhead_batch(
        &sess_b_issued[0],
        &host_key.x25519_public_bytes(),
        host_key.fingerprint_sha256(),
        &binding,
        "alice",
        sid_b,
        &secret_b,
        1,
    )
    .unwrap();
    assert!(matches!(
        pool.verify_envelope(batch_b0.envelopes[0].clone())
            .await
            .unwrap(),
        ChallengeVerifyOutcome::AcceptSessionReconnectPrimary { session_id, .. }
            if session_id == sid_b
    ));

    // 7. ZERO DISK PERSISTENCE check: shut down and reload from `zero_rtt_challenges.bin`!
    //    ONLY the 2 GeneralLogin challenges survive; unused session B challenge #1 MUST NOT touch disk!
    pool.shutdown().await.unwrap();

    let reloaded = ServerChallengePool::spawn(
        &host_key,
        ServerChallengePoolConfig {
            data_dir: Some(dir.clone()),
            ..ServerChallengePoolConfig::default()
        },
    )
    .unwrap();
    assert_eq!(
        reloaded.stats().await.unwrap().unused_count,
        2,
        "only GeneralLogin challenges may persist to disk; SessionReconnect challenges must be RAM-only"
    );

    let batch_b1_after_reload = seal_session_reconnect_spearhead_batch(
        &sess_b_issued[1],
        &host_key.x25519_public_bytes(),
        host_key.fingerprint_sha256(),
        &binding,
        "alice",
        sid_b,
        &secret_b,
        1,
    )
    .unwrap();
    assert_eq!(
        reloaded
            .verify_envelope(batch_b1_after_reload.envelopes[0].clone())
            .await
            .unwrap(),
        ChallengeVerifyOutcome::UnknownOrBurned
    );

    // General login challenge #0 still verifies cleanly after reload!
    let gen_hid = HandshakeId([0x44; 16]);
    let gen_intent = sample_resume_intent();
    let gen_sig = sign_zero_rtt_challenge_proof(
        &client_key,
        &general_issued[0].challenge_id,
        &gen_hid,
        host_key.fingerprint_sha256(),
        "alice",
        &gen_intent,
    )
    .unwrap();
    let gen_env = seal_forward_secret_zero_rtt(
        &general_issued[0],
        &host_key.x25519_public_bytes(),
        &binding,
        gen_hid,
        0,
        "alice",
        gen_sig,
        gen_intent,
    )
    .unwrap();
    assert!(matches!(
        reloaded.verify_envelope(gen_env).await.unwrap(),
        ChallengeVerifyOutcome::AcceptPrimary { .. }
    ));

    reloaded.shutdown().await.unwrap();
    let _ = fs::remove_dir_all(&dir);
}
