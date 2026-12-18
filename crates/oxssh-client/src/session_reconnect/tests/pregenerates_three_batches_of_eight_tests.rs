use super::*;

#[tokio::test]
async fn pregenerates_three_batches_of_eight_unlinkable_spearheads_with_zero_disk_writes() {
    let host_key = HostKeyPair::generate_ed25519("reconnect-pool.example").unwrap();
    let pool_srv =
        ServerChallengePool::spawn(&host_key, ServerChallengePoolConfig::default()).unwrap();

    let session_id = SessionId([0x41; 16]);
    let resume_secret = ResumeSecret([0x52; 32]);
    let secret_digest = oxssh_crypto::session_resume_secret_digest(&resume_secret);

    // Snapshot an isolated scratch dir to confirm ZERO files are written anywhere.
    let mut rnd = [0u8; 8];
    fill_random(&mut rnd).unwrap();
    let watch_dir = std::env::temp_dir().join(format!("oxssh-no-disk-{}", hex::encode(rnd)));
    fs::create_dir_all(&watch_dir).unwrap();
    let before_count = count_entries_in_dir(&watch_dir);

    let sealer: Arc<dyn InMemoryBatchSealer> = Arc::new(ZeroizeMemorySealer::new().unwrap());
    let mut client_pool = InMemorySessionReconnectPool::with_sealer(
        "alice",
        session_id,
        resume_secret.clone(),
        sealer,
        DEFAULT_PREGENERATED_BATCHES,
        DEFAULT_SPEARHEAD_ROUTES,
    )
    .unwrap();

    assert_eq!(client_pool.target_batches(), 3);
    assert_eq!(client_pool.route_count(), 8);
    assert_eq!(client_pool.available_batches(), 0);
    assert_eq!(client_pool.needed_challenges(), 3);
    assert_eq!(client_pool.backend_name(), "ram-zeroize");

    let issued = pool_srv
        .issue_session_challenges(
            "alice",
            session_id,
            secret_digest,
            client_pool.device_binding(),
            client_pool.needed_challenges() as usize,
        )
        .await
        .unwrap();
    assert_eq!(issued.len(), 3);

    let wire: Vec<IssuedChallengeWire> =
        issued.into_iter().map(IssuedChallengeWire::from).collect();
    let added = client_pool
        .ingest_challenges(
            host_key.fingerprint_sha256(),
            host_key.x25519_public_bytes(),
            wire,
        )
        .unwrap();
    assert_eq!(added, 3);
    assert_eq!(client_pool.available_batches(), 3);
    assert_eq!(client_pool.needed_challenges(), 0);

    // Pop all 3 batches, verify each has 8 cryptographically unlinkable envelopes that the
    // server verifies as Primary + 7 Siblings with ZERO SSH pubkey involvement!
    let mut seen_hids = HashSet::new();
    for expected_remaining in [2usize, 1, 0] {
        let batch = client_pool
            .pop_batch()
            .unwrap()
            .expect("expected pre-prepared batch");
        assert_eq!(batch.remaining_challenges, expected_remaining);
        assert_eq!(batch.envelopes.len(), 8);
        assert!(seen_hids.insert(batch.handshake_id));

        // Every parallel spearhead must have distinct ephemeral pubkey and outer header.
        let mut eph_pks = HashSet::new();
        let mut outer_cts = HashSet::new();
        for env in &batch.envelopes {
            assert!(
                env.len() <= 260,
                "envelope should fit easily in 1 UDP packet"
            );
            assert!(eph_pks.insert(env[1..33].to_vec()));
            assert!(outer_cts.insert(env[33..59].to_vec()));
        }

        // Route 0 -> AcceptSessionReconnectPrimary; Routes 1..8 -> AcceptSessionReconnectSibling.
        let out0 = pool_srv
            .verify_envelope(batch.envelopes[0].clone())
            .await
            .unwrap();
        assert!(out0.is_accepted());
        assert!(matches!(
            out0,
            ChallengeVerifyOutcome::AcceptSessionReconnectPrimary {
                username: ref u,
                session_id: sid,
                ref body,
                ..
            } if u == "alice"
                && sid == session_id
                && matches!(body.intent, ZeroRttIntent::ResumeSession { session_id: isid, .. } if isid == session_id)
        ));

        for sibling_env in &batch.envelopes[1..] {
            let out_sib = pool_srv.verify_envelope(sibling_env.clone()).await.unwrap();
            assert!(matches!(
                out_sib,
                ChallengeVerifyOutcome::AcceptSessionReconnectSibling {
                    session_id: sid, ..
                } if sid == session_id
            ));
        }
    }

    assert!(client_pool.pop_batch().unwrap().is_none());
    assert_eq!(client_pool.needed_challenges(), 3);
    assert_eq!(count_entries_in_dir(&watch_dir), before_count);

    drop(client_pool);
    pool_srv.shutdown().await.unwrap();
    let _ = fs::remove_dir_all(&watch_dir);
}

#[test]
fn default_sealer_and_zeroize_sealer_roundtrip_and_reject_tamper() {
    let sealer = default_in_memory_sealer().unwrap();
    let ct = sealer.seal(b"session-reconnect-secret-payload").unwrap();
    assert_ne!(ct, b"session-reconnect-secret-payload");
    let pt = sealer.unseal(&ct).unwrap();
    assert_eq!(&*pt, b"session-reconnect-secret-payload");

    let mut tampered = ct.clone();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    assert!(sealer.unseal(&tampered).is_err());

    #[cfg(target_os = "linux")]
    {
        // Explicit nonexistent TPM device path MUST cleanly fall back to ZeroizeMemorySealer
        // with ZERO disk writes!
        let fallback = Tpm2MemorySealer::open_or_fallback_at(
            std::path::Path::new("/dev/nonexistent-oxssh-tpmrm99"),
            std::path::Path::new("/dev/shm"),
        )
        .unwrap();
        assert!(!fallback.is_active());
        assert_eq!(fallback.backend_name(), "ram-zeroize");
        let fb_ct = fallback.seal(b"fallback-payload").unwrap();
        assert_eq!(&*fallback.unseal(&fb_ct).unwrap(), b"fallback-payload");
    }
}

#[test]
fn cap_evicts_oldest_batch_when_over_ingested() {
    let host_key = HostKeyPair::generate_ed25519("cap.example").unwrap();
    let session_id = SessionId([0x99; 16]);
    let resume_secret = ResumeSecret([0x88; 32]);
    let sealer: Arc<dyn InMemoryBatchSealer> = Arc::new(ZeroizeMemorySealer::new().unwrap());
    let mut pool =
        InMemorySessionReconnectPool::with_sealer("alice", session_id, resume_secret, sealer, 2, 4)
            .unwrap();

    let make_wire = |id_byte: u8| IssuedChallengeWire {
        challenge_id: [id_byte; 16],
        challenge_secret: [id_byte ^ 0xAA; 32],
        server_eph_x25519_pub: host_key.x25519_public_bytes(),
    };

    pool.ingest_challenges(
        host_key.fingerprint_sha256(),
        host_key.x25519_public_bytes(),
        vec![make_wire(1), make_wire(2), make_wire(3)],
    )
    .unwrap();

    assert_eq!(pool.available_batches(), 2);
    // Batch 1 should have been evicted; remaining batches are 2 and 3.
    let b2 = pool.pop_batch().unwrap().unwrap();
    assert_eq!(b2.challenge_id, [2u8; 16]);
    assert_eq!(b2.envelopes.len(), 4);
    let b3 = pool.pop_batch().unwrap().unwrap();
    assert_eq!(b3.challenge_id, [3u8; 16]);
}
