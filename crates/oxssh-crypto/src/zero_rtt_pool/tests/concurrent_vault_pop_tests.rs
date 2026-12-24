use super::*;

#[tokio::test]
async fn concurrent_vault_bound_pops_return_distinct_challenges_and_restore_on_sign_error() {
    let dir = unique_temp_dir("tls-bound-concurrent");
    let cli_dir = dir.join("cli");
    fs::create_dir_all(&cli_dir).unwrap();

    let host = HostKeyPair::generate_ed25519("conc-host").unwrap();
    let fp = host.fingerprint_sha256().to_owned();
    let user_key = gen_ed25519_key("conc-user");
    let pool = ServerChallengePool::spawn(
        &host,
        ServerChallengePoolConfig {
            data_dir: None,
            ..Default::default()
        },
    )
    .unwrap();

    let mut setup_vault = ClientChallengeVault::open_default(&cli_dir).unwrap();
    let binding = setup_vault.device_binding_for_host(&fp);
    let issued = pool
        .issue_challenges("alice", user_key.public_key().to_openssh().unwrap(), binding, 8)
        .await
        .unwrap();
    setup_vault
        .store_challenges_plain(&fp, host.x25519_public_bytes(), issued, 16)
        .unwrap();

    let intent = ZeroRttIntent::FreshConnect {
        public_key_openssh: String::new(),
        signature_blob: Vec::new(),
        initial_command: None,
        pty: None,
    };

    // 1. Two independent vault handles opened before either pops: handle 1 pauses inside its
    //    async signer while handle 2 pops and signs. Both MUST receive distinct challenge_ids.
    let mut v1 = ClientChallengeVault::open_default(&cli_dir).unwrap();
    let mut v2 = ClientChallengeVault::open_default(&cli_dir).unwrap();
    let (v1_entered_tx, v1_entered_rx) = oneshot::channel::<()>();
    let (release_v1_tx, release_v1_rx) = oneshot::channel::<()>();
    let k1 = user_key.clone();
    let k2 = user_key.clone();
    let s1 = [0x31u8; 32];
    let s2 = [0x32u8; 32];

    let f1 = v1.pop_and_seal_bound_with_async_signer(
        &fp,
        "alice",
        &intent,
        0,
        &s1,
        None,
        move |cid, hid, hfp, user, intent, secret| async move {
            let _ = v1_entered_tx.send(());
            let _ = release_v1_rx.await;
            sign_zero_rtt_challenge_proof_bound(&k1, &cid, &hid, &hfp, &user, &intent, &secret)
        },
    );
    let f2 = async {
        v1_entered_rx.await.unwrap();
        let res = v2
            .pop_and_seal_bound_with_async_signer(
                &fp,
                "alice",
                &intent,
                0,
                &s2,
                None,
                move |cid, hid, hfp, user, intent, secret| async move {
                    sign_zero_rtt_challenge_proof_bound(
                        &k2, &cid, &hid, &hfp, &user, &intent, &secret,
                    )
                },
            )
            .await;
        let _ = release_v1_tx.send(());
        res
    };
    let (r1, r2) = tokio::join!(f1, f2);
    let b1 = r1.unwrap().unwrap();
    let b2 = r2.unwrap().unwrap();
    assert_ne!(b1.challenge_id, b2.challenge_id);
    assert!(matches!(
        pool.verify_envelope_bound(b1.envelopes[0].clone(), Some(s1)).await.unwrap(),
        ChallengeVerifyOutcome::AcceptPrimary { .. }
    ));
    assert!(matches!(
        pool.verify_envelope_bound(b2.envelopes[0].clone(), Some(s2)).await.unwrap(),
        ChallengeVerifyOutcome::AcceptPrimary { .. }
    ));

    // 2. Local signer failure restores ONLY the failed challenge without resurrecting a
    //    challenge concurrently popped by another process.
    let mut v3 = ClientChallengeVault::open_default(&cli_dir).unwrap();
    let mut v4 = ClientChallengeVault::open_default(&cli_dir).unwrap();
    let (v3_in_tx, v3_in_rx) = oneshot::channel::<[u8; 16]>();
    let (v3_go_tx, v3_go_rx) = oneshot::channel::<()>();
    let k4 = user_key.clone();
    let s4 = [0x34u8; 32];
    let f3 = v3.pop_and_seal_bound_with_async_signer(
        &fp,
        "alice",
        &intent,
        0,
        &[0x33u8; 32],
        None,
        move |cid, _hid, _hfp, _user, _intent, _secret| async move {
            let _ = v3_in_tx.send(cid);
            let _ = v3_go_rx.await;
            Err(OxError::AuthFailed("simulated agent cancel".into()))
        },
    );
    let f4 = async {
        let failed_cid = v3_in_rx.await.unwrap();
        let res = v4
            .pop_and_seal_bound_with_async_signer(
                &fp,
                "alice",
                &intent,
                0,
                &s4,
                None,
                move |cid, hid, hfp, user, intent, secret| async move {
                    sign_zero_rtt_challenge_proof_bound(
                        &k4, &cid, &hid, &hfp, &user, &intent, &secret,
                    )
                },
            )
            .await;
        let _ = v3_go_tx.send(());
        (failed_cid, res)
    };
    let (r3, (failed_cid, r4)) = tokio::join!(f3, f4);
    assert!(r3.is_err());
    let b4 = r4.unwrap().unwrap();
    assert_ne!(failed_cid, b4.challenge_id);

    // 8 issued - 2 (b1, b2) - 1 (b4) = 5 remaining; next pop returns restored `failed_cid`.
    let mut reopened = ClientChallengeVault::open_default(&cli_dir).unwrap();
    assert_eq!(reopened.unused_count(&fp), 5);
    let restored = reopened
        .pop_and_seal_bound_with_key(&fp, "alice", &intent, 0, &[0x35u8; 32], &user_key)
        .unwrap()
        .unwrap();
    assert_eq!(restored.challenge_id, failed_cid);

    // 3. Four OS threads racing on the remaining 4 challenges pop 4 strictly distinct IDs.
    let mut handles = Vec::new();
    for i in 0..4u8 {
        let dir_c = cli_dir.clone();
        let fp_c = fp.clone();
        let key_c = user_key.clone();
        let intent_c = intent.clone();
        handles.push(std::thread::spawn(move || {
            let mut v = ClientChallengeVault::open_default(&dir_c).unwrap();
            v.pop_and_seal_bound_with_key(&fp_c, "alice", &intent_c, 0, &[0x40 + i; 32], &key_c)
                .unwrap()
                .unwrap()
                .challenge_id
        }));
    }
    let mut ids: std::collections::HashSet<[u8; 16]> = std::collections::HashSet::new();
    for h in handles {
        assert!(
            ids.insert(h.join().unwrap()),
            "concurrent thread popped duplicate challenge_id"
        );
    }
    assert_eq!(ids.len(), 4);
    assert_eq!(
        ClientChallengeVault::open_default(&cli_dir)
            .unwrap()
            .unused_count(&fp),
        0
    );

    let _ = pool.shutdown().await;
    let _ = fs::remove_dir_all(&dir);
}
