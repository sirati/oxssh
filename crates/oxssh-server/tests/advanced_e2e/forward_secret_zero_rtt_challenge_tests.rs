use super::*;

// ============================================================================
// Test 4: Forward-Secret 0-RTT Challenge Pool End-to-End Against RunningServer
//         (1-RTT Replenish -> 2-Spearhead 0-RTT Reconnect -> Replay Rejected!)
// ============================================================================

#[tokio::test]
async fn test4_forward_secret_zero_rtt_challenge_pool_spearhead_and_replay_rejection() {
    let tmp = TempDirGuard::new("oxsshd-fs-0rtt");
    let host_key = HostKeyPair::generate_ed25519("fs-0rtt-host").unwrap();
    let host_fp = host_key.fingerprint_sha256().to_owned();
    let user_key = gen_ed25519_key();

    let mut cfg = base_test_server_config();
    cfg.zero_rtt_sibling_window_ms = 600;
    cfg.zero_rtt_challenge_pool_size = 8;

    let server = RunningServer::start(make_server_options(
        cfg,
        host_key.clone(),
        tmp.path(),
        &[&user_key],
    ))
    .await
    .expect("start server with forward-secret challenge pool");
    let port = server.local_addr().port();

    // 1. Initial 1-RTT connection + replenish single-use challenges into sealed ClientChallengeVault.
    let client1 = HandshakeRacer::connect(make_connect_params(port, "alice", user_key.clone()))
        .await
        .expect("1-RTT connect")
        .into_ox_quic()
        .unwrap();
    let server_x25519_pub = client1
        .server_x25519_pub()
        .expect("server must return server_x25519_pub");

    let client_vault_dir = tmp.path().join("client-vault");
    std::fs::create_dir_all(&client_vault_dir).unwrap();
    let mut vault =
        ClientChallengeVault::open_default(&client_vault_dir).expect("open client vault");
    let device_binding = vault.device_binding_for_host(&host_fp);

    let (replenish_fp, wire_challenges) = client1
        .request_zero_rtt_challenges(device_binding, 4)
        .await
        .expect("request_zero_rtt_challenges");
    assert_eq!(replenish_fp, host_fp);
    assert_eq!(wire_challenges.len(), 4);

    // Server pool MUST stay strictly RAM-only (never writes ephemeral keys to CoW SSD blocks/snapshots).
    let server_vault_file = tmp
        .path()
        .join("data")
        .join(SERVER_CHALLENGE_VAULT_FILENAME);
    assert!(
        !server_vault_file.exists(),
        "server challenge vault must stay RAM-only and NOT exist at {}",
        server_vault_file.display()
    );
    let stats_after_issue = server.challenge_pool().stats().await.unwrap();
    assert_eq!(stats_after_issue.unused_count, 4);
    assert_eq!(stats_after_issue.total_issued, 4);

    // Encrypt challenges to the client's Ed25519 public key inside the sealed vault!
    let client_ed25519_pub = user_key
        .public_key()
        .key_data()
        .ed25519()
        .expect("ed25519 pubkey")
        .0;
    let issued: Vec<IssuedChallenge> = wire_challenges.into_iter().map(Into::into).collect();
    vault
        .store_challenges_encrypted_ed25519(
            &host_fp,
            server_x25519_pub,
            issued,
            &client_ed25519_pub,
            16,
        )
        .expect("store encrypted challenges");
    assert_eq!(vault.unused_count(&host_fp), 4);

    client1.close();

    // 2. Pop ONE single-use challenge and seal 2 unlinkable parallel spearhead envelopes!
    let intent = ZeroRttIntent::FreshConnect {
        public_key_openssh: String::new(),
        signature_blob: Vec::new(),
        initial_command: None,
        pty: None,
    };
    let batch = vault
        .pop_and_seal_spearheads_with_key(&host_fp, "alice", &intent, 2, &user_key)
        .expect("pop_and_seal_spearheads_with_key")
        .expect("challenge available");
    assert_eq!(batch.envelopes.len(), 2);
    assert_eq!(batch.remaining_challenges, 3);
    assert_ne!(
        batch.envelopes[0], batch.envelopes[1],
        "parallel spearheads must be cryptographically unlinkable"
    );
    for env in &batch.envelopes {
        assert!(
            env.len() <= MAX_ZERO_RTT_ENVELOPE_BYTES,
            "envelope {} B exceeds {MAX_ZERO_RTT_ENVELOPE_BYTES} B UDP budget",
            env.len()
        );
    }

    // Reconnect using PURE 2-spearhead forward-secret 0-RTT (all 1-RTT fallback auth disabled!).
    let mut pure_0rtt_auth = UnifiedAuthConfig::new("alice");
    pure_0rtt_auth.pubkey_auth = false;
    pure_0rtt_auth.password_auth = false;
    pure_0rtt_auth.kbd_interactive_auth = false;

    let mut p_0rtt = ConnectParams::new("localhost", port, pure_0rtt_auth.clone());
    p_0rtt.connect_host = Some("127.0.0.1".to_owned());
    p_0rtt.transport_mode = TransportMode::Quic;
    p_0rtt.host_key_policy = HostKeyPolicy::AcceptNew;
    p_0rtt.handshake_id = Some(batch.handshake_id);
    p_0rtt.forward_secret_zero_rtt_envelopes = Some(batch.envelopes.clone());

    let client_0rtt = HandshakeRacer::connect(p_0rtt)
        .await
        .expect("2-spearhead forward-secret 0-RTT reconnect must succeed")
        .into_ox_quic()
        .unwrap();

    // Verify the 0-RTT authenticated connection can execute real commands!
    let (out, code) = ox_exec_collect(&client_0rtt, "printf 'fs-0rtt-ok'").await;
    assert_eq!(out, b"fs-0rtt-ok");
    assert_eq!(code, 0);
    client_0rtt.close();

    // 3. Immediate replay of the EXACT same spearhead envelopes MUST BE REJECTED!
    let mut p_replay = ConnectParams::new("localhost", port, pure_0rtt_auth.clone());
    p_replay.connect_host = Some("127.0.0.1".to_owned());
    p_replay.transport_mode = TransportMode::Quic;
    p_replay.host_key_policy = HostKeyPolicy::AcceptNew;
    p_replay.handshake_id = Some(batch.handshake_id);
    p_replay.forward_secret_zero_rtt_envelopes = Some(batch.envelopes.clone());

    let replay_res = HandshakeRacer::connect(p_replay).await;
    assert!(
        replay_res.is_err(),
        "replaying already-used forward-secret 0-RTT spearheads MUST be rejected!"
    );

    // Wait past `sibling_window` (600ms + sweep) so the claimed challenge is permanently zeroized & burned!
    tokio::time::sleep(Duration::from_millis(950)).await;
    let stats_after_burn = server.challenge_pool().stats().await.unwrap();
    assert_eq!(stats_after_burn.unused_count, 3);
    assert_eq!(stats_after_burn.claimed_count, 0);
    assert!(
        stats_after_burn.total_burned >= 1,
        "claimed challenge must be burned after sibling_window"
    );

    // Replaying after burn MUST STILL BE REJECTED!
    let mut p_post_burn = ConnectParams::new("localhost", port, pure_0rtt_auth);
    p_post_burn.connect_host = Some("127.0.0.1".to_owned());
    p_post_burn.transport_mode = TransportMode::Quic;
    p_post_burn.host_key_policy = HostKeyPolicy::AcceptNew;
    p_post_burn.handshake_id = Some(batch.handshake_id);
    p_post_burn.forward_secret_zero_rtt_envelopes = Some(batch.envelopes);

    let post_burn_res = HandshakeRacer::connect(p_post_burn).await;
    assert!(post_burn_res.is_err(), "post-burn replay MUST be rejected!");

    server.shutdown().await;
}
