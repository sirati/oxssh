use super::*;

#[cfg(unix)]
#[path = "challenge_checks.rs"]
mod challenge_checks;

// ============================================================================
// Test 11: Single-Use Forward-Secret Challenge-Pool 0-RTT Full Lifecycle
// ============================================================================

#[cfg(unix)]
#[tokio::test]
async fn test11_forward_secret_challenge_pool_zero_rtt_lifecycle() {
    let base_dir =
        std::env::temp_dir().join(format!("oxssh-transport-fs0rtt-{}", rand::random::<u64>()));
    let srv_dir = base_dir.join("server");
    let cli_dir = base_dir.join("client");
    std::fs::create_dir_all(&srv_dir).unwrap();
    std::fs::create_dir_all(&cli_dir).unwrap();

    let host_key_1 = Arc::new(HostKeyPair::generate_ed25519("fs0rtt-host-v1").unwrap());
    let user_key = gen_ed25519_key();
    let other_key = gen_ed25519_key();
    let user_ed25519_pub = user_key.public_key().key_data().ed25519().unwrap().0;
    let verifier = verifier_for_keys(&[&user_key]);

    // Configure pool with a 600ms sibling window (long enough for intra-window replay checks
    // under parallel test load, short enough to verify post-burn zeroization quickly).
    let pool_cfg = ServerChallengePoolConfig {
        data_dir: Some(srv_dir.clone()),
        sibling_window: Duration::from_millis(600),
        sweep_interval: Duration::from_millis(50),
        ..ServerChallengePoolConfig::default()
    };
    let pool1 = ServerChallengePool::spawn(&host_key_1, pool_cfg.clone()).unwrap();
    let wrong_host = Arc::new(HostKeyPair::generate_ed25519("unrelated").unwrap());
    let mismatched =
        OxQuicServerConfig::new(wrong_host, OxServerAuth::authorized_keys(verifier.clone()))
            .with_challenge_pool(pool1.clone());
    assert!(
        oxssh_transport::oxssh_quic::OxQuicServer::new(mismatched)
            .challenge_pool()
            .is_none()
    );

    let ddos_cfg = DdosConfig {
        exempt_list: vec!["127.0.0.0/8".into()],
        max_startups: MaxStartups {
            start: 8,
            rate: 100,
            full: 16,
        },
        max_startups_per_ip: 16,
        ..DdosConfig::default()
    };

    let ox_cfg1 = OxQuicServerConfig::new(
        Arc::clone(&host_key_1),
        OxServerAuth::authorized_keys(verifier.clone()),
    )
    .with_challenge_pool(pool1.clone())
    .with_zero_rtt_challenge_pool_size(16);

    let mut dual_cfg1 = DualServerConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        Arc::clone(&host_key_1),
        Some(ox_cfg1),
        None,
        None,
    );
    dual_cfg1.tcp_enabled = false;
    dual_cfg1.ddos = ddos_cfg.clone();

    let (server1, backends1) = DualServer::start(dual_cfg1).await.unwrap();
    let port1 = server1.local_addr().port();
    let (auth_obs_tx1, mut auth_obs_rx1) = mpsc::channel(16);
    spawn_ox_backend(backends1.ox_quic_rx, "fs0rtt-v1", Some(auth_obs_tx1));

    // ---- Step 1: 1-RTT Ed25519 auth -> request & persist forward-secret challenge pool ----
    let client1 = HandshakeRacer::connect(make_connect_params(
        port1,
        "alice",
        user_key.clone(),
        TransportMode::Quic,
    ))
    .await
    .expect("initial 1-RTT Ed25519 connect must succeed")
    .into_ox_quic()
    .unwrap();
    let _ = auth_obs_rx1.recv().await;

    let mut vault = ClientChallengeVault::open_default(&cli_dir).unwrap();
    let device_binding = vault.device_binding_for_host(host_key_1.fingerprint_sha256());

    let (issued_fp, wire_challenges) = client1
        .request_zero_rtt_challenges(device_binding, 8)
        .await
        .expect("ZeroRttDeviceRegister replenishment must succeed");
    assert_eq!(issued_fp, host_key_1.fingerprint_sha256());
    assert_eq!(wire_challenges.len(), 8);

    let issued: Vec<IssuedChallenge> = wire_challenges
        .into_iter()
        .map(IssuedChallenge::from)
        .collect();
    vault
        .store_challenges_encrypted_ed25519(
            &issued_fp,
            client1.server_x25519_pub().unwrap(),
            issued,
            &user_ed25519_pub,
            16,
        )
        .unwrap();
    assert_eq!(vault.unused_count(&issued_fp), 8);
    client1.close();

    // ---- Step 2: Pop ONE challenge -> seal 2 unlinkable ~258 B spearheads -> 0-RTT connect! ----
    let fresh_intent = ZeroRttIntent::FreshConnect {
        public_key_openssh: String::new(),
        signature_blob: Vec::new(),
        initial_command: Some("fs-0rtt-ok".into()),
        pty: None,
    };
    let batch1 = vault
        .pop_and_seal_spearheads_with_key(&issued_fp, "alice", &fresh_intent, 2, &user_key)
        .unwrap()
        .expect("vault must yield a challenge");
    assert_eq!(batch1.envelopes.len(), 2);
    assert_eq!(batch1.remaining_challenges, 7);
    assert_ne!(
        batch1.envelopes[0], batch1.envelopes[1],
        "parallel spearhead envelopes must be cryptographically unlinkable"
    );
    assert!(
        batch1.envelopes[0].len() <= 320 && batch1.envelopes[1].len() <= 320,
        "Ed25519 forward-secret envelopes must stay compact (got {} and {} bytes)",
        batch1.envelopes[0].len(),
        batch1.envelopes[1].len()
    );

    // Disable ALL 1-RTT fallback auth methods -> proves authentication happened strictly in 0-RTT!
    let mut pure_0rtt_auth = UnifiedAuthConfig::new("alice");
    pure_0rtt_auth.pubkey_auth = false;
    pure_0rtt_auth.password_auth = false;
    pure_0rtt_auth.kbd_interactive_auth = false;

    let mut params_0rtt = ConnectParams::new("localhost", port1, pure_0rtt_auth.clone());
    params_0rtt.connect_host = Some("127.0.0.1".to_owned());
    params_0rtt.transport_mode = TransportMode::Quic;
    params_0rtt.host_key_policy = HostKeyPolicy::AcceptNew;
    params_0rtt.set_forward_secret_zero_rtt(&batch1);

    let client_0rtt = HandshakeRacer::connect(params_0rtt)
        .await
        .expect("2-spearhead forward-secret 0-RTT connect must succeed")
        .into_ox_quic()
        .unwrap();
    let winner_idx = client_0rtt.winning_attempt_idx() as usize;
    assert!(client_0rtt.ping().await.is_ok());

    let (obs_user, obs_cmd, _) = tokio::time::timeout(Duration::from_secs(2), auth_obs_rx1.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(obs_user, "alice");
    assert_eq!(obs_cmd.as_deref(), Some("fs-0rtt-ok"));
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
        auth_obs_rx1.try_recv().is_err(),
        "sibling spearhead must deduplicate cleanly with only one Authenticated session"
    );
    client_0rtt.close();

    challenge_checks::reject_replays(port1, &pool1, &batch1, winner_idx, &pure_0rtt_auth).await;
    challenge_checks::shed_early_data(
        &server1,
        &pool1,
        &mut vault,
        &issued_fp,
        &fresh_intent,
        &user_key,
    )
    .await;

    server1.shutdown().await;
    let _ = pool1.shutdown().await;

    // ---- Step 5: Revoked key MUST NOT authenticate even with valid persisted unused challenge ----
    let pool_revoked = ServerChallengePool::spawn(&host_key_1, pool_cfg.clone()).unwrap();
    assert!(
        pool_revoked.stats().await.unwrap().unused_count >= 1,
        "unused challenges must persist across restart with same host key"
    );
    let ox_cfg_revoked = OxQuicServerConfig::new(
        Arc::clone(&host_key_1),
        OxServerAuth::authorized_keys(verifier_for_keys(&[&other_key])),
    )
    .with_challenge_pool(pool_revoked.clone());
    let mut dual_revoked = DualServerConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        Arc::clone(&host_key_1),
        Some(ox_cfg_revoked),
        None,
        None,
    );
    dual_revoked.tcp_enabled = false;
    dual_revoked.ddos = ddos_cfg.clone();
    let (srv_revoked, _backends_revoked) = DualServer::start(dual_revoked).await.unwrap();

    let batch_revoked = vault
        .pop_and_seal_spearheads_with_key(&issued_fp, "alice", &fresh_intent, 2, &user_key)
        .unwrap()
        .unwrap();
    let mut revoked_params =
        ConnectParams::new("localhost", srv_revoked.local_addr().port(), pure_0rtt_auth);
    revoked_params.connect_host = Some("127.0.0.1".to_owned());
    revoked_params.transport_mode = TransportMode::Quic;
    revoked_params.host_key_policy = HostKeyPolicy::AcceptNew;
    revoked_params.set_forward_secret_zero_rtt(&batch_revoked);

    let revoked_err = HandshakeRacer::connect(revoked_params)
        .await
        .expect_err("revoked SSH key must be rejected even with a valid unused 0-RTT challenge");
    assert!(
        matches!(revoked_err, OxError::AuthFailed(_)),
        "expected AuthFailed for revoked key, got {revoked_err:?}"
    );
    srv_revoked.shutdown().await;
    let _ = pool_revoked.shutdown().await;

    // ---- Step 6: Rotating server host key invalidates saved challenges -> clean 1-RTT fallback! ----
    let host_key_2 = Arc::new(HostKeyPair::generate_ed25519("fs0rtt-host-v2-rotated").unwrap());
    let pool2 = ServerChallengePool::spawn(&host_key_2, pool_cfg).unwrap();
    assert_eq!(
        pool2.stats().await.unwrap().unused_count,
        0,
        "rotating server host key must automatically invalidate all prior persisted challenges"
    );

    let ox_cfg2 = OxQuicServerConfig::new(
        Arc::clone(&host_key_2),
        OxServerAuth::authorized_keys(verifier),
    )
    .with_challenge_pool(pool2.clone());
    let mut dual_cfg2 = DualServerConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        Arc::clone(&host_key_2),
        Some(ox_cfg2),
        None,
        None,
    );
    dual_cfg2.tcp_enabled = false;
    dual_cfg2.ddos = ddos_cfg;

    let (server2, backends2) = DualServer::start(dual_cfg2).await.unwrap();
    let port2 = server2.local_addr().port();
    spawn_ox_backend(backends2.ox_quic_rx, "fs0rtt-v2", None);

    // Client pops one of its remaining old challenges (sealed to old host_key_1) and connects
    // with valid Ed25519 fallback key -> server rejects stale 0-RTT -> client falls back cleanly to 1-RTT!
    let batch_stale = vault
        .pop_and_seal_spearheads_with_key(&issued_fp, "alice", &fresh_intent, 2, &user_key)
        .unwrap()
        .expect("vault still has saved challenges from old host key");
    let mut rotated_params = make_connect_params(port2, "alice", user_key, TransportMode::Quic);
    rotated_params.set_forward_secret_zero_rtt(&batch_stale);

    let fallback_client = HandshakeRacer::connect(rotated_params)
        .await
        .expect("after server host key rotation, client must fall back cleanly to 1-RTT")
        .into_ox_quic()
        .unwrap();
    assert_eq!(
        fallback_client.server_x25519_pub(),
        Some(host_key_2.x25519_public_bytes())
    );
    assert!(fallback_client.ping().await.is_ok());

    let (_sid, _sec, mut sess) = fallback_client.open_session(None, false).await.unwrap();
    sess.request_exec("after-host-rotation").await.unwrap();
    match sess.recv_message().await.unwrap().unwrap() {
        OxMessage::SessionData { payload, .. } => {
            assert_eq!(payload, b"fs0rtt-v2:user=alice:cmd=after-host-rotation");
        }
        other => panic!("expected SessionData, got {other:?}"),
    }

    fallback_client.close();
    server2.shutdown().await;
    let _ = pool2.shutdown().await;
    let _ = std::fs::remove_dir_all(&base_dir);
}
