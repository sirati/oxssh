use super::*;
use oxssh_transport::{ForwardSecretZeroRttBuilder, SealedBoundZeroRttEnvelope};

fn make_vault_bound_builder(
    cli_dir: PathBuf,
    intent: ZeroRttIntent,
    user_key: PrivateKey,
) -> ForwardSecretZeroRttBuilder {
    Arc::new(move |host_fp, username, attempt_idx, tls_auth_secret| {
        let cli_dir = cli_dir.clone();
        let intent = intent.clone();
        let user_key = user_key.clone();
        Box::pin(async move {
            let mut v = ClientChallengeVault::open_default(&cli_dir)?;
            let Some(mut batch) = v.pop_and_seal_bound_with_key(
                &host_fp,
                &username,
                &intent,
                attempt_idx,
                &tls_auth_secret,
                &user_key,
            )?
            else {
                return Ok(None);
            };
            Ok(batch.envelopes.pop().map(|envelope| SealedBoundZeroRttEnvelope {
                handshake_id: batch.handshake_id,
                envelope,
                auth_key_fingerprint: None,
            }))
        })
    })
}

// ============================================================================
// Test 4: Forward-Secret 0-RTT Challenge Pool End-to-End Against RunningServer
//         (GeneralLogin TLS-Bound 2-RTT + Pre-Sign Rejection + SessionReconnect)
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

    // 1. Initial 1-RTT connection -> ZeroRttDeviceRegister issues GeneralLogin challenges.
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
    assert_eq!(vault.backend_name(), "local-file");
    let device_binding = vault.device_binding_for_host(&host_fp);

    let (replenish_fp, wire_challenges) = client1
        .request_zero_rtt_challenges(device_binding, 4)
        .await
        .expect("ZeroRttDeviceRegister must issue GeneralLogin challenges");
    assert_eq!(replenish_fp, host_fp);
    assert_eq!(wire_challenges.len(), 4);
    assert_eq!(server.challenge_pool().stats().await.unwrap().total_issued, 4);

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

    let issued_list: Vec<IssuedChallenge> =
        wire_challenges.into_iter().map(IssuedChallenge::from).collect();
    vault
        .store_challenges_plain(&host_fp, server_x25519_pub, issued_list, 16)
        .expect("store issued challenges");

    let intent = ZeroRttIntent::FreshConnect {
        public_key_openssh: String::new(),
        signature_blob: Vec::new(),
        initial_command: None,
        pty: None,
    };
    let mut pure_0rtt_auth = UnifiedAuthConfig::new("alice");
    pure_0rtt_auth.pubkey_auth = false;
    pure_0rtt_auth.password_auth = false;
    pure_0rtt_auth.kbd_interactive_auth = false;

    // 2a. Live TLS-bound GeneralLogin FreshConnect (pure 0-RTT!) grants FullAccount & runs exec!
    let mut p_live = ConnectParams::new("localhost", port, pure_0rtt_auth.clone());
    p_live.connect_host = Some("127.0.0.1".to_owned());
    p_live.transport_mode = TransportMode::Quic;
    p_live.host_key_policy = HostKeyPolicy::AcceptNew;
    p_live.forward_secret_zero_rtt_builder = Some(make_vault_bound_builder(
        client_vault_dir.clone(),
        intent.clone(),
        user_key.clone(),
    ));
    let client_live = HandshakeRacer::connect(p_live)
        .await
        .expect("live TLS-bound GeneralLogin FreshConnect must succeed in 2 RTT")
        .into_ox_quic()
        .unwrap();
    assert!(client_live.used_zero_rtt());
    assert_eq!(client_live.auth_method(), "0-rtt(challenge)");
    assert_eq!(client_live.resumed_session(), None);
    let (out_live, code_live) = ox_exec_collect(&client_live, "printf 'bound-0rtt-ok'").await;
    assert_eq!(out_live, b"bound-0rtt-ok");
    assert_eq!(code_live, 0);
    client_live.close();

    // 2b. Pre-signed UNBOUND (0.5.2) AND wrong-connection TLS secret GeneralLogin MUST BE REJECTED!
    let mut vault = ClientChallengeVault::open_default(&client_vault_dir).unwrap();
    let unbound_batch = vault
        .pop_and_seal_spearheads_with_key(&host_fp, "alice", &intent, 1, &user_key)
        .unwrap()
        .unwrap();
    let wrong_tls_batch = vault
        .pop_and_seal_bound_with_key(&host_fp, "alice", &intent, 0, &[0x5Au8; 32], &user_key)
        .unwrap()
        .unwrap();
    for bad in [unbound_batch.clone(), wrong_tls_batch] {
        let mut p_bad = ConnectParams::new("localhost", port, pure_0rtt_auth.clone());
        p_bad.connect_host = Some("127.0.0.1".to_owned());
        p_bad.transport_mode = TransportMode::Quic;
        p_bad.host_key_policy = HostKeyPolicy::AcceptNew;
        p_bad.set_forward_secret_zero_rtt(&bad);
        assert!(
            HandshakeRacer::connect(p_bad).await.is_err(),
            "pre-signed unbound or wrong-connection GeneralLogin must be rejected"
        );
    }

    // With 1-RTT fallback creds, unbound 0.5.2 GeneralLogin seamlessly falls back to 1-RTT!
    let mut p_gen_fb = make_connect_params(port, "alice", user_key.clone());
    p_gen_fb.set_forward_secret_zero_rtt(&unbound_batch);
    let client_fb = HandshakeRacer::connect(p_gen_fb)
        .await
        .expect("unbound GeneralLogin challenge must fall back cleanly to 1-RTT pubkey auth")
        .into_ox_quic()
        .unwrap();
    assert!(!client_fb.used_zero_rtt());
    let (out_fb, code_fb) = ox_exec_collect(&client_fb, "printf 'fallback-1rtt-ok'").await;
    assert_eq!(out_fb, b"fallback-1rtt-ok");
    assert_eq!(code_fb, 0);
    client_fb.close();

    // 3. v2 SessionReconnect 2-spearhead 0-RTT continues working end-to-end!
    let (sid, secret, mut sess) = client1
        .open_session(Some("fs-sess".into()), true)
        .await
        .expect("open persistent session");
    sess.request_exec("printf 'READY\\n'; sleep 30")
        .await
        .expect("exec persistent session");
    let (sess_fp, srv_pub, sess_wire) = client1
        .request_session_zero_rtt_challenges(sid, &secret, device_binding, 3)
        .await
        .expect("request_session_zero_rtt_challenges");
    assert_eq!(sess_fp, host_fp);
    assert_eq!(sess_wire.len(), 3);
    drop(sess);
    client1.close();

    let batch = oxssh_crypto::seal_session_reconnect_spearhead_batch(
        &IssuedChallenge::from(sess_wire[0].clone()),
        &srv_pub,
        &sess_fp,
        &device_binding,
        "alice",
        sid,
        &secret,
        2,
    )
    .expect("seal session reconnect batch");
    assert_eq!(batch.envelopes.len(), 2);
    assert_ne!(batch.envelopes[0], batch.envelopes[1]);
    for env in &batch.envelopes {
        assert!(env.len() <= MAX_ZERO_RTT_ENVELOPE_BYTES);
    }

    let mut p_0rtt = ConnectParams::new("localhost", port, pure_0rtt_auth.clone());
    p_0rtt.connect_host = Some("127.0.0.1".to_owned());
    p_0rtt.transport_mode = TransportMode::Quic;
    p_0rtt.host_key_policy = HostKeyPolicy::AcceptNew;
    p_0rtt.set_forward_secret_zero_rtt(&batch);

    let client_0rtt = HandshakeRacer::connect(p_0rtt)
        .await
        .expect("2-spearhead SessionReconnect 0-RTT must succeed")
        .into_ox_quic()
        .unwrap();
    assert!(client_0rtt.used_zero_rtt());
    assert_eq!(client_0rtt.resumed_session(), Some(sid));
    assert!(
        client_0rtt.open_session(None, false).await.is_err(),
        "0-RTT SessionReconnect connection must remain strictly session-scoped"
    );
    let (_info, _resumed_sess) = client_0rtt
        .resume_session(sid, secret, 0)
        .await
        .expect("resuming authorized session must succeed");
    client_0rtt.close();

    // 4. Immediate replay and post-burn replay MUST BE REJECTED!
    let mut p_replay = ConnectParams::new("localhost", port, pure_0rtt_auth.clone());
    p_replay.connect_host = Some("127.0.0.1".to_owned());
    p_replay.transport_mode = TransportMode::Quic;
    p_replay.host_key_policy = HostKeyPolicy::AcceptNew;
    p_replay.set_forward_secret_zero_rtt(&batch);
    assert!(HandshakeRacer::connect(p_replay).await.is_err());

    tokio::time::sleep(Duration::from_millis(950)).await;
    let stats_after_burn = server.challenge_pool().stats().await.unwrap();
    assert_eq!(stats_after_burn.claimed_count, 0);
    assert!(stats_after_burn.total_burned >= 1);

    let mut p_post_burn = ConnectParams::new("localhost", port, pure_0rtt_auth);
    p_post_burn.connect_host = Some("127.0.0.1".to_owned());
    p_post_burn.transport_mode = TransportMode::Quic;
    p_post_burn.host_key_policy = HostKeyPolicy::AcceptNew;
    p_post_burn.set_forward_secret_zero_rtt(&batch);
    assert!(HandshakeRacer::connect(p_post_burn).await.is_err());

    let _ = server.sessions().terminate(sid).await;
    server.shutdown().await;
}
