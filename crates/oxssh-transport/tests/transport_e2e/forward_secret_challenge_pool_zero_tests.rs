use super::*;

#[cfg(unix)]
#[path = "challenge_checks.rs"]
mod challenge_checks;
#[cfg(unix)]
#[path = "general_login_checks.rs"]
mod general_login_checks;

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
    let verifier = verifier_for_keys(&[&user_key]);
    let expected_sid = SessionId([0xA1; 16]);
    let expected_secret = ResumeSecret([0xB2; 32]);
    let resume_verifier: OxResumeVerifier = {
        let secret_copy = expected_secret.clone();
        Arc::new(move |user, sid, secret, _offset, _ip| {
            let expected_s = secret_copy.clone();
            Box::pin(async move {
                if user == "alice" && sid == expected_sid && secret == expected_s {
                    Ok(Some(unrestricted_permissions()))
                } else {
                    Ok(None)
                }
            })
        })
    };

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
        OxServerAuth::authorized_keys(verifier.clone()).with_resume_verifier(resume_verifier),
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

    // ---- Step 1: Initial 1-RTT connect -> ZeroRttDeviceRegister issues GeneralLogin challenges ----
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
    assert_eq!(vault.backend_name(), "local-file");
    let device_binding = vault.device_binding_for_host(host_key_1.fingerprint_sha256());

    let (issued_fp, wire_challenges) = client1
        .request_zero_rtt_challenges(device_binding, 8)
        .await
        .expect("ZeroRttDeviceRegister must issue GeneralLogin challenges");
    assert_eq!(issued_fp, host_key_1.fingerprint_sha256());
    assert_eq!(wire_challenges.len(), 8);
    assert_eq!(pool1.stats().await.unwrap().total_issued, 8);
    let issued_list: Vec<IssuedChallenge> =
        wire_challenges.into_iter().map(IssuedChallenge::from).collect();
    vault
        .store_challenges_plain(&issued_fp, host_key_1.x25519_public_bytes(), issued_list, 16)
        .unwrap();

    // ---- Step 2: Live TLS-bound GeneralLogin works AND pre-signing attacks FAIL! ----
    let mut pure_0rtt_auth = UnifiedAuthConfig::new("alice");
    pure_0rtt_auth.pubkey_auth = false;
    pure_0rtt_auth.password_auth = false;
    pure_0rtt_auth.kbd_interactive_auth = false;
    general_login_checks::verify_general_login_bound_and_presign_blocked(
        port1,
        &cli_dir,
        &issued_fp,
        &user_key,
        expected_sid,
        &expected_secret,
        &pure_0rtt_auth,
        &mut auth_obs_rx1,
    )
    .await;

    // ---- Step 3: SessionReconnect 2-spearhead 0-RTT continues working end-to-end! ----
    let (sess_fp, srv_x25519, sess_wire) = client1
        .request_session_zero_rtt_challenges(expected_sid, &expected_secret, device_binding, 4)
        .await
        .expect("ZeroRttSessionChallengeRequest must succeed");
    assert_eq!(sess_fp, issued_fp);
    assert_eq!(sess_wire.len(), 4);
    client1.close();

    let mut sess_batches: Vec<_> = sess_wire
        .into_iter()
        .map(|w| {
            oxssh_crypto::seal_session_reconnect_spearhead_batch(
                &IssuedChallenge::from(w), &srv_x25519, &sess_fp, &device_binding,
                "alice", expected_sid, &expected_secret, 2,
            ).unwrap()
        })
        .collect();
    let batch1 = sess_batches.remove(0);
    assert_eq!(batch1.envelopes.len(), 2);
    assert_ne!(batch1.envelopes[0], batch1.envelopes[1]);

    let mut params_0rtt = ConnectParams::new("localhost", port1, pure_0rtt_auth.clone());
    params_0rtt.connect_host = Some("127.0.0.1".to_owned());
    params_0rtt.transport_mode = TransportMode::Quic;
    params_0rtt.host_key_policy = HostKeyPolicy::AcceptNew;
    params_0rtt.set_forward_secret_zero_rtt(&batch1);

    let client_0rtt = HandshakeRacer::connect(params_0rtt)
        .await
        .expect("2-spearhead SessionReconnect 0-RTT must succeed")
        .into_ox_quic()
        .unwrap();
    let winner_idx = client_0rtt.winning_attempt_idx() as usize;
    assert!(client_0rtt.used_zero_rtt());
    assert_eq!(client_0rtt.resumed_session(), Some(expected_sid));
    assert!(client_0rtt.ping().await.is_ok());

    let (obs_user, obs_cmd, obs_resumed) =
        tokio::time::timeout(Duration::from_secs(2), auth_obs_rx1.recv()).await.unwrap().unwrap();
    assert_eq!((obs_user.as_str(), obs_cmd, obs_resumed), ("alice", None, Some(expected_sid)));
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(auth_obs_rx1.try_recv().is_err(), "sibling spearhead must deduplicate cleanly");
    client_0rtt.close();

    challenge_checks::reject_replays(port1, &pool1, &batch1, winner_idx, &pure_0rtt_auth).await;
    let batch_flood = sess_batches.remove(0);
    challenge_checks::shed_early_data(&server1, &pool1, &batch_flood, &user_key).await;

    server1.shutdown().await;
    let _ = pool1.shutdown().await;

    // ---- Step 5: Rotating server host key invalidates stale batches -> clean 1-RTT fallback! ----
    let host_key_2 = Arc::new(HostKeyPair::generate_ed25519("fs0rtt-host-v2-rotated").unwrap());
    let pool2 = ServerChallengePool::spawn(&host_key_2, pool_cfg).unwrap();
    assert_eq!(pool2.stats().await.unwrap().unused_count, 0);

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

    let batch_stale = sess_batches.remove(0);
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
