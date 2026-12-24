use super::*;

// ============================================================================
// Test 2: 0-RTT Pre-Encrypted TLS-Bound FreshConnect AND ResumeSession
// ============================================================================

#[tokio::test]
async fn test2_zero_rtt_fresh_connect_and_resume_session() {
    let host_key = Arc::new(HostKeyPair::generate_ed25519("0rtt-host").unwrap());
    let user_key = gen_ed25519_key();
    let expected_sid = SessionId([0x77; 16]);
    let expected_secret = ResumeSecret([0x99; 32]);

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

    let (auth_obs_tx, mut auth_obs_rx) = mpsc::channel(16);
    // Exempt loopback here so negative 0-RTT test doesn't block subsequent subtests.
    let ddos = DdosConfig {
        exempt_list: vec!["127.0.0.0/8".into()],
        ..DdosConfig::default()
    };

    let server = spawn_dual_server(
        Arc::clone(&host_key),
        &[&user_key],
        ddos,
        Some(resume_verifier),
        "0rtt",
        Some(auth_obs_tx),
    )
    .await;
    let port = server.local_addr().port();

    let fresh_spec = ZeroRttClientSpec {
        server_x25519_pub: host_key.x25519_public_bytes(),
        intent: ZeroRttClientIntent::FreshConnect {
            private_key: user_key.clone(),
            initial_command: Some("uname -a".into()),
            pty: Some(WindowSize {
                cols: 120,
                rows: 40,
                pixel_width: 0,
                pixel_height: 0,
            }),
        },
    };

    let mut pure_0rtt_auth = UnifiedAuthConfig::new("alice");
    pure_0rtt_auth.pubkey_auth = false;
    pure_0rtt_auth.password_auth = false;
    pure_0rtt_auth.kbd_interactive_auth = false;

    // ---- 2a. Live TLS-bound v1 0-RTT FreshConnect (no 1-RTT fallback -> proves 0-RTT!) ----
    let mut live_fresh_params = ConnectParams::new("localhost", port, pure_0rtt_auth.clone());
    live_fresh_params.connect_host = Some("127.0.0.1".to_owned());
    live_fresh_params.transport_mode = TransportMode::Quic;
    live_fresh_params.host_key_policy = HostKeyPolicy::AcceptNew;
    live_fresh_params.zero_rtt = Some(fresh_spec.clone());

    let fresh_conn = HandshakeRacer::connect(live_fresh_params)
        .await
        .expect("live TLS-bound v1 0-RTT FreshConnect must authenticate in 2 RTT")
        .into_ox_quic()
        .unwrap();
    assert!(fresh_conn.used_zero_rtt());
    assert_eq!(fresh_conn.auth_method(), "0-rtt(fresh)");
    assert_eq!(fresh_conn.resumed_session(), None);
    assert!(fresh_conn.ping().await.is_ok());

    let (obs_user, obs_cmd, obs_resumed) =
        tokio::time::timeout(Duration::from_secs(2), auth_obs_rx.recv())
            .await
            .unwrap()
            .unwrap();
    assert_eq!(obs_user, "alice");
    assert_eq!(obs_cmd.as_deref(), Some("uname -a"));
    assert_eq!(obs_resumed, None);
    fresh_conn.close();

    // ---- 2b. Pre-signed UNBOUND (0.5.2) AND wrong-connection TLS secret MUST BE REJECTED! ----
    let unbound_hid = HandshakeId([0xB1; 16]);
    let unbound_env = fresh_spec
        .seal_for_attempt(unbound_hid, 0, "alice", now_unix_ms())
        .unwrap();
    let wrong_secret_hid = HandshakeId([0xB2; 16]);
    let wrong_secret_env = fresh_spec
        .seal_for_attempt_bound(wrong_secret_hid, 0, "alice", now_unix_ms(), &[0x5Au8; 32])
        .unwrap();

    for (label, hid, bad_env) in [
        ("unbound legacy 0.5.2", unbound_hid, unbound_env),
        ("wrong-connection tls_auth_secret", wrong_secret_hid, wrong_secret_env),
    ] {
        // Without 1-RTT fallback creds -> strictly rejected!
        let mut p_pure = ConnectParams::new("localhost", port, pure_0rtt_auth.clone());
        p_pure.connect_host = Some("127.0.0.1".to_owned());
        p_pure.transport_mode = TransportMode::Quic;
        p_pure.host_key_policy = HostKeyPolicy::AcceptNew;
        p_pure.handshake_id = Some(hid);
        p_pure.prebuilt_zero_rtt_envelope = Some(bad_env);
        let err = HandshakeRacer::connect(p_pure)
            .await
            .expect_err(&format!("{label} FreshConnect must be rejected"));
        assert!(
            matches!(
                err,
                OxError::AuthFailed(ref m) if m == oxssh_transport::GENERIC_ZERO_RTT_REJECTED_MSG
            ),
            "expected generic 0-RTT AuthFailed for {label}, got {err:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(
            auth_obs_rx.try_recv().is_err(),
            "{label} FreshConnect must never emit Authenticated"
        );
    }

    // With valid 1-RTT pubkey fallback creds, pre-signed unbound FreshConnect falls back cleanly!
    let fb_hid = HandshakeId([0xB3; 16]);
    let fb_env = fresh_spec
        .seal_for_attempt(fb_hid, 0, "alice", now_unix_ms())
        .unwrap();
    let mut fallback_params =
        make_connect_params(port, "alice", user_key.clone(), TransportMode::Quic);
    fallback_params.handshake_id = Some(fb_hid);
    fallback_params.prebuilt_zero_rtt_envelope = Some(fb_env);
    let fallback_conn = HandshakeRacer::connect(fallback_params)
        .await
        .expect("unbound v1 FreshConnect must fall back cleanly to 1-RTT pubkey auth")
        .into_ox_quic()
        .unwrap();
    assert!(!fallback_conn.used_zero_rtt());
    assert_eq!(fallback_conn.auth_method(), "publickey");
    let (fb_user, fb_cmd, fb_resumed) =
        tokio::time::timeout(Duration::from_secs(2), auth_obs_rx.recv())
            .await
            .unwrap()
            .unwrap();
    assert_eq!((fb_user.as_str(), fb_cmd, fb_resumed), ("alice", None, None));
    fallback_conn.close();

    // ---- 2c. 0-RTT ResumeSession (no fallback credentials -> proves 0-RTT resume auth!) ----
    let mut resume_params = ConnectParams::new("localhost", port, pure_0rtt_auth);
    resume_params.connect_host = Some("127.0.0.1".to_owned());
    resume_params.transport_mode = TransportMode::Quic;
    resume_params.host_key_policy = HostKeyPolicy::AcceptNew;
    resume_params.zero_rtt = Some(ZeroRttClientSpec {
        server_x25519_pub: host_key.x25519_public_bytes(),
        intent: ZeroRttClientIntent::ResumeSession {
            session_id: expected_sid,
            resume_secret: expected_secret.clone(),
            last_acked_offset: 4096,
        },
    });

    let resumed_conn = HandshakeRacer::connect(resume_params)
        .await
        .expect("0-RTT ResumeSession must authenticate immediately")
        .into_ox_quic()
        .unwrap();
    assert_eq!(resumed_conn.resumed_session(), Some(expected_sid));
    assert!(resumed_conn.ping().await.is_ok());

    let (obs_user2, obs_cmd2, obs_resumed2) =
        tokio::time::timeout(Duration::from_secs(2), auth_obs_rx.recv())
            .await
            .unwrap()
            .unwrap();
    assert_eq!((obs_user2.as_str(), obs_cmd2, obs_resumed2), ("alice", None, Some(expected_sid)));
    resumed_conn.close();

    // ---- 2d. Replaying an exact captured 0-RTT envelope MUST be rejected! ----
    let replay_hid = HandshakeId([0xEE; 16]);
    let spec = ZeroRttClientSpec {
        server_x25519_pub: host_key.x25519_public_bytes(),
        intent: ZeroRttClientIntent::ResumeSession {
            session_id: expected_sid,
            resume_secret: expected_secret,
            last_acked_offset: 128,
        },
    };
    let captured_env = spec
        .seal_for_attempt(replay_hid, 0, "alice", now_unix_ms())
        .unwrap();

    let first = dial_single_ox_attempt(
        server.local_addr(),
        &host_key,
        "alice",
        &user_key,
        replay_hid,
        0,
        Some(captured_env.clone()),
    )
    .await
    .expect("first 0-RTT envelope use must succeed");
    first.close();

    let replay_res = dial_single_ox_attempt(
        server.local_addr(),
        &host_key,
        "alice",
        &user_key,
        replay_hid,
        0,
        Some(captured_env),
    )
    .await
    .expect_err("replayed 0-RTT envelope must be rejected");
    assert!(
        matches!(
            replay_res,
            OxError::AuthFailed(ref m) if m == oxssh_transport::GENERIC_ZERO_RTT_REJECTED_MSG
        ),
        "expected generic 0-RTT AuthFailed for replay, got {replay_res:?}"
    );

    server.shutdown().await;
}

// ============================================================================
// Test 3: Graceful Fallback When UDP Is Unreachable (TCP-only Ssh2Server)
// ============================================================================

#[tokio::test]
async fn test3_graceful_fallback_to_ssh2_when_udp_unreachable() {
    let user_key = gen_ed25519_key();
    let (tcp_addr, stop_tx) = spawn_tcp_only_ssh2_server(&user_key, "vanilla").await;

    let conn = HandshakeRacer::connect(make_connect_params(
        tcp_addr.port(),
        "alice",
        user_key,
        TransportMode::Auto,
    ))
    .await
    .expect("Auto racer must fall back to SSH2 TCP");

    let ssh2 = conn
        .into_ssh2()
        .expect("expected RacedConnection::Ssh2 when only TCP SSH2 is listening");
    let out = ssh2.exec_capture("fallback-test").await.unwrap();
    assert_eq!(out.stdout, b"vanilla:ssh2:fallback-test");
    assert_eq!(out.exit_status, Some(0));

    let _ = ssh2.disconnect().await;
    let _ = stop_tx.send(true);
}
