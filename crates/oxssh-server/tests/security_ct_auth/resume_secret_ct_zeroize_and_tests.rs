use super::*;

// ============================================================================
// (b) ResumeSecret CT comparison, zeroization, and unified SessionResume error
// ============================================================================

#[tokio::test]
async fn resume_secret_ct_zeroize_and_unified_session_resume_rejection() {
    fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
    assert_zeroize_on_drop::<ResumeSecret>();

    let sec_a = ResumeSecret([0x5A; 32]);
    let sec_b = ResumeSecret([0x5A; 32]);
    let mut bytes_c = [0x5A; 32];
    bytes_c[31] ^= 0x01;
    let sec_c = ResumeSecret(bytes_c);
    assert_eq!(sec_a, sec_b);
    assert_ne!(sec_a, sec_c);
    let mut wiped = sec_a.clone();
    wiped.zeroize();
    assert_eq!(wiped.0, [0u8; 32]);

    let dir = TempDirGuard::new("oxssh-sec-resume");
    let host_key = HostKeyPair::generate_ed25519("sec-resume-host").unwrap();
    let user_key = gen_ed25519_key();
    let server = RunningServer::start(make_server_opts(
        base_server_config(),
        host_key,
        dir.path(),
        ServerAuthOverrides {
            static_authorized_keys: Some(Arc::new(verifier_for_keys(&[&user_key]))),
            allow_virtual_users: true,
            ..Default::default()
        },
    ))
    .await
    .expect("start server");
    let port = server.local_addr().port();

    // Open a persistent session as "alice".
    let mut params_alice = ConnectParams::new(
        "localhost",
        port,
        UnifiedAuthConfig::with_private_key("alice", user_key.clone()),
    );
    params_alice.connect_host = Some("127.0.0.1".into());
    params_alice.transport_mode = TransportMode::Quic;
    params_alice.host_key_policy = HostKeyPolicy::AcceptNew;
    let client_alice = HandshakeRacer::connect(params_alice)
        .await
        .unwrap()
        .into_ox_quic()
        .unwrap();
    let (sid, secret, mut sess) = client_alice
        .open_session(Some("alice-s".into()), true)
        .await
        .unwrap();
    sess.request_exec("sleep 2").await.unwrap();

    // 1. Unknown session ID -> generic code 403 "session resume rejected".
    let (mut s1, mut r1) = client_alice.connection().open_bi().await.unwrap();
    write_message(
        &mut s1,
        &OxMessage::SessionResume {
            session_id: SessionId([0xEE; 16]),
            resume_secret: ResumeSecret([0x11; 32]),
            last_acked_offset: 0,
        },
    )
    .await
    .unwrap();
    let err_missing = read_message(&mut r1).await.unwrap();

    // 2. Existing session ID with wrong secret -> identical generic code 403 "session resume rejected".
    let (mut s2, mut r2) = client_alice.connection().open_bi().await.unwrap();
    write_message(
        &mut s2,
        &OxMessage::SessionResume {
            session_id: sid,
            resume_secret: ResumeSecret([0x22; 32]),
            last_acked_offset: 0,
        },
    )
    .await
    .unwrap();
    let err_wrong_secret = read_message(&mut r2).await.unwrap();

    // 3. Different authenticated user ("bob") attempting alice's session_id + secret -> identical generic 403!
    let mut params_bob = ConnectParams::new(
        "localhost",
        port,
        UnifiedAuthConfig::with_private_key("bob", user_key),
    );
    params_bob.connect_host = Some("127.0.0.1".into());
    params_bob.transport_mode = TransportMode::Quic;
    params_bob.host_key_policy = HostKeyPolicy::AcceptNew;
    let client_bob = HandshakeRacer::connect(params_bob)
        .await
        .unwrap()
        .into_ox_quic()
        .unwrap();
    let (mut s3, mut r3) = client_bob.connection().open_bi().await.unwrap();
    write_message(
        &mut s3,
        &OxMessage::SessionResume {
            session_id: sid,
            resume_secret: secret,
            last_acked_offset: 0,
        },
    )
    .await
    .unwrap();
    let err_wrong_owner = read_message(&mut r3).await.unwrap();

    let expected = OxMessage::ErrorNotice {
        code: 403,
        message: "session resume rejected".into(),
    };
    assert_eq!(err_missing, expected);
    assert_eq!(err_wrong_secret, expected);
    assert_eq!(err_wrong_owner, expected);

    client_bob.close();
    client_alice.close();
    server.shutdown().await;
}

// ============================================================================
// (c) Default ssh3_enabled = false rejects SSH3 `h3`, allows QUIC `oxssh/1` & SSHv2
// ============================================================================

#[tokio::test]
async fn default_ssh3_disabled_rejects_h3_while_allowing_quic_and_ssh2() {
    let dir = TempDirGuard::new("oxssh-sec-ssh3-default-off");
    let host_key = HostKeyPair::generate_ed25519("sec-ssh3-off-host").unwrap();
    let user_key = gen_ed25519_key();

    // Verify empty DualServerConfig does NOT fall back to advertising ALPN_HTTP3.
    let empty_dual = DualServerConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        Arc::new(host_key.clone()),
        None,
        None,
        None,
    );
    assert!(
        !empty_dual
            .alpn_protocols
            .iter()
            .any(|a| a.as_slice() == ALPN_HTTP3),
        "empty DualServerConfig must never fall back to advertising ALPN_HTTP3"
    );

    let cfg = base_server_config();
    assert!(
        !cfg.ssh3_enabled,
        "ServerConfig::default().ssh3_enabled must be false"
    );

    let server = RunningServer::start(make_server_opts(
        cfg,
        host_key,
        dir.path(),
        ServerAuthOverrides {
            static_authorized_keys: Some(Arc::new(verifier_for_keys(&[&user_key]))),
            allow_virtual_users: true,
            ..Default::default()
        },
    ))
    .await
    .expect("start server");
    let port = server.local_addr().port();

    let make_params = |mode: TransportMode| {
        let mut p = ConnectParams::new(
            "localhost",
            port,
            UnifiedAuthConfig::with_private_key("alice", user_key.clone()),
        );
        p.connect_host = Some("127.0.0.1".into());
        p.transport_mode = mode;
        p.host_key_policy = HostKeyPolicy::AcceptNew;
        p.connect_timeout = Duration::from_secs(3);
        p
    };

    // 1. QUIC `oxssh/1` succeeds.
    let quic_client = HandshakeRacer::connect(make_params(TransportMode::Quic))
        .await
        .expect("oxssh/1 QUIC must succeed when ssh3_enabled = false")
        .into_ox_quic()
        .unwrap();
    assert!(quic_client.ping().await.is_ok());
    quic_client.close();

    // 2. TCP SSHv2 succeeds.
    let ssh2_client = HandshakeRacer::connect(make_params(TransportMode::Ssh2Tcp))
        .await
        .expect("SSHv2 TCP must succeed when ssh3_enabled = false")
        .into_ssh2()
        .unwrap();
    let out = ssh2_client.exec_capture("printf ssh2-ok").await.unwrap();
    assert_eq!(out.stdout, b"ssh2-ok");
    let _ = ssh2_client.disconnect().await;

    // 3. SSH3 `h3` MUST be rejected!
    let ssh3_res = HandshakeRacer::connect(make_params(TransportMode::Ssh3)).await;
    assert!(
        ssh3_res.is_err(),
        "SSH3 h3 MUST be rejected when ssh3_enabled = false"
    );

    server.shutdown().await;
}
