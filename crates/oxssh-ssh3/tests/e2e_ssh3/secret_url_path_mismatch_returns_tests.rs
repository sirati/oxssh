use super::*;

#[tokio::test]
async fn per_user_denial_takes_precedence_over_shared_keys() {
    let key = gen_ed25519_key();
    let mut config = Ssh3ServerConfig::new("/per-user", verifier_for_keys(&[&key]));
    config.authorized_keys_for_user = Some(Arc::new(|_, _| None));
    let harness = spawn_test_server(config).await;
    let client = Ssh3ClientConfig::new(
        format!("localhost:{}", harness.server_addr.port()),
        "/per-user",
        "alice",
        Ssh3ClientAuth::public_key(key),
    );
    let result = Ssh3Client::dial(
        &harness.client_endpoint,
        harness.server_addr,
        "localhost",
        client,
    )
    .await;
    assert!(matches!(result, Err(OxError::AuthFailed(_))));
}

#[tokio::test]
async fn secret_url_path_mismatch_returns_404_and_rejects_unauthenticated_channel() {
    let user_key = gen_ed25519_key();
    let server_cfg = Ssh3ServerConfig::new("/my-hidden-ssh3-path", verifier_for_keys(&[&user_key]));
    let harness = spawn_test_server(server_cfg).await;

    // 1. Even with a valid authorized key, hitting the wrong URL path MUST return HTTP 404.
    let wrong_path_cfg = Ssh3ClientConfig::new(
        format!("localhost:{}", harness.server_addr.port()),
        "/wrong-path",
        "alice",
        Ssh3ClientAuth::public_key(user_key.clone()),
    );
    let err = match Ssh3Client::dial(
        &harness.client_endpoint,
        harness.server_addr,
        "localhost",
        wrong_path_cfg,
    )
    .await
    {
        Ok(_) => panic!("expected 404 rejection on wrong secret path"),
        Err(e) => e,
    };
    assert!(
        err.to_string().contains("404"),
        "expected 404 error, got: {err}"
    );

    // 2. Right path with an unauthorized key MUST fail with AuthFailed (401).
    let rogue_key = gen_ed25519_key();
    let bad_key_cfg = Ssh3ClientConfig::new(
        format!("localhost:{}", harness.server_addr.port()),
        "/my-hidden-ssh3-path",
        "alice",
        Ssh3ClientAuth::public_key(rogue_key),
    );
    let err = match Ssh3Client::dial(
        &harness.client_endpoint,
        harness.server_addr,
        "localhost",
        bad_key_cfg,
    )
    .await
    {
        Ok(_) => panic!("expected 401 auth failure for unauthorized key"),
        Err(e) => e,
    };
    assert!(matches!(err, OxError::AuthFailed(_)), "got: {err:?}");

    // 3. Attempting to open an SSH3 channel stream without completing Extended CONNECT auth
    //    MUST be reset by the server immediately.
    let raw_conn = harness
        .client_endpoint
        .connect(harness.server_addr, "localhost")
        .unwrap()
        .await
        .unwrap();
    let (mut send, mut recv) = raw_conn.open_bi().await.unwrap();
    let spoofed_hdr = Ssh3ChannelHeader {
        conversation_control_stream_id: 0,
        channel_type: Ssh3ChannelType::Session,
        max_packet_size: 32_768,
    }
    .encode_to_bytes()
    .unwrap();
    send.write_all(&spoofed_hdr).await.unwrap();
    let mut buf = [0u8; 16];
    let read_res = tokio::time::timeout(Duration::from_secs(2), recv.read(&mut buf))
        .await
        .expect("server must reset unauthenticated channel stream promptly");
    assert!(
        read_res.is_err(),
        "expected stream reset on unauthenticated channel, got: {read_res:?}"
    );
}

#[tokio::test]
async fn e2e_jwt_auth_ed25519_and_ecdsa_exec_with_stdout_stderr_and_exit_status() {
    let ed_key = gen_ed25519_key();
    let p256_key = gen_p256_key();
    let server_cfg =
        Ssh3ServerConfig::new("/ssh3-secret", verifier_for_keys(&[&ed_key, &p256_key]));
    let mut harness = spawn_test_server(server_cfg).await;

    // Spawn mock server exec handler.
    tokio::spawn(async move {
        while let Some(ev) = harness.events_rx.recv().await {
            if let Ssh3ServerEvent::SessionOpened {
                conversation,
                mut session,
            } = ev
            {
                let username = conversation.username.clone();
                tokio::spawn(async move {
                    if let Ok(Some(Ssh3ChannelMessage::Request {
                        request: Ssh3ChannelRequest::Exec { command },
                        ..
                    })) = session.recv_message().await
                    {
                        session
                            .send_stdout(Bytes::from(format!("user={username} cmd={command}\n")))
                            .await
                            .unwrap();
                        session
                            .send_stderr(Bytes::from_static(b"warn: mock stderr\n"))
                            .await
                            .unwrap();
                        session.send_exit_status(7).await.unwrap();
                        session.finish().unwrap();
                    }
                });
            }
        }
    });

    for (user, key) in [("alice", ed_key), ("bob", p256_key)] {
        let client_cfg = Ssh3ClientConfig::new(
            format!("localhost:{}", harness.server_addr.port()),
            "/ssh3-secret",
            user,
            Ssh3ClientAuth::public_key(key),
        );
        let client = Ssh3Client::dial(
            &harness.client_endpoint,
            harness.server_addr,
            "localhost",
            client_cfg,
        )
        .await
        .unwrap();

        let output = client.exec("uname -a").await.unwrap();
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            format!("user={user} cmd=uname -a\n")
        );
        assert_eq!(output.stderr, b"warn: mock stderr\n");
        assert_eq!(output.exit_status, Some(7));
        assert_eq!(output.exit_signal, None);
        client.close();
    }
}

#[tokio::test]
async fn ssh3_login_grace_time_expires_unauthenticated_connection() {
    let user_key = gen_ed25519_key();
    let server_cfg = Ssh3ServerConfig::new("/ssh3-grace", verifier_for_keys(&[&user_key]))
        .with_login_grace_time(Duration::from_millis(200));

    let host_key = HostKeyPair::generate_ed25519("test-ssh3-grace").unwrap();
    let server_tls = build_server_tls_config(
        &host_key,
        &ServerTlsOptions {
            alpn_protocols: vec![ALPN_HTTP3.to_vec()],
            server_names: vec!["localhost".to_owned()],
            enable_zero_rtt: false,
        },
    )
    .unwrap();
    let quic_server_crypto =
        quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(server_tls)).unwrap();
    let mut quic_server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_server_crypto));
    quic_server_cfg.transport_config(Arc::new(default_ssh3_transport_config()));

    let server_ep = quinn::Endpoint::server(
        quic_server_cfg,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    )
    .unwrap();
    let server_addr = server_ep.local_addr().unwrap();

    let (client_tls, _verified_rx) = build_client_tls_config(ClientTlsOptions {
        target_host: "localhost".to_owned(),
        target_port: server_addr.port(),
        known_hosts: KnownHostsStore::default(),
        policy: HostKeyPolicy::AcceptNew,
        prompt_callback: None,
        alpn_protocols: vec![ALPN_HTTP3.to_vec()],
        enable_zero_rtt: false,
    })
    .unwrap();
    let quic_client_crypto =
        quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(client_tls)).unwrap();
    let mut quic_client_cfg = quinn::ClientConfig::new(Arc::new(quic_client_crypto));
    quic_client_cfg.transport_config(Arc::new(default_ssh3_transport_config()));
    let mut client_ep =
        quinn::Endpoint::client(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
    client_ep.set_default_client_config(quic_client_cfg);

    let handler = Ssh3ServerHandler::new(server_cfg);
    let (events_tx, _events_rx) = mpsc::channel::<Ssh3ServerEvent>(16);
    let server_task = tokio::spawn(async move {
        let incoming = server_ep.accept().await.expect("expected incoming QUIC");
        let conn = incoming.await.expect("expected QUIC handshake");
        handler.handle_connection(conn, events_tx).await
    });

    let raw_conn = client_ep
        .connect(server_addr, "localhost")
        .unwrap()
        .await
        .unwrap();

    let res = tokio::time::timeout(Duration::from_secs(3), server_task)
        .await
        .expect("SSH3 login grace timeout did not fire promptly")
        .expect("server task panicked");
    assert!(
        matches!(res, Err(OxError::Timeout(_))),
        "expected Timeout, got: {res:?}"
    );
    tokio::time::timeout(Duration::from_secs(2), raw_conn.closed())
        .await
        .expect("client connection should be closed after login grace timeout");
}
