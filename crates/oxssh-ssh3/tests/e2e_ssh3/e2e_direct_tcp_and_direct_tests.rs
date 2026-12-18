use super::*;

#[tokio::test]
async fn e2e_direct_tcp_and_direct_udp_and_proxy_jump_udp() {
    let user_key = gen_ed25519_key();
    let server_cfg = Ssh3ServerConfig::new("/fwd-secret", verifier_for_keys(&[&user_key]));
    let mut harness = spawn_test_server(server_cfg).await;

    // Server echoes direct-tcpip and direct-udp channels tagged with target host:port.
    tokio::spawn(async move {
        while let Some(ev) = harness.events_rx.recv().await {
            match ev {
                Ssh3ServerEvent::DirectTcpOpened {
                    target_host,
                    target_port,
                    mut stream,
                    ..
                } => {
                    tokio::spawn(async move {
                        let prefix = format!("tcp[{target_host}:{target_port}]:");
                        while let Ok(Some(chunk)) = stream.recv().await {
                            let mut out = prefix.as_bytes().to_vec();
                            out.extend_from_slice(&chunk);
                            stream.send(Bytes::from(out)).await.unwrap();
                        }
                        let _ = stream.finish();
                    });
                }
                Ssh3ServerEvent::DirectUdpOpened {
                    target_host,
                    target_port,
                    mut channel,
                    ..
                } => {
                    tokio::spawn(async move {
                        let prefix = format!("udp[{target_host}:{target_port}]:");
                        while let Some(dgram) = channel.recv().await {
                            let mut out = prefix.as_bytes().to_vec();
                            out.extend_from_slice(&dgram);
                            channel.send(&out).unwrap();
                        }
                    });
                }
                _ => {}
            }
        }
    });

    let client_cfg = Ssh3ClientConfig::new(
        format!("localhost:{}", harness.server_addr.port()),
        "/fwd-secret",
        "alice",
        Ssh3ClientAuth::public_key(user_key),
    );
    let client = Ssh3Client::dial(
        &harness.client_endpoint,
        harness.server_addr,
        "localhost",
        client_cfg,
    )
    .await
    .unwrap();

    // 1. Test direct-tcpip channel.
    let mut tcp = client.open_direct_tcp("internal.db", 5432).await.unwrap();
    tcp.send(Bytes::from_static(b"SELECT 1")).await.unwrap();
    let tcp_resp = tcp.recv().await.unwrap().unwrap();
    assert_eq!(tcp_resp.as_ref(), b"tcp[internal.db:5432]:SELECT 1");
    tcp.finish().unwrap();
    assert_eq!(tcp.recv().await.unwrap(), None);

    // 2. Test direct-udp channel over real QUIC DATAGRAM frames.
    let mut udp = client.open_direct_udp("1.1.1.1", 53).await.unwrap();
    udp.send(b"dns-query-1").unwrap();
    let d1 = tokio::time::timeout(Duration::from_secs(2), udp.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(d1.as_ref(), b"udp[1.1.1.1:53]:dns-query-1");

    udp.send(b"dns-query-2").unwrap();
    let d2 = tokio::time::timeout(Duration::from_secs(2), udp.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(d2.as_ref(), b"udp[1.1.1.1:53]:dns-query-2");
    udp.close();

    // 3. Test proxy_jump_udp local loopback UDP bridge over QUIC DATAGRAM frames.
    let proxy = client
        .proxy_jump_udp("bastion-target.lan", 443)
        .await
        .unwrap();
    let local_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    local_sock
        .send_to(b"quic-initial-packet", proxy.local_addr())
        .await
        .unwrap();
    let mut recv_buf = [0u8; 2048];
    let (n, from) =
        tokio::time::timeout(Duration::from_secs(2), local_sock.recv_from(&mut recv_buf))
            .await
            .unwrap()
            .unwrap();
    assert_eq!(from, proxy.local_addr());
    assert_eq!(
        &recv_buf[..n],
        b"udp[bastion-target.lan:443]:quic-initial-packet"
    );

    proxy.shutdown();
    client.close();
}

#[tokio::test]
async fn e2e_basic_password_and_oidc_bearer_auth() {
    let mut server_cfg = Ssh3ServerConfig::with_url_path("/alt-auth");
    server_cfg.password_verifier = Some(Arc::new(|user, pass, _peer_ip| {
        user == "ops" && pass == "s3cr3t!"
    }));
    server_cfg.oidc_verifier = Some(Arc::new(|token, _conv_id| {
        if token == "valid-oidc-jwt-token" {
            Ok("oidc-alice".to_owned())
        } else {
            Err(OxError::AuthFailed("invalid OIDC token".into()))
        }
    }));

    let mut harness = spawn_test_server(server_cfg).await;
    tokio::spawn(async move {
        while let Some(ev) = harness.events_rx.recv().await {
            if let Ssh3ServerEvent::SessionOpened {
                conversation,
                mut session,
            } = ev
            {
                let user = conversation.username.clone();
                tokio::spawn(async move {
                    if let Ok(Some(Ssh3ChannelMessage::Request {
                        request: Ssh3ChannelRequest::Exec { .. },
                        ..
                    })) = session.recv_message().await
                    {
                        session.send_stdout(Bytes::from(user)).await.unwrap();
                        session.send_exit_status(0).await.unwrap();
                        session.finish().unwrap();
                    }
                });
            }
        }
    });

    // Basic auth succeeds with valid credentials.
    let basic_client = Ssh3Client::dial(
        &harness.client_endpoint,
        harness.server_addr,
        "localhost",
        Ssh3ClientConfig::new(
            format!("localhost:{}", harness.server_addr.port()),
            "/alt-auth",
            "ops",
            Ssh3ClientAuth::Password("s3cr3t!".to_owned()),
        ),
    )
    .await
    .unwrap();
    let out = basic_client.exec("whoami").await.unwrap();
    assert_eq!(out.stdout, b"ops");
    basic_client.close();

    // Basic auth fails with wrong password.
    let bad_basic = Ssh3Client::dial(
        &harness.client_endpoint,
        harness.server_addr,
        "localhost",
        Ssh3ClientConfig::new(
            format!("localhost:{}", harness.server_addr.port()),
            "/alt-auth",
            "ops",
            Ssh3ClientAuth::Password("wrong".to_owned()),
        ),
    )
    .await;
    assert!(matches!(bad_basic, Err(OxError::AuthFailed(_))));

    // OIDC Bearer token succeeds.
    let oidc_client = Ssh3Client::dial(
        &harness.client_endpoint,
        harness.server_addr,
        "localhost",
        Ssh3ClientConfig::new(
            format!("localhost:{}", harness.server_addr.port()),
            "/alt-auth",
            "ignored",
            Ssh3ClientAuth::BearerToken("valid-oidc-jwt-token".to_owned()),
        ),
    )
    .await
    .unwrap();
    let out = oidc_client.exec("whoami").await.unwrap();
    assert_eq!(out.stdout, b"oidc-alice");
    oidc_client.close();
}
