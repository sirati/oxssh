use super::*;

// ============================================================================
// Test 4: ALPN "h3" Interoperability Against an Ssh3ServerHandler-Only Endpoint
// ============================================================================

#[tokio::test]
async fn test4_alpn_h3_interop_against_ssh3_only_endpoint() {
    let host_key = HostKeyPair::generate_ed25519("ssh3-only-host").unwrap();
    let user_key = gen_ed25519_key();

    // Build a VANILLA Quinn server endpoint (NO AdaptiveRedundancySocket!) speaking ONLY ALPN "h3".
    let server_tls = build_server_tls_config(
        &host_key,
        &ServerTlsOptions {
            alpn_protocols: vec![ALPN_HTTP3.to_vec()],
            server_names: vec!["localhost".to_owned()],
            enable_zero_rtt: false,
        },
    )
    .unwrap();
    let qcrypto = quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(server_tls)).unwrap();
    let mut qcfg = quinn::ServerConfig::with_crypto(Arc::new(qcrypto));
    qcfg.transport_config(Arc::new(default_ssh3_transport_config()));

    let server_ep =
        quinn::Endpoint::server(qcfg, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
    let addr = server_ep.local_addr().unwrap();

    let (ev_tx, mut ev_rx) = mpsc::channel(32);
    let handler = Ssh3ServerHandler::new(Ssh3ServerConfig::new(
        "/ssh3-secret",
        verifier_for_keys(&[&user_key]),
    ));
    let ep_accept = server_ep.clone();
    tokio::spawn(async move {
        while let Some(inc) = ep_accept.accept().await {
            let h = handler.clone();
            let tx = ev_tx.clone();
            tokio::spawn(async move {
                if let Ok(conn) = inc.await {
                    let _ = h.handle_connection(conn, tx).await;
                }
            });
        }
    });

    tokio::spawn(async move {
        while let Some(ev) = ev_rx.recv().await {
            if let Ssh3ServerEvent::SessionOpened {
                conversation,
                mut session,
            } = ev
            {
                let user = conversation.username.clone();
                tokio::spawn(async move {
                    if let Ok(Some(Ssh3ChannelMessage::Request {
                        request: Ssh3ChannelRequest::Exec { command },
                        ..
                    })) = session.recv_message().await
                    {
                        let _ = session
                            .send_stdout(Bytes::from(format!("h3-only:{user}:{command}")))
                            .await;
                        let _ = session.send_exit_status(0).await;
                        let _ = session.finish();
                    }
                });
            }
        }
    });

    // Racer in Auto mode offering ["oxssh/1", "h3"] MUST negotiate "h3" and return Ssh3Client!
    let mut params = make_connect_params(addr.port(), "alice", user_key, TransportMode::Auto);
    params.ssh3_url_path = "/ssh3-secret".to_owned();

    let conn = HandshakeRacer::connect(params)
        .await
        .expect("Auto racer must connect to Ssh3ServerHandler-only endpoint");
    let ssh3 = conn
        .into_ssh3()
        .expect("expected RacedConnection::Ssh3 on ALPN h3 endpoint");

    let out = ssh3.exec("hello-h3").await.unwrap();
    assert_eq!(out.stdout, b"h3-only:alice:hello-h3");
    assert_eq!(out.exit_status, Some(0));

    ssh3.close();
    server_ep.close(0u32.into(), b"done");
}

// ============================================================================
// Test 5: Mixed ProxyJump Topologies (All 4 Topologies End-to-End!)
// ============================================================================

#[tokio::test]
async fn test5a_proxy_jump_quic_bastion_to_quic_target_udp_relay() {
    let bastion_key = Arc::new(HostKeyPair::generate_ed25519("bastion-q").unwrap());
    let target_key = Arc::new(HostKeyPair::generate_ed25519("target-q").unwrap());
    let user_key = gen_ed25519_key();

    let bastion = spawn_dual_server(
        bastion_key,
        &[&user_key],
        DdosConfig::default(),
        None,
        "bastion",
        None,
    )
    .await;
    let target = spawn_dual_server(
        target_key,
        &[&user_key],
        DdosConfig::default(),
        None,
        "target-quic",
        None,
    )
    .await;

    let hop = JumpConnectSpec::new(make_connect_params(
        bastion.local_addr().port(),
        "alice",
        user_key.clone(),
        TransportMode::Auto,
    ));
    let target_params = make_connect_params(
        target.local_addr().port(),
        "alice",
        user_key,
        TransportMode::Auto,
    );

    let conn = HandshakeRacer::connect_with_proxy_jump(&[hop], target_params)
        .await
        .expect("Topology 1 (QUIC bastion -> QUIC target) must succeed");
    let client = conn
        .into_ox_quic()
        .expect("Topology 1 must return RacedConnection::OxQuic end-to-end");

    assert!(client.ping().await.is_ok());
    let (_sid, _sec, mut sess) = client.open_session(None, false).await.unwrap();
    sess.request_exec("topo1-udp-relay").await.unwrap();
    match sess.recv_message().await.unwrap().unwrap() {
        OxMessage::SessionData { payload, .. } => {
            assert_eq!(payload, b"target-quic:user=alice:cmd=topo1-udp-relay");
        }
        other => panic!("unexpected session message: {other:?}"),
    }

    client.close();
    bastion.shutdown().await;
    target.shutdown().await;
}

#[tokio::test]
async fn test5b_proxy_jump_quic_bastion_to_plain_ssh2_target() {
    let bastion_key = Arc::new(HostKeyPair::generate_ed25519("bastion-q2").unwrap());
    let user_key = gen_ed25519_key();

    let bastion = spawn_dual_server(
        bastion_key,
        &[&user_key],
        DdosConfig::default(),
        None,
        "bastion",
        None,
    )
    .await;
    let (target_addr, target_stop) = spawn_tcp_only_ssh2_server(&user_key, "target-ssh2").await;

    let hop = JumpConnectSpec::new(make_connect_params(
        bastion.local_addr().port(),
        "alice",
        user_key.clone(),
        TransportMode::Auto,
    ));
    let target_params =
        make_connect_params(target_addr.port(), "alice", user_key, TransportMode::Auto);

    let conn = HandshakeRacer::connect_with_proxy_jump(&[hop], target_params)
        .await
        .expect("Topology 2 (QUIC bastion -> plain SSH2 target) must succeed");
    let ssh2 = conn
        .into_ssh2()
        .expect("Topology 2 must return RacedConnection::Ssh2 end-to-end");

    let out = ssh2.exec_capture("topo2-direct-tcp").await.unwrap();
    assert_eq!(out.stdout, b"target-ssh2:ssh2:topo2-direct-tcp");
    assert_eq!(out.exit_status, Some(0));

    let _ = ssh2.disconnect().await;
    let _ = target_stop.send(true);
    bastion.shutdown().await;
}

#[tokio::test]
async fn test5c_proxy_jump_plain_ssh2_bastion_udpmux_to_quic_target() {
    let target_key = Arc::new(HostKeyPair::generate_ed25519("target-qmux").unwrap());
    let user_key = gen_ed25519_key();

    // Vanilla TCP-only SSH2 bastion (NO QUIC, NO UDP!)
    let (bastion_addr, bastion_stop) = spawn_tcp_only_ssh2_server(&user_key, "bastion-ssh2").await;

    // OxSSH DualServer target (accepts "QMUX" on TCP and bridges to local QUIC UDP!)
    let target_ddos = DdosConfig {
        exempt_list: vec!["127.0.0.0/8".into()],
        ..DdosConfig::default()
    };
    let target = spawn_dual_server(
        target_key,
        &[&user_key],
        target_ddos,
        None,
        "target-udpmux",
        None,
    )
    .await;

    // Topology 3: 8 independent TCP SSH2 connections -> QMUX -> VirtualUdpSocket -> OxQuic!
    let hop = JumpConnectSpec::new(make_connect_params(
        bastion_addr.port(),
        "alice",
        user_key.clone(),
        TransportMode::Auto,
    ))
    .with_udpmux_links(8);

    let target_params = make_connect_params(
        target.local_addr().port(),
        "alice",
        user_key,
        TransportMode::Auto,
    );

    let conn = HandshakeRacer::connect_with_proxy_jump(&[hop], target_params)
        .await
        .expect("Topology 3 (plain SSH2 bastion -> 8-link udpmux -> QUIC target) must succeed");
    let client = conn
        .into_ox_quic()
        .expect("Topology 3 must return RacedConnection::OxQuic end-to-end through SSH2 bastion!");

    // Confirm the server's MuxServerBridge registered our active QMUX session!
    assert_eq!(
        target
            .mux_bridge()
            .unwrap()
            .active_sessions()
            .await
            .unwrap(),
        1
    );

    assert!(client.ping().await.is_ok());
    let (_sid, _sec, mut sess) = client.open_session(None, false).await.unwrap();
    sess.request_exec("topo3-udpmux-8links").await.unwrap();
    match sess.recv_message().await.unwrap().unwrap() {
        OxMessage::SessionData { payload, .. } => {
            assert_eq!(payload, b"target-udpmux:user=alice:cmd=topo3-udpmux-8links");
        }
        other => panic!("unexpected session message: {other:?}"),
    }

    client.close();
    let _ = bastion_stop.send(true);
    target.shutdown().await;
}
