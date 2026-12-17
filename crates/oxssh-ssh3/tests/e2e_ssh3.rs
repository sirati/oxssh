//! End-to-end async integration tests for `oxssh-ssh3` over real Quinn ALPN `"h3"` endpoints.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use oxssh_core::{ALPN_HTTP3, OxError, WindowSize};
use oxssh_crypto::{
    AuthorizedKeysVerifier, ClientTlsOptions, HostKeyPair, HostKeyPolicy, KnownHostsStore,
    ServerTlsOptions, build_client_tls_config, build_server_tls_config,
};
use oxssh_ssh3::{
    Ssh3ChannelHeader, Ssh3ChannelMessage, Ssh3ChannelRequest, Ssh3ChannelType, Ssh3Client,
    Ssh3ClientAuth, Ssh3ClientConfig, Ssh3ExitInfo, Ssh3ServerConfig, Ssh3ServerEvent,
    Ssh3ServerHandler, Ssh3SessionEvent, default_ssh3_transport_config,
};
use aws_lc_rs::encoding::AsBigEndian as _;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
use ssh_key::Algorithm;
use ssh_key::getrandom::SysRng;
use ssh_key::private::{EcdsaKeypair, EcdsaPrivateKey, KeypairData, PrivateKey};
use ssh_key::public::EcdsaPublicKey;
use ssh_key::rand_core::UnwrapErr;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

struct TestHarness {
    server_addr: SocketAddr,
    client_endpoint: quinn::Endpoint,
    _server_endpoint: quinn::Endpoint,
    events_rx: mpsc::Receiver<Ssh3ServerEvent>,
}

async fn spawn_test_server(server_cfg: Ssh3ServerConfig) -> TestHarness {
    let host_key = HostKeyPair::generate_ed25519("test-ssh3-host").unwrap();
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

    let server_endpoint = quinn::Endpoint::server(
        quic_server_cfg,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    )
    .unwrap();
    let server_addr = server_endpoint.local_addr().unwrap();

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

    let mut client_endpoint =
        quinn::Endpoint::client(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
    client_endpoint.set_default_client_config(quic_client_cfg);

    let (events_tx, events_rx) = mpsc::channel::<Ssh3ServerEvent>(64);
    let handler = Ssh3ServerHandler::new(server_cfg);
    let accept_ep = server_endpoint.clone();
    tokio::spawn(async move {
        while let Some(incoming) = accept_ep.accept().await {
            let h = handler.clone();
            let tx = events_tx.clone();
            tokio::spawn(async move {
                if let Ok(conn) = incoming.await {
                    let _ = h.handle_connection(conn, tx).await;
                }
            });
        }
    });

    TestHarness {
        server_addr,
        client_endpoint,
        _server_endpoint: server_endpoint,
        events_rx,
    }
}

fn gen_ed25519_key() -> PrivateKey {
    let mut rng = UnwrapErr(SysRng);
    PrivateKey::random(&mut rng, Algorithm::Ed25519).unwrap()
}

fn gen_p256_key() -> PrivateKey {
    let aws_p256 = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let raw_priv = aws_p256.private_key().as_be_bytes().unwrap();
    let mut priv256 = [0u8; 32];
    let slice = raw_priv.as_ref();
    priv256[32 - slice.len()..].copy_from_slice(slice);
    let pub256 = match EcdsaPublicKey::from_sec1_bytes(aws_p256.public_key().as_ref()).unwrap() {
        EcdsaPublicKey::NistP256(p) => p,
        _ => unreachable!(),
    };
    PrivateKey::new(
        KeypairData::Ecdsa(EcdsaKeypair::NistP256 {
            public: pub256,
            private: EcdsaPrivateKey::from(priv256),
        }),
        "p256-test",
    )
    .unwrap()
}

fn verifier_for_keys(keys: &[&PrivateKey]) -> AuthorizedKeysVerifier {
    let lines: Vec<String> = keys
        .iter()
        .map(|k| k.public_key().to_openssh().unwrap())
        .collect();
    AuthorizedKeysVerifier::parse(&lines.join("\n"))
}

#[tokio::test]
async fn per_user_denial_takes_precedence_over_shared_keys() {
    let key = gen_ed25519_key();
    let mut config = Ssh3ServerConfig::new("/per-user", verifier_for_keys(&[&key]));
    config.authorized_keys_for_user = Some(Arc::new(|_, _| None));
    let harness = spawn_test_server(config).await;
    let client = Ssh3ClientConfig::new(
        format!("localhost:{}", harness.server_addr.port()),
        "/per-user", "alice", Ssh3ClientAuth::public_key(key),
    );
    let result = Ssh3Client::dial(&harness.client_endpoint, harness.server_addr, "localhost", client).await;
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
    let server_cfg = Ssh3ServerConfig::new("/ssh3-secret", verifier_for_keys(&[&ed_key, &p256_key]));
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
async fn e2e_pty_interactive_session_window_change_signal_and_agent_forwarding() {
    let user_key = gen_ed25519_key();
    let server_cfg = Ssh3ServerConfig::new("/pty-endpoint", verifier_for_keys(&[&user_key]));
    let mut harness = spawn_test_server(server_cfg).await;

    let (server_recorded_tx, mut server_recorded_rx) = mpsc::channel::<String>(32);
    tokio::spawn(async move {
        while let Some(ev) = harness.events_rx.recv().await {
            if let Ssh3ServerEvent::SessionOpened {
                conversation,
                mut session,
            } = ev
            {
                let rec = server_recorded_tx.clone();
                tokio::spawn(async move {
                    while let Ok(Some(msg)) = session.recv_message().await {
                        match msg {
                            Ssh3ChannelMessage::Request { request, .. } => match request {
                                Ssh3ChannelRequest::Env { name, value } => {
                                    let _ = rec.send(format!("env:{name}={value}")).await;
                                }
                                Ssh3ChannelRequest::PtyReq { term, cols, rows, .. } => {
                                    let _ = rec.send(format!("pty:{term}:{cols}x{rows}")).await;
                                }
                                Ssh3ChannelRequest::AuthAgentReq => {
                                    let _ = rec.send("agent-req".to_owned()).await;
                                    // Open a server-initiated auth-agent channel back to client!
                                    let mut agent =
                                        conversation.open_auth_agent_channel().await.unwrap();
                                    agent.send(Bytes::from_static(b"agent-ping")).await.unwrap();
                                    let reply = agent.recv().await.unwrap().unwrap();
                                    let _ = rec
                                        .send(format!(
                                            "agent-reply:{}",
                                            String::from_utf8_lossy(&reply)
                                        ))
                                        .await;
                                    agent.finish().unwrap();
                                }
                                Ssh3ChannelRequest::Shell => {
                                    let _ = rec.send("shell".to_owned()).await;
                                    session
                                        .send_stdout(Bytes::from_static(b"welcome$ "))
                                        .await
                                        .unwrap();
                                }
                                Ssh3ChannelRequest::WindowChange { cols, rows, .. } => {
                                    let _ = rec.send(format!("winch:{cols}x{rows}")).await;
                                }
                                Ssh3ChannelRequest::Signal { signal_name } => {
                                    let _ = rec.send(format!("sig:{signal_name}")).await;
                                    session.send_exit_status(130).await.unwrap();
                                    session.finish().unwrap();
                                    break;
                                }
                                _ => {}
                            },
                            Ssh3ChannelMessage::Data(stdin) => {
                                let _ = rec
                                    .send(format!("stdin:{}", String::from_utf8_lossy(&stdin)))
                                    .await;
                                session.send_stdout(stdin).await.unwrap();
                            }
                            Ssh3ChannelMessage::ExtendedData { .. } => {}
                        }
                    }
                });
            }
        }
    });

    let client_cfg = Ssh3ClientConfig::new(
        format!("localhost:{}", harness.server_addr.port()),
        "/pty-endpoint",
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

    // Register client-side agent forwarding responder.
    let mut agent_rx = client.request_agent_forwarding().await.unwrap();
    tokio::spawn(async move {
        if let Some(mut agent_stream) = agent_rx.recv().await {
            let ping = agent_stream.recv().await.unwrap().unwrap();
            assert_eq!(ping.as_ref(), b"agent-ping");
            agent_stream
                .send(Bytes::from_static(b"agent-pong"))
                .await
                .unwrap();
            agent_stream.finish().unwrap();
        }
    });

    let mut session = client.open_session().await.unwrap();
    session.set_env("COLORTERM", "truecolor").await.unwrap();
    session
        .request_pty(
            "xterm-256color",
            WindowSize {
                cols: 100,
                rows: 30,
                pixel_width: 0,
                pixel_height: 0,
            },
            Bytes::new(),
        )
        .await
        .unwrap();
    session.request_agent_forwarding().await.unwrap();
    session.request_shell().await.unwrap();

    // Expect shell greeting.
    assert_eq!(
        session.recv_event().await,
        Some(Ssh3SessionEvent::Stdout(Bytes::from_static(b"welcome$ ")))
    );

    // Send stdin and expect echo.
    session
        .send_stdin(Bytes::from_static(b"hello pty\n"))
        .await
        .unwrap();
    assert_eq!(
        session.recv_event().await,
        Some(Ssh3SessionEvent::Stdout(Bytes::from_static(b"hello pty\n")))
    );

    // Resize PTY and send SIGINT.
    session
        .window_change(WindowSize {
            cols: 140,
            rows: 50,
            pixel_width: 0,
            pixel_height: 0,
        })
        .await
        .unwrap();
    session.send_signal("INT").await.unwrap();

    assert_eq!(
        session.recv_event().await,
        Some(Ssh3SessionEvent::ExitStatus(130))
    );
    assert_eq!(session.recv_event().await, Some(Ssh3SessionEvent::Eof));
    assert_eq!(session.exit_info(), Some(Ssh3ExitInfo::Status(130)));

    let mut observed = Vec::new();
    while let Ok(Some(item)) =
        tokio::time::timeout(Duration::from_millis(200), server_recorded_rx.recv()).await
    {
        observed.push(item);
        if observed.len() == 8 {
            break;
        }
    }
    assert_eq!(
        observed,
        vec![
            "env:COLORTERM=truecolor",
            "pty:xterm-256color:100x30",
            "agent-req",
            "agent-reply:agent-pong",
            "shell",
            "stdin:hello pty\n",
            "winch:140x50",
            "sig:INT",
        ]
    );
    client.close();
}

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
    let proxy = client.proxy_jump_udp("bastion-target.lan", 443).await.unwrap();
    let local_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    local_sock
        .send_to(b"quic-initial-packet", proxy.local_addr())
        .await
        .unwrap();
    let mut recv_buf = [0u8; 2048];
    let (n, from) = tokio::time::timeout(Duration::from_secs(2), local_sock.recv_from(&mut recv_buf))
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
    server_cfg.password_verifier =
        Some(Arc::new(|user, pass, _peer_ip| user == "ops" && pass == "s3cr3t!"));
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

#[tokio::test]
async fn e2e_racer_handoff_rs256_permitopen_and_reverse_forwards() {
    use oxssh_ssh3::Ssh3ForwardedChannel;
    use ssh_key::private::RsaKeypair;

    let mut rng = UnwrapErr(SysRng);
    let rsa_kp = RsaKeypair::random(&mut rng, 2048).unwrap();
    let rsa_key = PrivateKey::new(KeypairData::Rsa(rsa_kp), "rsa-user").unwrap();
    let ak_line = format!(
        "permitopen=\"allowed.internal:443\" {}",
        rsa_key.public_key().to_openssh().unwrap()
    );
    let verifier = AuthorizedKeysVerifier::parse(&ak_line);
    let server_cfg = Ssh3ServerConfig::new("/racer-ssh3", verifier);
    let mut harness = spawn_test_server(server_cfg).await;

    let (fwd_ready_tx, fwd_ready_rx) = tokio::sync::oneshot::channel::<()>();
    let mut fwd_ready_rx = Some(fwd_ready_rx);

    // Server opens reverse forwarded-tcpip & forwarded-udp once client registers its sink,
    // and echoes allowed direct-tcpip streams.
    tokio::spawn(async move {
        while let Some(ev) = harness.events_rx.recv().await {
            match ev {
                Ssh3ServerEvent::ConversationEstablished(conv) => {
                    let ready = fwd_ready_rx.take();
                    tokio::spawn(async move {
                        if let Some(rx) = ready {
                            let _ = rx.await;
                        }
                        let mut rtcp = conv
                            .open_forwarded_tcp("0.0.0.0", 8080, "203.0.113.5", 41234)
                            .await
                            .unwrap();
                        rtcp.send(Bytes::from_static(b"rev-tcp-hi")).await.unwrap();
                        let reply = rtcp.recv().await.unwrap().unwrap();
                        assert_eq!(reply.as_ref(), b"rev-tcp-ack");
                        rtcp.finish().unwrap();

                        let mut rudp = conv
                            .open_forwarded_udp("0.0.0.0", 5353, "203.0.113.5", 50000)
                            .await
                            .unwrap();
                        rudp.send(b"rev-udp-hi").unwrap();
                        let reply = tokio::time::timeout(Duration::from_secs(2), rudp.recv())
                            .await
                            .unwrap()
                            .unwrap();
                        assert_eq!(reply.as_ref(), b"rev-udp-ack");
                        rudp.close();
                    });
                }
                Ssh3ServerEvent::DirectTcpOpened { mut stream, .. } => {
                    tokio::spawn(async move {
                        while let Ok(Some(chunk)) = stream.recv().await {
                            stream.send(chunk).await.unwrap();
                        }
                        let _ = stream.finish();
                    });
                }
                _ => {}
            }
        }
    });

    // Simulate handshake racer dialing QUIC first and handing off the ALPN `"h3"` connection.
    let raw_conn = harness
        .client_endpoint
        .connect(harness.server_addr, "localhost")
        .unwrap()
        .await
        .unwrap();
    let client = Ssh3Client::connect_on_connection(
        raw_conn,
        Ssh3ClientConfig::new(
            format!("localhost:{}", harness.server_addr.port()),
            "/racer-ssh3",
            "rsa-alice",
            Ssh3ClientAuth::public_key(rsa_key),
        ),
    )
    .await
    .unwrap();

    let mut fwd_rx = client.accept_forwarded_channels().await.unwrap();
    let _ = fwd_ready_tx.send(());
    for _ in 0..2 {
        match tokio::time::timeout(Duration::from_secs(2), fwd_rx.recv())
            .await
            .unwrap()
            .unwrap()
        {
            Ssh3ForwardedChannel::Tcp {
                connected_port,
                mut stream,
                ..
            } => {
                assert_eq!(connected_port, 8080);
                let data = stream.recv().await.unwrap().unwrap();
                assert_eq!(data.as_ref(), b"rev-tcp-hi");
                stream.send(Bytes::from_static(b"rev-tcp-ack")).await.unwrap();
                stream.finish().unwrap();
            }
            Ssh3ForwardedChannel::Udp {
                connected_port,
                mut channel,
                ..
            } => {
                assert_eq!(connected_port, 5353);
                let data = tokio::time::timeout(Duration::from_secs(2), channel.recv())
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(data.as_ref(), b"rev-udp-hi");
                channel.send(b"rev-udp-ack").unwrap();
            }
        }
    }

    // Permitted direct-tcpip target succeeds.
    let mut allowed = client.open_direct_tcp("allowed.internal", 443).await.unwrap();
    allowed.send(Bytes::from_static(b"ok")).await.unwrap();
    assert_eq!(allowed.recv().await.unwrap().unwrap().as_ref(), b"ok");
    allowed.finish().unwrap();

    // Forbidden direct-tcpip target is rejected by authorized_keys `permitopen` policy!
    let mut denied = client.open_direct_tcp("forbidden.internal", 22).await.unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(2), denied.recv())
            .await
            .unwrap()
            .is_err()
    );

    client.close();
}
