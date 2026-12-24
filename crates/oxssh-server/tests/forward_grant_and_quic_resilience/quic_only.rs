use super::*;

#[tokio::test]
async fn transport_mode_quic_never_dials_tcp_or_bonds_tcp_companion() {
    // 1. Bind a TCP listener (counting accepted connections) and a silent UDP blackhole on the
    //    same port: TransportMode::Quic with TcpCompanionMode::Yes MUST NEVER open a TCP socket!
    let tcp_spy = TcpListener::bind("127.0.0.1:0").await.expect("bind tcp spy");
    let spy_port = tcp_spy.local_addr().unwrap().port();
    let _udp_blackhole = tokio::net::UdpSocket::bind(("127.0.0.1", spy_port)).await.ok();
    let tcp_accepts = Arc::new(AtomicUsize::new(0));
    let accepts_bg = Arc::clone(&tcp_accepts);
    let spy_task = tokio::spawn(async move {
        while let Ok((_sock, _)) = tcp_spy.accept().await {
            accepts_bg.fetch_add(1, Ordering::SeqCst);
        }
    });

    let user_key = gen_ed25519_key();
    let mut params = pubkey_params(spy_port, "alice", user_key.clone());
    params.transport_mode = TransportMode::Quic;
    params.tcp_companion = TcpCompanionMode::Yes;
    params.connect_timeout = Duration::from_millis(600);

    let res = HandshakeRacer::connect(params.clone()).await;
    assert!(res.is_err(), "blackholed UDP in TransportMode::Quic must fail, not fall back to TCP");
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        tcp_accepts.load(Ordering::SeqCst),
        0,
        "TransportMode::Quic must NEVER dial TCP even with TcpCompanionMode::Yes"
    );

    // 2. Direct holder connect with TransportMode::Quic (and with TcpCompanionMode::No) must also
    //    NEVER dial direct_tcp_port!
    let handoff = SessionHandoffInfo {
        session_id: SessionId([0x42; 16]),
        direct_udp_port: spy_port,
        direct_tcp_port: spy_port,
        holder_cert_sha256: [0x11; 32],
    };
    let mut hp_quic =
        DirectHolderConnectParams::from_connect_params(&params, handoff, ResumeSecret([0x55; 32]));
    hp_quic.connect_timeout = Duration::from_millis(500);
    assert!(HandshakeRacer::connect_direct_holder(hp_quic).await.is_err());

    let mut auto_no_tcp = params.clone();
    auto_no_tcp.transport_mode = TransportMode::Auto;
    auto_no_tcp.tcp_companion = TcpCompanionMode::No;
    let mut hp_no_tcp = DirectHolderConnectParams::from_connect_params(
        &auto_no_tcp,
        handoff,
        ResumeSecret([0x55; 32]),
    );
    hp_no_tcp.connect_timeout = Duration::from_millis(500);
    assert!(HandshakeRacer::connect_direct_holder(hp_no_tcp).await.is_err());

    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        tcp_accepts.load(Ordering::SeqCst),
        0,
        "connect_direct_holder must NEVER dial TCP under TransportMode::Quic or TcpCompanionMode::No"
    );
    spy_task.abort();

    // 3. Against a live dual-stack UDP+TCP RunningServer, TransportMode::Quic + TcpCompanionMode::Yes
    //    connects via UDP QUIC and MUST NOT bond any TCP QMUX companion sibling!
    let dir = TempDirGuard::new("oxssh-quic-only-no-companion");
    let host_key = HostKeyPair::generate_ed25519("quiconly.local").unwrap();
    let auth_keys = user_key.public_key().to_openssh().unwrap();
    let server = RunningServer::start(make_server_options(host_key, dir.path(), &auth_keys))
        .await
        .expect("start RunningServer");
    let port = server.local_addr().port();

    let mut live_params = pubkey_params(port, "alice", user_key);
    live_params.transport_mode = TransportMode::Quic;
    live_params.tcp_companion = TcpCompanionMode::Yes;
    let client = HandshakeRacer::connect(live_params)
        .await
        .expect("QUIC connect")
        .into_ox_quic()
        .expect("expected OxQuic");
    assert!(!client.is_tcp_qmux());
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        client.bonded_sibling_paths().iter().all(|p| !p.is_tcp_companion),
        "TransportMode::Quic must never bond a TCP QMUX companion sibling"
    );
    client.close();
    server.shutdown().await;
}
