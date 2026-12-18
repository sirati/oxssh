use super::*;

#[tokio::test]
async fn test5d_proxy_jump_plain_ssh2_bastion_to_plain_ssh2_target_fallback() {
    let user_key = gen_ed25519_key();
    let (bastion_addr, bastion_stop) = spawn_tcp_only_ssh2_server(&user_key, "bastion-ssh2").await;
    let (target_addr, target_stop) = spawn_tcp_only_ssh2_server(&user_key, "target-ssh2").await;

    // Topology 4 via Auto mode: detects SSH2 banner on QMUX probe and falls back cleanly!
    let hop = JumpConnectSpec::new(make_connect_params(
        bastion_addr.port(),
        "alice",
        user_key.clone(),
        TransportMode::Auto,
    ))
    .with_udpmux_links(4);
    let target_params =
        make_connect_params(target_addr.port(), "alice", user_key, TransportMode::Auto);

    let conn = HandshakeRacer::connect_with_proxy_jump(&[hop], target_params)
        .await
        .expect("Topology 4 (plain SSH2 bastion -> plain SSH2 target) must succeed");
    let ssh2 = conn
        .into_ssh2()
        .expect("Topology 4 must fall back to RacedConnection::Ssh2");

    let out = ssh2.exec_capture("topo4-fallback").await.unwrap();
    assert_eq!(out.stdout, b"target-ssh2:ssh2:topo4-fallback");
    assert_eq!(out.exit_status, Some(0));

    let _ = ssh2.disconnect().await;
    let _ = bastion_stop.send(true);
    let _ = target_stop.send(true);
}

// ============================================================================
// Test 6: DDoS Penalty Actor, IPv6 /64 Bucketing, Exempt CIDRs, QUIC Retry,
//         TCP Garbage Penalty, Socket Migration, and Forwarding Features
// ============================================================================

#[tokio::test]
async fn test6_ddos_penalties_ipv6_exempt_quic_retry_and_forwarding() {
    let host_key = Arc::new(HostKeyPair::generate_ed25519("ddos-host").unwrap());
    let good_key = gen_ed25519_key();
    let bad_key = gen_ed25519_key();

    // ---- 6a. DDoS penalty blocking, IPv6 /64 bucketing, and exempt CIDR bypass ----
    let ddos_cfg = DdosConfig {
        penalties: PenaltyConfig {
            enabled: true,
            authfail_secs: 10,
            noauth_secs: 5,
            grace_timeout_secs: 15,
            crash_secs: 30,
            min_secs: 15,
            max_secs: 60,
            ..PenaltyConfig::default()
        },
        exempt_list: vec!["192.0.2.0/24".into(), "2001:db8:eeee::/48".into()],
        max_startups: MaxStartups {
            start: 4,
            rate: 100,
            full: 8,
        },
        max_startups_per_ip: 8,
        ..DdosConfig::default()
    };

    let server = spawn_dual_server(
        Arc::clone(&host_key),
        &[&good_key],
        ddos_cfg,
        None,
        "ddos",
        None,
    )
    .await;
    let ddos = server.ddos().clone();

    // Exempt CIDR never gets penalized or blocked.
    let exempt_ip: IpAddr = "192.0.2.55".parse().unwrap();
    for _ in 0..5 {
        let st = ddos.record_auth_fail(exempt_ip).await.unwrap();
        assert!(st.exempt && !st.blocked);
    }
    assert!(ddos.is_blocked(exempt_ip).await.unwrap().is_none());

    // IPv6 /64 bucketing: two different addresses in the same /64 accumulate together -> blocked!
    let v6_1 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0xaaaa, 0xbbbb, 0, 0, 0, 1));
    let v6_2 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0xaaaa, 0xbbbb, 1, 2, 3, 4));
    let v6_other = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0xaaaa, 0xcccc, 0, 0, 0, 1));
    assert!(!ddos.record_auth_fail(v6_1).await.unwrap().blocked); // 10s < 15s
    assert!(ddos.record_auth_fail(v6_2).await.unwrap().blocked); // 20s >= 15s -> blocked!
    assert!(ddos.is_blocked(v6_1).await.unwrap().is_some());
    assert!(ddos.is_blocked(v6_2).await.unwrap().is_some());
    assert!(ddos.is_blocked(v6_other).await.unwrap().is_none());

    // ---- 6b. QUIC Stateless Retry under startup load (> half of MaxStartups.start = 2) ----
    // Hold 3 startup permits from dummy peers -> active_startups (3) > 4/2 (2) -> retry enabled!
    let p1 = ddos
        .try_acquire_startup(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)))
        .await
        .unwrap();
    let p2 = ddos
        .try_acquire_startup(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)))
        .await
        .unwrap();
    let p3 = ddos
        .try_acquire_startup(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 3)))
        .await
        .unwrap();
    assert!(ddos.should_require_quic_retry());

    // Connecting a legitimate client while QUIC stateless Retry is active MUST succeed cleanly!
    let client = HandshakeRacer::connect(make_connect_params(
        server.local_addr().port(),
        "alice",
        good_key.clone(),
        TransportMode::Quic,
    ))
    .await
    .expect("QUIC client must transparently handle server stateless Retry")
    .into_ox_quic()
    .unwrap();
    drop(p1);
    drop(p2);
    drop(p3);
    assert!(!ddos.should_require_quic_retry());

    // ---- 6c. Live OxQuic features: migration, UDP datagram + oversized stream fallback,
    //          reverse TCP, agent forwarding, keystroke chaff, and flaky metrics ----
    let old_addr = client.adaptive_socket().unwrap().local_addr().unwrap();
    let new_addr = client
        .migrate_local_socket(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
        .await
        .expect("proactive socket migration must succeed");
    assert_ne!(old_addr, new_addr);
    assert!(client.ping().await.is_ok());
    let _metrics = *client.flaky_metrics().borrow();
    client.send_keystroke_chaff(vec![0u8; 64]).await.unwrap();

    // Direct UDP forwarding: verify BOTH small datagram AND oversized (>2000 B) stream fallback!
    let udp_echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_echo_addr = udp_echo.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 8192];
        while let Ok((n, peer)) = udp_echo.recv_from(&mut buf).await {
            let _ = udp_echo.send_to(&buf[..n], peer).await;
        }
    });
    let mut udp_ch = client
        .open_direct_udp("127.0.0.1", udp_echo_addr.port())
        .await
        .unwrap();
    // Small packet -> QUIC datagram path.
    udp_ch.send("", b"small-dgram".to_vec()).await.unwrap();
    let (_, small_reply) = tokio::time::timeout(Duration::from_secs(2), udp_ch.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(small_reply, b"small-dgram");

    // Large packet (3000 bytes > max_datagram_size) -> automatic reliable stream fallback!
    let large_payload = vec![0x5Au8; 3000];
    udp_ch.send("", large_payload.clone()).await.unwrap();
    let (_, large_reply) = tokio::time::timeout(Duration::from_secs(2), udp_ch.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(large_reply, large_payload);

    // Reverse TCP forwarding (-R) + Agent forwarding!
    let mut rev_listener = client.listen_reverse_tcp("127.0.0.1", 0).await.unwrap();
    let rev_port = rev_listener.bound_port();
    assert_ne!(rev_port, 0);
    let mut ext_tcp = TcpStream::connect(("127.0.0.1", rev_port)).await.unwrap();
    ext_tcp.write_all(b"hello-rev").await.unwrap();
    let mut incoming_rev = tokio::time::timeout(Duration::from_secs(2), rev_listener.accept())
        .await
        .unwrap()
        .unwrap();
    let mut rbuf = [0u8; 9];
    incoming_rev.stream.read_exact(&mut rbuf).await.unwrap();
    assert_eq!(&rbuf, b"hello-rev");
    rev_listener.cancel().await.unwrap();

    let mut agent_rx = client.request_agent_forwarding().await.unwrap();
    let mut agent_ch = tokio::time::timeout(Duration::from_secs(2), agent_rx.recv())
        .await
        .unwrap()
        .unwrap();
    let mut abuf = [0u8; 10];
    agent_ch.read_exact(&mut abuf).await.unwrap();
    assert_eq!(&abuf, b"agent-ping");

    client.close();

    // ---- 6d. Unknown TCP prefix & repeated failed auths penalize and block loopback ----
    // Send 3 garbage TCP prefixes ("HTTP") -> 3 * noauth(5s) = 15s >= min_secs(15s) -> blocked!
    for _ in 0..3 {
        if let Ok(mut s) = TcpStream::connect(server.local_addr()).await {
            let _ = s.write_all(b"HTTP").await;
            let _ = s.flush().await;
            let mut b = [0u8; 1];
            let _ = tokio::time::timeout(Duration::from_millis(500), s.read(&mut b)).await;
        }
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        ddos.is_blocked(IpAddr::V4(Ipv4Addr::LOCALHOST))
            .await
            .unwrap()
            .is_some(),
        "repeated unknown TCP prefixes must trigger noauth block"
    );

    // Even with a valid key (or bad key), a blocked peer is now refused!
    let mut blocked_params = make_connect_params(
        server.local_addr().port(),
        "alice",
        bad_key,
        TransportMode::Ssh2Tcp,
    );
    blocked_params.connect_timeout = Duration::from_secs(2);
    assert!(
        HandshakeRacer::connect(blocked_params).await.is_err(),
        "blocked peer must be rejected by DualServer"
    );

    server.shutdown().await;
}
