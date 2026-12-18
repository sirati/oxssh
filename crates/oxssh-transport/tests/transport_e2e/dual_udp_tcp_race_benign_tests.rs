use super::*;

// ============================================================================
// Test 1: Dual-UDP + TCP race, BenignDuplicate dedup, ReplayAttack rejection
// ============================================================================

#[tokio::test]
async fn test1_dual_udp_tcp_race_benign_duplicate_and_replay_rejection() {
    let host_key = Arc::new(HostKeyPair::generate_ed25519("dual-test-host").unwrap());
    let user_key = gen_ed25519_key();

    // Configure penalties with min_secs=5, authfail_secs=5 so any replay attack immediately
    // triggers a measurable penalty, while BenignDuplicate MUST record zero penalty!
    let ddos_cfg = DdosConfig {
        penalties: PenaltyConfig {
            enabled: true,
            authfail_secs: 5,
            noauth_secs: 2,
            grace_timeout_secs: 10,
            crash_secs: 30,
            min_secs: 5,
            max_secs: 60,
            ..PenaltyConfig::default()
        },
        ..DdosConfig::default()
    };

    let server = spawn_dual_server(
        Arc::clone(&host_key),
        &[&user_key],
        ddos_cfg,
        None,
        "dual",
        None,
    )
    .await;
    let addr = server.local_addr();
    assert_eq!(server.udp_addr(), Some(addr));
    assert_eq!(server.tcp_addr(), Some(addr));

    // 1. Auto-race (2x UDP QUIC + 1x TCP SSH2): UDP MUST win with RacedConnection::OxQuic!
    let raced = HandshakeRacer::connect(make_connect_params(
        addr.port(),
        "alice",
        user_key.clone(),
        TransportMode::Auto,
    ))
    .await
    .expect("Auto race against DualServer must succeed");

    let client = raced
        .into_ox_quic()
        .expect("UDP OxQuic must win race against DualServer");
    assert_eq!(client.username(), "alice");
    assert_eq!(
        client.server_x25519_pub(),
        Some(host_key.x25519_public_bytes())
    );

    // Ping + session exec over the winning OxQuic connection.
    let rtt = client.ping().await.expect("control ping");
    assert!(rtt < Duration::from_secs(2));

    let (_sid, _secret, mut session) = client
        .open_session(Some("main".into()), true)
        .await
        .unwrap();
    session.request_exec("hello-dual").await.unwrap();
    match session.recv_message().await.unwrap().unwrap() {
        OxMessage::SessionData { payload, .. } => {
            assert_eq!(payload, b"dual:user=alice:cmd=hello-dual");
        }
        other => panic!("expected SessionData, got {other:?}"),
    }
    assert!(matches!(
        session.recv_message().await.unwrap().unwrap(),
        OxMessage::ExitStatus { code: 0 }
    ));

    // Confirm zero DDoS penalty after dual-UDP racing!
    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
    assert!(
        server.ddos().is_blocked(loopback).await.unwrap().is_none(),
        "benign dual-UDP racing must incur zero penalty"
    );
    client.close();

    // 2. Deterministic verification of BenignDuplicate (zero penalty) vs ReplayAttack (penalized):
    //    Connect with a known HandshakeId and attempt_idx = 0 directly.
    let fixed_hid = HandshakeId([0x42; 16]);
    let mut p0 = make_connect_params(addr.port(), "alice", user_key.clone(), TransportMode::Quic);
    p0.handshake_id = Some(fixed_hid);
    // Dial attempt 0 using a single direct QUIC connection helper via OxQuicClient.
    let conn0 = dial_single_ox_attempt(addr, &host_key, "alice", &user_key, fixed_hid, 0, None)
        .await
        .expect("attempt 0 must succeed");

    // Sibling attempt 1 with SAME handshake_id -> BenignDuplicate, ZERO penalty!
    let dup_err = dial_single_ox_attempt(addr, &host_key, "alice", &user_key, fixed_hid, 1, None)
        .await
        .expect_err("sibling attempt 1 must be deduplicated");
    assert!(
        matches!(dup_err, OxError::DuplicateHandshake),
        "expected DuplicateHandshake, got {dup_err:?}"
    );
    assert!(
        server.ddos().is_blocked(loopback).await.unwrap().is_none(),
        "BenignDuplicate must NOT penalize peer"
    );

    // Replay of attempt 0 -> ReplayAttack -> penalized & blocked!
    let replay0_err =
        dial_single_ox_attempt(addr, &host_key, "alice", &user_key, fixed_hid, 0, None)
            .await
            .expect_err("replay of attempt 0 must be rejected");
    assert!(
        matches!(replay0_err, OxError::ReplayRejected(_)),
        "expected ReplayRejected for attempt 0 replay, got {replay0_err:?}"
    );
    assert!(
        server.ddos().is_blocked(loopback).await.unwrap().is_some(),
        "ReplayAttack must trigger DDoS penalty"
    );

    // Also confirm direct replay check rejects attempt 1 replay too!
    let now = now_unix_ms();
    assert_eq!(
        server
            .ddos()
            .check_and_record_handshake(fixed_hid, 1, now, now)
            .await
            .unwrap(),
        oxssh_proto::DedupOutcome::ReplayAttack
    );

    conn0.close();
    server.shutdown().await;
}
