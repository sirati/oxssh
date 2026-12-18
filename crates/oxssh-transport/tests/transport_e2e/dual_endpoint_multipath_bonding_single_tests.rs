use super::*;

#[tokio::test]
async fn test9_dual_endpoint_multipath_bonding_single_auth_striping_and_replay_rejection() {
    let host_key = Arc::new(HostKeyPair::generate_ed25519("multipath-host").unwrap());
    let user_key = gen_ed25519_key();
    let verifier = verifier_for_keys(&[&user_key]);

    // Shared lock-free multipath hub across TWO independent DualServer listeners
    // (simulating dual-stack IPv4 + IPv6 or multi-interface Tailscale + LAN endpoints).
    let shared_hub = OxMultipathHub::spawn_default();
    let (auth_obs_tx, mut auth_obs_rx) = mpsc::channel(16);

    let ddos = DdosConfig {
        exempt_list: vec!["127.0.0.0/8".into(), "::1/128".into()],
        ..DdosConfig::default()
    };

    let make_server =
        |bind_addr: SocketAddr,
         host_key: Arc<HostKeyPair>,
         verifier: AuthorizedKeysVerifier,
         hub: OxMultipathHub,
         ddos: DdosConfig,
         obs: mpsc::Sender<(String, Option<String>, Option<SessionId>)>| async move {
            let ox_cfg = OxQuicServerConfig::new(
                Arc::clone(&host_key),
                OxServerAuth::authorized_keys(verifier.clone()),
            )
            .with_multipath_hub(hub);
            let mut cfg = DualServerConfig::new(bind_addr, host_key, Some(ox_cfg), None, None);
            cfg.tcp_enabled = false;
            cfg.ddos = ddos;
            let (srv, backends) = DualServer::start(cfg).await.unwrap();
            spawn_ox_backend(backends.ox_quic_rx, "mp", Some(obs));
            srv
        };

    let server_a = make_server(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        Arc::clone(&host_key),
        verifier.clone(),
        shared_hub.clone(),
        ddos.clone(),
        auth_obs_tx.clone(),
    )
    .await;
    let server_b = make_server(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        Arc::clone(&host_key),
        verifier,
        shared_hub.clone(),
        ddos,
        auth_obs_tx,
    )
    .await;

    let addr_a = server_a.local_addr();
    let addr_b = server_b.local_addr();
    assert_ne!(addr_a, addr_b);

    let mut params = make_connect_params(addr_a.port(), "alice", user_key, TransportMode::Quic);
    params.alt_targets = vec![format!("127.0.0.1:{}", addr_b.port())];
    params.multipath_mode = MultipathMode::EqualSplit;

    let client = HandshakeRacer::connect(params)
        .await
        .expect("dual-endpoint multipath connect must succeed")
        .into_ox_quic()
        .expect("must connect as OxQuicClient");
    assert_eq!(client.multipath_policy(), SplitPolicy::EqualSplit);

    // Wait deterministically via lock-free watch receiver for sibling path bonding to complete!
    let mut bonded_rx = client.bonded_path_count_rx();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            if *bonded_rx.borrow() >= 2 {
                return;
            }
            bonded_rx.changed().await.unwrap();
        }
    })
    .await
    .expect("sibling path must bond within 3s");
    assert!(client.bonded_path_count() >= 2);

    // Verify primary authenticated EXACTLY ONCE (zero duplicate SSH auth across sibling!).
    let (auth_user, _, _) = tokio::time::timeout(Duration::from_secs(2), auth_obs_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(auth_user, "alice");
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        auth_obs_rx.try_recv().is_err(),
        "sibling MultipathJoin MUST NOT trigger a second SSH authentication event"
    );

    // Verify server-side group snapshot shows 2 bonded active paths sharing one handshake_id.
    let (group_id, group_secret, primary_pid) = client
        .request_multipath_group()
        .await
        .expect("idempotent request_multipath_group must return active group");
    assert_eq!(primary_pid, PathId(1));
    assert_eq!(client.multipath_group_id(), Some(group_id));

    let srv_group = shared_hub
        .groups()
        .get_group(group_id)
        .await
        .unwrap()
        .expect("server multipath group must exist");
    assert_eq!(srv_group.handshake_id, client.handshake_id());
    assert_eq!(srv_group.active_count, 2);

    // Verify bidirectional lossless ordered multipath striping across both bonded paths!
    let mut srv_delivered = shared_hub
        .take_delivered_rx(group_id)
        .await
        .expect("server multipath delivered_rx must be available");
    for i in 0..12u32 {
        let payload = Bytes::from(format!("client-stripe-{i:02}"));
        let seq = client
            .send_multipath_stripe(7, TrafficClass::Bulk, payload)
            .await
            .unwrap();
        assert_eq!(seq, u64::from(i));
    }
    for i in 0..12u32 {
        let frame = tokio::time::timeout(Duration::from_secs(3), srv_delivered.recv())
            .await
            .expect("server must receive striped frame in time")
            .expect("server delivered_rx closed unexpectedly");
        assert_eq!(frame.stripe_seq, u64::from(i));
        assert_eq!(frame.stream_id, 7);
        assert_eq!(frame.payload, Bytes::from(format!("client-stripe-{i:02}")));
    }

    // Server -> client striping across bonded paths.
    let srv_bond = shared_hub
        .get_bond(group_id)
        .await
        .expect("server MultipathBondHandle must exist");
    let mut cli_delivered = client
        .take_multipath_receiver()
        .await
        .unwrap()
        .expect("client multipath receiver must be available");
    for i in 0..6u32 {
        let seq = srv_bond
            .send(
                9,
                TrafficClass::Bulk,
                Bytes::from(format!("srv-stripe-{i}")),
            )
            .await
            .unwrap();
        assert_eq!(seq, u64::from(i));
    }
    for i in 0..6u32 {
        let frame = tokio::time::timeout(Duration::from_secs(3), cli_delivered.recv())
            .await
            .expect("client must receive server stripe in time")
            .expect("client delivered_rx closed unexpectedly");
        assert_eq!(frame.stripe_seq, u64::from(i));
        assert_eq!(frame.stream_id, 9);
        assert_eq!(frame.payload, Bytes::from(format!("srv-stripe-{i}")));
    }

    // Verify anti-replay protection on MultipathJoin!
    // 1. Fresh signed MultipathJoin for PathId(77) is accepted on server_b.
    let join_pkt = MultipathJoinPacket::sign(
        &group_secret,
        client.handshake_id(),
        group_id,
        PathId(77),
        3,
        now_unix_ms(),
    );
    let (conn1, _ep1, _sock1) = dial_raw_quic_for_test(addr_b).await;
    let ack1 = send_raw_multipath_join(&conn1, &join_pkt, Duration::from_secs(5))
        .await
        .expect("first MultipathJoin must receive MultipathJoinAck");
    match ack1 {
        OxMessage::MultipathJoinAck {
            accepted: true,
            active_paths,
            path_id,
            ..
        } => {
            assert_eq!(path_id, 77);
            assert!(active_paths >= 3);
        }
        other => panic!("expected accepted MultipathJoinAck, got {other:?}"),
    }

    // 2. Replaying the EXACT same MultipathJoin packet on server_a MUST be rejected (accepted == false)!
    let (conn2, _ep2, _sock2) = dial_raw_quic_for_test(addr_a).await;
    let ack_replay = send_raw_multipath_join(&conn2, &join_pkt, Duration::from_secs(5))
        .await
        .expect("replayed MultipathJoin must receive MultipathJoinAck { accepted: false }");
    match ack_replay {
        OxMessage::MultipathJoinAck {
            accepted: false,
            message,
            ..
        } => {
            assert!(
                message.to_ascii_lowercase().contains("replay"),
                "expected replay rejection reason, got: {message}"
            );
        }
        other => panic!("expected rejected MultipathJoinAck on replay, got {other:?}"),
    }

    // 3. Forged MAC on MultipathJoin MUST also be rejected (accepted == false)!
    let mut bad_pkt = MultipathJoinPacket::sign(
        &group_secret,
        client.handshake_id(),
        group_id,
        PathId(78),
        4,
        now_unix_ms(),
    );
    bad_pkt.join_mac[0] ^= 0xFF;
    let (conn3, _ep3, _sock3) = dial_raw_quic_for_test(addr_b).await;
    let ack_forged = send_raw_multipath_join(&conn3, &bad_pkt, Duration::from_secs(5))
        .await
        .expect("forged MultipathJoin must receive MultipathJoinAck { accepted: false }");
    assert!(
        matches!(
            ack_forged,
            OxMessage::MultipathJoinAck {
                accepted: false,
                ..
            }
        ),
        "expected rejected MultipathJoinAck for forged MAC, got {ack_forged:?}"
    );

    conn1.close(0u32.into(), b"done");
    conn2.close(0u32.into(), b"done");
    conn3.close(0u32.into(), b"done");
    client.close();
    server_a.shutdown().await;
    server_b.shutdown().await;
}
