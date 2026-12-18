use super::*;

// ============================================================================
// E2E Test 1: Dual-Stack IPv4+IPv6 Interleaving & Multi-Target Alias Parsing
// ============================================================================

#[tokio::test]
async fn e2e_dual_stack_interleaving_and_multi_target_alias_parsing() {
    let specs = parse_target_list("100.110.132.92, [fd7a::1]:2323, tsneo.local:2222", 22).unwrap();
    assert_eq!(specs.len(), 3);
    assert_eq!(specs[0].host, "100.110.132.92");
    assert_eq!(specs[0].port, Some(22));
    assert_eq!(specs[1].host, "fd7a::1");
    assert_eq!(specs[1].port, Some(2323));
    assert_eq!(specs[2].host, "tsneo.local");
    assert_eq!(specs[2].port, Some(2222));

    // Simulate resolved multi-target dual-stack results (including a duplicate address).
    let v4_0 = SocketAddr::from((Ipv4Addr::new(100, 110, 132, 92), 22));
    let v6_1 = SocketAddr::from((Ipv6Addr::new(0xfd7a, 0, 0, 0, 0, 0, 0, 1), 2323));
    let v6_2 = SocketAddr::from((Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 22), 2222));
    let v4_2 = SocketAddr::from((Ipv4Addr::new(192, 168, 50, 22), 2222));

    let raw = vec![
        ResolvedTarget::new(0, "100.110.132.92", v4_0),
        ResolvedTarget::new(1, "fd7a::1", v6_1),
        ResolvedTarget::new(2, "tsneo.local", v6_2),
        ResolvedTarget::new(2, "tsneo.local", v4_2),
        ResolvedTarget::new(2, "tsneo.local", v4_0), // duplicate must be deduped
    ];

    let interleaved = interleave_dual_stack(raw);
    assert_eq!(interleaved.len(), 4);
    assert_eq!(
        interleaved.iter().map(|t| t.family).collect::<Vec<_>>(),
        vec![
            AddrFamily::V6,
            AddrFamily::V4,
            AddrFamily::V6,
            AddrFamily::V4
        ]
    );
    assert_eq!(
        interleaved.iter().map(|t| t.addr).collect::<Vec<_>>(),
        vec![v6_1, v4_0, v6_2, v4_2]
    );

    // Parallel resolution of IP literals works cleanly with dual-stack interleaving.
    let literal_specs = parse_target_list("100.110.132.92, [fd7a::1]:2323", 22).unwrap();
    let resolved = DialPlan::resolve_all_targets(&literal_specs, 22, AddressFamilyFilter::Any)
        .await
        .unwrap();
    let plan = DialPlan::from_resolved(resolved, AddressFamilyFilter::Any);
    assert!(plan.is_dual_stack());

    // Simultaneous parallel dialing answers both IPv4 and IPv6 without serial fallback!
    let start = Instant::now();
    let results = plan
        .dial_parallel_all(8, Duration::from_millis(200), |target| async move {
            tokio::time::sleep(Duration::from_millis(15)).await;
            Ok(target.family)
        })
        .await;
    assert_eq!(results.len(), 2);
    assert!(results.iter().all(|(_, r)| r.is_ok()));
    assert!(
        start.elapsed() < Duration::from_millis(100),
        "dual-stack targets should dial concurrently"
    );
}

// ============================================================================
// E2E Test 2: Shared handshake_id Bonding & Anti-Replay Enforcement
// ============================================================================

#[tokio::test]
async fn e2e_shared_handshake_id_bonding_rejects_replays_and_tampered_macs() {
    let registry = MultipathGroupRegistry::spawn_default();
    let handshake_id = HandshakeId([0x55; 16]);
    let group_id = MultipathGroupId::from_handshake(handshake_id);
    let group_secret = derive_group_secret(handshake_id, b"oxssh-tls-exporter-key");
    let now_ms = 1_750_000_000_000;

    // Primary IPv6 QUIC path creates the bonded group.
    let primary_pkt =
        MultipathJoinPacket::sign_for_handshake(&group_secret, handshake_id, PathId(1), 0, now_ms);
    let wire_primary = primary_pkt.to_bytes();
    let decoded_primary = MultipathJoinPacket::from_bytes(&wire_primary).unwrap();
    let id_v6 = PathIdentity::new(
        PathId(1),
        SocketAddr::from((Ipv6Addr::new(0xfd7a, 0, 0, 0, 0, 0, 0, 1), 2323)),
        "quic",
    );

    assert_eq!(
        registry
            .admit_path(decoded_primary.clone(), group_secret, id_v6.clone(), now_ms)
            .await
            .unwrap(),
        JoinOutcome::Primary {
            group_id,
            path_id: PathId(1),
        }
    );

    // Sibling IPv4 QUIC path arrives with the SAME handshake_id -> bonds into SAME group!
    let sibling_v4_pkt = MultipathJoinPacket::sign_for_handshake(
        &group_secret,
        handshake_id,
        PathId(2),
        0,
        now_ms + 4,
    );
    let decoded_v4 = MultipathJoinPacket::from_bytes(&sibling_v4_pkt.to_bytes()).unwrap();
    let id_v4 = PathIdentity::new(
        PathId(2),
        SocketAddr::from((Ipv4Addr::new(100, 110, 132, 92), 2323)),
        "quic",
    );
    assert_eq!(
        registry
            .admit_sibling(decoded_v4.clone(), id_v4.clone(), now_ms + 5)
            .await
            .unwrap(),
        JoinOutcome::JoinedSibling {
            group_id,
            path_id: PathId(2),
            active_paths: 2,
        }
    );

    // Third sibling over secondary IPv4 alias joins the SAME group!
    let sibling_backup = MultipathJoinPacket::sign_for_handshake(
        &group_secret,
        handshake_id,
        PathId(3),
        0,
        now_ms + 8,
    );
    let id_backup = PathIdentity::new(
        PathId(3),
        SocketAddr::from((Ipv4Addr::new(192, 168, 1, 10), 2222)),
        "ssh2",
    );
    assert_eq!(
        registry
            .admit_sibling(sibling_backup, id_backup, now_ms + 10)
            .await
            .unwrap(),
        JoinOutcome::JoinedSibling {
            group_id,
            path_id: PathId(3),
            active_paths: 3,
        }
    );

    // Replaying either primary or sibling packet MUST be rejected!
    assert_eq!(
        registry
            .admit_path(decoded_primary, group_secret, id_v6, now_ms + 12)
            .await
            .unwrap(),
        JoinOutcome::ReplayRejected
    );
    assert_eq!(
        registry
            .admit_sibling(decoded_v4, id_v4, now_ms + 12)
            .await
            .unwrap(),
        JoinOutcome::ReplayRejected
    );

    // Tampered MAC MUST be rejected as AuthFailed!
    let mut tampered = MultipathJoinPacket::sign_for_handshake(
        &group_secret,
        handshake_id,
        PathId(4),
        0,
        now_ms + 15,
    );
    tampered.join_mac[15] ^= 0x80;
    let id4 = PathIdentity::new(
        PathId(4),
        SocketAddr::from((Ipv4Addr::new(10, 0, 0, 4), 22)),
        "quic",
    );
    assert_eq!(
        registry
            .admit_sibling(tampered, id4.clone(), now_ms + 16)
            .await
            .unwrap(),
        JoinOutcome::AuthFailed
    );

    // Expired timestamp MUST be rejected as AuthFailed!
    let expired =
        MultipathJoinPacket::sign_for_handshake(&group_secret, handshake_id, PathId(4), 1, now_ms);
    assert_eq!(
        registry
            .admit_sibling(expired, id4, now_ms + DEFAULT_JOIN_MAX_SKEW_MS + 50)
            .await
            .unwrap(),
        JoinOutcome::AuthFailed
    );

    let snap = registry
        .lookup_by_handshake(handshake_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(snap.group_id, group_id);
    assert_eq!(snap.active_count, 3);
}
