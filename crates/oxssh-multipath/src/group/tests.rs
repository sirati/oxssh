use super::*;
use std::net::{Ipv4Addr, Ipv6Addr};

fn test_addr_v4(last: u8) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::new(100, 110, 132, last), 2222))
}

fn test_addr_v6(last: u16) -> SocketAddr {
    SocketAddr::from((
        Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, last),
        2222,
    ))
}

#[test]
fn replay_pressure_preserves_closed_group_through_inclusive_skew_boundary() {
    let mut table = MultipathGroupTable::new(MultipathGroupConfig {
        max_replay_entries: 1,
        max_skew_ms: 10,
        ..Default::default()
    });
    let hid = HandshakeId([7; 16]);
    let secret = [9; 32];
    let join = |attempt, time| {
        MultipathJoinPacket::sign_for_handshake(&secret, hid, PathId(1), attempt, time)
    };
    let id = PathIdentity::new(PathId(1), test_addr_v4(1), "quic");
    let first = join(0, 10);
    assert!(matches!(
        table.admit_path(&first, &secret, id.clone(), 0),
        JoinOutcome::Primary { .. }
    ));
    assert!(table.close_group(first.group_id));
    assert!(table.group_order.is_empty());
    for packet in [join(1, 20), first] {
        assert_eq!(
            table.admit_path(&packet, &secret, id.clone(), 20),
            JoinOutcome::ReplayRejected
        );
    }
    assert!(matches!(
        table.admit_path(&join(1, 21), &secret, id, 21),
        JoinOutcome::Primary { .. }
    ));
}

#[test]
fn replacing_dead_paths_bounds_retained_identities() {
    let mut table = MultipathGroupTable::new(MultipathGroupConfig {
        max_paths_per_group: 1,
        ..Default::default()
    });
    for n in 1..=4 {
        let packet = MultipathJoinPacket::sign_for_handshake(
            &[1; 32],
            HandshakeId([2; 16]),
            PathId(n),
            0,
            100,
        );
        let id = PathIdentity::new(PathId(n), test_addr_v4(1), "quic");
        table.admit_path(&packet, &[1; 32], id, 100);
        assert_eq!(table.get_group(packet.group_id).unwrap().paths.len(), 1);
        assert!(table.set_path_state(packet.group_id, PathId(n), PathState::Dead));
    }
}

#[test]
fn join_packet_sign_verify_and_wire_roundtrip() {
    let hid = HandshakeId([0x42; 16]);
    let secret = derive_group_secret(hid, b"tls-exporter-session-material");
    let now_ms = 1_700_000_000_000;

    let pkt = MultipathJoinPacket::sign_for_handshake(&secret, hid, PathId(7), 1, now_ms);
    assert_eq!(pkt.group_id, MultipathGroupId::from_handshake(hid));
    pkt.verify(&secret, now_ms + 500, DEFAULT_JOIN_MAX_SKEW_MS)
        .unwrap();

    // Wire roundtrip.
    let encoded = pkt.to_bytes();
    let decoded = MultipathJoinPacket::from_bytes(&encoded).unwrap();
    assert_eq!(decoded, pkt);

    // Tampered MAC rejected.
    let mut tampered = pkt.clone();
    tampered.join_mac[0] ^= 0x01;
    assert!(matches!(
        tampered.verify(&secret, now_ms, DEFAULT_JOIN_MAX_SKEW_MS),
        Err(OxError::AuthFailed(_))
    ));

    // Tampered path_id rejected.
    let mut tampered_path = pkt.clone();
    tampered_path.path_id = PathId(8);
    assert!(matches!(
        tampered_path.verify(&secret, now_ms, DEFAULT_JOIN_MAX_SKEW_MS),
        Err(OxError::AuthFailed(_))
    ));

    // Expired timestamp rejected.
    assert!(matches!(
        pkt.verify(
            &secret,
            now_ms + DEFAULT_JOIN_MAX_SKEW_MS + 1,
            DEFAULT_JOIN_MAX_SKEW_MS
        ),
        Err(OxError::ReplayRejected(_))
    ));
}

#[tokio::test]
async fn registry_bonds_siblings_and_enforces_anti_replay_and_cap() {
    let reg = MultipathGroupRegistry::spawn(MultipathGroupConfig {
        max_paths_per_group: 3,
        ..MultipathGroupConfig::default()
    });

    let hid = HandshakeId([0xAB; 16]);
    let gid = MultipathGroupId::from_handshake(hid);
    let secret = derive_group_secret(hid, b"secret-key");
    let now_ms = 2_000_000;

    // 1) Primary IPv6 path creates the group.
    let p1 = MultipathJoinPacket::sign_for_handshake(&secret, hid, PathId(1), 0, now_ms);
    let id1 = PathIdentity::new(PathId(1), test_addr_v6(1), "quic");
    let out1 = reg
        .admit_path(p1.clone(), secret, id1.clone(), now_ms)
        .await
        .unwrap();
    assert_eq!(
        out1,
        JoinOutcome::Primary {
            group_id: gid,
            path_id: PathId(1)
        }
    );

    // 2) Exact replay of primary packet MUST be rejected.
    let replay = reg.admit_path(p1, secret, id1, now_ms + 10).await.unwrap();
    assert_eq!(replay, JoinOutcome::ReplayRejected);

    // 3) Sibling IPv4 path with SAME handshake_id joins the SAME group!
    let p2 = MultipathJoinPacket::sign_for_handshake(&secret, hid, PathId(2), 0, now_ms + 5);
    let id2 = PathIdentity::new(PathId(2), test_addr_v4(92), "quic");
    let out2 = reg
        .admit_sibling(p2.clone(), id2.clone(), now_ms + 5)
        .await
        .unwrap();
    assert_eq!(
        out2,
        JoinOutcome::JoinedSibling {
            group_id: gid,
            path_id: PathId(2),
            active_paths: 2,
        }
    );

    // 4) Replay of sibling rejected.
    assert_eq!(
        reg.admit_sibling(p2, id2, now_ms + 20).await.unwrap(),
        JoinOutcome::ReplayRejected
    );

    // 5) Bad secret / tampered MAC rejected.
    let bad_secret = [0x99; 32];
    let p_bad =
        MultipathJoinPacket::sign_for_handshake(&bad_secret, hid, PathId(3), 0, now_ms + 10);
    let id3 = PathIdentity::new(PathId(3), test_addr_v4(93), "ssh2");
    assert_eq!(
        reg.admit_path(p_bad, bad_secret, id3.clone(), now_ms + 10)
            .await
            .unwrap(),
        JoinOutcome::AuthFailed
    );

    // 6) Third valid sibling fills max_paths_per_group = 3; fourth is GroupFull.
    let p3 = MultipathJoinPacket::sign_for_handshake(&secret, hid, PathId(3), 0, now_ms + 15);
    assert_eq!(
        reg.admit_sibling(p3, id3, now_ms + 15).await.unwrap(),
        JoinOutcome::JoinedSibling {
            group_id: gid,
            path_id: PathId(3),
            active_paths: 3,
        }
    );

    let p4 = MultipathJoinPacket::sign_for_handshake(&secret, hid, PathId(4), 0, now_ms + 20);
    let id4 = PathIdentity::new(PathId(4), test_addr_v6(4), "udpmux");
    assert_eq!(
        reg.admit_sibling(p4, id4, now_ms + 20).await.unwrap(),
        JoinOutcome::GroupFull {
            group_id: gid,
            max_paths: 3,
        }
    );

    let snap = reg.lookup_by_handshake(hid).await.unwrap().unwrap();
    assert_eq!(snap.active_count, 3);
    assert_eq!(snap.paths.len(), 3);

    // 7) Expired timestamp rejected as AuthFailed.
    let p_old = MultipathJoinPacket::sign_for_handshake(&secret, hid, PathId(5), 0, now_ms);
    let id5 = PathIdentity::new(PathId(5), test_addr_v4(95), "quic");
    assert_eq!(
        reg.admit_sibling(p_old, id5, now_ms + DEFAULT_JOIN_MAX_SKEW_MS + 100)
            .await
            .unwrap(),
        JoinOutcome::AuthFailed
    );

    // 8) Dead path can reconnect with a NEW attempt_idx, while replaying old attempt is rejected.
    assert!(
        reg.set_path_state(gid, PathId(2), PathState::Dead)
            .await
            .unwrap()
    );
    let p2_rejoin =
        MultipathJoinPacket::sign_for_handshake(&secret, hid, PathId(2), 1, now_ms + 30);
    let id2_rejoin = PathIdentity::new(PathId(2), test_addr_v4(92), "quic");
    assert_eq!(
        reg.admit_sibling(p2_rejoin.clone(), id2_rejoin.clone(), now_ms + 30)
            .await
            .unwrap(),
        JoinOutcome::JoinedSibling {
            group_id: gid,
            path_id: PathId(2),
            active_paths: 3,
        }
    );

    // 9) Closing the group still preserves anti-replay protection within the window.
    assert!(reg.close_group(gid).await.unwrap());
    assert_eq!(reg.group_count().await.unwrap(), 0);
    assert_eq!(
        reg.admit_path(p2_rejoin, secret, id2_rejoin, now_ms + 40)
            .await
            .unwrap(),
        JoinOutcome::ReplayRejected
    );
}
