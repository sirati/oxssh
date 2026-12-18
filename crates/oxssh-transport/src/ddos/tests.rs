use super::*;
use std::net::{Ipv4Addr, Ipv6Addr};

#[tokio::test]
async fn penalty_accumulation_ipv6_prefix64_and_exempt_cidrs() {
    let cfg = DdosConfig {
        penalties: PenaltyConfig {
            enabled: true,
            authfail_secs: 5,
            noauth_secs: 2,
            grace_timeout_secs: 10,
            crash_secs: 30,
            min_secs: 15,
            max_secs: 60,
            max_sources4: 1024,
            max_sources6: 1024,
            overflow_mode: PenaltyOverflowMode::Deny,
        },
        exempt_list: vec!["10.0.0.0/8".into(), "2001:db8:cafe::/48".into()],
        ..DdosConfig::default()
    };
    let ddos = DdosHandle::spawn(cfg);

    // Exempt IPv4 and IPv6 peers never accumulate penalties or get blocked.
    let exempt_v4 = IpAddr::V4(Ipv4Addr::new(10, 42, 1, 9));
    let exempt_v6: IpAddr = "2001:db8:cafe::99".parse().unwrap();
    for _ in 0..10 {
        let st = ddos.record_auth_fail(exempt_v4).await.unwrap();
        assert!(st.exempt);
        assert!(!st.blocked);
        let st6 = ddos.record_auth_fail(exempt_v6).await.unwrap();
        assert!(st6.exempt);
        assert!(!st6.blocked);
    }
    assert!(ddos.is_blocked(exempt_v4).await.unwrap().is_none());
    assert!(ddos.try_acquire_startup(exempt_v4).await.is_ok());

    // Non-exempt IPv4: 5s + 5s < 15s (not blocked yet), 3rd authfail hits 15s -> blocked!
    let attacker_v4 = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
    assert!(!ddos.record_auth_fail(attacker_v4).await.unwrap().blocked);
    assert!(!ddos.record_auth_fail(attacker_v4).await.unwrap().blocked);
    let st3 = ddos.record_auth_fail(attacker_v4).await.unwrap();
    assert!(st3.blocked);
    assert!(ddos.is_blocked(attacker_v4).await.unwrap().is_some());
    assert!(matches!(
        ddos.try_acquire_startup(attacker_v4).await,
        Err(OxError::RateLimited(_))
    ));

    // IPv6 /64 bucketing: two different host IDs in the same /64 share one bucket!
    let v6_a = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x1111, 0x2222, 0, 0, 0, 1));
    let v6_b = IpAddr::V6(Ipv6Addr::new(
        0x2001, 0x0db8, 0x1111, 0x2222, 0xffff, 0, 0, 2,
    ));
    let v6_other_prefix = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x1111, 0x3333, 0, 0, 0, 1));

    ddos.record_auth_fail(v6_a).await.unwrap(); // 5s
    ddos.record_auth_fail(v6_b).await.unwrap(); // 10s (same /64!)
    let st_v6 = ddos.record_auth_fail(v6_a).await.unwrap(); // 15s -> blocked!
    assert!(st_v6.blocked);
    assert!(ddos.is_blocked(v6_b).await.unwrap().is_some());
    assert!(ddos.is_blocked(v6_other_prefix).await.unwrap().is_none());

    ddos.shutdown().await;
}

#[tokio::test]
async fn max_startups_permit_drop_release_and_quic_retry_threshold() {
    let cfg = DdosConfig {
        max_startups: MaxStartups {
            start: 4,
            rate: 100,
            full: 4,
        },
        max_startups_per_ip: 2,
        ..DdosConfig::default()
    };
    let ddos = DdosHandle::spawn(cfg);

    let ip1 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
    let ip2 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2));
    let ip3 = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 3));

    assert!(!ddos.should_require_quic_retry());

    let p1 = ddos.try_acquire_startup(ip1).await.unwrap();
    let p2 = ddos.try_acquire_startup(ip1).await.unwrap();
    // Per-IP cap (2) reached for ip1.
    assert!(matches!(
        ddos.try_acquire_startup(ip1).await,
        Err(OxError::RateLimited(_))
    ));
    // 2 active == 4/2 (not strictly exceeding half yet).
    assert!(!ddos.should_require_quic_retry());

    // 3rd startup strictly exceeds half of MaxStartups (3 > 2) -> QUIC Retry required!
    let p3 = ddos.try_acquire_startup(ip2).await.unwrap();
    assert!(ddos.should_require_quic_retry());
    let p4 = ddos.try_acquire_startup(ip3).await.unwrap();
    // Global full cap (4) reached.
    assert!(matches!(
        ddos.try_acquire_startup(ip2).await,
        Err(OxError::RateLimited(_))
    ));

    // Dropping permits releases slots lock-free and clears QUIC Retry pressure.
    drop(p1);
    drop(p2);
    assert!(!ddos.should_require_quic_retry());
    let snap = ddos.sync_metrics().await.unwrap();
    assert_eq!(snap.active_startups, 2);

    // ip1 can now acquire again.
    let p5 = ddos.try_acquire_startup(ip1).await.unwrap();
    p3.release();
    p4.release();
    p5.release();
    let final_snap = ddos.sync_metrics().await.unwrap();
    assert_eq!(final_snap.active_startups, 0);

    ddos.shutdown().await;
}

#[tokio::test]
async fn legacy_zero_rtt_rejects_replays_across_cache_restarts() {
    let mut first = DdosActor::spawn(DdosConfig::default());
    first.replay_started_ms = 100;
    let hid = HandshakeId([7; 16]);
    for ts in [99, 100, 102] {
        assert_eq!(
            first
                .check_and_record_zero_rtt(hid, 0, ts, 101)
                .await
                .unwrap(),
            DedupOutcome::ExpiredTimestamp
        );
    }
    assert_eq!(
        first
            .check_and_record_zero_rtt(hid, 0, 101, 101)
            .await
            .unwrap(),
        DedupOutcome::AcceptFirst
    );
    let mut restarted = DdosActor::spawn(DdosConfig::default());
    restarted.replay_started_ms = 101;
    assert_eq!(
        restarted
            .check_and_record_zero_rtt(hid, 0, 101, 102)
            .await
            .unwrap(),
        DedupOutcome::ExpiredTimestamp
    );
    assert_eq!(restarted.replay_handle().cached_count().await.unwrap(), 0);
}

#[tokio::test]
async fn integrated_replay_dedup_distinguishes_benign_duplicate_and_replay() {
    let ddos = DdosHandle::spawn_default();
    let hid = HandshakeId([0xAB; 16]);
    let now = 1_700_000_000_000u64;

    assert_eq!(
        ddos.check_and_record_handshake(hid, 0, now, now)
            .await
            .unwrap(),
        DedupOutcome::AcceptFirst
    );
    assert_eq!(
        ddos.check_and_record_handshake(hid, 1, now, now + 5)
            .await
            .unwrap(),
        DedupOutcome::BenignDuplicate { winning_attempt: 0 }
    );
    assert_eq!(
        ddos.check_and_record_handshake(hid, 0, now, now + 10)
            .await
            .unwrap(),
        DedupOutcome::ReplayAttack
    );
    assert_eq!(
        ddos.check_and_record_handshake(hid, 1, now, now + 10)
            .await
            .unwrap(),
        DedupOutcome::ReplayAttack
    );

    ddos.shutdown().await;
}
