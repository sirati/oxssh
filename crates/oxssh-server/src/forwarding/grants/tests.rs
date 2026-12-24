use super::*;

fn test_account(uid: u32) -> UserAccountSummary {
    UserAccountSummary {
        username: "alice".into(),
        uid,
        gid: uid,
        home_dir: PathBuf::from("/tmp"),
        shell: PathBuf::from("/bin/sh"),
        supplementary_gids: Vec::new(),
        groups: Vec::new(),
    }
}

fn test_snapshot(username: &str, uid: u32) -> ForwardGrantSnapshot {
    let mut account = test_account(uid);
    account.username = username.to_owned();
    let mut effective = oxssh_config::ServerConfig::default().resolve_for_login(
        username,
        &[],
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
    );
    effective.disable_forwarding = false;
    ForwardGrantSnapshot {
        username: username.to_owned(),
        account,
        effective,
        permissions: oxssh_transport::unrestricted_permissions(),
        auth_pubkey_openssh: None,
        constraints: Default::default(),
    }
}

#[tokio::test]
async fn mint_verify_revoke_and_cross_user_denial() {
    let store = ForwardGrantStore::spawn();
    let (id, secret) = store.mint(test_snapshot("alice", 1000)).await.unwrap();

    // Exact match succeeds.
    assert!(store.verify("alice", id, &secret).await.is_some());
    // Wrong username fails.
    assert!(store.verify("bob", id, &secret).await.is_none());
    // Wrong secret fails.
    let wrong = ResumeSecret([secret.0[0] ^ 0xFF; 32]);
    assert!(store.verify("alice", id, &wrong).await.is_none());
    // Revoke with wrong user or wrong secret fails and keeps grant alive.
    assert!(!store.revoke("bob", id, &secret).await);
    assert!(!store.revoke("alice", id, &wrong).await);
    assert_eq!(store.count().await, 1);
    // Revoke with right user and secret removes grant immediately.
    assert!(store.revoke("alice", id, &secret).await);
    assert_eq!(store.count().await, 0);
    assert!(store.verify("alice", id, &secret).await.is_none());
}

#[tokio::test]
async fn idle_ttl_and_per_user_total_caps_enforced() {
    let store = ForwardGrantStore::spawn_with_limits(Duration::from_millis(60), 2, 3);
    let (id1, s1) = store.mint(test_snapshot("alice", 1000)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(5)).await;
    let (id2, s2) = store.mint(test_snapshot("alice", 1000)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(5)).await;
    // Third grant for alice evicts her oldest grant (id1) while preserving id2.
    let (id3, s3) = store.mint(test_snapshot("alice", 1000)).await.unwrap();
    assert!(store.verify("alice", id1, &s1).await.is_none());
    assert!(store.verify("alice", id2, &s2).await.is_some());
    assert!(store.verify("alice", id3, &s3).await.is_some());

    // Total cap (3) allows one grant for bob, then rejects charlie without evicting others.
    let (_b1, _) = store.mint(test_snapshot("bob", 1001)).await.unwrap();
    assert!(store.mint(test_snapshot("charlie", 1002)).await.is_err());

    // After idle TTL elapses, all grants expire automatically.
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(store.verify("alice", id2, &s2).await.is_none());
    assert_eq!(store.count().await, 0);
}

#[tokio::test]
async fn hard_max_lifetime_and_key_expiry_prevent_indefinite_grant_renewal() {
    let store = ForwardGrantStore::spawn_with_ttls(
        Duration::from_secs(60),
        Duration::from_millis(90),
        4,
        16,
    );
    let (id, secret) = store.mint(test_snapshot("alice", 1000)).await.unwrap();
    // Repeated verify/lookup touches must NOT extend past hard max_lifetime!
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_millis(25)).await;
        let _ = store.verify("alice", id, &secret).await;
    }
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(
        store.verify("alice", id, &secret).await.is_none(),
        "grant must expire at hard max_lifetime even when actively touched"
    );

    // Key/cert expiration timestamp earlier than max_lifetime also expires the grant!
    let store2 = ForwardGrantStore::spawn();
    let mut snap = test_snapshot("alice", 1000);
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    snap.constraints.expires_at = Some(now_unix);
    assert!(
        store2.mint(snap).await.is_err(),
        "already-expired key/cert must not mint a grant"
    );

    let mut snap_soon = test_snapshot("alice", 1000);
    snap_soon.constraints.expires_at = Some(now_unix + 1);
    let (id2, s2) = store2.mint(snap_soon).await.unwrap();
    assert!(store2.verify("alice", id2, &s2).await.is_some());
    tokio::time::sleep(Duration::from_millis(1_150)).await;
    assert!(
        store2.verify("alice", id2, &s2).await.is_none(),
        "grant must expire immediately once key/cert expires_at is reached"
    );
}

#[test]
fn effective_with_grant_intersects_permit_open_and_permit_listen_and_strips_agent_x11() {
    let mut grant_eff = oxssh_config::ServerConfig::default().resolve_for_login(
        "alice",
        &[],
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
    );
    grant_eff.permit_open = vec!["127.0.0.1:5432".into()];
    grant_eff.permit_listen = vec!["127.0.0.1:8080".into()];
    grant_eff.allow_agent_forwarding = true;
    grant_eff.x11_forwarding = true;

    let mut live_any = oxssh_config::ServerConfig::default().resolve_for_login(
        "alice",
        &[],
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 5)),
    );
    live_any.permit_open = vec!["any".into()];
    live_any.permit_listen = vec!["any".into()];
    live_any.allow_agent_forwarding = true;
    live_any.x11_forwarding = true;

    let merged = effective_with_grant(live_any, &grant_eff);
    let perms = strip_agent_x11_perms(oxssh_transport::unrestricted_permissions());
    let pol = crate::forwarding::ForwardingPolicy::new(&merged, &perms);

    assert!(pol.check_local_tcp("127.0.0.1", 5432).is_ok());
    assert!(
        pol.check_local_tcp("127.0.0.1", 6379).is_err(),
        "mint-time PermitOpen must remain enforced even when live IP has PermitOpen any"
    );
    assert!(pol.check_remote_tcp("127.0.0.1", 8080).is_ok());
    assert!(
        pol.check_remote_tcp("127.0.0.1", 9090).is_err(),
        "mint-time PermitListen must remain enforced even when live IP has PermitListen any"
    );
    assert!(pol.check_agent_forwarding().is_err());
    assert!(pol.check_x11_forwarding().is_err());

    // Live tightening must ALSO apply on top of a permissive grant!
    let mut live_tight = oxssh_config::ServerConfig::default().resolve_for_login(
        "alice",
        &[],
        std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
    );
    live_tight.permit_open = vec!["127.0.0.1:9999".into()];
    let merged_disjoint = effective_with_grant(live_tight, &grant_eff);
    assert!(!merged_disjoint.is_open_permitted("127.0.0.1", 5432));
    assert!(!merged_disjoint.is_open_permitted("127.0.0.1", 9999));
}

#[tokio::test]
async fn session_ended_revokes_sole_session_grant_but_preserves_multi_session_and_standalone() {
    let store = ForwardGrantStore::spawn();
    let c1 = OxConnectionId(1);
    let c2 = OxConnectionId(2);
    let c3 = OxConnectionId(3);
    let s1 = SessionId([1; 16]);
    let s2 = SessionId([2; 16]);
    let s3 = SessionId([3; 16]);

    // Standalone -N grant (no sessions associated).
    let (g_standalone, sec_standalone) = store
        .mint_for_conn(test_snapshot("alice", 1000), Some(c1), Vec::new())
        .await
        .unwrap();
    // Single-session grant.
    let (g_single, sec_single) = store
        .mint_for_conn(test_snapshot("alice", 1000), Some(c2), vec![s1])
        .await
        .unwrap();
    // Multi-session grant (s2 + s3).
    let (g_multi, sec_multi) = store
        .mint_for_conn(test_snapshot("alice", 1000), Some(c3), vec![s2])
        .await
        .unwrap();
    store.associate_session_for_conn(c3, s3).await;

    // Ending s1 revokes g_single ONLY; g_standalone and g_multi remain valid.
    let rev1 = store.on_session_ended(s1).await;
    assert_eq!(rev1, vec![g_single]);
    assert!(store.verify("alice", g_single, &sec_single).await.is_none());
    assert!(store.verify("alice", g_standalone, &sec_standalone).await.is_some());
    assert!(store.verify("alice", g_multi, &sec_multi).await.is_some());

    // Ending s2 keeps g_multi alive because s3 is still active.
    assert!(store.on_session_ended(s2).await.is_empty());
    assert!(store.verify("alice", g_multi, &sec_multi).await.is_some());

    // Ending s3 revokes g_multi; g_standalone still remains valid.
    assert_eq!(store.on_session_ended(s3).await, vec![g_multi]);
    assert!(store.verify("alice", g_multi, &sec_multi).await.is_none());
    assert!(store.verify("alice", g_standalone, &sec_standalone).await.is_some());
}
