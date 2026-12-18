use super::*;

#[tokio::test]
async fn e2e_replenish_from_client_and_pubkey_free_zero_rtt_reconnect() {
    use oxssh_core::TransportMode;
    use oxssh_crypto::{AuthorizedKeysVerifier, HostKeyPolicy, KnownHostsStore};
    use oxssh_transport::{
        ConnectParams, DualServer, DualServerConfig, HandshakeRacer, OxQuicServerConfig,
        OxServerAuth, OxServerEvent, UnifiedAuthConfig, unrestricted_permissions,
    };
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::time::Duration;

    let host_key = Arc::new(HostKeyPair::generate_ed25519("srv.local").unwrap());
    let user_key_pair = HostKeyPair::generate_ed25519("alice@laptop").unwrap();
    let verifier = AuthorizedKeysVerifier::parse(&user_key_pair.openssh_public_key().unwrap());

    let challenge_pool =
        ServerChallengePool::spawn(&host_key, ServerChallengePoolConfig::default()).unwrap();

    let session_id = SessionId([0x5A; 16]);
    let resume_secret = ResumeSecret([0x6B; 32]);

    let ox_cfg = OxQuicServerConfig::new(
        Arc::clone(&host_key),
        OxServerAuth::authorized_keys(verifier),
    )
    .with_challenge_pool(challenge_pool.clone())
    .with_auth_failure_floor(Duration::ZERO);

    let mut dual_cfg = DualServerConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        Arc::clone(&host_key),
        Some(ox_cfg),
        None,
        None,
    );
    dual_cfg.tcp_enabled = false;

    let (server, mut backends) = DualServer::start(dual_cfg).await.unwrap();
    let port = server.local_addr().port();

    // Minimal mock backend validating `(username == "alice", session_id, resume_secret)`
    // and recording `scoped_session_id` on authenticated connections.
    let expected_secret = resume_secret.clone();
    let (scoped_tx, mut scoped_rx) = tokio::sync::mpsc::channel::<Option<SessionId>>(8);
    let backend_task = tokio::spawn(async move {
        while let Some(ev) = backends.ox_quic_rx.recv().await {
            match ev {
                OxServerEvent::ZeroRttResumeCheck {
                    username,
                    session_id: sid,
                    resume_secret: sec,
                    reply,
                    ..
                } => {
                    let ok = username == "alice" && sid == session_id && sec == expected_secret;
                    let _ = reply.send(ok.then(unrestricted_permissions));
                }
                OxServerEvent::Authenticated { conn, .. } => {
                    let _ = scoped_tx.send(conn.scoped_session_id).await;
                }
                _ => {}
            }
        }
    });

    // 1. Initial pubkey connect.
    let mut p1 = ConnectParams::new(
        "localhost",
        port,
        UnifiedAuthConfig::with_private_key("alice", user_key_pair.private_key().clone()),
    );
    p1.connect_host = Some("127.0.0.1".into());
    p1.transport_mode = TransportMode::Quic;
    p1.host_key_policy = HostKeyPolicy::AcceptNew;
    p1.known_hosts = KnownHostsStore::default();

    let client1 = HandshakeRacer::connect(p1)
        .await
        .expect("initial pubkey connect")
        .into_ox_quic()
        .unwrap();
    assert_eq!(scoped_rx.recv().await.unwrap(), None);

    // 2. Replenish 3 pre-prepared batches via `InMemorySessionReconnectPool::replenish_from_client`.
    let mut reconnect_pool = InMemorySessionReconnectPool::with_sealer(
        "alice",
        session_id,
        resume_secret.clone(),
        Arc::new(ZeroizeMemorySealer::new().unwrap()),
        DEFAULT_PREGENERATED_BATCHES,
        DEFAULT_SPEARHEAD_ROUTES,
    )
    .unwrap();
    let added = reconnect_pool
        .replenish_from_client(&client1)
        .await
        .unwrap();
    assert_eq!(added, 3);
    assert_eq!(reconnect_pool.available_batches(), 3);

    // Drop initial connection completely!
    client1.close();

    // 3. Reconnect in 0-RTT using `pop_batch()` with ZERO pubkey / agent / identity files!
    let batch = reconnect_pool.pop_batch().unwrap().unwrap();
    assert_eq!(batch.envelopes.len(), 8);
    assert_eq!(batch.remaining_challenges, 2);

    let mut no_pubkey_auth = UnifiedAuthConfig::new("alice");
    no_pubkey_auth.pubkey_auth = false;
    no_pubkey_auth.try_agent = false;
    no_pubkey_auth.identity_files.clear();
    no_pubkey_auth.in_memory_keys.clear();
    no_pubkey_auth.password_auth = false;
    no_pubkey_auth.kbd_interactive_auth = false;
    no_pubkey_auth.session_resume = Some((session_id, resume_secret.clone()));

    let mut p2 = ConnectParams::new("localhost", port, no_pubkey_auth);
    p2.connect_host = Some("127.0.0.1".into());
    p2.transport_mode = TransportMode::Quic;
    p2.host_key_policy = HostKeyPolicy::AcceptNew;
    p2.known_hosts = KnownHostsStore::default();
    p2.set_forward_secret_zero_rtt(&batch);

    let client2 = HandshakeRacer::connect(p2)
        .await
        .expect("0-RTT reconnect via InMemorySessionReconnectPool must succeed")
        .into_ox_quic()
        .unwrap();
    assert!(client2.used_zero_rtt());
    assert_eq!(client2.resumed_session(), Some(session_id));
    assert_eq!(scoped_rx.recv().await.unwrap(), Some(session_id));

    // 4. Replenish back to 3 batches right over the session-scoped 0-RTT connection!
    let refilled = reconnect_pool
        .replenish_from_client(&client2)
        .await
        .unwrap();
    assert_eq!(refilled, 1);
    assert_eq!(reconnect_pool.available_batches(), 3);

    client2.close();
    server.shutdown().await;
    challenge_pool.shutdown().await.unwrap();
    backend_task.abort();
}
