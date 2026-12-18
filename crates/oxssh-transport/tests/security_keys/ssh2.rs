use crate::*;

pub(crate) async fn exchange(
    alg: Algorithm,
    id: Identity,
    global: Option<&str>,
    proof: Proof,
    allow: bool,
) {
    let (key, public) = security_key(alg);
    let (blob, keys) = authorize(&public, id);
    let auth =
        Ssh2ServerAuth::authorized_keys_with_ca_hint(keys, matches!(id, Identity::Certificate(_)));
    let mut policy = ServerConfig::default();
    policy.key_policy.pubkey_auth_options = global.map(str::to_owned);
    let host = HostKeyPair::generate_ed25519("server").unwrap();
    let mut cfg =
        Ssh2ServerConfig::from_host_key_pair(&host, auth).with_server_policy(Arc::new(policy));
    cfg.auth_rejection_time = Duration::ZERO;
    let (server, mut backend) = Ssh2Server::new(cfg).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let serving = tokio::spawn(async move {
        let (stream, peer) = listener.accept().await.unwrap();
        let session = server.serve_stream(stream, Some(peer)).await.unwrap();
        let _ = session.await;
    });
    let mut cfg = Ssh2ClientConfig::new("127.0.0.1", addr.port());
    cfg.host_key_policy = HostKeyPolicy::Yes;
    cfg.known_hosts = KnownHostsStore::parse(&format!(
        "[127.0.0.1]:{} {}",
        addr.port(),
        host.private_key().public_key().to_openssh().unwrap()
    ));
    let client = Ssh2Client::connect_tcp(addr, cfg).await.unwrap();
    let (spec, signer) = setup_agent(key, &public, blob, proof);
    let outcome = client
        .authenticate_agent("alice", spec, None)
        .await
        .unwrap();
    signer.await.unwrap();
    match outcome {
        AuthOutcome::Success => assert!(allow, "unexpected acceptance"),
        AuthOutcome::Rejected { .. } => assert!(!allow, "unexpected rejection"),
        AuthOutcome::PartialSuccess { .. } => panic!("unexpected MFA"),
    }
    client.disconnect().await.unwrap();
    serving.await.unwrap();
    let mut accepted = Vec::new();
    while let Some(event) = backend.next_event().await {
        if let Ssh2ServerEvent::Authenticated { user, .. } = event {
            accepted.push(user);
        }
    }
    assert_eq!(accepted, if allow { vec!["alice"] } else { vec![] });
}
