//! Exercise public key and certificate paths with cryptographically valid proofs.
use super::*;

async fn connect(
    key: &PrivateKey,
    ca: &PrivateKey,
    policy: ServerConfig,
) -> (Ssh2Client, Ssh2ServerBackend) {
    let host = HostKeyPair::generate_ed25519("key policy").unwrap();
    let ak = AuthorizedKeysVerifier::parse(&key.public_key().to_openssh().unwrap())
        .with_trusted_user_cas(vec![ca.public_key().clone()])
        .unwrap();
    let mut cfg = Ssh2ServerConfig::from_host_key_pair(
        &host,
        Ssh2ServerAuth::authorized_keys_with_ca_hint(ak, true),
    )
    .with_server_policy(Arc::new(policy));
    cfg.auth_rejection_time = Duration::ZERO;
    let (server, backend) = Ssh2Server::new(cfg).unwrap();
    let (local, remote) = tokio::io::duplex(128 * 1024);
    tokio::spawn(async move {
        if let Ok(session) = server.serve_stream(remote, None).await {
            let _ = session.await;
        }
    });
    let mut client = Ssh2ClientConfig::new("127.0.0.1", 22);
    client.host_key_policy = HostKeyPolicy::Yes;
    client.known_hosts = known_hosts_for("127.0.0.1", 22, host.private_key());
    (
        Ssh2Client::connect_stream(local, client).await.unwrap(),
        backend,
    )
}

#[tokio::test]
async fn raw_and_certificate_offers_are_distinct_but_share_a_factor_identity() {
    let key = gen_ed25519();
    let ca = gen_ed25519();
    let cert = sign_cert(&key, &ca, CertType::User, "alice", 1, "key-policy");
    for (alg, ca_allowed, raw_ok, cert_ok) in [
        ("ssh-ed25519", true, true, false),
        ("ssh-ed25519-cert-v01@openssh.com", true, false, true),
        ("ssh-ed25519-cert-v01@openssh.com", false, false, false),
    ] {
        let mut policy = ServerConfig::default();
        policy.key_policy.pubkey_accepted_algorithms = Some(alg.into());
        if !ca_allowed {
            policy.key_policy.ca_signature_algorithms = Some("rsa-sha2-256".into());
        }
        for (proof, expected) in [(None, raw_ok), (Some(cert.clone()), cert_ok)] {
            let (c, _events) = connect(&key, &ca, policy.clone()).await;
            let outcome = c
                .authenticate_private_key("alice", key.clone(), proof)
                .await
                .unwrap();
            assert_eq!(outcome.is_success(), expected);
        }
    }

    let policy = ServerConfig {
        authentication_methods: vec!["publickey,publickey".to_string()],
        ..Default::default()
    };
    let (c, _events) = connect(&key, &ca, policy).await;
    assert!(matches!(
        c.authenticate_private_key("alice", key.clone(), Some(cert))
            .await
            .unwrap(),
        AuthOutcome::PartialSuccess { .. }
    ));
    assert!(matches!(
        c.authenticate_private_key("alice", key, None)
            .await
            .unwrap(),
        AuthOutcome::Rejected { .. }
    ));
}
