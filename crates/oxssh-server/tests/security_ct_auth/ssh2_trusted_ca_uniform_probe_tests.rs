use super::*;

// ============================================================================
// (e) SSHv2 TrustedUserCAKeys username oracle elimination + group policy enforcement
// ============================================================================

#[tokio::test]
async fn ssh2_trusted_ca_uniform_probe_and_group_policy_enforcement() {
    let dir = TempDirGuard::new("oxssh-sec-ssh2-ca-groups");
    let host_key = HostKeyPair::generate_ed25519("sec-ssh2-host").unwrap();
    let ca_key = gen_ed25519_key();
    let alice_key = gen_ed25519_key();
    let random_key = gen_ed25519_key();

    let ca_path = dir.path().join("trusted_user_ca.pub");
    std::fs::write(
        &ca_path,
        format!("{}\n", ca_key.public_key().to_openssh().unwrap()),
    )
    .unwrap();

    // Policy: TrustedUserCAKeys configured + AllowGroups = ["ops"].
    let policy = ServerConfig {
        trusted_user_ca_keys: Some(ca_path),
        allow_groups: vec!["ops".into()],
        ..Default::default()
    };

    let alice_verifier = Arc::new(
        verifier_for_keys(&[&alice_key])
            .with_trusted_user_cas(vec![ca_key.public_key().clone()])
            .unwrap(),
    );
    let resolver: oxssh_ssh2::AuthorizedKeysResolver = Arc::new(move |user, _ip| {
        let v = Arc::clone(&alice_verifier);
        Box::pin(async move {
            if user == "alice" {
                Ok(v)
            } else {
                Ok(Arc::new(AuthorizedKeysVerifier::new()))
            }
        })
    });

    let mut srv_cfg = Ssh2ServerConfig::from_host_key_pair(
        &host_key,
        Ssh2ServerAuth::dynamic_authorized_keys(resolver, true),
    )
    .with_server_policy(Arc::new(policy));
    srv_cfg.auth_rejection_time = Duration::from_millis(120);
    srv_cfg.user_groups_resolver = Some(Arc::new(|user: &str| {
        if user == "alice" {
            vec!["ops".into()]
        } else {
            vec!["guests".into()]
        }
    }));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (server, _backend) = Ssh2Server::new(srv_cfg).unwrap();
    let (stop_tx, stop_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = server.serve_listener(listener, stop_rx).await;
    });

    let mut cli_cfg = Ssh2ClientConfig::new("127.0.0.1", addr.port());
    cli_cfg.host_key_policy = HostKeyPolicy::AcceptNew;

    // 1. Alice (in allowed group "ops") with authorized key succeeds.
    let (c_ok, _) = Ssh2Client::connect_tcp_and_authenticate(
        addr,
        cli_cfg.clone(),
        &Ssh2AuthConfig::with_private_key("alice", alice_key),
    )
    .await
    .expect("alice in allowed group 'ops' must authenticate");
    let _ = c_ok.disconnect().await;

    // 2. Unauthorized key for valid user "alice" vs unknown user "nobody-99999":
    //    both must take >= auth_rejection_time (proving both got uniform PK_OK on offer and
    //    proceeded to signed auth rather than short-circuiting unknown user on unsigned probe!).
    let c_valid = Ssh2Client::connect_tcp(addr, cli_cfg.clone())
        .await
        .unwrap();
    let t0 = Instant::now();
    let r_valid = c_valid
        .authenticate_private_key("alice", random_key.clone(), None)
        .await
        .unwrap();
    let d_valid = t0.elapsed();
    assert!(matches!(r_valid, AuthOutcome::Rejected { .. }));
    let _ = c_valid.disconnect().await;

    let c_unknown = Ssh2Client::connect_tcp(addr, cli_cfg).await.unwrap();
    let t1 = Instant::now();
    let r_unknown = c_unknown
        .authenticate_private_key("oxssh_nonexistent_user_99999", random_key, None)
        .await
        .unwrap();
    let d_unknown = t1.elapsed();
    assert!(matches!(r_unknown, AuthOutcome::Rejected { .. }));
    let _ = c_unknown.disconnect().await;

    assert!(
        d_valid >= Duration::from_millis(110) && d_unknown >= Duration::from_millis(110),
        "both valid ({d_valid:?}) and unknown ({d_unknown:?}) users must undergo uniform signed rejection floor"
    );

    let _ = stop_tx.send(true);
}
