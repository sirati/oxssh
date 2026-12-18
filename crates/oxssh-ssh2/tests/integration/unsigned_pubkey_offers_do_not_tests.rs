use super::*;

#[cfg(unix)]
#[tokio::test]
async fn unsigned_pubkey_offers_do_not_consume_max_auth_tries() {
    use russh::keys::agent::client::AgentClient;
    use russh::keys::agent::server::Agent;

    #[derive(Clone)]
    struct TestAgent;
    impl Agent for TestAgent {
        fn confirm(
            self,
            _: Arc<PrivateKey>,
        ) -> Box<dyn std::future::Future<Output = (Self, bool)> + Send + Unpin> {
            Box::new(futures::future::ready((self, true)))
        }
    }

    let dir = temp_test_dir("max-auth-tries");
    let sock_path = dir.join("agent.sock");
    let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
    let agent_task = tokio::spawn(async move {
        let incoming = Box::pin(futures::stream::unfold(listener, |l| async move {
            match l.accept().await {
                Ok((stream, _)) => Some((Ok::<_, std::io::Error>(stream), l)),
                Err(e) => Some((Err(e), l)),
            }
        }));
        let _ = russh::keys::agent::server::serve(incoming, TestAgent).await;
    });

    // Load 15 unauthorized keys followed by the 1 authorized key (position #16).
    let good_key = gen_ed25519();
    let mut ac = AgentClient::connect_uds(&sock_path).await.unwrap();
    for _ in 0..15 {
        let dummy = gen_ed25519();
        ac.add_identity(&dummy, &[]).await.unwrap();
    }
    ac.add_identity(&good_key, &[]).await.unwrap();
    drop(ac);

    // Server configured with a strict `max_auth_attempts = 3` and `auth_rejection_time = 200ms`.
    let host_pair = HostKeyPair::generate_ed25519("maxtries-host").unwrap();
    let ak = AuthorizedKeysVerifier::parse(&format!(
        "{}\n",
        good_key.public_key().to_openssh().unwrap()
    ));
    let server_auth =
        Ssh2ServerAuth::authorized_keys(ak).with_password_verifier(Arc::new(|user, pw, _ip| {
            Box::pin(async move {
                if user == "alice" && *pw == "correct-secret" {
                    Ok(Some(default_authorized_permissions()))
                } else {
                    Ok(None)
                }
            })
        }));
    let mut server_cfg = Ssh2ServerConfig::from_host_key_pair(&host_pair, server_auth);
    server_cfg.max_auth_attempts = 3;
    server_cfg.auth_rejection_time = Duration::from_millis(50);

    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp_listener.local_addr().unwrap();
    let (server, backend) = Ssh2Server::new(server_cfg).unwrap();
    spawn_test_backend(backend, None);
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = server.serve_listener(tcp_listener, shutdown_rx).await;
    });

    let mut cfg = Ssh2ClientConfig::new("127.0.0.1", addr.port());
    cfg.host_key_policy = HostKeyPolicy::Yes;
    cfg.known_hosts = known_hosts_for("127.0.0.1", addr.port(), host_pair.private_key());

    // 1. Generic agent auth with 15 rejected unsigned `PublicKeyOffer`s before key #16 MUST
    //    succeed despite `max_auth_attempts = 3` (and without sleeping 15x auth_rejection_time).
    let mut agent_auth = Ssh2AuthConfig::new("alice");
    agent_auth.try_agent = true;
    agent_auth.agent = AgentConnectSpec::Path(sock_path.clone());
    agent_auth.identities_only = false;
    agent_auth.password_auth = false;
    agent_auth.kbd_interactive_auth = false;

    let (c1, s1) = Ssh2Client::connect_tcp_and_authenticate(addr, cfg.clone(), &agent_auth)
        .await
        .expect("15 unsigned pubkey offers must not trip max_auth_attempts=3");
    assert_eq!(s1.method, "publickey(agent)");
    let out = c1.exec_capture("echo offers-ok").await.unwrap();
    assert_eq!(out.stdout, b"offers-ok\n");
    c1.disconnect().await.unwrap();

    // 2. Send 10 unauthorized unsigned pubkey offers + 2 wrong passwords, then the valid password
    //    (3rd real attempt of 3): MUST still succeed because the 10 offers burned 0 attempts.
    let c2 = Ssh2Client::connect_tcp(addr, cfg.clone()).await.unwrap();
    for _ in 0..10 {
        let wrong_key = gen_ed25519();
        let outcome = c2
            .authenticate_private_key("alice", wrong_key, None)
            .await
            .expect("unsigned offer rejection should not disconnect");
        assert!(matches!(outcome, oxssh_ssh2::AuthOutcome::Rejected { .. }));
    }
    for _ in 0..2 {
        let outcome = c2
            .authenticate_password("alice", "wrong-pass")
            .await
            .expect("first 2 wrong passwords should be rejected without disconnect");
        assert!(matches!(outcome, oxssh_ssh2::AuthOutcome::Rejected { .. }));
    }
    let final_ok = c2
        .authenticate_password("alice", "correct-secret")
        .await
        .expect("3rd real auth attempt must succeed after 10 unsigned offers + 2 wrong passwords");
    assert!(final_ok.is_success());
    c2.disconnect().await.unwrap();

    // 3. Exceeding `max_auth_attempts = 3` with 3 real failed password attempts disconnects the
    //    client so a 4th attempt with the valid password CANNOT succeed.
    let c3 = Ssh2Client::connect_tcp(addr, cfg.clone()).await.unwrap();
    for _ in 0..2 {
        let outcome = c3
            .authenticate_password("alice", "wrong-pass")
            .await
            .expect("wrong password #1/#2");
        assert!(matches!(outcome, oxssh_ssh2::AuthOutcome::Rejected { .. }));
    }
    // 3rd wrong password reaches max_auth_attempts=3 and triggers server disconnect.
    let _third = c3.authenticate_password("alice", "wrong-pass").await;
    // Give the disconnect frame/EOF a brief moment to propagate, then verify valid password fails.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let after_limit = c3.authenticate_password("alice", "correct-secret").await;
    assert!(
        !matches!(after_limit, Ok(oxssh_ssh2::AuthOutcome::Success)),
        "valid password must not succeed after max_auth_attempts failed password attempts"
    );

    // 4. Signed OpenSSH user certificate failures also count toward `max_auth_attempts`.
    let user_ca = gen_ed25519();
    let user_key = gen_ed25519();
    let bad_cert = sign_cert(&user_key, &user_ca, CertType::User, "mallory", 1, "bad");
    let good_cert = sign_cert(&user_key, &user_ca, CertType::User, "alice", 2, "good");
    let ca_verifier = AuthorizedKeysVerifier::new()
        .with_trusted_user_cas(vec![user_ca.public_key().clone()])
        .unwrap();
    let mut ca_srv_cfg = Ssh2ServerConfig::from_host_key_pair(
        &host_pair,
        Ssh2ServerAuth::authorized_keys(ca_verifier),
    );
    ca_srv_cfg.max_auth_attempts = 2;
    ca_srv_cfg.auth_rejection_time = Duration::from_millis(10);
    let ca_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ca_addr = ca_listener.local_addr().unwrap();
    let (ca_server, ca_backend) = Ssh2Server::new(ca_srv_cfg).unwrap();
    spawn_test_backend(ca_backend, None);
    let (ca_shutdown_tx, ca_shutdown_rx) = watch::channel(false);
    tokio::spawn(async move {
        let _ = ca_server.serve_listener(ca_listener, ca_shutdown_rx).await;
    });

    let mut ca_cfg = Ssh2ClientConfig::new("127.0.0.1", ca_addr.port());
    ca_cfg.host_key_policy = HostKeyPolicy::Yes;
    ca_cfg.known_hosts = known_hosts_for("127.0.0.1", ca_addr.port(), host_pair.private_key());
    let c4 = Ssh2Client::connect_tcp(ca_addr, ca_cfg).await.unwrap();
    let r1 = c4
        .authenticate_private_key("alice", user_key.clone(), Some(bad_cert.clone()))
        .await
        .expect("1st bad cert");
    assert!(matches!(r1, oxssh_ssh2::AuthOutcome::Rejected { .. }));
    let _r2 = c4
        .authenticate_private_key("alice", user_key.clone(), Some(bad_cert))
        .await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    let r3 = c4
        .authenticate_private_key("alice", user_key, Some(good_cert))
        .await;
    assert!(
        !matches!(r3, Ok(oxssh_ssh2::AuthOutcome::Success)),
        "valid cert must not succeed after max_auth_attempts signed cert failures"
    );

    let _ = ca_shutdown_tx.send(true);
    let _ = shutdown_tx.send(true);
    agent_task.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
