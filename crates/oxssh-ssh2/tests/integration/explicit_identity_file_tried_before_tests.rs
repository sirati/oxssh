use super::*;

#[cfg(unix)]
#[tokio::test]
async fn unix_streamlocal_direct_and_remote_forwarding() {
    let dir = temp_test_dir("streamlocal");
    let target_sock = dir.join("target.sock");
    let remote_sock = dir.join("remote.sock");

    // Local Unix echo server for `direct-streamlocal@openssh.com`.
    let uds_listener = tokio::net::UnixListener::bind(&target_sock).unwrap();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = uds_listener.accept().await {
            let mut buf = [0u8; 64];
            if let Ok(n) = s.read(&mut buf).await {
                let _ = s.write_all(&buf[..n]).await;
            }
        }
    });

    let host_pair = HostKeyPair::generate_ed25519("uds-host").unwrap();
    let user_key = gen_ed25519();
    let ak = AuthorizedKeysVerifier::parse(&format!(
        "{}\n",
        user_key.public_key().to_openssh().unwrap()
    ));
    let (addr, shutdown_tx, _) =
        start_server(&host_pair, Ssh2ServerAuth::authorized_keys(ak), false).await;

    let mut cfg = Ssh2ClientConfig::new("127.0.0.1", addr.port());
    cfg.host_key_policy = HostKeyPolicy::Yes;
    cfg.known_hosts = known_hosts_for("127.0.0.1", addr.port(), host_pair.private_key());
    let auth = Ssh2AuthConfig::with_private_key("alice", user_key);
    let (client, _) = Ssh2Client::connect_tcp_and_authenticate(addr, cfg, &auth)
        .await
        .unwrap();

    // 1. Direct streamlocal (-L /path/to/sock)
    let mut direct_uds = client
        .open_direct_streamlocal(target_sock.to_str().unwrap())
        .await
        .expect("open direct-streamlocal");
    direct_uds.write_all(b"uds-direct").await.unwrap();
    let mut got = [0u8; 10];
    direct_uds.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"uds-direct");

    // 2. Remote streamlocal (-R /path/to/remote.sock)
    let mut remote_uds = client
        .listen_remote_streamlocal(remote_sock.to_str().unwrap())
        .await
        .expect("listen remote streamlocal");

    let accept_task = tokio::spawn(async move {
        let mut inbound = remote_uds.accept().await.expect("inbound streamlocal");
        let mut req = [0u8; 10];
        inbound.stream.read_exact(&mut req).await.unwrap();
        assert_eq!(&req, b"uds-rev-in");
        inbound.stream.write_all(b"uds-rev-ok").await.unwrap();
        inbound.stream.flush().await.unwrap();
        remote_uds
    });

    let mut ext_uds = tokio::net::UnixStream::connect(&remote_sock).await.unwrap();
    ext_uds.write_all(b"uds-rev-in").await.unwrap();
    let mut resp = [0u8; 10];
    ext_uds.read_exact(&mut resp).await.unwrap();
    assert_eq!(&resp, b"uds-rev-ok");

    let remote_uds = accept_task.await.unwrap();
    remote_uds
        .cancel()
        .await
        .expect("cancel remote streamlocal");

    client.disconnect().await.unwrap();
    let _ = shutdown_tx.send(true);
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[tokio::test]
async fn explicit_identity_file_tried_before_unrelated_agent_keys() {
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

    let dir = temp_test_dir("explicit-id-ordering");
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

    // Load 15 unrelated keys into ssh-agent first (simulating 1Password SSH agent),
    // plus one encrypted key's identity at position #16.
    let agent_matched_key = gen_ed25519();
    let disk_only_key = gen_ed25519();
    let wrong_disk_key = gen_ed25519();

    let mut ac = AgentClient::connect_uds(&sock_path).await.unwrap();
    for _ in 0..15 {
        let dummy = gen_ed25519();
        ac.add_identity(&dummy, &[]).await.unwrap();
    }
    ac.add_identity(&agent_matched_key, &[]).await.unwrap();
    drop(ac);

    // Write disk-only unencrypted key, encrypted key (also in agent) + .pub, and wrong key.
    let disk_key_path = dir.join("id_disk_only");
    std::fs::write(
        &disk_key_path,
        disk_only_key.to_openssh(LineEnding::LF).unwrap().as_bytes(),
    )
    .unwrap();

    let enc_key_path = dir.join("id_enc_in_agent");
    let encrypted = agent_matched_key
        .encrypt(&mut SysRng, "never-prompted-pass")
        .unwrap();
    std::fs::write(
        &enc_key_path,
        encrypted.to_openssh(LineEnding::LF).unwrap().as_bytes(),
    )
    .unwrap();
    std::fs::write(
        dir.join("id_enc_in_agent.pub"),
        format!("{}\n", agent_matched_key.public_key().to_openssh().unwrap()),
    )
    .unwrap();

    let wrong_key_path = dir.join("id_wrong");
    std::fs::write(
        &wrong_key_path,
        wrong_disk_key
            .to_openssh(LineEnding::LF)
            .unwrap()
            .as_bytes(),
    )
    .unwrap();

    #[cfg(unix)]
    for key in [&disk_key_path, &enc_key_path, &wrong_key_path] {
        std::fs::set_permissions(key, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    }
    // Server authorizes BOTH `disk_only_key` and `agent_matched_key`, counting verifier invocations.
    let host_pair = HostKeyPair::generate_ed25519("order-host").unwrap();
    let verifier = Arc::new(AuthorizedKeysVerifier::parse(&format!(
        "{}\n{}\n",
        disk_only_key.public_key().to_openssh().unwrap(),
        agent_matched_key.public_key().to_openssh().unwrap(),
    )));
    let resolver_calls = Arc::new(AtomicUsize::new(0));
    let resolver_calls_srv = Arc::clone(&resolver_calls);
    let verifier_srv = Arc::clone(&verifier);
    let server_auth = Ssh2ServerAuth::dynamic_authorized_keys(
        Arc::new(move |_user, _ip| {
            resolver_calls_srv.fetch_add(1, Ordering::Relaxed);
            let v = Arc::clone(&verifier_srv);
            Box::pin(async move { Ok(v) })
        }),
        false,
    );
    let (addr, shutdown_tx, _) = start_server(&host_pair, server_auth, false).await;

    let mut cfg = Ssh2ClientConfig::new("127.0.0.1", addr.port());
    cfg.host_key_policy = HostKeyPolicy::Yes;
    cfg.known_hosts = known_hosts_for("127.0.0.1", addr.port(), host_pair.private_key());

    // 1. Explicit `-i id_disk_only` (NOT in agent) succeeds immediately without trying the 15+
    //    unrelated agent keys (only 2 server resolver calls: 1 offer + 1 signed verification).
    resolver_calls.store(0, Ordering::Relaxed);
    let mut auth_disk = Ssh2AuthConfig::new("alice");
    auth_disk.try_agent = true;
    auth_disk.agent = AgentConnectSpec::Path(sock_path.clone());
    auth_disk.identities_only = false;
    auth_disk.identity_files = vec![disk_key_path.clone()];
    auth_disk.password_auth = false;
    auth_disk.kbd_interactive_auth = false;

    let (c1, s1) = Ssh2Client::connect_tcp_and_authenticate(addr, cfg.clone(), &auth_disk)
        .await
        .expect("explicit disk identity should authenticate before unrelated agent keys");
    assert_eq!(s1.method, "publickey");
    assert_eq!(
        s1.key_fingerprint.as_deref(),
        Some(ssh_fingerprint_sha256(disk_only_key.public_key()).as_str())
    );
    assert_eq!(
        resolver_calls.load(Ordering::Relaxed),
        2,
        "expected exactly 1 offer + 1 signed auth (zero unrelated agent keys offered)"
    );
    c1.disconnect().await.unwrap();

    // 2. Explicit `-i id_enc_in_agent` (encrypted on disk, present at #16 in agent) matches the
    //    agent identity FIRST without trying the 15 unrelated agent keys and without prompting
    //    for a passphrase!
    resolver_calls.store(0, Ordering::Relaxed);
    let passphrase_prompts = Arc::new(AtomicUsize::new(0));
    let pp_counter = Arc::clone(&passphrase_prompts);
    let mut auth_agent_match = Ssh2AuthConfig::new("alice");
    auth_agent_match.try_agent = true;
    auth_agent_match.agent = AgentConnectSpec::Path(sock_path.clone());
    auth_agent_match.identities_only = false;
    auth_agent_match.identity_files = vec![enc_key_path.clone()];
    auth_agent_match.passphrase_provider = Some(Arc::new(move |_p| {
        pp_counter.fetch_add(1, Ordering::Relaxed);
        Box::pin(async { None })
    }));
    auth_agent_match.password_auth = false;
    auth_agent_match.kbd_interactive_auth = false;

    let (c2, s2) = Ssh2Client::connect_tcp_and_authenticate(addr, cfg.clone(), &auth_agent_match)
        .await
        .expect("matching agent identity should authenticate ahead of generic agent keys");
    assert_eq!(s2.method, "publickey(agent)");
    assert_eq!(
        passphrase_prompts.load(Ordering::Relaxed),
        0,
        "matching agent key must avoid decrypting encrypted disk key"
    );
    assert_eq!(
        resolver_calls.load(Ordering::Relaxed),
        2,
        "expected exactly 1 offer + 1 signed auth (zero unrelated agent keys offered)"
    );
    c2.disconnect().await.unwrap();

    // 3. `IdentitiesOnly=yes` with unauthorized `-i id_wrong` must NOT fall back to agent keys.
    let mut auth_only = Ssh2AuthConfig::new("alice");
    auth_only.try_agent = true;
    auth_only.agent = AgentConnectSpec::Path(sock_path.clone());
    auth_only.identities_only = true;
    auth_only.identity_files = vec![wrong_key_path];
    auth_only.password_auth = false;
    auth_only.kbd_interactive_auth = false;

    let err = Ssh2Client::connect_tcp_and_authenticate(addr, cfg, &auth_only)
        .await
        .unwrap_err();
    assert!(matches!(err, OxError::AuthFailed(_)));

    let _ = shutdown_tx.send(true);
    agent_task.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
