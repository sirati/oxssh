use super::*;

// ============================================================================
// Test 7: Live Config Reload (Zero Locks) + Two-Process Privsep IPC Server
// ============================================================================

#[cfg(unix)]
#[tokio::test]
async fn test7_live_config_reload_and_privsep_child_without_host_key() {
    let tmp = TempDirGuard::new("oxsshd-reload-privsep");
    let host_key = Arc::new(HostKeyPair::generate_ed25519("privsep-e2e-host").unwrap());
    let user_key = gen_ed25519_key();

    // 7a. Live config reload without dropping active session!
    let mut cfg = base_test_server_config();
    cfg.allow_users = vec!["alice".into(), "bob".into()];
    let server = RunningServer::start(make_server_options(
        cfg.clone(),
        (*host_key).clone(),
        tmp.path(),
        &[&user_key],
    ))
    .await
    .unwrap();
    let port = server.local_addr().port();

    // Connect as alice and keep connection open across reload.
    let alice_conn = HandshakeRacer::connect(make_connect_params(
        port,
        "alice",
        user_key.clone(),
        TransportMode::Quic,
    ))
    .await
    .unwrap()
    .into_ox_quic()
    .unwrap();

    // Reload config to deny bob while keeping alice active!
    let mut updated_cfg = cfg;
    updated_cfg.deny_users = vec!["bob".into()];
    server.reload_config(updated_cfg).expect("reload_config");

    // Existing alice connection continues working uninterrupted!
    let (out, _, code) = ox_exec_collect(&alice_conn, "printf 'alice-still-active'").await;
    assert_eq!(out, b"alice-still-active");
    assert_eq!(code, 0);

    // New connection as bob MUST now be rejected!
    let bob_res = HandshakeRacer::connect(make_connect_params(
        port,
        "bob",
        user_key.clone(),
        TransportMode::Quic,
    ))
    .await;
    assert!(bob_res.is_err(), "bob must be denied after live reload");

    alice_conn.close();
    server.shutdown().await;

    // 7b. Two-process privsep IPC (`PrivsepParentServer` <-> `run_privsep_net_child`):
    //     Network child has ZERO access to `host_key.private_key()`!
    let mut child_cfg = base_test_server_config();
    child_cfg.listen_addrs = vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)];
    let (_cfg_tx, cfg_rx) = watch::channel(Arc::new(child_cfg.clone()));

    let parent_auth = PrivsepAuthHandle::in_process(InProcessPrivsepConfig {
        host_key: Arc::clone(&host_key),
        config_rx: cfg_rx,
        sessions_dir: tmp.path().join("privsep-sessions"),
        single_user: false,
        strict_modes: false,
        use_subprocess_holders: false,
        holder_executable: None,
        overrides: ServerAuthOverrides {
            static_authorized_keys: Some(Arc::new(verifier_for_keys(&[&user_key]))),
            allow_virtual_users: true,
            ..ServerAuthOverrides::default()
        },
    });

    let (p_sock, c_sock) = tokio::net::UnixStream::pair().unwrap();
    let (p_read, p_write) = p_sock.into_split();
    let (c_read, c_write) = c_sock.into_split();

    let parent_task = tokio::spawn(async move {
        let _ = PrivsepParentServer::serve(p_read, p_write, parent_auth).await;
    });

    let child_ipc = PrivsepAuthHandle::over_ipc(c_read, c_write);

    // Pick a free UDP port for the privsep child.
    let probe_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let privsep_addr = probe_udp.local_addr().unwrap();
    drop(probe_udp);
    child_cfg.listen_addrs = vec![privsep_addr];

    let (stop_tx, stop_rx) = watch::channel(false);
    let data_dir = tmp.path().join("privsep-data");
    let sessions_dir = tmp.path().join("privsep-sessions");
    let child_task = tokio::spawn(async move {
        run_privsep_net_child(child_cfg, data_dir, sessions_dir, child_ipc, stop_rx)
            .await
            .unwrap()
    });

    // Give child listener a moment to bind.
    tokio::time::sleep(Duration::from_millis(150)).await;

    // Connect a real OxQuicClient (verifying parent-signed TLS host binding + parent VerifyAuth + parent SpawnSession!).
    let known = KnownHostsStore::parse(&format!(
        "[localhost]:{} {}",
        privsep_addr.port(),
        host_key.openssh_public_key().unwrap()
    ));
    let mut privsep_params =
        make_connect_params(privsep_addr.port(), "alice", user_key, TransportMode::Quic);
    privsep_params.known_hosts = known;
    privsep_params.host_key_policy = HostKeyPolicy::Yes; // STRICT known_hosts check!

    let p_client = HandshakeRacer::connect(privsep_params)
        .await
        .expect("client must authenticate against privsep child with strict known_hosts")
        .into_ox_quic()
        .unwrap();

    let (p_out, _, p_code) = ox_exec_collect(&p_client, "printf 'privsep-child-ok'").await;
    assert_eq!(p_out, b"privsep-child-ok");
    assert_eq!(p_code, 0);

    // Privsep child with default PasswordAuthentication=no must NOT trigger a password prompt.
    let pw_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let pw_calls_c = Arc::clone(&pw_calls);
    let mut no_key_auth = UnifiedAuthConfig::new("alice");
    no_key_auth.try_agent = false;
    no_key_auth.identities_only = true;
    no_key_auth.password_auth = true;
    no_key_auth.password_provider = Some(Arc::new(move |_, _| {
        pw_calls_c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async { Some(zeroize::Zeroizing::new("never".into())) })
    }));
    let mut no_key_params = ConnectParams::new("localhost", privsep_addr.port(), no_key_auth);
    no_key_params.connect_host = Some("127.0.0.1".into());
    no_key_params.transport_mode = TransportMode::Quic;
    no_key_params.host_key_policy = HostKeyPolicy::AcceptNew;
    no_key_params.connect_timeout = Duration::from_secs(5);
    let err = HandshakeRacer::connect(no_key_params)
        .await
        .expect_err("privsep child must reject unauthenticated client");
    assert_eq!(pw_calls.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert!(err.to_string().contains("Permission denied (publickey)"));

    p_client.close();
    let _ = stop_tx.send(true);
    let _ = child_task.await;
    let _ = parent_task.await;
}
