use super::*;

#[tokio::test]
async fn password_kbd_interactive_and_encrypted_key_auth() {
    let host_pair = HostKeyPair::generate_ed25519("auth-host").unwrap();
    let enc_key = gen_ed25519();
    let dir = temp_test_dir("enckey");
    let enc_path = dir.join("id_ed25519_enc");
    let encrypted = enc_key.encrypt(&mut SysRng, "top-secret-pass").unwrap();
    let pem = encrypted.to_openssh(LineEnding::LF).unwrap();
    std::fs::write(&enc_path, pem.as_bytes()).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(
        &enc_path,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .unwrap();

    let ak =
        AuthorizedKeysVerifier::parse(&format!("{}\n", enc_key.public_key().to_openssh().unwrap()));

    let server_auth = Ssh2ServerAuth::authorized_keys(ak)
        .with_password_verifier(Arc::new(|user, pw, _ip| {
            Box::pin(async move {
                if user == "pwuser" && *pw == "hunter2" {
                    Ok(Some(default_authorized_permissions()))
                } else {
                    Ok(None)
                }
            })
        }))
        .with_kbd_interactive_verifier(Arc::new(|user, _sub, _ip, answers| {
            Box::pin(async move {
                if user != "otpuser" {
                    return Ok(KbdInteractiveStep::Reject);
                }
                match answers {
                    None => Ok(KbdInteractiveStep::Prompt {
                        name: "OTP".into(),
                        instructions: "Enter 6-digit code".into(),
                        prompts: vec![("Code: ".into(), false)],
                    }),
                    Some(resps) if resps.as_slice() == ["654321"] => {
                        Ok(KbdInteractiveStep::Accept(default_authorized_permissions()))
                    }
                    Some(_) => Ok(KbdInteractiveStep::Reject),
                }
            })
        }));

    let (addr, shutdown_tx, _) = start_server(&host_pair, server_auth, false).await;

    let mut cfg = Ssh2ClientConfig::new("127.0.0.1", addr.port());
    cfg.host_key_policy = HostKeyPolicy::Yes;
    cfg.known_hosts = known_hosts_for("127.0.0.1", addr.port(), host_pair.private_key());

    // 1. Password auth
    let pw_auth = Ssh2AuthConfig::with_password("pwuser", "hunter2");
    let (c1, s1) = Ssh2Client::connect_tcp_and_authenticate(addr, cfg.clone(), &pw_auth)
        .await
        .expect("password auth");
    assert_eq!(s1.method, "password");
    c1.disconnect().await.unwrap();

    // 2. Keyboard-interactive auth
    let mut kbd_auth = Ssh2AuthConfig::new("otpuser");
    kbd_auth.pubkey_auth = false;
    kbd_auth.try_agent = false;
    kbd_auth.password_auth = false;
    kbd_auth.kbd_interactive_handler = Some(Arc::new(|challenge| {
        Box::pin(async move {
            assert_eq!(challenge.prompts.len(), 1);
            Some(vec!["654321".into()])
        })
    }));
    let (c2, s2) = Ssh2Client::connect_tcp_and_authenticate(addr, cfg.clone(), &kbd_auth)
        .await
        .expect("kbd-interactive auth");
    assert_eq!(s2.method, "keyboard-interactive");
    c2.disconnect().await.unwrap();

    // 3. Encrypted identity file with passphrase callback
    let mut enc_auth = Ssh2AuthConfig::new("keyuser");
    enc_auth.try_agent = false;
    enc_auth.password_auth = false;
    enc_auth.kbd_interactive_auth = false;
    enc_auth.identity_files = vec![enc_path.clone()];
    enc_auth.passphrase_provider = Some(Arc::new(|_p| {
        Box::pin(async { Some(Zeroizing::new("top-secret-pass".into())) })
    }));
    let (c3, s3) = Ssh2Client::connect_tcp_and_authenticate(addr, cfg, &enc_auth)
        .await
        .expect("encrypted key file auth");
    assert_eq!(s3.method, "publickey");
    c3.disconnect().await.unwrap();

    let _ = std::fs::remove_dir_all(&dir);
    let _ = shutdown_tx.send(true);
}

#[tokio::test]
async fn parallel_ssh2_connector_opens_independent_tcp_connections_for_udpmux() {
    let host_pair = HostKeyPair::generate_ed25519("bastion").unwrap();
    let user_key = gen_ed25519();
    let ak = AuthorizedKeysVerifier::parse(&format!(
        "{}\n",
        user_key.public_key().to_openssh().unwrap()
    ));

    let (bastion_addr, shutdown_tx, mut ev_rx) =
        start_server(&host_pair, Ssh2ServerAuth::authorized_keys(ak), true).await;

    // Target QMUX echo server receiving 4 independent `direct-tcpip` links.
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_port = target_listener.local_addr().unwrap().port();
    let token = random_session_token();
    let num_links = 4usize;
    let seen_slots = Arc::new(AtomicUsize::new(0));
    let seen_slots_srv = seen_slots.clone();

    tokio::spawn(async move {
        for _ in 0..num_links {
            let (mut sock, _) = target_listener.accept().await.unwrap();
            let counter = seen_slots_srv.clone();
            tokio::spawn(async move {
                let hello = read_hello(&mut sock).await.expect("read QMUX hello");
                assert_eq!(hello.session_token, token);
                assert_eq!(hello.total_slots, num_links as u16);
                counter.fetch_add(1, Ordering::Relaxed);
                while let Ok(frame) = read_frame(&mut sock).await {
                    if write_frame(&mut sock, &frame).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    let mut client_cfg = Ssh2ClientConfig::new("127.0.0.1", bastion_addr.port());
    client_cfg.host_key_policy = HostKeyPolicy::Yes;
    client_cfg.known_hosts =
        known_hosts_for("127.0.0.1", bastion_addr.port(), host_pair.private_key());
    let auth = Ssh2AuthConfig::with_private_key("tunnel", user_key);

    let connector = Ssh2ParallelTcpConnector::new(
        bastion_addr.to_string(),
        client_cfg,
        auth,
        "127.0.0.1",
        target_port,
    )
    .with_qmux_hello(token, num_links as u16);

    // Wire directly into `oxssh_udpmux::MuxPool` via `LinkConnector`!
    let pool_cfg = MuxPoolConfig {
        num_links,
        enable_keepalives: false,
        ..MuxPoolConfig::default()
    };
    let (pool, mut inbound_rx) = MuxPool::spawn(pool_cfg).unwrap();
    let links = connector.connect_parallel(num_links).await.unwrap();
    assert_eq!(links.len(), num_links);
    for (idx, (rd, wr)) in links.into_iter().enumerate() {
        let _down_rx = pool.install_link(idx, rd, wr).await.unwrap();
    }
    assert_eq!(
        pool.wait_for_links(num_links, Duration::from_secs(5)).await,
        num_links
    );

    // Send 16 datagrams round-robin across the 4 independent SSH2 TCP connections and verify echo.
    for i in 0u8..16 {
        let f = Frame::data(0, Bytes::from(vec![i; 64]), false);
        pool.send_frame(f).await.unwrap();
    }
    let mut received = HashSet::new();
    for _ in 0..16 {
        let got = tokio::time::timeout(Duration::from_secs(5), inbound_rx.recv())
            .await
            .expect("receive echoed mux frame")
            .unwrap();
        assert_eq!(got.payload.len(), 64);
        received.insert(got.payload[0]);
    }
    assert_eq!(received.len(), 16);

    // Prove that `Ssh2Server` saw 4 DISTINCT `ConnectionId`s (4 independent TCP SSH2 connections!).
    let mut distinct_conns = HashSet::new();
    let rx = ev_rx.as_mut().unwrap();
    while let Ok(ev) = rx.try_recv() {
        if let Some(rest) = ev.strip_prefix("direct_tcpip:")
            && let Some((cid, _)) = rest.split_once(':')
        {
            distinct_conns.insert(cid.to_owned());
        }
    }
    assert_eq!(
        distinct_conns.len(),
        num_links,
        "expected {num_links} independent SSH2 TCP connections, got {distinct_conns:?}"
    );
    assert_eq!(seen_slots.load(Ordering::Relaxed), num_links);

    pool.shutdown().await.unwrap();
    let _ = shutdown_tx.send(true);
}
