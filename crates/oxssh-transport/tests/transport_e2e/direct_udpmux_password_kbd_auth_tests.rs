use super::*;

// ============================================================================
// Test 7: Direct QuicOverUdpMux, Password/KbdInteractive Auth, Persistent
//         Stateless Reset Key, GracefulRestartNotice, and Failed-Auth DDoS Block
// ============================================================================

#[tokio::test]
async fn test7_direct_udpmux_password_kbd_auth_restart_notice_and_authfail_block() {
    let host_key = Arc::new(HostKeyPair::generate_ed25519("extra-host").unwrap());
    let good_key = gen_ed25519_key();
    let bad_key = gen_ed25519_key();

    // Persistent stateless reset key directory in temp dir.
    let mut r = [0u8; 8];
    rand::rng().fill_bytes(&mut r);
    let state_dir = std::env::temp_dir().join(format!(
        "oxssh-transport-test-{:016x}",
        u64::from_be_bytes(r)
    ));
    std::fs::create_dir_all(&state_dir).unwrap();

    let verifier = verifier_for_keys(&[&good_key]);
    let ox_auth = OxServerAuth::authorized_keys(verifier.clone())
        .with_password_verifier(Arc::new(|user, pw, _ip| {
            Box::pin(async move {
                if user == "pwuser" && *pw == "hunter2" {
                    Ok(Some(unrestricted_permissions()))
                } else {
                    Ok(None)
                }
            })
        }))
        .with_kbd_interactive_verifier(Arc::new(|user, _ip, responses| {
            Box::pin(async move {
                if user != "otpuser" {
                    return Ok(OxKbdStep::Reject);
                }
                if responses.is_empty() {
                    Ok(OxKbdStep::Challenge {
                        name: "2FA".into(),
                        instruction: "Enter OTP".into(),
                        prompts: vec![("Code: ".into(), true)],
                    })
                } else if responses.first().map(String::as_str) == Some("654321") {
                    Ok(OxKbdStep::Accept(unrestricted_permissions()))
                } else {
                    Ok(OxKbdStep::Reject)
                }
            })
        }));

    let ddos_cfg = DdosConfig {
        penalties: PenaltyConfig {
            enabled: true,
            authfail_secs: 8,
            noauth_secs: 2,
            grace_timeout_secs: 10,
            crash_secs: 30,
            min_secs: 15,
            max_secs: 60,
            ..PenaltyConfig::default()
        },
        ..DdosConfig::default()
    };

    let mut cfg = DualServerConfig::new(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        Arc::clone(&host_key),
        Some(OxQuicServerConfig::new(Arc::clone(&host_key), ox_auth)),
        Some(Ssh3ServerConfig::new("/ssh3-term", verifier.clone())),
        Some(Ssh2ServerConfig::from_host_key_pair(
            &host_key,
            Ssh2ServerAuth::authorized_keys(verifier),
        )),
    );
    cfg.ddos = ddos_cfg;
    cfg.stateless_reset_key_dir = Some(state_dir.clone());

    let (server, mut backends) = DualServer::start(cfg).await.unwrap();
    let port = server.local_addr().port();
    assert!(
        state_dir
            .join(oxssh_crypto::STATELESS_RESET_KEY_FILENAME)
            .exists(),
        "DualServer must persist stateless reset key on disk"
    );

    // Backend task: sends GracefulRestartNotice to "pwuser" right after auth and serves sessions.
    let mut ox_rx = backends.ox_quic_rx;
    tokio::spawn(async move {
        while let Some(ev) = ox_rx.recv().await {
            match ev {
                OxServerEvent::Authenticated { conn, .. } => {
                    if conn.username == "pwuser" {
                        let _ = conn.send_graceful_restart(250).await;
                    }
                }
                OxServerEvent::SessionList { reply, .. } => {
                    let _ = reply.send(vec![]);
                }
                _ => {}
            }
        }
    });

    // 1. Direct QuicOverUdpMux (4 parallel TCP links -> QMUX -> DualServer QUIC)
    let mut mux_params = make_connect_params(
        port,
        "alice",
        good_key.clone(),
        TransportMode::QuicOverUdpMux,
    );
    mux_params.udpmux_links = 4;
    let mux_client = HandshakeRacer::connect(mux_params)
        .await
        .expect("direct QuicOverUdpMux must succeed")
        .into_ox_quic()
        .unwrap();
    assert!(mux_client.ping().await.is_ok());
    assert!(mux_client.list_sessions().await.unwrap().is_empty());
    mux_client.close();

    // 2. Password auth + GracefulRestartNotice watch channel
    let mut pw_params = ConnectParams::new(
        "localhost",
        port,
        UnifiedAuthConfig::with_password("pwuser", "hunter2"),
    );
    pw_params.connect_host = Some("127.0.0.1".to_owned());
    pw_params.transport_mode = TransportMode::Quic;
    pw_params.host_key_policy = HostKeyPolicy::AcceptNew;

    let pw_client = HandshakeRacer::connect(pw_params)
        .await
        .expect("oxssh/1 password auth must succeed")
        .into_ox_quic()
        .unwrap();
    let mut restart_rx = pw_client.graceful_restart_rx();
    let notice = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Some(ms) = *restart_rx.borrow() {
                return ms;
            }
            restart_rx.changed().await.unwrap();
        }
    })
    .await
    .expect("must receive GracefulRestartNotice");
    assert_eq!(notice, 250);
    pw_client.close();

    // 3. Keyboard-interactive auth over oxssh/1
    let mut kbd_auth = UnifiedAuthConfig::new("otpuser");
    kbd_auth.pubkey_auth = false;
    kbd_auth.password_auth = false;
    kbd_auth.kbd_interactive_auth = true;
    kbd_auth.kbd_interactive_handler = Some(Arc::new(|challenge| {
        Box::pin(async move {
            assert_eq!(challenge.name, "2FA");
            Some(vec!["654321".to_owned()])
        })
    }));
    let mut kbd_params = ConnectParams::new("localhost", port, kbd_auth);
    kbd_params.connect_host = Some("127.0.0.1".to_owned());
    kbd_params.transport_mode = TransportMode::Quic;
    kbd_params.host_key_policy = HostKeyPolicy::AcceptNew;
    let kbd_client = HandshakeRacer::connect(kbd_params)
        .await
        .expect("oxssh/1 keyboard-interactive auth must succeed")
        .into_ox_quic()
        .unwrap();
    assert!(kbd_client.ping().await.is_ok());
    kbd_client.close();

    // 4. Repeated failed password auths trigger DDoS authfail block (2 * 8s = 16s >= 15s)!
    for _ in 0..2 {
        let mut bad_pw = ConnectParams::new(
            "localhost",
            port,
            UnifiedAuthConfig::with_password("pwuser", "wrong-password"),
        );
        bad_pw.connect_host = Some("127.0.0.1".to_owned());
        bad_pw.transport_mode = TransportMode::Quic;
        bad_pw.host_key_policy = HostKeyPolicy::AcceptNew;
        bad_pw.connect_timeout = Duration::from_secs(3);
        assert!(HandshakeRacer::connect(bad_pw).await.is_err());
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        server
            .ddos()
            .is_blocked(IpAddr::V4(Ipv4Addr::LOCALHOST))
            .await
            .unwrap()
            .is_some(),
        "repeated failed oxssh/1 authentications must trigger DDoS block"
    );

    let _ = bad_key;
    let _ = &mut backends.ssh2_rx;
    let _ = &mut backends.ssh3_rx;
    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&state_dir);
}
