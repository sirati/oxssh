use super::*;

// ============================================================================
// Test 8: Multi-Target Alias Dialing (Dead Primary -> Live Alternate) & Config Defaults
// ============================================================================

#[tokio::test]
async fn test8_multi_target_alias_dialing_bypasses_dead_primary_and_config_defaults() {
    // 1. Verify ConnectParams::from_resolved opt-in defaults vs explicit enablement.
    let default_cfg = resolve_from_str(
        "Host multi\n\
         HostName 100.110.132.92\n\
         Port 2323\n\
         HostNames 192.168.1.50:2323, [fd7a:115c:a1e0::92]:2323\n\
         User alice\n",
        "multi",
    )
    .unwrap();
    let default_params = ConnectParams::from_resolved(&default_cfg).unwrap();
    assert_eq!(default_params.effective_dial_host(), "100.110.132.92");
    assert_eq!(default_params.port, 2323);
    assert_eq!(
        default_params.alt_targets,
        vec!["192.168.1.50:2323", "[fd7a:115c:a1e0::92]:2323"]
    );
    assert_eq!(default_params.address_family, AddressFamily::Any);
    assert_eq!(default_params.multipath_mode, MultipathMode::Auto);
    assert!(!default_params.capabilities.screen_diff);
    assert!(!default_params.capabilities.shell_assist);
    assert!(!default_params.capabilities.nested_passthrough);
    assert!(default_params.capabilities.multipath);

    let optin_cfg = resolve_from_str(
        "Host optin\n\
         HostName 127.0.0.1\n\
         Port 2222\n\
         AddressFamily inet\n\
         ScreenDiff auto\n\
         ShellAssist yes\n\
         NestedTerminalPassthrough yes\n\
         Multipath no\n",
        "optin",
    )
    .unwrap();
    let optin_params = ConnectParams::from_resolved(&optin_cfg).unwrap();
    assert_eq!(optin_params.address_family, AddressFamily::Inet);
    assert_eq!(optin_params.multipath_mode, MultipathMode::Off);
    assert!(optin_params.capabilities.screen_diff);
    assert!(optin_params.capabilities.shell_assist);
    assert!(optin_params.capabilities.nested_passthrough);
    assert!(!optin_params.capabilities.multipath);
    assert!(!optin_params.effective_capabilities().multipath);

    // 2. Allocate an unreachable/closed port for Target 1 and a live DualServer for Target 2.
    let dead_port = {
        let tcp = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .await
            .unwrap();
        let port = tcp.local_addr().unwrap().port();
        drop(tcp);
        port
    };

    let host_key = Arc::new(HostKeyPair::generate_ed25519("multi-target-host").unwrap());
    let user_key = gen_ed25519_key();
    let server = spawn_dual_server(
        Arc::clone(&host_key),
        &[&user_key],
        DdosConfig::default(),
        None,
        "alt-live",
        None,
    )
    .await;
    let live_port = server.local_addr().port();

    let mut params = make_connect_params(dead_port, "alice", user_key, TransportMode::Auto);
    params.alt_targets = vec![format!("127.0.0.1:{live_port}")];
    params.connect_timeout = Duration::from_secs(6);

    let started = std::time::Instant::now();
    let raced = HandshakeRacer::connect(params)
        .await
        .expect("multi-target dialing must seamlessly connect via live Target 2");
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "dead primary target must not stall connect via live alternate target"
    );

    let client = raced
        .into_ox_quic()
        .expect("live DualServer alternate target must negotiate OxQuic");
    assert_eq!(client.connection().remote_address().port(), live_port);
    assert!(client.ping().await.is_ok());

    let (_sid, _secret, mut session) = client
        .open_session(Some("alt".into()), false)
        .await
        .unwrap();
    session.request_exec("multi-target-ok").await.unwrap();
    match session.recv_message().await.unwrap().unwrap() {
        OxMessage::SessionData { payload, .. } => {
            assert_eq!(payload, b"alt-live:user=alice:cmd=multi-target-ok");
        }
        other => panic!("expected SessionData, got {other:?}"),
    }

    client.close();
    server.shutdown().await;
}
