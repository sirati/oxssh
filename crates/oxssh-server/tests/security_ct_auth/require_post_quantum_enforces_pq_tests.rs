use super::*;

// ============================================================================
// (d) require_post_quantum = true enforces PQ-only TLS 1.3 + SSHv2
// ============================================================================

#[tokio::test]
async fn require_post_quantum_enforces_pq_only_tls_and_ssh2_end_to_end() {
    let dir = TempDirGuard::new("oxssh-sec-pq-strict");
    let host_key = HostKeyPair::generate_ed25519("sec-pq-host").unwrap();
    let user_key = gen_ed25519_key();

    // Verify client `RequirePostQuantum yes` propagates through ResolvedHostConfig -> ConnectParams & Ssh2ClientConfig.
    let resolved = ClientConfigLoader::empty()
        .with_local_user("alice")
        .with_home_dir(dir.path())
        .with_cli_options(["RequirePostQuantum=yes", "StrictHostKeyChecking=accept-new"])
        .resolve("127.0.0.1")
        .unwrap();
    assert!(resolved.require_post_quantum);
    let derived_params = ConnectParams::from_resolved(&resolved).unwrap();
    assert!(derived_params.require_post_quantum);
    let derived_ssh2 = Ssh2ClientConfig::from_resolved(&resolved).unwrap();
    assert!(derived_ssh2.require_post_quantum);

    let mut cfg = base_server_config();
    cfg.require_post_quantum = true;

    // Verify `build_privsep_server_tls_config(..., true)` installs a PQ-only CryptoProvider.
    let (_cfg_tx, cfg_rx) = watch::channel(Arc::new(cfg.clone()));
    let privsep = PrivsepAuthHandle::in_process(InProcessPrivsepConfig {
        host_key: Arc::new(host_key.clone()),
        config_rx: cfg_rx,
        overrides: ServerAuthOverrides::default(),
        single_user: false,
        strict_modes: false,
        sessions_dir: dir.path().join("privsep-sessions"),
        use_subprocess_holders: false,
        holder_executable: None,
    });
    let privsep_tls = build_privsep_server_tls_config(
        &privsep,
        &ServerTlsOptions {
            alpn_protocols: vec![ALPN_OXSSH_V1.to_vec()],
            server_names: vec!["localhost".into()],
            enable_zero_rtt: false,
        },
        true,
    )
    .await
    .expect("privsep PQ-only TLS config");
    assert!(
        privsep_tls
            .crypto_provider()
            .kx_groups
            .iter()
            .all(|g| matches!(
                g.name(),
                rustls::NamedGroup::X25519MLKEM768
                    | rustls::NamedGroup::secp256r1MLKEM768
                    | rustls::NamedGroup::secp384r1MLKEM1024
            )),
        "privsep PQ-only TLS config must exclude classical-only KX groups"
    );

    let server = RunningServer::start(make_server_opts(
        cfg,
        host_key,
        dir.path(),
        ServerAuthOverrides {
            static_authorized_keys: Some(Arc::new(verifier_for_keys(&[&user_key]))),
            allow_virtual_users: true,
            ..Default::default()
        },
    ))
    .await
    .expect("start PQ-only server");
    let addr = server.local_addr();
    let port = addr.port();

    // 1. PQ-enabled QUIC `oxssh/1` client succeeds.
    let mut pq_quic_params = ConnectParams::new(
        "localhost",
        port,
        UnifiedAuthConfig::with_private_key("alice", user_key.clone()),
    );
    pq_quic_params.connect_host = Some("127.0.0.1".into());
    pq_quic_params.transport_mode = TransportMode::Quic;
    pq_quic_params.host_key_policy = HostKeyPolicy::AcceptNew;
    pq_quic_params.require_post_quantum = true;
    let quic_ok = HandshakeRacer::connect(pq_quic_params)
        .await
        .expect("PQ QUIC client must succeed against require_post_quantum=true server")
        .into_ox_quic()
        .unwrap();
    assert!(quic_ok.ping().await.is_ok());
    quic_ok.close();

    // 2. Classical-only TLS 1.3 QUIC client (no ML-KEM groups) MUST fail QUIC TLS handshake!
    let mut classical_provider = rustls::crypto::aws_lc_rs::default_provider();
    classical_provider.kx_groups = vec![
        rustls::crypto::aws_lc_rs::kx_group::X25519,
        rustls::crypto::aws_lc_rs::kx_group::SECP256R1,
    ];
    let mut classical_tls =
        rustls::ClientConfig::builder_with_provider(Arc::new(classical_provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCertVerifierForTest))
            .with_no_client_auth();
    classical_tls.alpn_protocols = vec![ALPN_OXSSH_V1.to_vec()];
    let classical_quic_cfg = build_client_config(
        classical_tls,
        Arc::new(flaky_transport_config(true, 30, 10)),
    )
    .unwrap();
    let classical_sock = AdaptiveRedundancySocket::bind(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        RedundancyConfig::disabled(),
    )
    .unwrap();
    let mut classical_ep = quinn::Endpoint::new_with_abstract_socket(
        flaky_endpoint_config(),
        None,
        Arc::clone(&classical_sock) as Arc<dyn quinn::AsyncUdpSocket>,
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();
    classical_ep.set_default_client_config(classical_quic_cfg);
    let classical_connect = tokio::time::timeout(
        Duration::from_secs(3),
        classical_ep.connect(addr, "localhost").unwrap(),
    )
    .await;
    assert!(
        !matches!(classical_connect, Ok(Ok(_))),
        "classical-only QUIC TLS 1.3 client must be rejected by require_post_quantum=true server"
    );

    // 3. PQ-enabled SSHv2 client succeeds and negotiates a post-quantum KEX.
    let mut ssh2_pq_cfg = Ssh2ClientConfig::new("127.0.0.1", port);
    ssh2_pq_cfg.host_key_policy = HostKeyPolicy::AcceptNew;
    ssh2_pq_cfg.require_post_quantum = true;
    let ssh2_auth = Ssh2AuthConfig::with_private_key("alice", user_key);
    let (ssh2_ok, _) = Ssh2Client::connect_tcp_and_authenticate(addr, ssh2_pq_cfg, &ssh2_auth)
        .await
        .expect("PQ SSHv2 client must succeed against require_post_quantum=true server");
    let conn_info = ssh2_ok.connection_info().expect("SSHv2 connection info");
    assert!(
        conn_info.negotiated.is_post_quantum && is_post_quantum_kex_name(&conn_info.negotiated.kex),
        "expected PQ KEX, got {:?}",
        conn_info.negotiated.kex
    );
    let _ = ssh2_ok.disconnect().await;

    // 4. Classical-only SSHv2 client (only curve25519-sha256) MUST fail KEX!
    let mut ssh2_classical_cfg = Ssh2ClientConfig::new("127.0.0.1", port);
    ssh2_classical_cfg.host_key_policy = HostKeyPolicy::AcceptNew;
    let classical_pref = Preferred {
        kex: Cow::Borrowed(&[russh::kex::CURVE25519]),
        ..Default::default()
    };
    ssh2_classical_cfg.preferred = Some(classical_pref);
    ssh2_classical_cfg.connect_timeout = Duration::from_secs(3);
    assert!(
        Ssh2Client::connect_tcp(addr, ssh2_classical_cfg)
            .await
            .is_err(),
        "classical-only SSHv2 client must be rejected by require_post_quantum=true server"
    );

    server.shutdown().await;
}
