use super::*;

pub(super) async fn spawn_test_server(server_cfg: Ssh3ServerConfig) -> TestHarness {
    let host_key = HostKeyPair::generate_ed25519("test-ssh3-host").unwrap();
    let server_tls = build_server_tls_config(
        &host_key,
        &ServerTlsOptions {
            alpn_protocols: vec![ALPN_HTTP3.to_vec()],
            server_names: vec!["localhost".to_owned()],
            enable_zero_rtt: false,
        },
    )
    .unwrap();

    let quic_server_crypto =
        quinn::crypto::rustls::QuicServerConfig::try_from(Arc::new(server_tls)).unwrap();
    let mut quic_server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_server_crypto));
    quic_server_cfg.transport_config(Arc::new(default_ssh3_transport_config()));

    let server_endpoint = quinn::Endpoint::server(
        quic_server_cfg,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    )
    .unwrap();
    let server_addr = server_endpoint.local_addr().unwrap();

    let (client_tls, _verified_rx) = build_client_tls_config(ClientTlsOptions {
        target_host: "localhost".to_owned(),
        target_port: server_addr.port(),
        known_hosts: KnownHostsStore::default(),
        policy: HostKeyPolicy::AcceptNew,
        prompt_callback: None,
        alpn_protocols: vec![ALPN_HTTP3.to_vec()],
        enable_zero_rtt: false,
    })
    .unwrap();

    let quic_client_crypto =
        quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(client_tls)).unwrap();
    let mut quic_client_cfg = quinn::ClientConfig::new(Arc::new(quic_client_crypto));
    quic_client_cfg.transport_config(Arc::new(default_ssh3_transport_config()));

    let mut client_endpoint =
        quinn::Endpoint::client(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).unwrap();
    client_endpoint.set_default_client_config(quic_client_cfg);

    let (events_tx, events_rx) = mpsc::channel::<Ssh3ServerEvent>(64);
    let handler = Ssh3ServerHandler::new(server_cfg);
    let accept_ep = server_endpoint.clone();
    tokio::spawn(async move {
        while let Some(incoming) = accept_ep.accept().await {
            let h = handler.clone();
            let tx = events_tx.clone();
            tokio::spawn(async move {
                if let Ok(conn) = incoming.await {
                    let _ = h.handle_connection(conn, tx).await;
                }
            });
        }
    });

    TestHarness {
        server_addr,
        client_endpoint,
        _server_endpoint: server_endpoint,
        events_rx,
    }
}
