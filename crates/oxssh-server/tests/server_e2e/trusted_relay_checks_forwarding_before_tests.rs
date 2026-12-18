use super::*;

#[tokio::test]
async fn bulk_groups_are_single_use_and_scoped_to_the_authenticated_connection() {
    use oxssh_core::{
        EXT_APP_TRANSPORT_V1, EXT_BULK_TRANSPORT_V1, EXT_SFTP_BULK_V1, EXT_TRUSTED_PROXY_V1,
        bulk_session_name,
    };
    let tmp = TempDirGuard::new("oxsshd-bulk-binding");
    let key = gen_ed25519_key();
    let mut cfg = base_test_server_config();
    cfg.permit_rich_transport = false;
    let server = RunningServer::start(make_server_options(
        cfg,
        HostKeyPair::generate_ed25519("bulk-binding").unwrap(),
        tmp.path(),
        &[&key],
    ))
    .await
    .unwrap();
    let connect = || {
        HandshakeRacer::connect(make_connect_params(
            server.local_addr().port(),
            "alice",
            key.clone(),
            TransportMode::Quic,
        ))
    };
    let first = connect().await.unwrap().into_ox_quic().unwrap();
    let other = connect().await.unwrap().into_ox_quic().unwrap();
    let extensions = first
        .negotiate_extensions(&[
            EXT_BULK_TRANSPORT_V1,
            EXT_APP_TRANSPORT_V1,
            EXT_SFTP_BULK_V1,
            EXT_TRUSTED_PROXY_V1,
            "unknown",
        ])
        .await
        .unwrap();
    assert!(extensions.supports(EXT_SFTP_BULK_V1));
    assert!(extensions.supports_bulk());
    assert!(!extensions.supports_app_transport());
    assert!(!extensions.supports_trusted_proxy());
    assert!(!extensions.supports("unknown"));
    let grant = extensions.bulk_grant.unwrap();
    let sidecar = first
        .open_bulk_sidecar(&grant, 4 << 20, true, false)
        .await
        .unwrap();
    assert_eq!(sidecar.server_max_rx_ram_bytes(), 4 << 20);
    let id = &grant.grant_token[..16];
    let name = bulk_session_name(false, id);
    assert!(other.open_session(Some(name.clone()), false).await.is_err());
    assert!(
        first
            .open_session(Some(bulk_session_name(true, id)), false)
            .await
            .is_err()
    );
    let (_, _, mut session) = first.open_session(Some(name.clone()), false).await.unwrap();
    session.request_subsystem("sftp").await.unwrap();
    assert!(first.open_session(Some(name), false).await.is_err());
    assert!(
        first
            .open_bulk_sidecar(&grant, 4 << 20, true, false)
            .await
            .is_err()
    );
    let (stdout, _, code) = ox_exec_collect(&first, "printf ok").await;
    assert_eq!((stdout, code), (b"ok".to_vec(), 0));
    sidecar.close();
    first.close();
    other.close();
    server.shutdown().await;
}

#[tokio::test]
async fn trusted_relay_checks_forwarding_before_any_udp_or_qmux_dial() {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    for (enabled, restrict_destination) in [(false, false), (true, true), (true, false)] {
        let tmp = TempDirGuard::new("oxsshd-custody-policy");
        let key = gen_ed25519_key();
        let mut cfg = base_test_server_config();
        cfg.permit_bulk_relay = enabled;
        cfg.allow_udp_forwarding = AllowForwarding::Yes;
        cfg.allow_tcp_forwarding = AllowForwarding::Yes;
        if restrict_destination {
            cfg.permit_open = vec!["127.0.0.1:1".into()];
        } else if enabled {
            cfg.allow_udp_forwarding = AllowForwarding::Remote;
            cfg.allow_tcp_forwarding = AllowForwarding::Remote;
        }
        let server = RunningServer::start(make_server_options(
            cfg,
            HostKeyPair::generate_ed25519("relay-policy").unwrap(),
            tmp.path(),
            &[&key],
        ))
        .await
        .unwrap();
        let client = HandshakeRacer::connect(make_connect_params(
            server.local_addr().port(),
            "alice",
            key,
            TransportMode::Quic,
        ))
        .await
        .unwrap()
        .into_ox_quic()
        .unwrap();
        for (links, port) in [
            (0, udp.local_addr().unwrap().port()),
            (2, tcp.local_addr().unwrap().port()),
        ] {
            let mut ticket = vec![0; 98];
            ticket[0] = links;
            let response = timeout(
                Duration::from_secs(2),
                client.open_trusted_relay(1, "127.0.0.1", port, ticket, 1 << 20),
            )
            .await
            .expect("denial must occur before waiting on a downstream handshake");
            assert!(matches!(
                response,
                Err(oxssh_core::OxError::PermissionDenied(_))
            ));
        }
        let mut buffer = [0; 1536];
        assert!(
            timeout(Duration::from_millis(50), udp.recv(&mut buffer))
                .await
                .is_err()
        );
        assert!(
            timeout(Duration::from_millis(50), tcp.accept())
                .await
                .is_err()
        );
        client.ping().await.unwrap();
        client.close();
        server.shutdown().await;
    }
}
