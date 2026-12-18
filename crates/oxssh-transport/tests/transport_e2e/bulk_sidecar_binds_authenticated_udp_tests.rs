use super::*;

#[tokio::test]
async fn bulk_sidecar_binds_authenticated_udp_and_qmux_paths_and_rejects_replay() {
    use oxssh_core::EXT_BULK_TRANSPORT_V1;
    use oxssh_transport::{BulkSidecarServerHandle, ExtensionNegotiateAnswer};
    use quinn_bulk::{BulkConfig, MemoryBulkSink, MemoryBulkSource};
    let host = Arc::new(HostKeyPair::generate_ed25519("bulk-host").unwrap());
    let key = gen_ed25519_key();
    let ox_cfg = OxQuicServerConfig::new(
        host.clone(),
        OxServerAuth::authorized_keys(verifier_for_keys(&[&key])),
    );
    let mut cfg = DualServerConfig::new(
        "127.0.0.1:0".parse().unwrap(),
        host,
        Some(ox_cfg),
        None,
        None,
    );
    cfg.ddos.penalties.enabled = false;
    cfg.ddos.max_startups = MaxStartups {
        start: 8,
        rate: 0,
        full: 32,
    };
    let (server, mut backends) = DualServer::start(cfg).await.unwrap();
    let (tx, mut rx) = mpsc::channel(8);
    tokio::spawn(async move {
        let mut primary_peer = None;
        while let Some(ev) = backends.ox_quic_rx.recv().await {
            match ev {
                OxServerEvent::Authenticated { conn, .. } => primary_peer = Some(conn.peer_addr),
                OxServerEvent::ExtensionNegotiate {
                    extensions, reply, ..
                } => {
                    let _ = reply.send(ExtensionNegotiateAnswer {
                        supported: extensions
                            .into_iter()
                            .filter(|v| v == EXT_BULK_TRANSPORT_V1)
                            .collect(),
                        max_rx_ram_bytes: 16 << 20,
                        max_datagram_bytes: 0,
                    });
                }
                OxServerEvent::BulkSidecarAttached {
                    username,
                    group_id,
                    sidecar,
                    max_rx_ram_bytes,
                    ..
                } => {
                    if let Some(peer) = primary_peer.take() {
                        assert_eq!(
                            peer,
                            sidecar.connection().remote_address(),
                            "primary and sidecar must share the UDP 4-tuple"
                        );
                    }
                    tx.send((username, group_id, sidecar, max_rx_ram_bytes))
                        .await
                        .unwrap();
                }
                _ => {}
            }
        }
    });
    let mut params = make_connect_params(
        server.local_addr().port(),
        "alice",
        key,
        TransportMode::Auto,
    );
    params.tcp_companion = oxssh_config::TcpCompanionMode::Auto;
    let client = HandshakeRacer::connect(params)
        .await
        .unwrap()
        .into_ox_quic()
        .unwrap();
    let mut companion = client.tcp_companion_rx();
    tokio::time::timeout(Duration::from_secs(5), companion.wait_for(|ready| *ready))
        .await
        .unwrap()
        .unwrap();
    // A future append-only tag is rejected on this bi-stream only, just as
    // an older daemon would reject the first ExtensionNegotiate tag.
    let (mut probe, mut answer) = client.connection().open_bi().await.unwrap();
    probe.write_all(&[0, 0, 0, 2, 0xff, 0x7f]).await.unwrap();
    probe.finish().unwrap();
    let reset = tokio::time::timeout(Duration::from_secs(2), answer.read_to_end(256))
        .await
        .unwrap();
    assert!(matches!(
        reset,
        Err(quinn::ReadToEndError::Read(quinn::ReadError::Reset(_)))
    ));
    client.ping().await.unwrap();
    let unsupported = client
        .negotiate_extensions(&["future-extension"])
        .await
        .unwrap();
    assert!(unsupported.supported.is_empty());
    assert!(unsupported.bulk_grant.is_none());
    let ext = client
        .negotiate_extensions(&[EXT_BULK_TRANSPORT_V1])
        .await
        .unwrap();
    let grant = ext.bulk_grant.unwrap();
    let mut mismatched = grant.clone();
    mismatched.handshake_id[0] ^= 1;
    assert!(matches!(
        client
            .open_bulk_sidecar(&mismatched, 8 << 20, true, false)
            .await,
        Err(OxError::Protocol(_))
    ));
    // A warm TCP backup can remain attached to the primary session
    // without absorbing application traffic in automatic SFTP mode.
    let automatic = client
        .open_bulk_sidecar_with_companion(&grant, 8 << 20, true, false, false)
        .await
        .unwrap();
    assert_eq!(automatic.path_count(), 1);
    let (_, group, direct, _) = rx.recv().await.unwrap();
    assert_eq!(group, grant.grant_token[..16]);
    assert!(client.has_tcp_companion());
    automatic.close();
    drop(direct);
    let grant = client
        .negotiate_extensions(&[EXT_BULK_TRANSPORT_V1])
        .await
        .unwrap()
        .bulk_grant
        .unwrap();
    // Request stateless Retry on both sidecars. Congestion profiles must
    // survive the new post-Retry CID, but never authorize the transfer.
    let mut permits = Vec::new();
    for i in 1..=5 {
        permits.push(
            server
                .ddos()
                .try_acquire_startup(Ipv4Addr::new(192, 0, 2, i).into())
                .await
                .unwrap(),
        );
    }
    assert!(server.ddos().should_require_quic_retry());
    let handle = client
        .open_bulk_sidecar(&grant, 8 << 20, true, false)
        .await
        .unwrap();
    drop(permits);
    assert_eq!(handle.path_count(), 2);
    assert_eq!(handle.server_max_rx_ram_bytes(), 8 << 20);
    let mut paths = Vec::new();
    for _ in 0..handle.path_count() {
        let (username, group_id, sidecar, ram) =
            tokio::time::timeout(Duration::from_secs(1), rx.recv())
                .await
                .unwrap()
                .unwrap();
        assert_eq!(username, "alice");
        assert_eq!(group_id, grant.grant_token[..16]);
        assert_eq!(ram, 8 << 20);
        let cc = sidecar
            .cc_telemetry()
            .expect("server selected bulk controller despite Retry")
            .snapshot();
        assert_eq!(cc.is_reliable_underlay, !paths.is_empty());
        assert!(cc.delay_target_mode);
        paths.push(sidecar);
    }
    let sender = handle.driver(BulkConfig::default());
    let receiver = BulkSidecarServerHandle::multipath_driver(paths, BulkConfig::default());
    let mut sink = MemoryBulkSink::new();
    let mut data = vec![0; 512 * 1024];
    rand::rng().fill_bytes(&mut data);
    let source = MemoryBulkSource::new(42, data.clone());
    let (sent, received, control) = tokio::time::timeout(Duration::from_secs(15), async {
        tokio::join!(
            sender.send_object(7, source),
            receiver.receive_into_sink(&mut sink),
            client.ping()
        )
    })
    .await
    .unwrap();
    sent.unwrap();
    received.unwrap();
    control.unwrap();
    assert_eq!(sink.get(42), Some(data.as_slice()));
    let mut download = MemoryBulkSink::new();
    let source = MemoryBulkSource::new(43, data.clone());
    let (sent, received) = tokio::time::timeout(Duration::from_secs(15), async {
        tokio::join!(
            receiver.send_object(8, source),
            sender.receive_into_sink(&mut download)
        )
    })
    .await
    .unwrap();
    sent.unwrap();
    received.unwrap();
    assert_eq!(download.get(43), Some(data.as_slice()));
    assert!(client.adaptive_socket().unwrap().bulk_bypass_packets_sent() > 0);
    assert!(server.adaptive_socket().unwrap().bulk_bypass_packets_sent() > 0);
    assert!(
        client
            .open_bulk_sidecar(&grant, 8 << 20, true, false)
            .await
            .is_err()
    );
    assert!(rx.try_recv().is_err());
    client.ping().await.unwrap();
    client.close();
    tokio::time::timeout(Duration::from_secs(3), handle.connection().closed())
        .await
        .unwrap();
    server.shutdown().await;
}

#[tokio::test]
async fn trusted_relay_both_directions_and_untrusted_fallback() {
    relay_fixture(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "WAN benchmark with a lossy UDP hop and 20 delayed TCP links"]
async fn trusted_relay_paired_wan_benchmark() {
    relay_fixture(true).await;
}
