use super::*;

pub(super) async fn relay_fixture(bench: bool) {
    use oxssh_core::{EXT_BULK_TRANSPORT_V1, EXT_TRUSTED_PROXY_V1};
    use oxssh_transport::{BulkSidecarServerHandle, ExtensionNegotiateAnswer, serve_trusted_relay};
    use quinn_bulk::{BulkConfig, MemoryBulkSink, MemoryBulkSource};
    let key = gen_ed25519_key();
    let (tx, mut rx) = mpsc::channel::<BulkSidecarServerHandle>(8);
    let mut servers = Vec::new();
    for tag in ["proxy", "target"] {
        let host = Arc::new(HostKeyPair::generate_ed25519(tag).unwrap());
        let ox = OxQuicServerConfig::new(
            host.clone(),
            OxServerAuth::authorized_keys(verifier_for_keys(&[&key])),
        );
        let mut cfg =
            DualServerConfig::new("127.0.0.1:0".parse().unwrap(), host, Some(ox), None, None);
        cfg.ddos.penalties.enabled = false;
        let (server, mut backends) = DualServer::start(cfg).await.unwrap();
        servers.push(server);
        let tx = tx.clone();
        tokio::spawn(async move {
            while let Some(event) = backends.ox_quic_rx.recv().await {
                match event {
                    OxServerEvent::ExtensionNegotiate {
                        extensions, reply, ..
                    } => {
                        let _ = reply.send(ExtensionNegotiateAnswer {
                            supported: extensions
                                .into_iter()
                                .filter(|v| {
                                    v == EXT_BULK_TRANSPORT_V1
                                        || (tag == "proxy" && v == EXT_TRUSTED_PROXY_V1)
                                })
                                .collect(),
                            max_rx_ram_bytes: 8 << 20,
                            max_datagram_bytes: 0,
                        });
                    }
                    OxServerEvent::ProxyJumpUdpOpen {
                        target_host,
                        target_port,
                        responder,
                        ..
                    } => {
                        tokio::spawn(async move {
                            serve_udp_relay(&target_host, target_port, responder)
                                .await
                                .unwrap();
                        });
                    }
                    OxServerEvent::DirectTcpOpen {
                        target_host,
                        target_port,
                        recv,
                        responder,
                        ..
                    } => {
                        tokio::spawn(async move {
                            let _ =
                                serve_direct_tcp_relay(&target_host, target_port, recv, responder)
                                    .await;
                        });
                    }
                    OxServerEvent::TrustedRelayOpen { .. } => {
                        assert_eq!(tag, "proxy");
                        tokio::spawn(serve_trusted_relay(event, 8 << 20));
                    }
                    OxServerEvent::BulkSidecarAttached { sidecar, .. } => {
                        assert_eq!(tag, "target");
                        tx.send(sidecar).await.unwrap();
                    }
                    _ => {}
                }
            }
        });
    }
    let mut cases = vec![
        (false, TransportMode::Quic),
        (true, TransportMode::Quic),
        (true, TransportMode::QuicOverUdpMux),
    ];
    let mut target = servers[1].local_addr();
    if bench {
        cases = vec![
            (false, TransportMode::QuicOverUdpMux),
            (true, TransportMode::QuicOverUdpMux),
        ];
        let dst = target;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        target = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((a, _)) = listener.accept().await {
                let b = TcpStream::connect(dst).await.unwrap();
                a.set_nodelay(true).unwrap();
                b.set_nodelay(true).unwrap();
                let (ar, aw) = a.into_split();
                let (br, bw) = b.into_split();
                tokio::spawn(delayed_tcp_half(ar, bw));
                tokio::spawn(delayed_tcp_half(br, aw));
            }
        });
    }
    let mut elapsed = Vec::new();
    for (trusted, mode) in cases {
        let mut bastion = servers[0].local_addr();
        let udp = if bench {
            let bridge = quinn_flaky::LossyUdpBridge::start(
                bastion,
                quinn_flaky::LossSimConfig::with_jitter(0.03, 49, 2, 1177),
            )
            .await
            .unwrap();
            bastion = bridge.client_facing_addr();
            Some(bridge)
        } else {
            None
        };
        let hop = JumpConnectSpec::new(make_connect_params(
            bastion.port(),
            "alice",
            key.clone(),
            TransportMode::Quic,
        ))
        .with_trusted_relay(trusted);
        let mut params = make_connect_params(target.port(), "alice", key.clone(), mode);
        params.udpmux_links = if bench { 20 } else { 2 };
        let client = HandshakeRacer::connect_with_proxy_jump(&[hop], params)
            .await
            .unwrap()
            .into_ox_quic()
            .unwrap();
        let grant = client
            .negotiate_extensions(&[EXT_BULK_TRANSPORT_V1])
            .await
            .unwrap()
            .bulk_grant
            .unwrap();
        let handle = client
            .open_bulk_sidecar(&grant, 8 << 20, true, false)
            .await
            .unwrap();
        assert_eq!(handle.has_relay(), trusted, "mode {mode:?}");
        let peer = rx.recv().await.unwrap();
        let sender = handle.driver(BulkConfig::default());
        let receiver = peer.driver(BulkConfig::default());
        for (i, (s, r)) in [(&sender, &receiver), (&receiver, &sender)]
            .into_iter()
            .enumerate()
        {
            if bench && i > 0 {
                break;
            }
            let mut data = vec![
                0;
                if bench {
                    25 * 1024 * 1024
                } else {
                    96 * 1024 + i
                }
            ];
            blake3::Hasher::new()
                .update(b"paired-bulk-jump")
                .finalize_xof()
                .fill(&mut data);
            let mut sink = MemoryBulkSink::new();
            let source = MemoryBulkSource::new(55, data.clone());
            let (sent, received) =
                tokio::time::timeout(Duration::from_secs(if bench { 180 } else { 12 }), async {
                    tokio::join!(
                        s.send_object(7 + i as u32, source),
                        r.receive_into_sink(&mut sink)
                    )
                })
                .await
                .unwrap();
            let sent = sent.unwrap();
            let received = received.unwrap();
            if bench {
                eprintln!(
                    "trusted={trusted} UDP {:?} sent {sent:?} received {received:?}",
                    udp.as_ref().unwrap().stats()
                );
                elapsed.push(sent.elapsed.as_secs_f64());
            }
            assert_eq!(sink.get(55), Some(data.as_slice()));
        }
        client.ping().await.unwrap();
        handle.close();
        client.close();
    }
    if bench {
        eprintln!("trusted throughput ratio {:.3}x", elapsed[0] / elapsed[1]);
    }
    for server in servers {
        server.shutdown().await;
    }
}
