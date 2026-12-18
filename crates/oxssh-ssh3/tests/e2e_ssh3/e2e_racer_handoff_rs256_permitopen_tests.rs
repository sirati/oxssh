use super::*;

#[tokio::test]
async fn e2e_racer_handoff_rs256_permitopen_and_reverse_forwards() {
    use oxssh_ssh3::Ssh3ForwardedChannel;
    use ssh_key::private::RsaKeypair;

    let mut rng = UnwrapErr(SysRng);
    let rsa_kp = RsaKeypair::random(&mut rng, 2048).unwrap();
    let rsa_key = PrivateKey::new(KeypairData::Rsa(rsa_kp), "rsa-user").unwrap();
    let ak_line = format!(
        "permitopen=\"allowed.internal:443\" {}",
        rsa_key.public_key().to_openssh().unwrap()
    );
    let verifier = AuthorizedKeysVerifier::parse(&ak_line);
    let server_cfg = Ssh3ServerConfig::new("/racer-ssh3", verifier);
    let mut harness = spawn_test_server(server_cfg).await;

    let (fwd_ready_tx, fwd_ready_rx) = tokio::sync::oneshot::channel::<()>();
    let mut fwd_ready_rx = Some(fwd_ready_rx);

    // Server opens reverse forwarded-tcpip & forwarded-udp once client registers its sink,
    // and echoes allowed direct-tcpip streams.
    tokio::spawn(async move {
        while let Some(ev) = harness.events_rx.recv().await {
            match ev {
                Ssh3ServerEvent::ConversationEstablished(conv) => {
                    let ready = fwd_ready_rx.take();
                    tokio::spawn(async move {
                        if let Some(rx) = ready {
                            let _ = rx.await;
                        }
                        let mut rtcp = conv
                            .open_forwarded_tcp("0.0.0.0", 8080, "203.0.113.5", 41234)
                            .await
                            .unwrap();
                        rtcp.send(Bytes::from_static(b"rev-tcp-hi")).await.unwrap();
                        let reply = rtcp.recv().await.unwrap().unwrap();
                        assert_eq!(reply.as_ref(), b"rev-tcp-ack");
                        rtcp.finish().unwrap();

                        let mut rudp = conv
                            .open_forwarded_udp("0.0.0.0", 5353, "203.0.113.5", 50000)
                            .await
                            .unwrap();
                        rudp.send(b"rev-udp-hi").unwrap();
                        let reply = tokio::time::timeout(Duration::from_secs(2), rudp.recv())
                            .await
                            .unwrap()
                            .unwrap();
                        assert_eq!(reply.as_ref(), b"rev-udp-ack");
                        rudp.close();
                    });
                }
                Ssh3ServerEvent::DirectTcpOpened { mut stream, .. } => {
                    tokio::spawn(async move {
                        while let Ok(Some(chunk)) = stream.recv().await {
                            stream.send(chunk).await.unwrap();
                        }
                        let _ = stream.finish();
                    });
                }
                _ => {}
            }
        }
    });

    // Simulate handshake racer dialing QUIC first and handing off the ALPN `"h3"` connection.
    let raw_conn = harness
        .client_endpoint
        .connect(harness.server_addr, "localhost")
        .unwrap()
        .await
        .unwrap();
    let client = Ssh3Client::connect_on_connection(
        raw_conn,
        Ssh3ClientConfig::new(
            format!("localhost:{}", harness.server_addr.port()),
            "/racer-ssh3",
            "rsa-alice",
            Ssh3ClientAuth::public_key(rsa_key),
        ),
    )
    .await
    .unwrap();

    let mut fwd_rx = client.accept_forwarded_channels().await.unwrap();
    let _ = fwd_ready_tx.send(());
    for _ in 0..2 {
        match tokio::time::timeout(Duration::from_secs(2), fwd_rx.recv())
            .await
            .unwrap()
            .unwrap()
        {
            Ssh3ForwardedChannel::Tcp {
                connected_port,
                mut stream,
                ..
            } => {
                assert_eq!(connected_port, 8080);
                let data = stream.recv().await.unwrap().unwrap();
                assert_eq!(data.as_ref(), b"rev-tcp-hi");
                stream
                    .send(Bytes::from_static(b"rev-tcp-ack"))
                    .await
                    .unwrap();
                stream.finish().unwrap();
            }
            Ssh3ForwardedChannel::Udp {
                connected_port,
                mut channel,
                ..
            } => {
                assert_eq!(connected_port, 5353);
                let data = tokio::time::timeout(Duration::from_secs(2), channel.recv())
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(data.as_ref(), b"rev-udp-hi");
                channel.send(b"rev-udp-ack").unwrap();
            }
        }
    }

    // Permitted direct-tcpip target succeeds.
    let mut allowed = client
        .open_direct_tcp("allowed.internal", 443)
        .await
        .unwrap();
    allowed.send(Bytes::from_static(b"ok")).await.unwrap();
    assert_eq!(allowed.recv().await.unwrap().unwrap().as_ref(), b"ok");
    allowed.finish().unwrap();

    // Forbidden direct-tcpip target is rejected by authorized_keys `permitopen` policy!
    let mut denied = client
        .open_direct_tcp("forbidden.internal", 22)
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(2), denied.recv())
            .await
            .unwrap()
            .is_err()
    );

    client.close();
}
