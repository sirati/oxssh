use super::*;

// ============================================================================
// Test 2: Single `RunningServer` Serving QUIC + SSH2 + SSH3 + QMUX on ONE Port
// ============================================================================

#[tokio::test]
async fn test2_single_port_serves_quic_ssh2_ssh3_and_qmux_simultaneously() {
    let tmp = TempDirGuard::new("oxsshd-quad-proto");
    let host_key = HostKeyPair::generate_ed25519("quad-proto-host").unwrap();
    let user_key = gen_ed25519_key();

    let mut cfg = base_test_server_config();
    cfg.ssh3_enabled = true;
    cfg.match_blocks.push(ServerMatchBlock {
        user: Some(vec!["ssh3-restricted".into()]),
        force_command: Some("printf restricted".into()),
        ..ServerMatchBlock::default()
    });
    let server = RunningServer::start(make_server_options(cfg, host_key, tmp.path(), &[&user_key]))
        .await
        .expect("start RunningServer");

    let addr = server.local_addr();
    assert_eq!(server.udp_addr(), Some(addr));
    assert_eq!(server.tcp_addr(), Some(addr));
    let port = addr.port();

    // 2a. Native QUIC (`oxssh/1`)
    let quic_client = HandshakeRacer::connect(make_connect_params(
        port,
        "alice",
        user_key.clone(),
        TransportMode::Quic,
    ))
    .await
    .expect("QUIC connect")
    .into_ox_quic()
    .expect("OxQuic variant");
    // A reconnect must retain the original server identity even when a
    // newly loaded known_hosts database would allow first-use trust.
    let mut wrong_pin = make_connect_params(port, "alice", user_key.clone(), TransportMode::Quic);
    wrong_pin.auth.resume_host_fingerprint = Some("SHA256:wrong".into());
    assert!(HandshakeRacer::connect(wrong_pin).await.is_err());
    let mut pinned = make_connect_params(port, "alice", user_key.clone(), TransportMode::Quic);
    pinned.auth.resume_host_fingerprint = Some(
        oxssh_transport::peer_host_key_binding(quic_client.connection())
            .unwrap()
            .fingerprint_sha256,
    );
    HandshakeRacer::connect(pinned)
        .await
        .unwrap()
        .into_ox_quic()
        .unwrap()
        .close();

    let (stdout, _stderr, code) = ox_exec_collect(&quic_client, "printf 'ok-quic'").await;
    assert_eq!(stdout, b"ok-quic");
    assert_eq!(code, 0);
    quic_client.close();

    // 2b. Standard TCP SSHv2 (`SSH-2.0-`)
    let ssh2_client = HandshakeRacer::connect(make_connect_params(
        port,
        "alice",
        user_key.clone(),
        TransportMode::Ssh2Tcp,
    ))
    .await
    .expect("SSH2 connect")
    .into_ssh2()
    .expect("Ssh2 variant");
    let out2 = ssh2_client
        .exec_capture("printf 'ok-ssh2'")
        .await
        .expect("ssh2 exec");
    assert_eq!(out2.stdout, b"ok-ssh2");
    assert_eq!(out2.exit_status, Some(0));
    let _ = ssh2_client.disconnect().await;

    // 2c. SSH3 over HTTP/3 (`h3`)
    let ssh3_client = HandshakeRacer::connect(make_connect_params(
        port,
        "alice",
        user_key.clone(),
        TransportMode::Ssh3,
    ))
    .await
    .expect("SSH3 connect")
    .into_ssh3()
    .expect("Ssh3 variant");
    // Independent QUIC connections reuse control stream IDs. Their session
    // policy must remain isolated even when both conversations are active.
    let restricted = HandshakeRacer::connect(make_connect_params(
        port,
        "ssh3-restricted",
        user_key.clone(),
        TransportMode::Ssh3,
    ))
    .await
    .expect("second SSH3 connect")
    .into_ssh3()
    .expect("Ssh3 variant");
    let restricted_out = restricted
        .exec("printf ignored")
        .await
        .expect("forced exec");
    assert_eq!(restricted_out.stdout, b"restricted");
    let out3 = ssh3_client
        .exec("printf 'ok-ssh3'")
        .await
        .expect("ssh3 exec");
    assert_eq!(out3.stdout, b"ok-ssh3");
    assert_eq!(out3.exit_status, Some(0));
    restricted.close();
    // Closing a second connection as the same user must not retire the first.
    let other_alice = HandshakeRacer::connect(make_connect_params(
        port,
        "alice",
        user_key.clone(),
        TransportMode::Ssh3,
    ))
    .await
    .unwrap()
    .into_ssh3()
    .unwrap();
    other_alice.close();
    let still_live = ssh3_client.exec("printf 'still-live'").await.unwrap();
    assert_eq!(still_live.stdout, b"still-live");
    ssh3_client.close();

    // 2d. QUIC over `QMUX` TCP->UDP multiplexer on the exact same TCP port!
    let mut qmux_params = make_connect_params(
        port,
        "alice",
        user_key.clone(),
        TransportMode::QuicOverUdpMux,
    );
    qmux_params.udpmux_links = 4;
    let qmux_client = HandshakeRacer::connect(qmux_params)
        .await
        .expect("QMUX connect")
        .into_ox_quic()
        .expect("OxQuic over QMUX");
    let (stdout_q, _stderr_q, code_q) = ox_exec_collect(&qmux_client, "printf 'ok-qmux'").await;
    assert_eq!(stdout_q, b"ok-qmux");
    assert_eq!(code_q, 0);
    qmux_client.close();

    server.shutdown().await;
}
