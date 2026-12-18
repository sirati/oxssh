use super::*;

#[cfg(unix)]
#[tokio::test]
async fn e2e_mock_dbus_logind_signals_broadcast_to_connected_client() {
    use oxssh_platform::encode_dbus_login1_bool_signal;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixListener;

    let tmp = TempDirGuard::new("oxsshd-dbus-e2e");
    let sock_path = tmp.path().join("system_bus_socket");
    let listener = UnixListener::bind(&sock_path).expect("bind mock dbus socket");

    let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<()>();
    let (trigger_tx, trigger_rx) = tokio::sync::oneshot::channel::<()>();

    let dbus_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept dbus");
        // Read SASL AUTH EXTERNAL line.
        let mut line = Vec::new();
        let mut b = [0u8; 1];
        while !line.ends_with(b"\r\n") {
            stream.read_exact(&mut b).await.unwrap();
            line.push(b[0]);
        }
        stream
            .write_all(b"OK fedcba9876543210fedcba9876543210\r\n")
            .await
            .unwrap();
        // Read BEGIN line.
        line.clear();
        while !line.ends_with(b"\r\n") {
            stream.read_exact(&mut b).await.unwrap();
            line.push(b[0]);
        }
        // Drain Hello + AddMatch frames.
        for _ in 0..2 {
            let mut hdr = [0u8; 16];
            stream.read_exact(&mut hdr).await.unwrap();
            let body_len = u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize;
            let fields_len = u32::from_le_bytes(hdr[12..16].try_into().unwrap()) as usize;
            let aligned = ((16 + fields_len) + 7) & !7;
            let rem = aligned + body_len - 16;
            let mut rest = vec![0u8; rem];
            stream.read_exact(&mut rest).await.unwrap();
        }
        let _ = ready_tx.send(());
        let _ = trigger_rx.await;

        let s1 = encode_dbus_login1_bool_signal(1, "PrepareForSleep", true, true);
        let s2 = encode_dbus_login1_bool_signal(2, "PrepareForSleep", false, true);
        let s3 = encode_dbus_login1_bool_signal(3, "PrepareForShutdown", true, true);
        stream.write_all(&s1).await.unwrap();
        stream.write_all(&s2).await.unwrap();
        stream.write_all(&s3).await.unwrap();
        stream.flush().await.unwrap();
    });

    let host_key = HostKeyPair::generate_ed25519("test").expect("host key");
    let user_key = gen_ed25519_key();
    let mut notice_cfg = SystemNoticeMonitorConfig::disabled();
    notice_cfg.dbus_socket_path = Some(sock_path);
    notice_cfg.poll_interval = Duration::from_secs(60);

    let opts = make_server_options(
        base_server_config(),
        host_key,
        tmp.path(),
        &[&user_key],
        notice_cfg,
    );
    let server = RunningServer::start(opts).await.expect("start server");
    timeout(Duration::from_secs(5), ready_rx)
        .await
        .expect("dbus ready timeout")
        .expect("dbus ready");

    let RacedConnection::OxQuic(client) = HandshakeRacer::connect(make_connect_params(
        server.local_addr().port(),
        "alice",
        user_key,
        TransportMode::Quic,
    ))
    .await
    .expect("connect client") else {
        panic!("expected OxQuic");
    };
    let mut rx = client.system_notice_rx();

    let _ = trigger_tx.send(());

    let e1 = timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("sleep timeout")
        .expect("sleep recv");
    assert_eq!(e1.kind, SystemNoticeKind::Sleep);

    let e2 = timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("resume timeout")
        .expect("resume recv");
    assert_eq!(e2.kind, SystemNoticeKind::Resume);

    let e3 = timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("shutdown timeout")
        .expect("shutdown recv");
    assert_eq!(e3.kind, SystemNoticeKind::Shutdown);

    dbus_task.await.expect("dbus task");
    client.close();
    server.shutdown().await;
}
