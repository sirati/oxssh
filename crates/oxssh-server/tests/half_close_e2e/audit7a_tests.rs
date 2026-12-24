use super::*;

#[tokio::test]
async fn audit7a_3_close_graceful_delivers_application_close_zero_promptly() {
    let user_key = gen_ed25519_key();
    let host_key = Arc::new(HostKeyPair::generate_ed25519("graceful-close-e2e").unwrap());
    let mut ox_cfg = OxQuicServerConfig::new(
        Arc::clone(&host_key),
        OxServerAuth::authorized_keys(verifier_for_key(&user_key)),
    );
    ox_cfg.auth_failure_floor = Duration::ZERO;
    let mut srv_cfg = DualServerConfig::new(
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        host_key,
        Some(ox_cfg),
        None,
        None,
    );
    srv_cfg.ddos = DdosConfig::default();
    srv_cfg.ddos.penalties.enabled = false;

    let (server, mut backends) = DualServer::start(srv_cfg).await.expect("start DualServer");
    let (conn_tx, mut conn_rx) = tokio::sync::mpsc::channel::<quinn::Connection>(4);
    let driver = tokio::spawn(async move {
        while let Some(ev) = backends.ox_quic_rx.recv().await {
            if let OxServerEvent::Authenticated { conn, .. } = ev {
                let _ = conn_tx.send(conn.connection().clone()).await;
            }
        }
    });

    let client = connect_client(server.local_addr().port(), user_key).await;
    let srv_conn = timeout(Duration::from_secs(2), conn_rx.recv())
        .await
        .expect("server conn timeout")
        .expect("server conn");
    client.close_graceful().await;

    let reason = timeout(Duration::from_secs(2), srv_conn.closed())
        .await
        .expect("server must receive CONNECTION_CLOSE(0) promptly");
    assert!(
        matches!(
            reason,
            quinn::ConnectionError::ApplicationClosed(ref close)
                if close.error_code.into_inner() == 0
        ),
        "expected ApplicationClosed(0), got: {reason:?}"
    );
    driver.abort();
    server.shutdown().await;
}

#[cfg(unix)]
#[tokio::test]
async fn audit7a_6_signal_request_kills_child_under_1mib_backpressured_piped_stdin() {
    let tmp = TempDirGuard::new("oxsshd-audit7a-t6");
    let user_key = gen_ed25519_key();
    let server = start_test_server(&tmp.path, &user_key).await;
    let client = connect_client(server.local_addr().port(), user_key).await;

    let (_sid, _sec, mut sess) = client.open_session(None, false).await.expect("open_session");
    // Child completely ignores stdin so OS pipe + stdin_tx (32) fill and `pending_stdin` blocks.
    sess.request_exec("exec sleep 60")
        .await
        .expect("request_exec");

    let (mut writer, mut reader) = sess.split();
    // Fill > 1 MiB (40 * 32 KiB = 1.28 MiB) so `pending_stdin` is definitely `Some(_)`,
    // while keeping frame count under `in_tx` capacity (128) so `SignalRequest` can be read.
    let chunk = vec![b'S'; 32 * 1024];
    for seq in 1..=40u64 {
        writer
            .send_input(seq, chunk.clone())
            .await
            .expect("send_input");
    }
    tokio::time::sleep(Duration::from_millis(80)).await;

    let started = std::time::Instant::now();
    writer.send_signal("TERM").await.expect("send_signal TERM");

    let exit_code = timeout(Duration::from_secs(5), async {
        while let Some(msg) = reader.recv_message().await.expect("recv_message") {
            if let OxMessage::ExitStatus { code } = msg {
                return Some(code);
            }
        }
        None
    })
    .await
    .expect("SignalRequest was blocked by backpressured pending_stdin");
    assert!(
        exit_code.is_some(),
        "expected ExitStatus after SignalRequest(TERM)"
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "SignalRequest must terminate child immediately, elapsed={:?}",
        started.elapsed()
    );

    client.close_graceful().await;
    server.shutdown().await;
}
