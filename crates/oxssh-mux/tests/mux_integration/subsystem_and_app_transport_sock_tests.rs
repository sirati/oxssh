use super::*;

#[tokio::test]
async fn control_persist_seconds_waits_for_active_forwards_then_resets_timer() {
    let tmp = TempSocketDir::new("persist-fwd");
    let sock = tmp.socket_path("ctl.sock");
    let (backend, _stats_rx) = spawn_mock_backend();

    let (mut handle, join) = ControlMasterActor::spawn(
        ControlMasterConfig::new(&sock, ControlPersist::Seconds(1)),
        backend,
    )
    .await
    .unwrap();

    let client = ControlClient::new(&sock);
    let spec = ForwardSpec::DynamicSocks {
        bind_host: "127.0.0.1".into(),
        bind_port: 1081,
    };

    tokio::time::sleep(Duration::from_millis(500)).await;
    client.add_forward(spec.clone()).await.unwrap();

    // Hold forward past the original 1s deadline — master must remain alive.
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(client.check().await.unwrap().forwards, 1);

    // Cancel forward -> idle timer resets to 1s from now.
    let cancelled_at = Instant::now();
    client.cancel_forward(spec).await.unwrap();

    let reason = tokio::time::timeout(Duration::from_secs(3), handle.wait_exit())
        .await
        .expect("ControlPersist::Seconds(1) should expire after last forward closes");
    assert_eq!(reason, MasterExitReason::PersistTimeout);
    assert!(
        cancelled_at.elapsed() >= Duration::from_millis(900),
        "idle timer fired prematurely after {:?}",
        cancelled_at.elapsed()
    );
    assert_eq!(join.await.unwrap(), MasterExitReason::PersistTimeout);
}

#[tokio::test]
async fn resolve_control_path_end_to_end_with_master() {
    let tmp = TempSocketDir::new("resolve");
    let template = format!("{}/cm-%C.sock", tmp.dir.display());
    let resolved = resolve_control_path(&template, "edge.example.org", 22, "ops", "localuser");

    let (backend, _stats_rx) = spawn_mock_backend();
    let (mut handle, join) = ControlMasterActor::spawn(
        ControlMasterConfig::new(&resolved, ControlPersist::Yes),
        backend,
    )
    .await
    .unwrap();

    let client = ControlClient::new(&resolved);
    let info = client.check().await.unwrap();
    assert_eq!(info.master_pid, std::process::id());

    client.exit().await.unwrap();
    assert_eq!(handle.wait_exit().await, MasterExitReason::ExitCommand);
    assert_eq!(join.await.unwrap(), MasterExitReason::ExitCommand);
}

#[tokio::test]
async fn subsystem_and_app_transport_sock_propagate_to_backend_with_rich_accepted() {
    let tmp = TempSocketDir::new("rich-sub");
    let sock = tmp.socket_path("ctl.sock");
    let (backend, _stats_rx) = spawn_mock_backend();

    let (mut handle, join) = ControlMasterActor::spawn(
        ControlMasterConfig::new(&sock, ControlPersist::Yes),
        backend,
    )
    .await
    .unwrap();

    let client = ControlClient::new(&sock);

    // 1. Subsystem + app_transport_sock -> propagated to backend and returns rich_accepted = true!
    let mut sess = client
        .open_session(
            OpenSessionRequest::subsystem("sftp")
                .with_app_transport_sock("/run/user/1000/oxssh-rich.sock"),
        )
        .await
        .unwrap();
    assert!(sess.rich_accepted());
    assert_eq!(
        sess.recv().await.unwrap(),
        Some(MuxServerFrame::Stdout(
            b"subsystem=sftp rich_sock=/run/user/1000/oxssh-rich.sock".to_vec()
        ))
    );
    assert_eq!(
        sess.recv().await.unwrap(),
        Some(MuxServerFrame::ExitStatus { code: 0 })
    );
    assert_eq!(sess.recv().await.unwrap(), Some(MuxServerFrame::Eof));

    // 2. Subsystem without app_transport_sock -> returns rich_accepted = false.
    let mut sess_plain = client
        .open_session(OpenSessionRequest::subsystem("sftp"))
        .await
        .unwrap();
    assert!(!sess_plain.rich_accepted());
    assert_eq!(
        sess_plain.recv().await.unwrap(),
        Some(MuxServerFrame::Stdout(
            b"subsystem=sftp rich_sock=none".to_vec()
        ))
    );
    assert_eq!(
        sess_plain.recv().await.unwrap(),
        Some(MuxServerFrame::ExitStatus { code: 0 })
    );
    assert_eq!(sess_plain.recv().await.unwrap(), Some(MuxServerFrame::Eof));

    client.exit().await.unwrap();
    assert_eq!(handle.wait_exit().await, MasterExitReason::ExitCommand);
    assert_eq!(join.await.unwrap(), MasterExitReason::ExitCommand);
}
