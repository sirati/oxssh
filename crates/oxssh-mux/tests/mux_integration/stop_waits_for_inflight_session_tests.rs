use super::*;

#[tokio::test]
async fn stop_waits_for_inflight_session_then_exits() {
    let tmp = TempSocketDir::new("stop");
    let sock = tmp.socket_path("ctl.sock");
    let (backend, _stats_rx) = spawn_mock_backend();

    let (mut handle, join) = ControlMasterActor::spawn(
        ControlMasterConfig::new(&sock, ControlPersist::Yes),
        backend,
    )
    .await
    .unwrap();

    let client = ControlClient::new(&sock);

    // Open an in-flight session.
    let mut session = client
        .open_session(OpenSessionRequest::exec("inflight"))
        .await
        .unwrap();

    // Issue `-O stop`.
    client.stop().await.unwrap();

    // New connections must be rejected immediately after `-O stop`.
    assert!(client.check().await.is_err());
    assert!(
        client
            .open_session(OpenSessionRequest::exec("rejected"))
            .await
            .is_err()
    );

    // Master must still be running while the in-flight session is alive.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(handle.is_running());

    // The in-flight session can still exchange stdin/stdout and complete cleanly.
    session.send_stdin(b"still-working").await.unwrap();
    assert_eq!(
        session.recv().await.unwrap(),
        Some(MuxServerFrame::Stdout(b"[inflight] still-working".to_vec()))
    );
    session.send_stdin_eof().await.unwrap();
    assert_eq!(
        session.recv().await.unwrap(),
        Some(MuxServerFrame::ExitStatus { code: 0 })
    );
    assert_eq!(session.recv().await.unwrap(), Some(MuxServerFrame::Eof));

    // Once the in-flight session finishes, the master exits cleanly with StopCommand.
    let reason = tokio::time::timeout(Duration::from_secs(2), handle.wait_exit())
        .await
        .expect("master should exit promptly once last session finishes");
    assert_eq!(reason, MasterExitReason::StopCommand);
    assert_eq!(join.await.unwrap(), MasterExitReason::StopCommand);
    assert!(!sock.exists());
}

#[tokio::test]
async fn exit_terminates_immediately_even_with_blocking_session() {
    let tmp = TempSocketDir::new("exit");
    let sock = tmp.socket_path("ctl.sock");
    let (backend, stats_rx) = spawn_mock_backend();

    let (mut handle, join) = ControlMasterActor::spawn(
        ControlMasterConfig::new(&sock, ControlPersist::Yes),
        backend,
    )
    .await
    .unwrap();

    let client = ControlClient::new(&sock);

    // Open a session that would otherwise block forever.
    let mut blocking_sess = client
        .open_session(OpenSessionRequest::exec("block-forever"))
        .await
        .unwrap();
    assert_eq!(client.check().await.unwrap().active_sessions, 1);

    let start = Instant::now();
    client.exit().await.unwrap();

    let reason = tokio::time::timeout(Duration::from_secs(1), handle.wait_exit())
        .await
        .expect("-O exit should terminate master immediately");
    assert_eq!(reason, MasterExitReason::ExitCommand);
    assert!(start.elapsed() < Duration::from_millis(500));
    assert_eq!(join.await.unwrap(), MasterExitReason::ExitCommand);
    assert!(stats_rx.borrow().shutdown_called);

    // The blocking slave session must promptly observe termination (Error or EOF).
    let frame = tokio::time::timeout(Duration::from_secs(1), blocking_sess.recv())
        .await
        .expect("slave session must terminate on master -O exit")
        .unwrap();
    assert!(matches!(
        frame,
        None | Some(MuxServerFrame::Error { .. }) | Some(MuxServerFrame::Eof)
    ));
    assert!(!sock.exists());
}

#[tokio::test]
async fn control_persist_no_exits_when_primary_and_slaves_finish() {
    let tmp = TempSocketDir::new("persist-no");
    let sock = tmp.socket_path("ctl.sock");
    let (backend, _stats_rx) = spawn_mock_backend();

    let (mut handle, join) = ControlMasterActor::spawn(
        ControlMasterConfig::new(&sock, ControlPersist::No).with_primary_attached(true),
        backend,
    )
    .await
    .unwrap();

    let client = ControlClient::new(&sock);

    // Attach a slave session, then detach the primary session.
    let mut slave = client
        .open_session(OpenSessionRequest::exec("slave"))
        .await
        .unwrap();
    handle.detach_primary().await.unwrap();

    // Master stays alive while slave is still running.
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(handle.is_running());

    // Closing the slave triggers immediate exit under ControlPersist::No.
    slave.close().await.unwrap();
    let reason = tokio::time::timeout(Duration::from_secs(2), handle.wait_exit())
        .await
        .expect("ControlPersist::No should exit once primary & slaves finish");
    assert_eq!(reason, MasterExitReason::AllSessionsClosed);
    assert_eq!(join.await.unwrap(), MasterExitReason::AllSessionsClosed);
}

#[tokio::test]
async fn backend_closure_cleanly_terminates_master() {
    let tmp = TempSocketDir::new("backend-drop");
    let sock = tmp.socket_path("ctl.sock");
    let (backend, backend_rx) = ChannelMuxBackend::channel(16);

    let (mut handle, join) = ControlMasterActor::spawn(
        ControlMasterConfig::new(&sock, ControlPersist::Yes),
        backend,
    )
    .await
    .unwrap();

    // Simulate underlying QUIC/SSH transport actor dying.
    drop(backend_rx);

    let reason = tokio::time::timeout(Duration::from_secs(2), handle.wait_exit())
        .await
        .expect("master must exit when backend closes");
    assert_eq!(reason, MasterExitReason::BackendClosed);
    assert_eq!(join.await.unwrap(), MasterExitReason::BackendClosed);
    assert!(!sock.exists());
}
