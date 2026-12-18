use super::*;

#[tokio::test]
async fn check_forwards_list_and_cancel() {
    let tmp = TempSocketDir::new("fwd");
    let sock = tmp.socket_path("ctl.sock");
    let (backend, stats_rx) = spawn_mock_backend();

    let (mut handle, join) = ControlMasterActor::spawn(
        ControlMasterConfig::new(&sock, ControlPersist::Yes),
        backend,
    )
    .await
    .unwrap();

    let client = ControlClient::new(&sock);

    // `-O check` returns master PID and alive state.
    let info = client.check().await.unwrap();
    assert_eq!(info.master_pid, std::process::id());
    assert_eq!(info.active_sessions, 0);
    assert_eq!(info.forwards, 0);

    // `-O forward` adds a local forward.
    let local_spec = ForwardSpec::Local {
        bind: ForwardEndpoint::Tcp {
            host: "127.0.0.1".into(),
            port: 0,
        },
        target: ForwardEndpoint::Tcp {
            host: "10.1.2.3".into(),
            port: 5432,
        },
    };
    let added = client.add_forward(local_spec.clone()).await.unwrap();
    assert_eq!(added.bound_addr, "127.0.0.1:42000");

    // Add a second dynamic SOCKS forward.
    let socks_spec = ForwardSpec::DynamicSocks {
        bind_host: "127.0.0.1".into(),
        bind_port: 1080,
    };
    let added_socks = client.add_forward(socks_spec.clone()).await.unwrap();
    assert_eq!(added_socks.bound_addr, "127.0.0.1:1080");

    // `ListForwards` (`~#`) shows both forwards.
    let list = client.list_forwards().await.unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(list[0], added);
    assert_eq!(list[1], added_socks);

    let info = client.check().await.unwrap();
    assert_eq!(info.forwards, 2);

    // `-O cancel` removes the first forward.
    client.cancel_forward(local_spec.clone()).await.unwrap();
    let list = client.list_forwards().await.unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0], added_socks);

    // Cancelling the same forward again returns an error.
    assert!(client.cancel_forward(local_spec).await.is_err());

    // `-O exit` shuts down cleanly and cancels remaining forwards.
    client.exit().await.unwrap();
    let reason = handle.wait_exit().await;
    assert_eq!(reason, MasterExitReason::ExitCommand);
    assert_eq!(join.await.unwrap(), MasterExitReason::ExitCommand);

    let stats = stats_rx.borrow().clone();
    assert_eq!(stats.forwards_added, 2);
    assert_eq!(stats.forwards_cancelled, 2);
    assert!(stats.shutdown_called);
    assert!(!sock.exists(), "socket file should be unlinked on exit");
}

#[tokio::test]
async fn concurrent_multiplexed_slave_sessions() {
    let tmp = TempSocketDir::new("concurrent");
    let sock = tmp.socket_path("ctl.sock");
    let (backend, _stats_rx) = spawn_mock_backend();

    let (mut handle, join) = ControlMasterActor::spawn(
        ControlMasterConfig::new(&sock, ControlPersist::Yes),
        backend,
    )
    .await
    .unwrap();

    let client = ControlClient::new(&sock);

    // Open two concurrent multiplexed sessions simultaneously.
    let sess_a = client
        .open_session(
            OpenSessionRequest::exec("alpha")
                .with_pty(PtySpec::default())
                .with_env("ROLE", "A")
                .with_forward_agent(true),
        )
        .await
        .unwrap();

    let sess_b = client
        .open_session(OpenSessionRequest::exec("beta").with_env("ROLE", "B"))
        .await
        .unwrap();

    assert_ne!(sess_a.session_id(), sess_b.session_id());

    // `-O check` reports both concurrent sessions active.
    let status = client.check().await.unwrap();
    assert_eq!(status.active_sessions, 2);

    // Drive both sessions concurrently using split halves (zero locks) and verify zero crosstalk.
    let task_a = tokio::spawn(async move {
        let (mut tx, mut rx) = sess_a.split();
        tx.send_stdin(b"hello-a").await.unwrap();
        assert_eq!(
            rx.recv().await.unwrap(),
            Some(MuxServerFrame::Stdout(b"[alpha] hello-a".to_vec()))
        );
        tx.resize(WindowSize {
            cols: 132,
            rows: 43,
            pixel_width: 0,
            pixel_height: 0,
        })
        .await
        .unwrap();
        assert_eq!(
            rx.recv().await.unwrap(),
            Some(MuxServerFrame::Stderr(b"resize:132x43".to_vec()))
        );
        tx.send_signal("USR1").await.unwrap();
        assert_eq!(
            rx.recv().await.unwrap(),
            Some(MuxServerFrame::Stderr(b"signal:USR1".to_vec()))
        );
        tx.send_stdin_eof().await.unwrap();
        assert_eq!(
            rx.recv().await.unwrap(),
            Some(MuxServerFrame::ExitStatus { code: 0 })
        );
        assert_eq!(rx.recv().await.unwrap(), Some(MuxServerFrame::Eof));
    });

    let task_b = tokio::spawn(async move {
        let (mut tx, mut rx) = sess_b.split();
        tx.send_stdin(b"hello-b").await.unwrap();
        assert_eq!(
            rx.recv().await.unwrap(),
            Some(MuxServerFrame::Stdout(b"[beta] hello-b".to_vec()))
        );
        tx.send_stdin(b"second-b").await.unwrap();
        assert_eq!(
            rx.recv().await.unwrap(),
            Some(MuxServerFrame::Stdout(b"[beta] second-b".to_vec()))
        );
        tx.send_stdin_eof().await.unwrap();
        assert_eq!(
            rx.recv().await.unwrap(),
            Some(MuxServerFrame::ExitStatus { code: 0 })
        );
        assert_eq!(rx.recv().await.unwrap(), Some(MuxServerFrame::Eof));
    });

    task_a.await.unwrap();
    task_b.await.unwrap();

    // Also run a short one-shot exec verifying env/pty/agent/exit_code propagation.
    let mut sess_c = client
        .open_session(
            OpenSessionRequest::exec("exec:payload-xyz")
                .with_pty(PtySpec::new("vt100", WindowSize::default()))
                .with_env("K1", "V1")
                .with_env("K2", "V2")
                .with_forward_agent(true),
        )
        .await
        .unwrap();
    assert_eq!(
        sess_c.recv().await.unwrap(),
        Some(MuxServerFrame::Stdout(b"payload-xyz".to_vec()))
    );
    assert_eq!(
        sess_c.recv().await.unwrap(),
        Some(MuxServerFrame::Stderr(
            b"pty=vt100 agent=true env=2".to_vec()
        ))
    );
    assert_eq!(
        sess_c.recv().await.unwrap(),
        Some(MuxServerFrame::ExitStatus { code: 42 })
    );
    assert_eq!(sess_c.recv().await.unwrap(), Some(MuxServerFrame::Eof));

    // Wait briefly for all session guards to unregister and verify count returns to 0.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let status = client.check().await.unwrap();
    assert_eq!(status.active_sessions, 0);

    client.exit().await.unwrap();
    assert_eq!(handle.wait_exit().await, MasterExitReason::ExitCommand);
    assert_eq!(join.await.unwrap(), MasterExitReason::ExitCommand);
}

#[tokio::test]
async fn control_persist_seconds_shuts_down_after_idle_and_resets_on_activity() {
    let tmp = TempSocketDir::new("persist");
    let sock = tmp.socket_path("ctl.sock");
    let (backend, _stats_rx) = spawn_mock_backend();

    let (mut handle, join) = ControlMasterActor::spawn(
        ControlMasterConfig::new(&sock, ControlPersist::Seconds(1)),
        backend,
    )
    .await
    .unwrap();

    let client = ControlClient::new(&sock);

    // Wait 550ms, then open a session and hold it past the original 1s deadline
    // to prove activity disarms and later resets the idle countdown.
    tokio::time::sleep(Duration::from_millis(550)).await;
    let mut session = client
        .open_session(OpenSessionRequest::exec("keepalive"))
        .await
        .unwrap();

    tokio::time::sleep(Duration::from_millis(650)).await;
    // Now 1.2s since startup, master MUST still be alive because session is open!
    assert_eq!(client.check().await.unwrap().active_sessions, 1);

    // Close the session; idle timer now resets to a fresh 1s from `closed_at`.
    let closed_at = Instant::now();
    session.send_stdin_eof().await.unwrap();
    while let Some(frame) = session.recv().await.unwrap() {
        if matches!(frame, MuxServerFrame::Eof) {
            break;
        }
    }
    drop(session);

    // At ~400ms after close, master should still be alive.
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(client.check().await.is_ok());

    // After the 1s idle timeout elapses, master must exit cleanly on its own.
    let reason = tokio::time::timeout(Duration::from_secs(3), handle.wait_exit())
        .await
        .expect("ControlPersist::Seconds(1) should expire within 3s");
    assert_eq!(reason, MasterExitReason::PersistTimeout);
    assert!(
        closed_at.elapsed() >= Duration::from_millis(900),
        "idle timer fired prematurely after {:?}",
        closed_at.elapsed()
    );
    assert_eq!(join.await.unwrap(), MasterExitReason::PersistTimeout);
    assert!(!sock.exists());
}
