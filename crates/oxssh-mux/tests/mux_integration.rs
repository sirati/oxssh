//! Comprehensive zero-lock async integration tests for `oxssh-mux`.

#![forbid(unsafe_code)]

use oxssh_core::{ForwardEndpoint, ForwardSpec, WindowSize};
use oxssh_mux::{
    BackendCmd, BackendSessionIo, ChannelMuxBackend, ControlClient, ControlMasterActor,
    ControlMasterConfig, ControlPersist, MasterExitReason, MuxServerFrame, OpenSessionRequest,
    PtySpec, SessionInputEvent, SessionOutputEvent, resolve_control_path,
};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempSocketDir {
    dir: PathBuf,
}

impl TempSocketDir {
    fn new(label: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let dir = std::env::temp_dir().join(format!("oxm-{pid}-{seq}-{label}"));
        Self { dir }
    }

    fn socket_path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }
}

impl Drop for TempSocketDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[derive(Debug, Clone, Default)]
struct MockBackendStats {
    sessions_opened: usize,
    forwards_added: usize,
    forwards_cancelled: usize,
    shutdown_called: bool,
}

/// Spawns a pure lock-free mock transport actor implementing `BackendCmd`.
fn spawn_mock_backend() -> (ChannelMuxBackend, watch::Receiver<MockBackendStats>) {
    let (backend, mut rx) = ChannelMuxBackend::channel(64);
    let (stats_tx, stats_rx) = watch::channel(MockBackendStats::default());

    tokio::spawn(async move {
        let mut stats = MockBackendStats::default();
        let mut next_ephemeral_port: u16 = 42_000;

        while let Some(cmd) = rx.recv().await {
            match cmd {
                BackendCmd::OpenSession { params, reply } => {
                    stats.sessions_opened += 1;
                    let _ = stats_tx.send(stats.clone());

                    let (input_tx, mut input_rx) = mpsc::channel::<SessionInputEvent>(32);
                    let (output_tx, output_rx) = mpsc::channel::<SessionOutputEvent>(32);

                    let cmd_str = params.command.clone().unwrap_or_default();
                    let session_id = params.session_id;
                    let env = params.env.clone();
                    let pty = params.pty.clone();
                    let forward_agent = params.forward_agent;
                    let subsystem = params.subsystem.clone();
                    let app_transport_sock = params.app_transport_sock.clone();
                    let rich_accepted = app_transport_sock.is_some();

                    tokio::spawn(async move {
                        if let Some(sub) = subsystem {
                            let summary = format!(
                                "subsystem={sub} rich_sock={}",
                                app_transport_sock.as_deref().unwrap_or("none")
                            );
                            let _ = output_tx
                                .send(SessionOutputEvent::Stdout(summary.into_bytes()))
                                .await;
                            let _ = output_tx.send(SessionOutputEvent::ExitStatus(0)).await;
                            let _ = output_tx.send(SessionOutputEvent::Eof).await;
                            return;
                        }

                        if let Some(rest) = cmd_str.strip_prefix("exec:") {
                            let _ = output_tx
                                .send(SessionOutputEvent::Stdout(rest.as_bytes().to_vec()))
                                .await;
                            let meta = format!(
                                "pty={} agent={} env={}",
                                pty.as_ref().map(|p| p.term.as_str()).unwrap_or("none"),
                                forward_agent,
                                env.len()
                            );
                            let _ = output_tx
                                .send(SessionOutputEvent::Stderr(meta.into_bytes()))
                                .await;
                            let _ = output_tx.send(SessionOutputEvent::ExitStatus(42)).await;
                            let _ = output_tx.send(SessionOutputEvent::Eof).await;
                            return;
                        }

                        if cmd_str == "block-forever" {
                            while let Some(ev) = input_rx.recv().await {
                                if matches!(ev, SessionInputEvent::Close) {
                                    break;
                                }
                            }
                            return;
                        }

                        // Interactive echo session tagged with command/session_id.
                        let tag = if cmd_str.is_empty() {
                            format!("s{session_id}")
                        } else {
                            cmd_str
                        };

                        while let Some(ev) = input_rx.recv().await {
                            match ev {
                                SessionInputEvent::Stdin(data) => {
                                    let mut line = format!("[{tag}] ").into_bytes();
                                    line.extend_from_slice(&data);
                                    if output_tx.send(SessionOutputEvent::Stdout(line)).await.is_err()
                                    {
                                        break;
                                    }
                                }
                                SessionInputEvent::Resize(size) => {
                                    let msg = format!("resize:{}x{}", size.cols, size.rows);
                                    if output_tx
                                        .send(SessionOutputEvent::Stderr(msg.into_bytes()))
                                        .await
                                        .is_err()
                                    {
                                        break;
                                    }
                                }
                                SessionInputEvent::Signal(sig) => {
                                    let msg = format!("signal:{sig}");
                                    if output_tx
                                        .send(SessionOutputEvent::Stderr(msg.into_bytes()))
                                        .await
                                        .is_err()
                                    {
                                        break;
                                    }
                                }
                                SessionInputEvent::StdinEof => {
                                    let _ = output_tx.send(SessionOutputEvent::ExitStatus(0)).await;
                                    let _ = output_tx.send(SessionOutputEvent::Eof).await;
                                    break;
                                }
                                SessionInputEvent::Close => break,
                            }
                        }
                    });

                    let _ = reply.send(Ok(BackendSessionIo {
                        input_tx,
                        output_rx,
                        rich_accepted,
                    }));
                }
                BackendCmd::AddForward { spec, reply, .. } => {
                    stats.forwards_added += 1;
                    let _ = stats_tx.send(stats.clone());

                    let bound = match spec {
                        ForwardSpec::Local { bind, .. } | ForwardSpec::Remote { bind, .. } => {
                            match bind {
                                ForwardEndpoint::Tcp { host, port }
                                | ForwardEndpoint::Udp { host, port } => {
                                    let actual = if port == 0 {
                                        let p = next_ephemeral_port;
                                        next_ephemeral_port += 1;
                                        p
                                    } else {
                                        port
                                    };
                                    format!("{host}:{actual}")
                                }
                                ForwardEndpoint::Unix(p) => p.display().to_string(),
                            }
                        }
                        ForwardSpec::DynamicSocks {
                            bind_host,
                            bind_port,
                        }
                        | ForwardSpec::ReverseDynamicSocks {
                            bind_host,
                            bind_port,
                        } => format!("{bind_host}:{bind_port}"),
                        ForwardSpec::Stdio {
                            target_host,
                            target_port,
                        } => format!("{target_host}:{target_port}"),
                    };

                    let _ = reply.send(Ok(bound));
                }
                BackendCmd::CancelForward { reply, .. } => {
                    stats.forwards_cancelled += 1;
                    let _ = stats_tx.send(stats.clone());
                    let _ = reply.send(Ok(()));
                }
                BackendCmd::Shutdown => {
                    stats.shutdown_called = true;
                    let _ = stats_tx.send(stats.clone());
                    break;
                }
            }
        }
    });

    (backend, stats_rx)
}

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
        Some(MuxServerFrame::Stderr(b"pty=vt100 agent=true env=2".to_vec()))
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

#[cfg(unix)]
#[tokio::test]
async fn unix_private_new_directory_and_replaced_socket_survive_cleanup() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempSocketDir::new("new");
    let sock = tmp.socket_path("ctl.sock");
    let (backend, _stats_rx) = spawn_mock_backend();
    let bound = ControlMasterActor::bind(
        ControlMasterConfig::new(&sock, ControlPersist::Yes),
        backend,
    )
    .await
    .unwrap();
    let mode = std::fs::metadata(&tmp.dir).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o700);
    std::fs::rename(&sock, tmp.socket_path("old")).unwrap();
    let _replacement = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    drop(bound);
    assert!(std::os::unix::net::UnixStream::connect(&sock).is_ok());
}

#[cfg(unix)]
#[tokio::test]
async fn unix_rejects_writable_parent_without_changing_permissions() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempSocketDir::new("unsafe");
    std::fs::create_dir(&tmp.dir).unwrap();
    std::fs::set_permissions(&tmp.dir, std::fs::Permissions::from_mode(0o777)).unwrap();
    let sock = tmp.socket_path("ctl.sock");
    let (backend, _) = spawn_mock_backend();
    let result = ControlMasterActor::spawn(
        ControlMasterConfig::new(&sock, ControlPersist::Yes),
        backend,
    )
    .await;
    assert!(result.is_err());
    assert!(!sock.exists());
    assert_eq!(std::fs::metadata(&tmp.dir).unwrap().permissions().mode() & 0o777, 0o777);
}

#[cfg(unix)]
#[tokio::test]
async fn unix_permissions_stale_socket_cleanup_and_active_protection() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempSocketDir::new("unix-sec");
    let nested_dir = tmp.dir.join("secure-parent");
    let sock = nested_dir.join("ctl.sock");

    // 1. Create a stale Unix socket file (bind and drop listener without unlinking).
    std::fs::create_dir_all(&nested_dir).unwrap();
    std::fs::set_permissions(&nested_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    {
        let _stale = std::os::unix::net::UnixListener::bind(&sock).unwrap();
    }
    assert!(sock.exists());

    // 2. Starting ControlMasterActor must preserve parent permissions, remove the
    //    stale socket, bind cleanly, and set socket mode to 0600.
    let (backend, _stats_rx) = spawn_mock_backend();
    let (mut handle, join) = ControlMasterActor::spawn(
        ControlMasterConfig::new(&sock, ControlPersist::Yes),
        backend,
    )
    .await
    .unwrap();

    let dir_mode = std::fs::metadata(&nested_dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o755, "existing parent permissions must be preserved");

    let sock_mode = std::fs::symlink_metadata(&sock)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(sock_mode, 0o600, "control socket must be 0600");

    // 3. Attempting to bind a second master at the same active path must FAIL
    //    without clobbering the first master!
    let (backend2, _stats_rx2) = spawn_mock_backend();
    assert!(
        ControlMasterActor::bind(
            ControlMasterConfig::new(&sock, ControlPersist::Yes),
            backend2
        )
        .await
        .is_err()
    );

    // Master #1 is still alive and serving `-O check`.
    let client = ControlClient::new(&sock);
    assert_eq!(client.check().await.unwrap().master_pid, std::process::id());

    // 4. Binding over a regular (non-socket) file must refuse to overwrite it.
    let regular_file = nested_dir.join("not-a-socket");
    std::fs::write(&regular_file, b"keep-me").unwrap();
    let (backend3, _stats_rx3) = spawn_mock_backend();
    assert!(
        ControlMasterActor::bind(
            ControlMasterConfig::new(&regular_file, ControlPersist::Yes),
            backend3
        )
        .await
        .is_err()
    );
    assert_eq!(std::fs::read(&regular_file).unwrap(), b"keep-me");

    client.exit().await.unwrap();
    assert_eq!(handle.wait_exit().await, MasterExitReason::ExitCommand);
    assert_eq!(join.await.unwrap(), MasterExitReason::ExitCommand);
}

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
        Some(MuxServerFrame::Stdout(b"subsystem=sftp rich_sock=none".to_vec()))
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
