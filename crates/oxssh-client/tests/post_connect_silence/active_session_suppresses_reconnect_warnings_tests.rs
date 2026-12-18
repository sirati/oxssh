use super::*;

#[cfg(unix)]
#[tokio::test]
async fn active_session_suppresses_reconnect_warnings_without_verbose_and_routes_with_flags() {
    let (tmp_dir, key_path, host_key, verifier) = setup_test_keys_and_dir("post-silence");

    let mut ox_cfg = OxQuicServerConfig::new(
        Arc::clone(&host_key),
        OxServerAuth::authorized_keys(verifier),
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
    let port = server.local_addr().port();

    // Per-session resume attempt counter (reset on each new SessionOpen).
    let resume_attempts = Arc::new(AtomicUsize::new(0));
    let resume_attempts_srv = Arc::clone(&resume_attempts);
    let server_driver = tokio::spawn(async move {
        let mut sid_counter: u8 = 1;
        while let Some(ev) = backends.ox_quic_rx.recv().await {
            match ev {
                OxServerEvent::ZeroRttResumeCheck { reply, .. } => {
                    let _ = reply.send(Some(AuthorizedPermissions {
                        force_command: None,
                        allow_pty: true,
                        allow_port_forwarding: true,
                        allow_agent_forwarding: true,
                        allow_x11_forwarding: true,
                        allow_user_rc: true,
                        permit_open: None,
                        permit_listen: None,
                        environment: Vec::new(),
                        no_touch_required: false,
                        verify_required: false,
                        cert_key_id: None,
                        cert_serial: None,
                    }));
                }
                OxServerEvent::SessionOpen {
                    conn,
                    mut send,
                    mut recv,
                    ..
                } => {
                    resume_attempts_srv.store(0, Ordering::SeqCst);
                    let tag = sid_counter;
                    sid_counter = sid_counter.wrapping_add(1);
                    tokio::spawn(async move {
                        let _ = write_message(
                            &mut send,
                            &OxMessage::SessionOpened {
                                session_id: SessionId([tag; 16]),
                                resume_secret: ResumeSecret([0x33; 32]),
                            },
                        )
                        .await;
                        while let Ok(msg) = read_message(&mut recv).await {
                            if let OxMessage::ExecRequest { .. } = msg {
                                let _ = write_message(
                                    &mut send,
                                    &OxMessage::SessionData {
                                        offset: 0,
                                        is_stderr: false,
                                        compressed_zstd: false,
                                        payload: b"BEFORE_DROP\n".to_vec(),
                                    },
                                )
                                .await;
                                tokio::time::sleep(Duration::from_millis(60)).await;
                                // Force a sudden QUIC disconnect to trigger client auto-reconnect!
                                conn.close(b"simulated network drop");
                                break;
                            }
                        }
                    });
                }
                OxServerEvent::SessionResume {
                    conn,
                    session_id,
                    last_acked_offset,
                    mut send,
                    ..
                } => {
                    let attempt = resume_attempts_srv.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(async move {
                        if attempt == 0 {
                            // Fail the first reconnect attempt with a transport drop so the client
                            // hits `warn!("reconnect attempt failed; retrying")` inside an active session!
                            conn.close(b"simulated transient reconnect failure");
                            return;
                        }
                        let next_offset = last_acked_offset.max(b"BEFORE_DROP\n".len() as u64);
                        let _ = write_message(
                            &mut send,
                            &OxMessage::SessionResumed {
                                session_id,
                                replay_from_offset: next_offset,
                                truncated: true,
                                last_input_seq: 0,
                            },
                        )
                        .await;
                        let _ = write_message(
                            &mut send,
                            &OxMessage::SessionData {
                                offset: next_offset,
                                is_stderr: false,
                                compressed_zstd: false,
                                payload: b"AFTER_RECONNECT\n".to_vec(),
                            },
                        )
                        .await;
                        let _ = write_message(&mut send, &OxMessage::ExitStatus { code: 0 }).await;
                        let _ = send.finish();
                    });
                }
                _ => {}
            }
        }
    });

    // 1. Default run WITHOUT `-v`, `-E`, or `RUST_LOG`: reconnect warnings and truncated replay
    //    notice MUST produce ZERO bytes on stderr!
    let mut silent_cmd = base_oxssh_command(&tmp_dir, &key_path, port);
    silent_cmd.args([
        "-o",
        "PersistSession=yes",
        "-o",
        "ZeroRtt=no",
        "alice@127.0.0.1",
        "reconnect_test",
    ]);
    let silent_out = tokio::time::timeout(Duration::from_secs(15), silent_cmd.output())
        .await
        .expect("silent reconnect timed out")
        .expect("run silent reconnect");
    assert!(
        silent_out.status.success(),
        "silent reconnect failed: {:?}, stderr={}",
        silent_out.status,
        String::from_utf8_lossy(&silent_out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&silent_out.stdout),
        "BEFORE_DROP\nAFTER_RECONNECT\n"
    );
    assert!(
        silent_out.stderr.is_empty(),
        "active session without -v must emit ZERO bytes on stderr during reconnect/retry, got:\n{}",
        String::from_utf8_lossy(&silent_out.stderr)
    );
    assert!(
        resume_attempts.load(Ordering::SeqCst) >= 2,
        "test must exercise at least one failed reconnect retry before succeeding"
    );

    // 2. Same scenario WITH `-v`: diagnostics ARE emitted on stderr.
    let mut verbose_cmd = base_oxssh_command(&tmp_dir, &key_path, port);
    verbose_cmd.args([
        "-v",
        "-o",
        "PersistSession=yes",
        "-o",
        "ZeroRtt=no",
        "alice@127.0.0.1",
        "reconnect_test",
    ]);
    let verbose_out = tokio::time::timeout(Duration::from_secs(15), verbose_cmd.output())
        .await
        .expect("verbose reconnect timed out")
        .expect("run verbose reconnect");
    assert!(verbose_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&verbose_out.stdout),
        "BEFORE_DROP\nAFTER_RECONNECT\n"
    );
    let verbose_err = String::from_utf8_lossy(&verbose_out.stderr);
    assert!(
        verbose_err.contains("Warning: reconnect attempt failed; retrying"),
        "-v must still show reconnect warnings:\n{verbose_err}"
    );
    assert!(
        verbose_err.contains("Reconnected; some output exceeded server replay buffer."),
        "-v must still show truncated replay diagnostic:\n{verbose_err}"
    );

    // 3. Same scenario WITH `-E <log_file>` (without `-v`): stderr stays 100% empty and log file
    //    receives the reconnect warning + truncated replay diagnostic.
    let log_file = tmp_dir.join("reconnect.log");
    let mut logfile_cmd = base_oxssh_command(&tmp_dir, &key_path, port);
    logfile_cmd.args([
        "-E",
        &log_file.to_string_lossy(),
        "-o",
        "PersistSession=yes",
        "-o",
        "ZeroRtt=no",
        "alice@127.0.0.1",
        "reconnect_test",
    ]);
    let logfile_out = tokio::time::timeout(Duration::from_secs(15), logfile_cmd.output())
        .await
        .expect("-E reconnect timed out")
        .expect("run -E reconnect");
    assert!(logfile_out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&logfile_out.stdout),
        "BEFORE_DROP\nAFTER_RECONNECT\n"
    );
    assert!(
        logfile_out.stderr.is_empty(),
        "-E without -v must keep stderr empty, got:\n{}",
        String::from_utf8_lossy(&logfile_out.stderr)
    );
    let logged = std::fs::read_to_string(&log_file).expect("read reconnect log file");
    assert!(
        logged.contains("Warning: reconnect attempt failed; retrying"),
        "-E log file must capture reconnect warnings:\n{logged}"
    );
    assert!(
        logged.contains("Reconnected; some output exceeded server replay buffer."),
        "-E log file must capture truncated replay diagnostic:\n{logged}"
    );

    server_driver.abort();
    server.shutdown().await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}
