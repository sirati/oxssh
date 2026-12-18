use super::*;

// ============================================================================
// Test 6: Server Restart Survival (GracefulRestartNotice + Detached
//         `--session-holder` Subprocess + Shared `stateless_reset.key` + 0-RTT Resume)
// ============================================================================

#[cfg(unix)]
#[tokio::test]
async fn test6_server_restart_survival_with_graceful_notice_and_0rtt_resume() {
    let tmp = TempDirGuard::new("oxsshd-restart");
    let host_key = HostKeyPair::generate_ed25519("restart-survival-host").unwrap();
    let user_key = gen_ed25519_key();

    // Use the REAL compiled `oxsshd` binary as `--session-holder` so the persistent session
    // actually lives in a detached OS subprocess surviving full server restart!
    let oxsshd_bin = PathBuf::from(env!("CARGO_BIN_EXE_oxsshd"));

    let mut opts1 = make_server_options(
        base_test_server_config(),
        host_key.clone(),
        tmp.path(),
        &[&user_key],
    );
    opts1.use_subprocess_holders = true;
    opts1.holder_executable = Some(oxsshd_bin.clone());

    let server1 = RunningServer::start(opts1).await.expect("start server #1");
    let port1 = server1.local_addr().port();

    // Verify persistent stateless reset key was created in data_dir!
    let reset_key_path = tmp.path().join("data").join("quic_stateless_reset.key");
    assert!(
        reset_key_path.exists(),
        "quic_stateless_reset.key must be persisted on disk"
    );
    let reset_key_bytes_1 = std::fs::read(&reset_key_path).unwrap();

    // 1. Connect Client #1 and open a persistent session.
    let client1 = HandshakeRacer::connect(make_connect_params(
        port1,
        "alice",
        user_key.clone(),
        TransportMode::Quic,
    ))
    .await
    .expect("client1 connect")
    .into_ox_quic()
    .unwrap();
    let server_x25519_pub = client1
        .server_x25519_pub()
        .expect("server_x25519_pub advertised");
    let mut restart_rx = client1.graceful_restart_rx();

    let (session_id, resume_secret, mut sess1) = client1
        .open_session(Some("survive-me".into()), true)
        .await
        .expect("open persistent session");

    // Script outputs BEFORE_RESTART, sleeps briefly while server #1 shuts down, outputs
    // MISSED_DURING_RESTART while server is down, then waits for one line of input!
    sess1
        .request_exec(
            "printf 'BEFORE_RESTART\\n'; sleep 0.4; printf 'MISSED_DURING_RESTART\\n'; read line; printf 'AFTER_RESUME:%s\\n' \"$line\"",
        )
        .await
        .unwrap();

    // Read BEFORE_RESTART and ack exact byte offset!
    let mut before_buf = Vec::new();
    let mut last_offset: u64 = 0;
    timeout(Duration::from_secs(5), async {
        while !String::from_utf8_lossy(&before_buf).contains("BEFORE_RESTART\n") {
            match sess1.recv_message().await.unwrap() {
                Some(OxMessage::SessionData {
                    offset, payload, ..
                }) => {
                    assert_eq!(offset, last_offset);
                    last_offset = offset + payload.len() as u64;
                    before_buf.extend_from_slice(&payload);
                }
                other => panic!("unexpected msg before restart: {other:?}"),
            }
        }
    })
    .await
    .expect("waiting for BEFORE_RESTART");
    sess1.send_ack(last_offset).await.unwrap();
    assert_eq!(before_buf, b"BEFORE_RESTART\n");

    // 2. Stop Server #1 with `GracefulRestartNotice { retry_after_ms: 500 }`!
    server1
        .graceful_restart(500)
        .await
        .expect("graceful_restart server #1");

    // Verify Client #1 received GracefulRestartNotice(500)!
    timeout(Duration::from_secs(2), async {
        while *restart_rx.borrow() != Some(500) {
            restart_rx.changed().await.expect("restart_rx watch");
        }
    })
    .await
    .expect("client1 must receive GracefulRestartNotice(500)");
    drop(sess1);
    client1.close();

    // Wait while NO server is running so the detached `--session-holder` subprocess writes
    // `MISSED_DURING_RESTART\n` into its OutputRingBuffer!
    tokio::time::sleep(Duration::from_millis(700)).await;

    // 3. Start Server #2 on the SAME host_key + SAME data_dir (same stateless_reset.key) + SAME sessions_dir!
    let mut opts2 = make_server_options(
        base_test_server_config(),
        host_key.clone(),
        tmp.path(),
        &[&user_key],
    );
    opts2.use_subprocess_holders = true;
    opts2.holder_executable = Some(oxsshd_bin);

    let server2 = RunningServer::start(opts2).await.expect("start server #2");
    let port2 = server2.local_addr().port();

    // Confirm stateless_reset.key is identical across restart!
    assert_eq!(std::fs::read(&reset_key_path).unwrap(), reset_key_bytes_1);

    // Confirm Server #2 rediscovered the surviving detached session on startup!
    let discovered = server2.sessions().list_sessions().await.unwrap();
    assert!(
        discovered.iter().any(|s| s.session_id == session_id),
        "Server #2 must rediscover surviving session {session_id}, got: {discovered:?}"
    );

    // 4. Reconnect Client #2 via 0-RTT `ResumeSession` (disable all 1-RTT fallback auth to PROVE 0-RTT!)
    let mut zero_rtt_auth = UnifiedAuthConfig::new("alice");
    zero_rtt_auth.pubkey_auth = false;
    zero_rtt_auth.password_auth = false;
    zero_rtt_auth.kbd_interactive_auth = false;

    let mut p2 = ConnectParams::new("localhost", port2, zero_rtt_auth);
    p2.connect_host = Some("127.0.0.1".to_owned());
    p2.transport_mode = TransportMode::Quic;
    p2.host_key_policy = HostKeyPolicy::AcceptNew;
    p2.zero_rtt = Some(ZeroRttClientSpec {
        server_x25519_pub,
        intent: ZeroRttClientIntent::ResumeSession {
            session_id,
            resume_secret: resume_secret.clone(),
            last_acked_offset: last_offset,
        },
    });

    let client2 = HandshakeRacer::connect(p2)
        .await
        .expect("0-RTT ResumeSession reconnect to Server #2 must succeed")
        .into_ox_quic()
        .unwrap();
    assert_eq!(client2.resumed_session(), Some(session_id));

    // 5. Resume the session stream and verify EXACT missed bytes are replayed!
    let (resumed_info, mut sess2) = client2
        .resume_session(session_id, resume_secret, last_offset)
        .await
        .expect("resume_session on Server #2");
    assert_eq!(resumed_info.session_id, session_id);
    assert_eq!(resumed_info.replay_from_offset, last_offset);
    assert!(!resumed_info.truncated);

    let mut replayed = Vec::new();
    let mut cur_offset = last_offset;
    timeout(Duration::from_secs(5), async {
        while !String::from_utf8_lossy(&replayed).contains("MISSED_DURING_RESTART\n") {
            match sess2.recv_message().await.unwrap() {
                Some(OxMessage::SessionData {
                    offset, payload, ..
                }) => {
                    assert_eq!(
                        offset, cur_offset,
                        "replayed bytes must continue seamlessly from last_acked_offset"
                    );
                    cur_offset = offset + payload.len() as u64;
                    replayed.extend_from_slice(&payload);
                }
                other => panic!("unexpected msg during replay: {other:?}"),
            }
        }
    })
    .await
    .expect("waiting for replayed MISSED_DURING_RESTART");
    assert_eq!(replayed, b"MISSED_DURING_RESTART\n");

    // 6. Send live input to the surviving process and verify live response + exit 0!
    sess2
        .send_input(1, b"still-alive-42\n".to_vec())
        .await
        .unwrap();

    let mut live_out = Vec::new();
    let mut final_exit = -1;
    timeout(Duration::from_secs(5), async {
        while let Some(msg) = sess2.recv_message().await.unwrap() {
            match msg {
                OxMessage::SessionData {
                    offset, payload, ..
                } => {
                    assert_eq!(offset, cur_offset);
                    cur_offset = offset + payload.len() as u64;
                    live_out.extend_from_slice(&payload);
                }
                OxMessage::ExitStatus { code } => {
                    final_exit = code;
                    break;
                }
                _ => {}
            }
        }
    })
    .await
    .expect("waiting for live output after resume");

    assert_eq!(live_out, b"AFTER_RESUME:still-alive-42\n");
    assert_eq!(final_exit, 0);

    client2.close();
    server2.shutdown().await;
}
