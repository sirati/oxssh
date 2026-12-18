use super::*;

// ============================================================================
// Test 5: Concurrent Multi-Client Resume (oxsshd + direct --session-holder)
//         Must NEVER Displace or Emit `409` and Must Deduplicate Shared Input Seq
// ============================================================================

#[cfg(unix)]
#[tokio::test]
async fn test5_concurrent_resume_across_oxsshd_and_direct_holder_never_displaces() {
    let tmp = TempDirGuard::new("concurrent-resume-no-409");
    let host_key = HostKeyPair::generate_ed25519("multi-attach-host").unwrap();
    let user_key = gen_ed25519_key();
    let oxsshd_bin = PathBuf::from(env!("CARGO_BIN_EXE_oxsshd"));

    let mut opts = make_server_options(
        base_test_server_config(0),
        host_key,
        tmp.path(),
        &[&user_key],
    );
    opts.use_subprocess_holders = true;
    opts.holder_executable = Some(oxsshd_bin);

    let server = RunningServer::start(opts).await.expect("start oxsshd");
    let port = server.local_addr().port();

    let params1 = make_connect_params(port, "alice", user_key.clone(), TransportMode::Auto);
    let client1 = HandshakeRacer::connect(params1.clone())
        .await
        .expect("connect primary")
        .into_ox_quic()
        .expect("expected OxQuic");

    let (session_id, resume_secret, mut sess1) = client1
        .open_session(Some("multi-resume".into()), true)
        .await
        .expect("open persistent PTY session");
    let _ = sess1.set_env("HISTFILE", "/dev/null").await;
    let _ = sess1.set_env("HISTFILESIZE", "0").await;
    let _ = sess1.set_env("SAVEHIST", "0").await;
    sess1
        .request_pty("xterm-256color", WindowSize::default(), Vec::new())
        .await
        .expect("request_pty");
    sess1.request_shell().await.expect("request_shell");

    let handoff = wait_for_handoff(&client1, session_id).await;

    let mut off1 = 0u64;
    sess1
        .send_input(
            1,
            b"export HISTFILE=/dev/null; printf 'INIT_OK\\n'\n".to_vec(),
        )
        .await
        .expect("init input");
    let _ = read_until_marker(&mut sess1, &mut off1, "INIT_OK").await;

    // Concurrently attach client #2 via `oxsshd` AND client #3 directly to `--session-holder`
    // while `sess1` remains live (mirrors simultaneous multi-path reconnect / transport upgrade).
    let mut resume_params = make_connect_params(port, "alice", user_key, TransportMode::Auto);
    resume_params.auth.pubkey_auth = false;
    resume_params.auth.session_resume = Some((session_id, resume_secret.clone()));
    let client2 = HandshakeRacer::connect(resume_params)
        .await
        .expect("connect client2 via SessionResume")
        .into_ox_quic()
        .expect("expected OxQuic");
    let (_info2, mut sess2) = client2
        .resume_session(session_id, resume_secret.clone(), off1)
        .await
        .expect("resume client2");

    let holder_params =
        DirectHolderConnectParams::from_connect_params(&params1, handoff, resume_secret.clone());
    let client3 = HandshakeRacer::connect_direct_holder(holder_params)
        .await
        .expect("connect client3 directly to --session-holder");
    let (_info3, mut sess3) = client3
        .resume_session(session_id, resume_secret.clone(), off1)
        .await
        .expect("resume client3");

    let mut off2 = off1;
    let mut off3 = off1;

    // Send the SAME input sequence number (`seq = 2`) over BOTH `sess2` and `sess3`:
    // the holder must deduplicate it so the counter increments only ONCE, while ALL THREE
    // live attachments stay open (zero `409` / zero displacement) and observe the output!
    let cmd = b"CNT=$(( ${CNT:-0} + 1 )); printf 'DEDUP_CNT_%s\\n' \"$CNT\"\n".to_vec();
    let (r2, r3) = tokio::join!(sess2.send_input(2, cmd.clone()), sess3.send_input(2, cmd));
    r2.expect("sess2 send seq=2");
    r3.expect("sess3 send seq=2");

    let (o1, o2, o3) = tokio::join!(
        read_until_marker(&mut sess1, &mut off1, "DEDUP_CNT_1"),
        read_until_marker(&mut sess2, &mut off2, "DEDUP_CNT_1"),
        read_until_marker(&mut sess3, &mut off3, "DEDUP_CNT_1"),
    );
    assert!(
        !o1.contains("DEDUP_CNT_2"),
        "duplicate seq=2 must not execute twice (s1): {o1:?}"
    );
    assert!(
        !o2.contains("DEDUP_CNT_2"),
        "duplicate seq=2 must not execute twice (s2): {o2:?}"
    );
    assert!(
        !o3.contains("DEDUP_CNT_2"),
        "duplicate seq=2 must not execute twice (s3): {o3:?}"
    );

    // Closing `sess1` and `sess2` must leave `sess3` completely healthy until clean exit.
    drop(sess1);
    client1.close();
    drop(sess2);
    client2.close();

    sess3
        .send_input(3, b"printf 'FINAL_SURVIVOR_OK\\n'; exit 0\n".to_vec())
        .await
        .expect("sess3 exit");
    let _ = read_until_marker(&mut sess3, &mut off3, "FINAL_SURVIVOR_OK").await;

    let exit_code = timeout(Duration::from_secs(5), async {
        while let Some(msg) = sess3.recv_message().await.expect("recv exit") {
            match msg {
                OxMessage::ExitStatus { code } => return code,
                OxMessage::ErrorNotice { code, message } => {
                    panic!("unexpected ErrorNotice ({code}: {message}) during clean exit");
                }
                _ => {}
            }
        }
        panic!("stream ended without ExitStatus");
    })
    .await
    .expect("timed out waiting for ExitStatus");
    assert_eq!(exit_code, 0);

    client3.close();
    server.shutdown().await;
}

// ============================================================================
// Test 6: Non-PTY Persistent Session via Real `--session-holder` Subprocess
// ============================================================================

#[cfg(unix)]
#[tokio::test]
async fn test6_non_pty_persistent_session_via_subprocess_holder() {
    let tmp = TempDirGuard::new("non-pty-persist-holder");
    let host_key = HostKeyPair::generate_ed25519("non-pty-persist-host").unwrap();
    let user_key = gen_ed25519_key();
    let oxsshd_bin = PathBuf::from(env!("CARGO_BIN_EXE_oxsshd"));

    let mut opts = make_server_options(
        base_test_server_config(0),
        host_key,
        tmp.path(),
        &[&user_key],
    );
    opts.use_subprocess_holders = true;
    opts.holder_executable = Some(oxsshd_bin);

    let server = RunningServer::start(opts).await.expect("start oxsshd");
    let port = server.local_addr().port();

    let params = make_connect_params(port, "alice", user_key, TransportMode::Auto);
    let client = HandshakeRacer::connect(params)
        .await
        .expect("connect")
        .into_ox_quic()
        .expect("expected OxQuic");

    let (_sid, _secret, mut sess) = client
        .open_session(None, true)
        .await
        .expect("open non-PTY persistent session");
    sess.request_exec("echo NON_PTY_PERSIST_OK")
        .await
        .expect("request_exec");

    let mut off = 0u64;
    let out = read_until_marker(&mut sess, &mut off, "NON_PTY_PERSIST_OK").await;
    assert!(out.contains("NON_PTY_PERSIST_OK"));

    let exit_code = timeout(Duration::from_secs(5), async {
        while let Some(msg) = sess.recv_message().await.expect("recv") {
            match msg {
                OxMessage::ExitStatus { code } => return code,
                OxMessage::ErrorNotice { code, message } => {
                    panic!("unexpected ErrorNotice ({code}: {message}) on non-PTY persist");
                }
                _ => {}
            }
        }
        panic!("missing ExitStatus");
    })
    .await
    .expect("timed out waiting for ExitStatus");
    assert_eq!(exit_code, 0);

    client.close();
    server.shutdown().await;
}
