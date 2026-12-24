use super::*;

// ============================================================================
// Test 2: Opt-In Double-Sided ScreenDiff -> Decodes via ClientScreenDecoder
//         to Match PTY Output (Both Dynamic Control & Handshake Capability)
// ============================================================================

#[cfg(unix)]
#[tokio::test]
async fn test2_opt_in_screen_diff_decodes_matching_pty_output() {
    let tmp = TempDirGuard::new("oxsshd-screendiff");
    let host_key = HostKeyPair::generate_ed25519("screendiff-host").unwrap();
    let user_key = gen_ed25519_key();

    let server = RunningServer::start(make_server_options(
        base_test_server_config(),
        host_key,
        tmp.path(),
        &[&user_key],
    ))
    .await
    .expect("start server");
    let port = server.local_addr().port();

    // 2a. Dynamic opt-in via `OxMessage::ScreenDiffControl { enabled: true, request_full_resync: true }`
    //     when server-negotiated capability permits ScreenDiff.
    let mut dyn_params = make_connect_params(port, "alice", user_key.clone());
    dyn_params.capabilities.screen_diff = true;
    let client = HandshakeRacer::connect(dyn_params)
        .await
        .expect("connect")
        .into_ox_quic()
        .unwrap();

    let win = WindowSize {
        cols: 80,
        rows: 24,
        pixel_width: 0,
        pixel_height: 0,
    };
    let (_sid, _sec, mut session) = client.open_session(None, false).await.unwrap();
    session
        .request_pty("xterm-256color", win, Vec::new())
        .await
        .unwrap();
    // Request ScreenDiffControl BEFORE/DURING session launch (and re-trigger full resync live).
    session
        .send_screen_diff_control(true, true)
        .await
        .expect("send ScreenDiffControl");
    session
        .request_exec(
            "printf '\\033[2J\\033[1;1HSCREEN_DIFF_HEADER\\033[2;1HLINE_ALPHA=123\\033[3;1HLINE_BETA=456'; \
             read line; \
             printf '\\033[4;1HAFTER_INPUT=%s' \"$line\"; \
             sleep 0.15",
        )
        .await
        .unwrap();

    let mut decoder = ClientScreenDecoder::new(win);
    let mut saw_full_resync = false;
    let mut frame_count = 0usize;

    timeout(Duration::from_secs(8), async {
        loop {
            let Some(msg) = session.recv_message().await.expect("recv") else {
                panic!("session closed before initial screen converged");
            };
            match msg {
                OxMessage::ScreenDiffFrame { .. } => {
                    let chunk =
                        ScreenDiffChunk::from_ox_message(&msg, DEFAULT_MAX_DECOMPRESSED_BYTES)
                            .expect("decode ScreenDiffFrame")
                            .expect("is ScreenDiffFrame");
                    if chunk.full_resync {
                        saw_full_resync = true;
                    }
                    let _ansi = decoder
                        .decode_bytes(&chunk.payload)
                        .expect("ClientScreenDecoder decode_bytes");
                    frame_count += 1;
                    let screen = snapshot_all_text(decoder.snapshot());
                    if screen.contains("SCREEN_DIFF_HEADER")
                        && screen.contains("LINE_ALPHA=123")
                        && screen.contains("LINE_BETA=456")
                    {
                        break;
                    }
                }
                OxMessage::SessionData { .. } => {
                    panic!("must not emit raw SessionData once ScreenDiff is enabled");
                }
                _ => {}
            }
        }
    })
    .await
    .expect("timed out waiting for initial ScreenDiffFrame convergence");

    assert!(saw_full_resync, "expected at least one full_resync frame");
    assert!(frame_count >= 1);

    // Trigger an explicit live full_resync AND send interactive input to verify incremental diff!
    session.send_screen_diff_control(true, true).await.unwrap();
    session
        .send_input(1, b"STEP_TWO_OK\n".to_vec())
        .await
        .unwrap();

    let mut saw_second_resync = false;
    let mut exit_code = -1;
    timeout(Duration::from_secs(8), async {
        while let Some(msg) = session.recv_message().await.expect("recv") {
            match msg {
                OxMessage::ScreenDiffFrame { .. } => {
                    let chunk =
                        ScreenDiffChunk::from_ox_message(&msg, DEFAULT_MAX_DECOMPRESSED_BYTES)
                            .expect("decode ScreenDiffFrame")
                            .expect("is ScreenDiffFrame");
                    if chunk.full_resync {
                        saw_second_resync = true;
                    }
                    let _ = decoder
                        .decode_bytes(&chunk.payload)
                        .expect("ClientScreenDecoder decode_bytes");
                }
                OxMessage::ExitStatus { code } => {
                    exit_code = code;
                    break;
                }
                _ => {}
            }
        }
    })
    .await
    .expect("timed out waiting for post-input ScreenDiff update");

    assert_eq!(exit_code, 0);
    assert!(
        saw_second_resync,
        "live ScreenDiffControl(true, true) must send full_resync"
    );
    let final_screen = snapshot_all_text(decoder.snapshot());
    assert!(
        final_screen.contains("AFTER_INPUT=STEP_TWO_OK"),
        "decoded screen must reflect interactive PTY output, got:\n{final_screen}"
    );
    client.close();

    // 2a-sec. When negotiated `capabilities.screen_diff == false`, ScreenDiffControl(true) is refused
    //         and output stays raw `SessionData` (Audit 2A Finding #4).
    let mut blocked_params = make_connect_params(port, "alice", user_key.clone());
    blocked_params.capabilities.screen_diff = false;
    let blocked_client = HandshakeRacer::connect(blocked_params)
        .await
        .expect("connect without screen_diff cap")
        .into_ox_quic()
        .unwrap();
    let (_bsid, _bsec, mut bsess) = blocked_client.open_session(None, false).await.unwrap();
    bsess
        .request_pty("xterm-256color", win, Vec::new())
        .await
        .unwrap();
    bsess.send_screen_diff_control(true, true).await.unwrap();
    bsess.request_exec("printf 'RAW_ONLY_OK\\n'").await.unwrap();
    let mut saw_raw = false;
    timeout(Duration::from_secs(5), async {
        while let Some(msg) = bsess.recv_message().await.expect("recv") {
            match msg {
                OxMessage::ScreenDiffFrame { .. } => {
                    panic!("server must NOT emit ScreenDiffFrame when screen_diff capability is false");
                }
                OxMessage::SessionData { .. } => saw_raw = true,
                OxMessage::ExitStatus { .. } => break,
                _ => {}
            }
        }
    })
    .await
    .expect("raw-only check timed out");
    assert!(saw_raw, "expected raw SessionData when screen_diff capability is disabled");
    blocked_client.close();

    // 2b. Capability-negotiated opt-in (`Capabilities.screen_diff = true`) across reconnect/resume!
    let mut cap_params = make_connect_params(port, "alice", user_key.clone());
    cap_params.capabilities.screen_diff = true;
    let client2 = HandshakeRacer::connect(cap_params)
        .await
        .expect("connect with screen_diff capability")
        .into_ox_quic()
        .unwrap();
    assert!(client2.capabilities().screen_diff);

    let (sid, sec, mut s1) = client2
        .open_session(Some("sd-persist".into()), true)
        .await
        .unwrap();
    s1.request_pty("xterm-256color", win, Vec::new())
        .await
        .unwrap();
    s1.send_screen_diff_control(true, true).await.unwrap();
    s1.request_exec("printf '\\033[2J\\033[1;1HPERSIST_DIFF_BEFORE'; read x; printf '\\033[2;1HPERSIST_DIFF_AFTER=%s' \"$x\"; sleep 0.1")
        .await
        .unwrap();

    let mut dec2 = ClientScreenDecoder::new(win);
    timeout(Duration::from_secs(5), async {
        while let Some(msg) = s1.recv_message().await.expect("recv") {
            if let OxMessage::ScreenDiffFrame { .. } = msg {
                let chunk = ScreenDiffChunk::from_ox_message(&msg, DEFAULT_MAX_DECOMPRESSED_BYTES)
                    .unwrap()
                    .unwrap();
                let _ = dec2.decode_bytes(&chunk.payload).unwrap();
                if snapshot_all_text(dec2.snapshot()).contains("PERSIST_DIFF_BEFORE") {
                    break;
                }
            }
        }
    })
    .await
    .expect("waiting for initial cap-negotiated ScreenDiff");

    drop(s1);
    client2.close();
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Reconnect with `screen_diff = true` and resume: server MUST automatically push a full_resync!
    let mut cap_params2 = make_connect_params(port, "alice", user_key);
    cap_params2.capabilities.screen_diff = true;
    let client3 = HandshakeRacer::connect(cap_params2)
        .await
        .expect("reconnect with screen_diff capability")
        .into_ox_quic()
        .unwrap();

    let (_info, mut s2) = client3.resume_session(sid, sec, 0).await.expect("resume");
    s2.send_screen_diff_control(true, true).await.unwrap();
    let mut dec3 = ClientScreenDecoder::new(win);
    let mut resumed_full_resync = false;
    timeout(Duration::from_secs(5), async {
        while let Some(msg) = s2.recv_message().await.expect("recv") {
            if let OxMessage::ScreenDiffFrame { .. } = msg {
                let chunk = ScreenDiffChunk::from_ox_message(&msg, DEFAULT_MAX_DECOMPRESSED_BYTES)
                    .unwrap()
                    .unwrap();
                if chunk.full_resync {
                    resumed_full_resync = true;
                }
                let _ = dec3.decode_bytes(&chunk.payload).unwrap();
                if snapshot_all_text(dec3.snapshot()).contains("PERSIST_DIFF_BEFORE") {
                    break;
                }
            }
        }
    })
    .await
    .expect("waiting for resumed ScreenDiff full_resync");
    assert!(
        resumed_full_resync,
        "resuming a PTY session with screen_diff=true must send full_resync"
    );

    s2.send_input(1, b"RESUMED_OK\n".to_vec()).await.unwrap();
    timeout(Duration::from_secs(5), async {
        while let Some(msg) = s2.recv_message().await.expect("recv") {
            match msg {
                OxMessage::ScreenDiffFrame { .. } => {
                    let chunk =
                        ScreenDiffChunk::from_ox_message(&msg, DEFAULT_MAX_DECOMPRESSED_BYTES)
                            .unwrap()
                            .unwrap();
                    let _ = dec3.decode_bytes(&chunk.payload).unwrap();
                }
                OxMessage::ExitStatus { .. } => break,
                _ => {}
            }
        }
    })
    .await
    .expect("waiting for resumed session exit");
    assert!(snapshot_all_text(dec3.snapshot()).contains("PERSIST_DIFF_AFTER=RESUMED_OK"));

    client3.close();
    server.shutdown().await;
}
