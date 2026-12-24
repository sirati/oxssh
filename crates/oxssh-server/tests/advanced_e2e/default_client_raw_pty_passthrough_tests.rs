use super::*;

// ============================================================================
// Test 1: Default Client (screen_diff=false, shell_assist=false) ->
//         100% Raw Byte-Exact PTY Passthrough, Zero ScreenDiff, Zero Probing
// ============================================================================

#[cfg(unix)]
#[tokio::test]
async fn test1_default_client_raw_pty_passthrough_zero_screendiff_zero_probing() {
    let tmp = TempDirGuard::new("oxsshd-default-raw");
    let host_key = HostKeyPair::generate_ed25519("raw-host").unwrap();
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

    // Explicitly verify default client capabilities have opt-in features OFF.
    let params = make_connect_params(port, "alice", user_key.clone());
    assert!(!params.capabilities.screen_diff);
    assert!(!params.capabilities.shell_assist);
    assert!(!params.capabilities.nested_passthrough);

    let client = HandshakeRacer::connect(params)
        .await
        .expect("connect default client")
        .into_ox_quic()
        .unwrap();

    // Server advertises support, intersection keeps opt-in features strictly OFF.
    assert!(!client.capabilities().screen_diff);
    assert!(!client.capabilities().shell_assist);
    assert!(!client.capabilities().nested_passthrough);

    // Prepare a real OXSSH1 APC frame to verify it passes through untouched when dormant.
    let raw_apc = encode_apc_frame(&AnsiExtMessage::ShellHookHello {
        shell: ShellKind::Bash,
        shell_binary_path: None,
        cwd: Some("/".into()),
        prompt_epoch: 1,
        recent_history: vec!["echo secret".into()],
    })
    .unwrap();
    let apc_file = tmp.path().join("apc.bin");
    std::fs::write(&apc_file, &raw_apc).unwrap();

    // Run a PTY process that displays a tempting bash-like prompt, prints the raw APC frame,
    // waits 400ms (well past DEFAULT_IDLE_PROBE_DELAY=150ms) checking if ANY bytes were
    // injected into stdin by probing, and reports CLEAN vs POLLUTED.
    let script = format!(
        "stty -echo raw 2>/dev/null || true; \
         printf 'user@host:~$ '; \
         cat '{}'; \
         if dd bs=1 count=1 iflag=nonblock 2>/dev/null | grep -q .; then \
             printf 'EARLY_POLLUTED\\n'; \
         fi; \
         sleep 0.4; \
         if dd bs=1 count=1 iflag=nonblock 2>/dev/null | grep -q .; then \
             printf 'PROBE_CHECK=POLLUTED\\n'; \
         else \
             printf 'PROBE_CHECK=CLEAN\\n'; \
         fi",
        apc_file.display()
    );

    let (_sid, _sec, mut session) = client.open_session(None, false).await.unwrap();
    session
        .request_pty("xterm-256color", WindowSize::default(), Vec::new())
        .await
        .unwrap();
    session.request_exec(&script).await.unwrap();

    let mut raw_output = Vec::new();
    let mut exit_code = -1;

    timeout(Duration::from_secs(10), async {
        while let Some(msg) = session.recv_message().await.expect("recv") {
            match msg {
                OxMessage::SessionData {
                    compressed_zstd,
                    payload,
                    ..
                } => {
                    let bytes = if compressed_zstd {
                        oxssh_session::decompress_output(&payload, DEFAULT_MAX_DECOMPRESSED_BYTES)
                            .unwrap()
                    } else {
                        payload
                    };
                    raw_output.extend_from_slice(&bytes);
                }
                OxMessage::ScreenDiffFrame { .. } => {
                    panic!("default client must NEVER receive ScreenDiffFrame!");
                }
                OxMessage::ShellAssistPayload { .. } => {
                    panic!("default client must NEVER receive ShellAssistPayload!");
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
    .expect("raw PTY session timed out");

    assert_eq!(exit_code, 0);
    let text = String::from_utf8_lossy(&raw_output);
    assert!(
        text.contains("PROBE_CHECK=CLEAN"),
        "server must not inject probe bytes when shell_assist=false; got: {text:?}"
    );
    assert!(
        raw_output
            .windows(raw_apc.len())
            .any(|w| w == raw_apc.as_slice()),
        "raw APC bytes must pass through 100% untouched when dormant"
    );

    client.close();

    // Audit 3A #1: advertising client capability support (`screen_diff=true, shell_assist=true`)
    // WITHOUT explicit `ScreenDiffControl(true)` / `ShellAssistConfig(true)` MUST remain 100%
    // raw byte-exact passthrough (zero ScreenDiffFrame, zero ShellAssistPayload, zero probing)!
    let mut cap_params = make_connect_params(port, "alice", user_key);
    cap_params.capabilities.screen_diff = true;
    cap_params.capabilities.shell_assist = true;
    let cap_client = HandshakeRacer::connect(cap_params)
        .await
        .expect("connect with support capabilities")
        .into_ox_quic()
        .unwrap();
    assert!(cap_client.capabilities().screen_diff);
    assert!(cap_client.capabilities().shell_assist);

    let (_sid2, _sec2, mut cap_sess) = cap_client.open_session(None, false).await.unwrap();
    cap_sess
        .request_pty("xterm-256color", WindowSize::default(), Vec::new())
        .await
        .unwrap();
    cap_sess.request_exec(&script).await.unwrap();

    let mut cap_raw = Vec::new();
    let mut cap_exit = -1;
    timeout(Duration::from_secs(10), async {
        while let Some(msg) = cap_sess.recv_message().await.expect("recv") {
            match msg {
                OxMessage::SessionData {
                    compressed_zstd,
                    payload,
                    ..
                } => {
                    let bytes = if compressed_zstd {
                        oxssh_session::decompress_output(&payload, DEFAULT_MAX_DECOMPRESSED_BYTES)
                            .unwrap()
                    } else {
                        payload
                    };
                    cap_raw.extend_from_slice(&bytes);
                }
                OxMessage::ScreenDiffFrame { .. } => {
                    panic!("capability support alone must NEVER auto-activate ScreenDiff!");
                }
                OxMessage::ShellAssistPayload { .. } => {
                    panic!("capability support alone must NEVER auto-activate ShellAssist!");
                }
                OxMessage::ExitStatus { code } => {
                    cap_exit = code;
                    break;
                }
                _ => {}
            }
        }
    })
    .await
    .expect("capability-support raw PTY session timed out");
    assert_eq!(cap_exit, 0);
    assert!(String::from_utf8_lossy(&cap_raw).contains("PROBE_CHECK=CLEAN"));
    assert!(cap_raw.windows(raw_apc.len()).any(|w| w == raw_apc.as_slice()));

    cap_client.close();
    server.shutdown().await;
}
