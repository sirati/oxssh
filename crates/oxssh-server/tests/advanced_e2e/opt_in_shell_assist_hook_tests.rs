use super::*;

#[cfg(unix)]
#[path = "nested_relay.rs"]
mod nested_relay;

// ============================================================================
// Test 3: Opt-In ShellAssist + Untrusted Binary Rejection +
//         Dual Opt-In NestedTerminalPassthrough & Viewport Discovery
// ============================================================================

#[cfg(unix)]
#[tokio::test]
async fn test3_opt_in_shell_assist_hook_trust_gate_and_nested_dual_opt_in() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TempDirGuard::new("oxsshd-shell-assist");
    let host_key = HostKeyPair::generate_ed25519("assist-host").unwrap();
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

    // Create a malicious user-owned executable named `bash` in a temp directory!
    // Even though its basename is allowlisted (`bash`), it is NOT root-owned and lives under /tmp,
    // so `verify_trusted_shell_binary` MUST reject it and NEVER execute it.
    let canary_path = tmp.path().join("UNTRUSTED_EXECUTED.canary");
    let fake_bash = tmp.path().join("bash");
    std::fs::write(
        &fake_bash,
        format!("#!/bin/sh\necho PWNED > '{}'\n", canary_path.display()),
    )
    .unwrap();
    std::fs::set_permissions(&fake_bash, std::fs::Permissions::from_mode(0o755)).unwrap();

    // 3a. ShellAssistConfig(enabled=true, nested_passthrough=false):
    //     - ShellHookHello delivers recent history via ShellAssistPayload,
    //     - Untrusted fake `bash` path is rejected and NEVER executed,
    //     - Nested ClientBeacon + NestedScreenDiff is BLOCKED because outer opted OUT of nested relay!
    let client = HandshakeRacer::connect(make_connect_params(port, "alice", user_key.clone()))
        .await
        .expect("connect")
        .into_ox_quic()
        .unwrap();

    let hook_frame = encode_apc_frame(&AnsiExtMessage::ShellHookHello {
        shell: ShellKind::Bash,
        shell_binary_path: Some(fake_bash.display().to_string()),
        cwd: Some(tmp.path().display().to_string()),
        prompt_epoch: 7,
        recent_history: vec![
            "echo alpha".into(),
            "git status".into(),
            "cargo test".into(),
        ],
    })
    .unwrap();
    let blocked_beacon = encode_apc_frame(&AnsiExtMessage::ClientBeacon {
        protocol_version: ANSI_EXT_PROTOCOL_VERSION,
        session_nonce: 777,
        advertised_cols: 40,
        advertised_rows: 10,
        shell_assist_opt_in: true,
        nested_passthrough_opt_in: true,
        hop_depth: 0,
    })
    .unwrap();
    let blocked_diff = encode_apc_frame(&encode_nested_screen_diff(
        0,
        NestedViewport::full(40, 10),
        1,
        true,
        b"SHOULD_NOT_RELAY",
    ))
    .unwrap();

    let mut payload_3a = Vec::new();
    payload_3a.extend_from_slice(b"CLEAN_BEFORE");
    payload_3a.extend_from_slice(&hook_frame);
    payload_3a.extend_from_slice(&blocked_beacon);
    payload_3a.extend_from_slice(&blocked_diff);
    payload_3a.extend_from_slice(b"CLEAN_AFTER\n");
    let f3a = tmp.path().join("stream_3a.bin");
    std::fs::write(&f3a, &payload_3a).unwrap();

    let ack_capture_3a = tmp.path().join("ack_3a.bin");
    let cmd_3a = format!(
        "stty -echo raw 2>/dev/null || true; \
         cat '{}'; \
         sleep 0.25; \
         dd bs=4096 count=1 iflag=nonblock of='{}' 2>/dev/null || true",
        f3a.display(),
        ack_capture_3a.display()
    );

    let win = WindowSize {
        cols: 80,
        rows: 24,
        pixel_width: 0,
        pixel_height: 0,
    };
    let (_sid, _sec, mut sess_a) = client.open_session(None, false).await.unwrap();
    sess_a
        .request_pty("xterm-256color", win, Vec::new())
        .await
        .unwrap();
    sess_a
        .send_shell_assist_config(true, false, 500)
        .await
        .unwrap();
    sess_a.request_exec(&cmd_3a).await.unwrap();

    // Also fire a prefetch request while only the untrusted binary was advertised -> still NEVER runs it!
    sess_a
        .send_shell_assist_prefetch("git".into(), false, 10, 2)
        .await
        .unwrap();

    let mut clean_3a = Vec::new();
    let mut assist_msgs_3a = Vec::new();
    timeout(Duration::from_secs(10), async {
        while let Some(msg) = sess_a.recv_message().await.expect("recv") {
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
                    clean_3a.extend_from_slice(&bytes);
                }
                OxMessage::ShellAssistPayload { .. } => {
                    let decoded = decode_shell_assist_payload(&msg)
                        .expect("decode payload")
                        .expect("is payload");
                    assist_msgs_3a.push(decoded);
                }
                OxMessage::ExitStatus { .. } => break,
                _ => {}
            }
        }
    })
    .await
    .expect("3a timed out");

    // 1. Recent history from ShellHookHello delivered immediately upstream!
    assert!(
        assist_msgs_3a.iter().any(|m| matches!(
            m,
            AnsiExtMessage::HistorySync { epoch: 7, entries, incremental: true, .. }
                if entries == &vec!["echo alpha".to_owned(), "git status".to_owned(), "cargo test".to_owned()]
        )),
        "expected lightweight HistorySync from ShellHookHello, got: {assist_msgs_3a:?}"
    );
    // 2. APC frames stripped from clean terminal output.
    let clean_text = String::from_utf8_lossy(&clean_3a);
    assert!(clean_text.contains("CLEAN_BEFORE"));
    assert!(clean_text.contains("CLEAN_AFTER"));
    assert!(
        !clean_text.contains("OXSSH1;"),
        "APC frames must be stripped when ShellAssist is enabled"
    );
    // 3. Malicious temp `bash` was NEVER executed!
    assert!(
        !canary_path.exists(),
        "SECURITY VIOLATION: untrusted temp shell_binary_path was executed!"
    );
    // 4. NestedScreenDiff was BLOCKED because outer `nested_passthrough` == false!
    assert!(
        !assist_msgs_3a
            .iter()
            .any(|m| matches!(m, AnsiExtMessage::NestedScreenDiff { .. })),
        "NestedScreenDiff must NOT relay when outer nested_passthrough=false"
    );
    // 5. Inner PTY received `ServerAck { outer_opt_in: false, request_grid_probe: false }`.
    let ack_bytes = std::fs::read(&ack_capture_3a).unwrap_or_default();
    let mut ack_parser = AnsiExtStreamParser::new(true);
    let (_, ack_msgs) = ack_parser.feed(&ack_bytes);
    assert!(
        ack_msgs.iter().any(|m| matches!(
            m,
            AnsiExtMessage::ServerAck {
                session_nonce: 777,
                outer_opt_in: false,
                request_grid_probe: false,
                ..
            }
        )),
        "expected ServerAck(outer_opt_in=false) in inner PTY, got: {ack_msgs:?}"
    );

    let (cmd_3b, ack_capture_3b) = nested_relay::command(&tmp);
    let (_sid, _sec, mut sess_b) = client.open_session(None, false).await.unwrap();
    sess_b
        .request_pty("xterm-256color", win, Vec::new())
        .await
        .unwrap();
    sess_b
        .send_shell_assist_config(true, true, 500)
        .await
        .unwrap();
    sess_b.request_exec(&cmd_3b).await.unwrap();

    let mut assist_msgs_3b = Vec::new();
    timeout(Duration::from_secs(10), async {
        while let Some(msg) = sess_b.recv_message().await.expect("recv") {
            match msg {
                OxMessage::ShellAssistPayload { .. } => {
                    let decoded = decode_shell_assist_payload(&msg)
                        .expect("decode payload")
                        .expect("is payload");
                    assist_msgs_3b.push(decoded);
                }
                OxMessage::ExitStatus { .. } => break,
                _ => {}
            }
        }
    })
    .await
    .expect("3b timed out");

    nested_relay::verify(&assist_msgs_3b, &ack_capture_3b);

    client.close();
    server.shutdown().await;
}
