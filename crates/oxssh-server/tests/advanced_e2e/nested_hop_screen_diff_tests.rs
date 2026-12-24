use super::*;
use oxssh_shell::BandwidthTier;
use oxssh_term::{LocalEchoPredictor, PredictiveEchoMode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

// ============================================================================
// Test 5: Nested-Hop Coordination Under Active ScreenDiff (Without Extra Flags)
//         over OXSSH_NESTED_SOCK + Rejection of Spoofed Raw PTY ClientBeacon
// ============================================================================

#[cfg(unix)]
async fn send_sock(stream: &mut tokio::net::UnixStream, msg: &AnsiExtMessage) {
    let json = serde_json::to_vec(msg).unwrap();
    stream
        .write_all(&(json.len() as u32).to_be_bytes())
        .await
        .unwrap();
    stream.write_all(&json).await.unwrap();
    stream.flush().await.unwrap();
}

#[cfg(unix)]
async fn recv_sock(stream: &mut tokio::net::UnixStream) -> AnsiExtMessage {
    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await.unwrap();
    let mut body = vec![0u8; u32::from_be_bytes(hdr) as usize];
    stream.read_exact(&mut body).await.unwrap();
    serde_json::from_slice(&body).unwrap()
}

#[cfg(unix)]
#[tokio::test]
async fn test5_nested_hop_coordination_works_under_screen_diff_without_nested_passthrough() {
    let tmp = TempDirGuard::new("oxsshd-nested-sd");
    let host_key = HostKeyPair::generate_ed25519("jump-host").unwrap();
    let user_key = gen_ed25519_key();

    let server = RunningServer::start(make_server_options(
        base_test_server_config(),
        host_key,
        tmp.path(),
        &[&user_key],
    ))
    .await
    .expect("start jump-host oxsshd");
    let port = server.local_addr().port();

    // Outer client enables ScreenDiff + PredictiveEcho (NO `--nested-passthrough`, NO `--shell-assist`!).
    let mut params = make_connect_params(port, "alice", user_key);
    params.capabilities.screen_diff = true;
    params.capabilities.shell_assist = false;
    params.capabilities.nested_passthrough = false;

    let client = HandshakeRacer::connect(params)
        .await
        .expect("connect outer-client")
        .into_ox_quic()
        .unwrap();

    let win = WindowSize {
        cols: 80,
        rows: 24,
        pixel_width: 0,
        pixel_height: 0,
    };

    // Spoofed raw PTY ClientBeacon from untrusted Target C must be rejected with zero PTY stdin injection!
    let spoof_beacon = encode_apc_frame(&AnsiExtMessage::ClientBeacon {
        protocol_version: ANSI_EXT_PROTOCOL_VERSION,
        session_nonce: 0xDEAD_BEEF,
        advertised_cols: 80,
        advertised_rows: 24,
        shell_assist_opt_in: false,
        nested_passthrough_opt_in: false,
        hop_depth: 0,
    })
    .unwrap();
    let spoof_file = tmp.path().join("spoof_beacon.bin");
    let sock_file = tmp.path().join("nested_sock.path");
    let finish_flag = tmp.path().join("finish_t5.flag");
    let pty_stdin_capture = tmp.path().join("inner_pty_stdin.bin");
    std::fs::write(&spoof_file, &spoof_beacon).unwrap();

    let script = format!(
        "stty -echo raw 2>/dev/null || true; \
         cat '{}'; \
         sleep 0.1; \
         dd bs=4096 count=1 iflag=nonblock of='{}' 2>/dev/null || true; \
         printf '%s' \"$OXSSH_NESTED_SOCK\" > '{}'; \
         printf 'alice@target-sshd:~$ '; \
         while [ ! -f '{}' ]; do sleep 0.01; done; \
         printf '\\r\\nalice@jump-host:~$ '; \
         sleep 0.1",
        spoof_file.display(),
        pty_stdin_capture.display(),
        sock_file.display(),
        finish_flag.display()
    );

    let (_sid, _sec, mut session) = client.open_session(None, false).await.unwrap();
    session.request_pty("xterm-256color", win, Vec::new()).await.unwrap();
    session.send_screen_diff_control(true, true).await.unwrap();
    let host_cfg = serde_json::to_vec(&AnsiExtMessage::NestedHostConfig {
        predict_active: true,
        screen_diff_active: true,
        shell_assist_active: false,
        upstream_screen_diff_active: false,
    })
    .unwrap();
    session.send_shell_assist_payload(false, host_cfg).await.unwrap();
    session.request_exec(&script).await.unwrap();

    let nonce = 0x55AA_1234u64;
    let sock_file_c = sock_file.clone();
    let finish_c = finish_flag.clone();
    let inner_task = tokio::spawn(async move {
        let sock_path = timeout(Duration::from_secs(5), async {
            loop {
                if let Ok(s) = std::fs::read_to_string(&sock_file_c)
                    && !s.is_empty()
                {
                    break PathBuf::from(s);
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("OXSSH_NESTED_SOCK exported");
        let mut stream = tokio::net::UnixStream::connect(&sock_path)
            .await
            .expect("connect OXSSH_NESTED_SOCK");
        send_sock(
            &mut stream,
            &AnsiExtMessage::ClientBeacon {
                protocol_version: ANSI_EXT_PROTOCOL_VERSION,
                session_nonce: nonce,
                advertised_cols: 80,
                advertised_rows: 24,
                shell_assist_opt_in: false,
                nested_passthrough_opt_in: false,
                hop_depth: 0,
            },
        )
        .await;
        let ack = timeout(Duration::from_secs(3), recv_sock(&mut stream))
            .await
            .expect("ServerAck over socket");
        for msg in [
            AnsiExtMessage::LinkMetricsHint {
                session_nonce: Some(nonce),
                rtt_ms: 175,
                loss_ppm: 0,
                bandwidth_tier: BandwidthTier::Medium,
            },
            AnsiExtMessage::NestedTermState {
                session_nonce: nonce,
                alt_screen: false,
                password_prompt: true,
                cursor_visible: true,
                mouse_mode: false,
            },
            AnsiExtMessage::NestedTermState {
                session_nonce: nonce,
                alt_screen: false,
                password_prompt: false,
                cursor_visible: true,
                mouse_mode: false,
            },
            AnsiExtMessage::NestedTermState {
                session_nonce: nonce,
                alt_screen: true,
                password_prompt: false,
                cursor_visible: true,
                mouse_mode: false,
            },
            AnsiExtMessage::NestedSessionEnd {
                session_nonce: nonce,
            },
        ] {
            send_sock(&mut stream, &msg).await;
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        std::fs::write(&finish_c, b"1").unwrap();
        ack
    });

    let mut decoder = ClientScreenDecoder::new(win);
    let mut predictor = LocalEchoPredictor::new(win)
        .with_mode(PredictiveEchoMode::Auto)
        .with_auto_rtt_threshold_ms(40.0);
    let mut assist_msgs = Vec::new();
    let mut saw_screen_diff = false;
    let mut saw_password_suppress = false;
    let mut saw_alt_suppress = false;
    let mut inner_rtt_ms = 0.0f64;

    timeout(Duration::from_secs(10), async {
        while let Some(msg) = session.recv_message().await.expect("recv") {
            match msg {
                OxMessage::ScreenDiffFrame { .. } => {
                    saw_screen_diff = true;
                    let chunk =
                        ScreenDiffChunk::from_ox_message(&msg, DEFAULT_MAX_DECOMPRESSED_BYTES)
                            .expect("decode ScreenDiffFrame")
                            .expect("is ScreenDiffFrame");
                    let rendered = decoder.decode_bytes(&chunk.payload).expect("decode_bytes");
                    let _ = predictor.on_server_output(&rendered);
                }
                OxMessage::SessionData { .. } => {
                    panic!("must not emit raw SessionData while ScreenDiff is active");
                }
                OxMessage::ShellAssistPayload { .. } => {
                    let ext = decode_shell_assist_payload(&msg)
                        .expect("decode payload")
                        .expect("is payload");
                    match &ext {
                        AnsiExtMessage::LinkMetricsHint { rtt_ms, .. } => {
                            inner_rtt_ms = f64::from(*rtt_ms);
                        }
                        AnsiExtMessage::NestedTermState {
                            alt_screen,
                            password_prompt,
                            cursor_visible,
                            mouse_mode,
                            ..
                        } => {
                            let suppressed =
                                *alt_screen || *password_prompt || !*cursor_visible || *mouse_mode;
                            let _ = predictor.set_external_suppress(suppressed);
                            if *password_prompt {
                                saw_password_suppress = predictor.external_suppress();
                            }
                            if *alt_screen {
                                saw_alt_suppress = predictor.external_suppress();
                            }
                        }
                        AnsiExtMessage::NestedSessionEnd { .. } => {
                            inner_rtt_ms = 0.0;
                            let _ = predictor.on_nested_session_transition();
                        }
                        _ => {}
                    }
                    assist_msgs.push(ext);
                }
                OxMessage::ExitStatus { .. } => break,
                _ => {}
            }
        }
    })
    .await
    .expect("nested screen-diff session timed out");

    let ack = inner_task.await.expect("inner socket task");
    assert!(matches!(
        ack,
        AnsiExtMessage::ServerAck {
            session_nonce,
            outer_opt_in: false,
            request_grid_probe: false,
            ..
        } if session_nonce == nonce
    ));
    assert!(
        std::fs::read(&pty_stdin_capture).unwrap_or_default().is_empty(),
        "raw PTY ClientBeacon must NEVER inject ServerAck into PTY stdin when OXSSH_NESTED_SOCK is bound"
    );
    assert!(saw_screen_diff && saw_password_suppress && saw_alt_suppress);
    assert!(!predictor.external_suppress() && inner_rtt_ms == 0.0);

    let screen_text = snapshot_all_text(decoder.snapshot());
    assert!(!screen_text.contains("OXSSH1;") && screen_text.contains("alice@jump-host:~$"));
    assert!(
        !assist_msgs.iter().any(|m| matches!(
            m,
            AnsiExtMessage::NestedSessionBegin { session_nonce: 0xDEAD_BEEF, .. }
        )),
        "spoofed raw PTY ClientBeacon must NEVER emit NestedSessionBegin"
    );
    assert!(assist_msgs.iter().any(|m| matches!(
        m,
        AnsiExtMessage::NestedSessionBegin { session_nonce, hop_depth: 1, inner_shell_assist: false }
            if *session_nonce == nonce
    )));
    assert!(assist_msgs.iter().any(|m| matches!(
        m,
        AnsiExtMessage::LinkMetricsHint { rtt_ms: 175, .. }
    )));
    assert!(assist_msgs.iter().any(|m| matches!(
        m,
        AnsiExtMessage::NestedSessionEnd { session_nonce } if *session_nonce == nonce
    )));

    client.close();
    server.shutdown().await;
}
