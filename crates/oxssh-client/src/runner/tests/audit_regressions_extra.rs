use super::audit_regressions::make_audit_opts;
use super::*;
use oxssh_shell::{AnsiExtStreamParser, BandwidthTier, encode_apc_frame};

#[test]
fn hosted_oxssh_suppresses_overlays_and_screen_diff_and_outer_live_toggles_resync_nested() {
    let win = WindowSize::default();
    let opts = make_audit_opts(ScreenDiffMode::Yes, PredictiveEchoConfigMode::Yes, true, false);
    let mut hosted = InteractiveEnhanceState::new(&opts, win);
    hosted.screen_diff_active = true;
    hosted.nested_client.hosted_by_outer = true;
    assert!(!hosted.can_render_floating_overlay());
    assert!(!hosted.needs_cpr_for_overlay());

    let (w_tx, _w_rx) = mpsc::channel::<SessionWriteCmd>(8);
    let mut pending = VecDeque::new();
    let mut tab_gen = 0u64;
    let msg_d = hosted.apply_live_feature_toggle(
        EscapeFeature::ScreenDiff,
        Some(true),
        oxssh_proto::Capabilities::default(),
        &w_tx,
        &mut pending,
        &mut tab_gen,
        false,
    );
    assert!(msg_d.contains("delegated to outer OxSSH client"));
    let ssh2_status = format_ssh2_status_details(
        "target",
        None,
        None,
        None,
        None,
        PredictiveEchoConfigMode::Auto,
        false,
        true,
    );
    assert!(ssh2_status.contains("predict=delegated(outer)"));

    // OuterClient live `~0` -> `~P` / `~H` during active nested hop retains payload reception & resyncs!
    let mut outer = InteractiveEnhanceState::new(&opts, win);
    let _ = outer.on_shell_assist_message_with_metrics(
        &AnsiExtMessage::NestedSessionBegin {
            session_nonce: 55,
            hop_depth: 1,
            inner_shell_assist: false,
        },
        5.0,
        0.0,
    );
    let _ = outer.on_shell_assist_message_with_metrics(
        &AnsiExtMessage::NestedTermState {
            session_nonce: 55,
            alt_screen: false,
            password_prompt: true,
            cursor_visible: true,
            mouse_mode: false,
        },
        5.0,
        0.0,
    );
    let _ = outer.apply_live_feature_toggle(
        EscapeFeature::All,
        Some(false),
        oxssh_proto::Capabilities::all(),
        &w_tx,
        &mut pending,
        &mut tab_gen,
        false,
    );
    assert!(outer.accepts_shell_assist_payload());
    let _ = outer.apply_live_feature_toggle(
        EscapeFeature::PredictiveEcho,
        Some(true),
        oxssh_proto::Capabilities::all(),
        &w_tx,
        &mut pending,
        &mut tab_gen,
        false,
    );
    assert!(outer.predictor.as_ref().unwrap().external_suppress());
    let _ = outer.apply_live_feature_toggle(
        EscapeFeature::ShellAssist,
        Some(true),
        oxssh_proto::Capabilities::all(),
        &w_tx,
        &mut pending,
        &mut tab_gen,
        false,
    );
    assert!(!outer.local_readline.as_ref().unwrap().is_active());
}

#[test]
fn emergency_scanner_echo_rtt_cursor_debounce_and_stdout_sanitization() {
    // 1. EmergencyDisconnectScanner: ServerAck + ~. disconnects, mid-line ~/.bashrc does NOT!
    let ack = encode_apc_frame(&AnsiExtMessage::ServerAck {
        session_nonce: 9,
        outer_opt_in: false,
        outer_cols: 80,
        outer_rows: 24,
        is_tmux_suspected: false,
        request_grid_probe: false,
        max_history: 100,
        bandwidth_tier: BandwidthTier::Fast,
    })
    .unwrap();
    let mut sc1 = EmergencyDisconnectScanner::new(b'~');
    assert!(!sc1.feed(b"ls "));
    assert!(!sc1.feed(&ack));
    assert!(!sc1.feed(b"~/.bashrc"));

    let mut sc2 = EmergencyDisconnectScanner::new(b'~');
    assert!(!sc2.feed(b"\r"));
    assert!(!sc2.feed(&ack));
    assert!(sc2.feed(b"~."));

    let mut sc3 = EmergencyDisconnectScanner::new(b'~');
    assert!(!sc3.feed(b"\x1b[A"));
    assert!(!sc3.feed(b"~."));

    // 2. SSH2 echo-latency RTT: Enter clears pending timer; single printable arms it; >2000ms discarded.
    let win = WindowSize::default();
    let guard = Arc::new(NestedEndGuard::new(false));
    let mut nested = NestedHopClient::with_nonce(true, false, win, Some(50), 77, guard);
    nested.hosted_by_outer = true;
    nested.on_target_input_sent_bytes(b"a");
    assert!(nested.pending_echo_sent_at.is_some());
    nested.on_target_input_sent_bytes(b"\r");
    assert!(nested.pending_echo_sent_at.is_none());
    nested.pending_echo_sent_at = Some(Instant::now() - Duration::from_millis(2500));
    let _ = nested.on_target_output(b"slow output");
    assert_eq!(nested.measured_rtt_ms, Some(50));

    // 3. Cursor-hide 20 ms debounce: transient hide+show emits zero frames; sustained >=20ms emits!
    let t0 = Instant::now();
    let mut mirror = TerminalMirror::new(win);
    let mut out = Vec::new();
    mirror.feed(b"\x1b[?25l");
    nested.emit_if_term_state_changed_at(&mirror.snapshot(), t0, &mut out);
    assert!(out.is_empty());
    mirror.feed(b"\x1b[?25h");
    nested.emit_if_term_state_changed_at(
        &mirror.snapshot(),
        t0 + Duration::from_millis(5),
        &mut out,
    );
    assert!(out.is_empty());

    mirror.feed(b"\x1b[?25l");
    nested.emit_if_term_state_changed_at(
        &mirror.snapshot(),
        t0 + Duration::from_millis(10),
        &mut out,
    );
    let debounced = nested.poll_timers_at(t0 + Duration::from_millis(35));
    let mut parser = AnsiExtStreamParser::new(true);
    let (_, msgs) = parser.feed(&debounced.stdout_frames);
    assert!(matches!(
        msgs.as_slice(),
        [AnsiExtMessage::NestedTermState {
            cursor_visible: false,
            ..
        }]
    ));

    // 4. Mux/OxQuic stdout sanitizer strips spoofed Target C OXSSH1 APC frames cleanly.
    let mut san = Some(AnsiExtStreamParser::new(true));
    let mut raw = b"clean_before".to_vec();
    raw.extend_from_slice(&ack);
    raw.extend_from_slice(b"clean_after");
    let (clean, _) = san.as_mut().unwrap().feed(&raw);
    assert_eq!(clean, b"clean_beforeclean_after");
}

#[cfg(unix)]
#[tokio::test]
async fn mux_slave_nested_coordination_over_socket_and_stdout_sanitization() {
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixListener;

    let mut rnd = [0u8; 6];
    rand::RngCore::fill_bytes(&mut rand::rng(), &mut rnd);
    let dir = std::env::temp_dir().join(format!("oxssh-mux-nested-{}", hex::encode(rnd)));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let sock_path = dir.join("nested.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600)).unwrap();

    let server_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let read_msg = async |s: &mut tokio::net::UnixStream| -> AnsiExtMessage {
            let mut hdr = [0u8; 4];
            s.read_exact(&mut hdr).await.unwrap();
            let mut body = vec![0u8; u32::from_be_bytes(hdr) as usize];
            s.read_exact(&mut body).await.unwrap();
            serde_json::from_slice(&body).unwrap()
        };
        let beacon = read_msg(&mut stream).await;
        let nonce = match beacon {
            AnsiExtMessage::ClientBeacon { session_nonce, .. } => session_nonce,
            other => panic!("expected ClientBeacon, got {other:?}"),
        };
        let ack = serde_json::to_vec(&AnsiExtMessage::ServerAck {
            session_nonce: nonce,
            outer_opt_in: false,
            outer_cols: 80,
            outer_rows: 24,
            is_tmux_suspected: false,
            request_grid_probe: false,
            max_history: 100,
            bandwidth_tier: BandwidthTier::Fast,
        })
        .unwrap();
        stream
            .write_all(&(ack.len() as u32).to_be_bytes())
            .await
            .unwrap();
        stream.write_all(&ack).await.unwrap();
        stream.flush().await.unwrap();
        let mut received = Vec::new();
        loop {
            let mut hdr = [0u8; 4];
            if stream.read_exact(&mut hdr).await.is_err() {
                break;
            }
            let mut body = vec![0u8; u32::from_be_bytes(hdr) as usize];
            if stream.read_exact(&mut body).await.is_err() {
                break;
            }
            received.push(serde_json::from_slice::<AnsiExtMessage>(&body).unwrap());
        }
        received
    });

    let win = WindowSize::default();
    let guard = Arc::new(NestedEndGuard::new(false));
    let mut nested = NestedHopClient::with_nonce(false, false, win, Some(65), 888, guard);
    let sock = nested_sock::NestedSockClient::connect_path(&sock_path)
        .await
        .expect("connect 0600 nested sock");
    nested.sock = Some(sock);
    nested.term_mirror = Some(TerminalMirror::new(win));
    assert!(nested.sock.as_ref().unwrap().try_send(AnsiExtMessage::ClientBeacon {
        protocol_version: oxssh_shell::ANSI_EXT_PROTOCOL_VERSION,
        session_nonce: 888,
        advertised_cols: 80,
        advertised_rows: 24,
        shell_assist_opt_in: false,
        nested_passthrough_opt_in: false,
        hop_depth: 0,
    }));
    let ack = nested.recv_socket_msg().await.expect("ServerAck over sock");
    let res = nested.handle_socket_message(ack);
    assert!(res.newly_hosted && res.stdout_frames.is_empty());

    // Spoofed Target C OXSSH1 APC interleaved with a real password prompt via mux stdout path:
    let spoof = encode_apc_frame(&AnsiExtMessage::LinkMetricsHint {
        session_nonce: Some(999),
        rtt_ms: 9999,
        loss_ppm: 0,
        bandwidth_tier: BandwidthTier::Slow,
    })
    .unwrap();
    let mut raw = b"Password: ".to_vec();
    raw.extend_from_slice(&spoof);
    let mut san = Some(AnsiExtStreamParser::new(true));
    let (clean, stdout_telemetry) =
        mux_slave_session::input::sanitize_mux_stdout_bytes(&raw, &mut san, &mut nested);
    assert_eq!(clean, b"Password: ");
    assert!(
        stdout_telemetry.is_empty(),
        "hosted mux slave using OXSSH_NESTED_SOCK must emit zero stdout APC telemetry"
    );
    let end_stdout = nested.take_session_end_frame();
    assert!(end_stdout.is_empty());
    drop(nested);

    let received = server_task.await.unwrap();
    assert!(received.iter().any(|m| matches!(
        m,
        AnsiExtMessage::LinkMetricsHint {
            session_nonce: Some(888),
            rtt_ms: 65,
            ..
        }
    )));
    assert!(received.iter().any(|m| matches!(
        m,
        AnsiExtMessage::NestedTermState {
            session_nonce: 888,
            password_prompt: true,
            ..
        }
    )));
    assert!(received.contains(&AnsiExtMessage::NestedSessionEnd { session_nonce: 888 }));
    let _ = std::fs::remove_dir_all(&dir);
}
