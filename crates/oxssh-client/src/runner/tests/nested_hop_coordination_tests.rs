use super::*;
use oxssh_shell::{AnsiExtStreamParser, BandwidthTier, ShellKind, encode_apc_frame};

fn interactive_opts(
    screen_diff: ScreenDiffMode,
    predictive_echo: PredictiveEchoConfigMode,
    shell_assist: bool,
    nested_terminal_passthrough: bool,
) -> PrimarySessionOptions {
    PrimarySessionOptions {
        command: None,
        is_subsystem: false,
        allocate_pty: true,
        stdin_null: false,
        escape_char: EscapeChar::default(),
        obscure_keystroke_timing: ObscureKeystrokeTiming::No,
        env_vars: Vec::new(),
        forward_agent: false,
        x11: None,
        persist_session: true,
        attach_name: None,
        saved_attach: None,
        zero_rtt: false,
        host: "jump-host".into(),
        quic_port: 22,
        screen_diff,
        predictive_echo,
        predict_underline: true,
        predict_threshold_ms: 40,
        shell_assist,
        shell_assist_max_history: 1000,
        nested_terminal_passthrough,
        tcp_companion: TcpCompanionMode::No,
    }
}

#[test]
fn inner_hop_suppresses_local_predictor_and_relays_metrics_and_term_state_when_hosted() {
    let win = WindowSize::default();
    let end_guard = Arc::new(NestedEndGuard::new(false));
    let mut nested = NestedHopClient::with_nonce(true, false, win, Some(150), 9001, Arc::clone(&end_guard));

    let beacon_bytes = nested.emit_beacon_frame(win, false, false);
    assert!(!beacon_bytes.is_empty());
    assert!(nested.should_defer_local_predict());

    let mut parser = AnsiExtStreamParser::new(true);
    let (clean, msgs) = parser.feed(&beacon_bytes);
    assert!(clean.is_empty());
    assert!(matches!(
        msgs.as_slice(),
        [AnsiExtMessage::ClientBeacon {
            session_nonce: 9001,
            shell_assist_opt_in: false,
            nested_passthrough_opt_in: false,
            ..
        }]
    ));

    // Jump-host `oxsshd` replies with `ServerAck` interleaved with user typing.
    let ack = encode_apc_frame(&AnsiExtMessage::ServerAck {
        session_nonce: 9001,
        outer_opt_in: false,
        outer_cols: 80,
        outer_rows: 24,
        is_tmux_suspected: false,
        request_grid_probe: false,
        max_history: 500,
        bandwidth_tier: BandwidthTier::Fast,
    })
    .unwrap();
    let mut stdin_chunk = Vec::new();
    stdin_chunk.extend_from_slice(&ack);
    stdin_chunk.extend_from_slice(b"ls");

    let filtered = nested.filter_stdin(&stdin_chunk);
    assert_eq!(filtered.clean_bytes, b"ls");
    assert!(filtered.newly_hosted);
    assert!(filtered.consumed_control_frame);
    assert!(nested.is_hosted());
    assert!(nested.should_defer_local_predict());

    // Initial target RTT is emitted immediately as `LinkMetricsHint`.
    let (_, ack_out_msgs) = parser.feed(&filtered.stdout_frames);
    assert!(ack_out_msgs.iter().any(|m| matches!(
        m,
        AnsiExtMessage::LinkMetricsHint { rtt_ms: 150, .. }
    )));

    // Target password prompt -> `NestedTermState { password_prompt: true }`.
    let pw_frame = nested.on_target_output(b"Password: ");
    let (_, pw_msgs) = parser.feed(&pw_frame);
    assert_eq!(
        pw_msgs,
        vec![AnsiExtMessage::NestedTermState {
            session_nonce: 9001,
            alt_screen: false,
            password_prompt: true,
            cursor_visible: true,
            mouse_mode: false,
        }]
    );

    // Leaving password prompt back to shell prompt clears `password_prompt`.
    let shell_frame = nested.on_target_output(b"\r\nalice@target-sshd:~$ ");
    let (_, shell_msgs) = parser.feed(&shell_frame);
    assert_eq!(
        shell_msgs,
        vec![AnsiExtMessage::NestedTermState {
            session_nonce: 9001,
            alt_screen: false,
            password_prompt: false,
            cursor_visible: true,
            mouse_mode: false,
        }]
    );

    // Entering and leaving alt-screen (e.g. vim/htop on target) relays `alt_screen`.
    let alt_on = nested.on_target_output(b"\x1b[?1049h");
    let (_, alt_on_msgs) = parser.feed(&alt_on);
    assert!(matches!(
        alt_on_msgs.as_slice(),
        [AnsiExtMessage::NestedTermState {
            session_nonce: 9001,
            alt_screen: true,
            ..
        }]
    ));
    let alt_off = nested.on_target_output(b"\x1b[?1049l");
    let (_, alt_off_msgs) = parser.feed(&alt_off);
    assert!(matches!(
        alt_off_msgs.as_slice(),
        [AnsiExtMessage::NestedTermState {
            session_nonce: 9001,
            alt_screen: false,
            ..
        }]
    ));

    // Session exit emits `NestedSessionEnd` exactly once via atomic `NestedEndGuard`.
    let end_frame = nested.take_session_end_frame();
    let (_, end_msgs) = parser.feed(&end_frame);
    assert_eq!(
        end_msgs,
        vec![AnsiExtMessage::NestedSessionEnd {
            session_nonce: 9001,
        }]
    );
    assert!(end_guard.take_end_frame().is_empty());

    // On InteractiveEnhanceState, `apply_nested_host_detected` disables local predict & readline
    // and blocks live `~P` re-enabling on the intermediate jump host.
    let opts = interactive_opts(ScreenDiffMode::Yes, PredictiveEchoConfigMode::Yes, true, false);
    let mut enhance = InteractiveEnhanceState::new(&opts, win);
    enhance.nested_client = nested;
    let trans = enhance.apply_nested_host_detected().unwrap();
    assert!(trans.disable_screen_diff);
    assert!(trans.disable_shell_assist);
    assert!(trans.send_nested_host_config);
    assert!(enhance.predictor.is_none());
    assert!(enhance.local_readline.is_none());
    assert!(!enhance.screen_diff_active);
    assert!(enhance.status_summary().contains("predict=delegated(outer)"));
    assert!(enhance.status_summary().contains("screen-diff=delegated(outer)"));

    let (writer_tx, _writer_rx) = mpsc::channel::<SessionWriteCmd>(8);
    let mut pending = VecDeque::new();
    let mut tab_gen = 0u64;
    let reply = enhance.apply_live_feature_toggle(
        EscapeFeature::PredictiveEcho,
        Some(true),
        oxssh_proto::Capabilities::default(),
        &writer_tx,
        &mut pending,
        &mut tab_gen,
        false,
    );
    assert!(reply.contains("delegated to outer OxSSH client"));
    assert!(enhance.predictor.is_none());
}

#[test]
fn non_nested_client_keeps_local_predictor_and_emits_no_telemetry_without_server_ack() {
    let win = WindowSize::default();
    let end_guard = Arc::new(NestedEndGuard::new(false));
    let mut nested = NestedHopClient::with_nonce(true, false, win, Some(90), 555, Arc::clone(&end_guard));
    let _ = nested.emit_beacon_frame(win, false, false);
    // Simulate grace window elapsed without receiving any `ServerAck`.
    nested.beacon_sent_at = Some(Instant::now() - Duration::from_millis(NESTED_ACK_GRACE_MS + 10));

    assert!(!nested.is_hosted());
    assert!(!nested.should_defer_local_predict());
    assert!(nested.on_target_output(b"Password: ").is_empty());
    assert!(nested.on_target_output(b"\x1b[?1049h").is_empty());
    assert!(nested.on_transport_metrics(120, 0).is_empty());
    assert!(nested.take_session_end_frame().is_empty());
}

#[test]
fn outer_client_combines_end_to_end_rtt_suppresses_on_target_modes_and_restores_on_exit() {
    let win = WindowSize::default();
    let opts = interactive_opts(ScreenDiffMode::Yes, PredictiveEchoConfigMode::Auto, true, false);
    let mut outer = InteractiveEnhanceState::new(&opts, win);
    outer.screen_diff_active = true;
    assert!(outer.accepts_shell_assist_payload());
    assert!(outer.has_any_interactive_enhancement());
    assert_eq!(outer.effective_predict_metrics(5.0, 0.0), (5.0, 0.0));

    // Jump host initially confirms its own interactive bash shell.
    let _ = outer
        .on_shell_assist_message_with_metrics(
            &AnsiExtMessage::ShellAssistStatus {
                active: true,
                shell: ShellKind::Bash,
            },
            5.0,
            0.0,
        )
        .unwrap();
    assert!(outer.local_readline.as_ref().unwrap().is_active());

    // Inner `oxssh` starts an SSHv2 session -> outer suspends jump-host LocalReadline.
    let _ = outer
        .on_shell_assist_message_with_metrics(
            &AnsiExtMessage::NestedSessionBegin {
                session_nonce: 77,
                hop_depth: 1,
                inner_shell_assist: false,
            },
            5.0,
            0.0,
        )
        .unwrap();
    assert!(!outer.local_readline.as_ref().unwrap().is_active());

    // Inner hop reports 160ms target RTT -> outer combines 5ms + 160ms = 165ms >= 40ms threshold!
    let _ = outer
        .on_shell_assist_message_with_metrics(
            &AnsiExtMessage::LinkMetricsHint {
                session_nonce: Some(77),
                rtt_ms: 160,
                loss_ppm: 0,
                bandwidth_tier: BandwidthTier::Medium,
            },
            5.0,
            0.0,
        )
        .unwrap();
    assert_eq!(outer.effective_predict_metrics(5.0, 0.0), (165.0, 0.0));

    // Target prompt echoed -> confirm epoch and verify outer predicts locally at 0ms latency!
    let pred = outer.predictor.as_mut().unwrap();
    let _ = pred.on_server_output_at(b"alice@target-sshd:~$ ", 0);
    let (eff_srtt, eff_loss) = outer.effective_predict_metrics(5.0, 0.0);
    let _ = outer
        .predictor
        .as_mut()
        .unwrap()
        .on_user_input_at(1, b"l", eff_srtt, eff_loss, 10);
    let _ = outer.predictor.as_mut().unwrap().on_server_output_at(b"l", 175);
    let speculative = outer
        .predictor
        .as_mut()
        .unwrap()
        .on_user_input_at(2, b"s", eff_srtt, eff_loss, 180);
    assert!(
        !speculative.is_empty(),
        "outer client must predict locally using combined outer+inner RTT"
    );

    // Relayed target password prompt immediately suppresses outer local predictor.
    let _ = outer
        .on_shell_assist_message_with_metrics(
            &AnsiExtMessage::NestedTermState {
                session_nonce: 77,
                alt_screen: false,
                password_prompt: true,
                cursor_visible: true,
                mouse_mode: false,
            },
            5.0,
            0.0,
        )
        .unwrap();
    let pred = outer.predictor.as_mut().unwrap();
    assert!(pred.external_suppress());
    assert!(pred.on_user_input_at(3, b"pw", eff_srtt, eff_loss, 190).is_empty());

    // Relayed exit clears nested RTT, lifts suppression, and restores jump-host metrics.
    let _ = outer
        .on_shell_assist_message_with_metrics(&AnsiExtMessage::NestedSessionEnd { session_nonce: 77 }, 5.0, 0.0)
        .unwrap();
    assert!(!outer.predictor.as_ref().unwrap().external_suppress());
    assert_eq!(outer.effective_predict_metrics(5.0, 0.0), (5.0, 0.0));
}
