use super::*;
use oxssh_shell::{BandwidthTier, encode_apc_frame};

pub(super) fn make_audit_opts(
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
        host: "jump".into(),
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
fn multihop_3hop_stack_preserves_jump1_rtt_and_default_off_hosted_advertises_config() {
    let win = WindowSize::default();

    // 1. Default-off Jump1 inner client becomes hosted -> MUST advertise NestedHostConfig(predict_active=true)!
    let default_off = make_audit_opts(ScreenDiffMode::No, PredictiveEchoConfigMode::No, false, false);
    let mut jump1 = InteractiveEnhanceState::new(&default_off, win);
    jump1.nested_client.hosted_by_outer = true;
    assert!(jump1.should_advertise_nested_host_config());
    let payload = jump1.encode_nested_host_config_payload().unwrap();
    assert_eq!(
        decode_shell_assist_payload(&payload),
        Some(AnsiExtMessage::NestedHostConfig {
            predict_active: true,
            screen_diff_active: false,
            shell_assist_active: false,
            upstream_screen_diff_active: false,
        })
    );

    // 2. OuterClient tracks hop stack [N1 (Jump1->Jump2, 50ms), N2 (Jump2->Target, 120ms)].
    let outer_opts = make_audit_opts(ScreenDiffMode::Yes, PredictiveEchoConfigMode::Auto, true, false);
    let mut outer = InteractiveEnhanceState::new(&outer_opts, win);
    let _ = outer.on_shell_assist_message_with_metrics(
        &AnsiExtMessage::NestedSessionBegin {
            session_nonce: 11,
            hop_depth: 1,
            inner_shell_assist: false,
        },
        10.0,
        0.0,
    );
    let _ = outer.on_shell_assist_message_with_metrics(
        &AnsiExtMessage::LinkMetricsHint {
            session_nonce: Some(11),
            rtt_ms: 50,
            loss_ppm: 0,
            bandwidth_tier: BandwidthTier::Medium,
        },
        10.0,
        0.0,
    );
    let _ = outer.on_shell_assist_message_with_metrics(
        &AnsiExtMessage::NestedSessionBegin {
            session_nonce: 22,
            hop_depth: 2,
            inner_shell_assist: true, // forged without nested_passthrough -> forced false
        },
        10.0,
        0.0,
    );
    assert!(outer.nested_downstream.has_non_shell_assist_hop());
    let _ = outer.on_shell_assist_message_with_metrics(
        &AnsiExtMessage::LinkMetricsHint {
            session_nonce: Some(22),
            rtt_ms: 120,
            loss_ppm: 0,
            bandwidth_tier: BandwidthTier::Medium,
        },
        10.0,
        0.0,
    );
    // Unknown nonce metrics & term state MUST be ignored!
    let _ = outer.on_shell_assist_message_with_metrics(
        &AnsiExtMessage::LinkMetricsHint {
            session_nonce: Some(999),
            rtt_ms: 9000,
            loss_ppm: 500_000,
            bandwidth_tier: BandwidthTier::Slow,
        },
        10.0,
        0.0,
    );
    let _ = outer.on_shell_assist_message_with_metrics(
        &AnsiExtMessage::NestedTermState {
            session_nonce: 999,
            alt_screen: true,
            password_prompt: true,
            cursor_visible: false,
            mouse_mode: true,
        },
        10.0,
        0.0,
    );
    assert_eq!(outer.effective_predict_metrics(10.0, 0.0), (180.0, 0.0));
    assert!(!outer.predictor.as_ref().unwrap().external_suppress());

    // Hop 2 enters password prompt -> suppresses OuterClient.
    let _ = outer.on_shell_assist_message_with_metrics(
        &AnsiExtMessage::NestedTermState {
            session_nonce: 22,
            alt_screen: false,
            password_prompt: true,
            cursor_visible: true,
            mouse_mode: false,
        },
        10.0,
        0.0,
    );
    assert!(outer.predictor.as_ref().unwrap().external_suppress());

    // Hop 2 exits -> pops ONLY N2; N1's 50ms RTT is preserved and suppression lifts!
    let _ = outer.on_shell_assist_message_with_metrics(
        &AnsiExtMessage::NestedSessionEnd { session_nonce: 22 },
        10.0,
        0.0,
    );
    assert_eq!(outer.effective_predict_metrics(10.0, 0.0), (60.0, 0.0));
    assert!(!outer.predictor.as_ref().unwrap().external_suppress());
    assert!(outer.nested_downstream.has_active_hop());
}

#[test]
fn lone_esc_and_alt_keys_flush_in_20ms_under_apc_and_0ms_after_ack_or_timeout() {
    let win = WindowSize::default();
    assert!(!should_probe_nested_apc(true, false));
    assert!(should_probe_nested_apc(true, true));

    // 1. APC fallback during open probe window: lone Esc flushes after 20 ms timer.
    let guard = Arc::new(NestedEndGuard::new(false));
    let mut nested = NestedHopClient::with_nonce(true, false, win, None, 101, guard);
    let _ = nested.emit_beacon_frame(win, false, true);
    let r1 = nested.filter_stdin(b"\x1b");
    assert!(r1.clean_bytes.is_empty());
    assert!(nested.next_timer_deadline().is_some());
    let flushed =
        nested.poll_timers_at(Instant::now() + Duration::from_millis(NESTED_STDIN_FLUSH_MS + 1));
    assert_eq!(flushed.flushed_stdin, b"\x1b");

    // 2. After 200 ms probe timeout, stdin_parser disables -> lone Esc, Alt-_, Alt-P pass in 0 ms!
    let _ = nested
        .poll_timers_at(Instant::now() + Duration::from_millis(NESTED_APC_PROBE_TIMEOUT_MS + 5));
    assert_eq!(nested.filter_stdin(b"\x1b").clean_bytes, b"\x1b");
    assert_eq!(nested.filter_stdin(b"\x1b_").clean_bytes, b"\x1b_");
    assert_eq!(nested.filter_stdin(b"\x1bP").clean_bytes, b"\x1bP");

    // 3. After ServerAck in APC mode, stdin_parser disables immediately -> 0 ms lone Esc / Alt-_!
    let guard2 = Arc::new(NestedEndGuard::new(false));
    let mut hosted = NestedHopClient::with_nonce(true, false, win, None, 202, guard2);
    let _ = hosted.emit_beacon_frame(win, false, true);
    let ack = encode_apc_frame(&AnsiExtMessage::ServerAck {
        session_nonce: 202,
        outer_opt_in: false,
        outer_cols: 80,
        outer_rows: 24,
        is_tmux_suspected: false,
        request_grid_probe: false,
        max_history: 500,
        bandwidth_tier: BandwidthTier::Fast,
    })
    .unwrap();
    let res = hosted.filter_stdin(&ack);
    assert!(res.newly_hosted);
    assert_eq!(hosted.filter_stdin(b"\x1b").clean_bytes, b"\x1b");
    assert_eq!(hosted.filter_stdin(b"\x1b_").clean_bytes, b"\x1b_");
    assert_eq!(hosted.filter_stdin(b"\x1bP").clean_bytes, b"\x1bP");
}
