//! Regression tests for Audit 3A findings #1, #2, #5, #6, #7, and #8 in `oxssh-client`.

use oxssh_shell::{
    ANSI_EXT_PROTOCOL_VERSION, AnsiExtMessage, CompletionCandidate, NestedRelayState, ShellKind,
    encode_apc_frame, encode_tmux_passthrough_frame,
};
use oxssh_term::TerminalMirror;

use super::audit_regressions::make_audit_opts;
use super::*;
use crate::overlay_input::LegacyAlertState;

#[test]
fn audit3a_1_and_2_default_off_live_toggles_coop_and_upstream_sd_confirmation() {
    let win = WindowSize::default();
    let opts = make_audit_opts(ScreenDiffMode::No, PredictiveEchoConfigMode::No, false, false);
    let mut enhance = InteractiveEnhanceState::new(&opts, win);
    let (w_tx, mut w_rx) = mpsc::channel::<SessionWriteCmd>(16);
    let mut pending = VecDeque::new();
    let mut tab_gen = 0u64;

    // 1a. Server disables both -> default-off client refuses ~D / ~H without queueing NestedHostConfig.
    let no_caps = oxssh_proto::Capabilities::client_default();
    let d_no = enhance.apply_live_feature_toggle(
        EscapeFeature::ScreenDiff, None, no_caps, &w_tx, &mut pending, &mut tab_gen, false,
    );
    let h_no = enhance.apply_live_feature_toggle(
        EscapeFeature::ShellAssist, None, no_caps, &w_tx, &mut pending, &mut tab_gen, false,
    );
    assert!(d_no.contains("disabled by server") && h_no.contains("disabled by server"));
    assert!(!enhance.screen_diff_active && enhance.screen_diff_mode == ScreenDiffMode::No);
    assert!(!enhance.shell_assist_enabled && enhance.local_readline.is_none());
    assert!(w_rx.try_recv().is_err());
    assert!(enhance.status_summary().contains("screen-diff=off"));
    assert!(enhance.status_summary().contains("shell-assist=off"));

    // 1b. Default-off session with Capabilities::all() CAN live-toggle ~D and ~H ON.
    enhance.server_screen_diff_disabled = false;
    enhance.server_shell_assist_disabled = false;
    let all_caps = oxssh_proto::Capabilities::all();
    assert!(enhance.apply_live_feature_toggle(
        EscapeFeature::ScreenDiff, None, all_caps, &w_tx, &mut pending, &mut tab_gen, false,
    ).contains("ON"));
    assert!(enhance.apply_live_feature_toggle(
        EscapeFeature::ShellAssist, None, all_caps, &w_tx, &mut pending, &mut tab_gen, false,
    ).contains("ON"));
    assert!(enhance.screen_diff_active && enhance.shell_assist_enabled);

    // 1c. Default-off inner hop behind disabled Jump1 cooperates with capable Target2.
    let inner_opts = make_audit_opts(ScreenDiffMode::No, PredictiveEchoConfigMode::No, false, true);
    let mut inner = InteractiveEnhanceState::new(&inner_opts, win);
    inner.nested_client = NestedHopClient::with_nonce(
        true, false, win, Some(30), 7701, Arc::new(NestedEndGuard::new(false)),
    );
    inner.nested_client.hosted_by_outer = true;
    inner.nested_client.outer_opt_in = true;
    let _ = inner.nested_client.handle_socket_message(AnsiExtMessage::NestedOuterFeatures {
        session_nonce: 7701,
        outer_screen_diff_active: false,
        outer_screen_diff_wanted: true,
        outer_predict_active: true,
        outer_shell_assist_active: false,
        outer_shell_assist_wanted: true, outer_opt_in: Some(true),
    });
    let trans = inner.apply_nested_host_detected().unwrap();
    assert!(trans.enable_screen_diff && trans.enable_shell_assist);
    assert!(inner.screen_diff_active && inner.shell_assist_enabled);

    // 2. Before NestedOuterFeatures, outer_screen_diff_active() defaults true (legacy dedup)
    //    while NestedHostConfig advertises upstream_screen_diff_active = false until confirmed!
    let mut hosted = InteractiveEnhanceState::new(&opts, win);
    hosted.nested_client = NestedHopClient::with_nonce(
        true, false, win, None, 7702, Arc::new(NestedEndGuard::new(false)),
    );
    hosted.nested_client.hosted_by_outer = true;
    assert!(hosted.nested_client.outer_screen_diff_active());
    assert!(!hosted.nested_client.confirmed_outer_screen_diff_active());
    assert_eq!(
        decode_shell_assist_payload(&hosted.encode_nested_host_config_payload().unwrap()),
        Some(AnsiExtMessage::NestedHostConfig {
            predict_active: true,
            screen_diff_active: false,
            shell_assist_active: false,
            upstream_screen_diff_active: false,
        })
    );
    let _ = hosted.nested_client.handle_socket_message(AnsiExtMessage::NestedOuterFeatures {
        session_nonce: 7702,
        outer_screen_diff_active: true,
        outer_screen_diff_wanted: true,
        outer_predict_active: true,
        outer_shell_assist_active: false,
        outer_shell_assist_wanted: false, outer_opt_in: Some(false),
    });
    assert!(hosted.nested_client.confirmed_outer_screen_diff_active());
    assert_eq!(
        decode_shell_assist_payload(&hosted.encode_nested_host_config_payload().unwrap()),
        Some(AnsiExtMessage::NestedHostConfig {
            predict_active: true,
            screen_diff_active: true,
            shell_assist_active: false,
            upstream_screen_diff_active: true,
        })
    );
}

#[test]
fn audit3a_6_outer_live_disable_turns_off_deeper_cooperative_screen_diff() {
    let win = WindowSize::default();
    let mut jump1 = NestedRelayState::new(true, 80, 24, 500);
    jump1.set_outer_coordination(true);
    jump1.set_local_screen_diff_active(false);
    jump1.set_outer_feature_intent(true, true, false);
    let _ = jump1.handle_inner_message_from(
        AnsiExtMessage::ClientBeacon {
            protocol_version: ANSI_EXT_PROTOCOL_VERSION,
            session_nonce: 8101,
            advertised_cols: 80,
            advertised_rows: 24,
            shell_assist_opt_in: false,
            nested_passthrough_opt_in: true,
            hop_depth: 0,
        },
        None,
        true,
    );
    let q = jump1.handle_inner_message_from(
        AnsiExtMessage::NestedFeatureQuery { session_nonce: 8101 },
        None,
        true,
    );

    let inner_opts = make_audit_opts(ScreenDiffMode::No, PredictiveEchoConfigMode::No, false, true);
    let mut inner = InteractiveEnhanceState::new(&inner_opts, win);
    inner.nested_client = NestedHopClient::with_nonce(
        true, false, win, Some(40), 8101, Arc::new(NestedEndGuard::new(false)),
    );
    inner.nested_client.hosted_by_outer = true;
    for msg in q.reply_to_inner {
        let _ = inner.nested_client.handle_socket_message(msg);
    }
    assert!(inner.apply_nested_host_detected().unwrap().enable_screen_diff);
    assert!(inner.screen_diff_active);

    // Seed inner's ScreenDiff decoder so turning cooperative ScreenDiff off seeds nested mirror!
    let mut eng = ScreenDiffEngine::new(win);
    eng.feed_pty_output(b"Password: ");
    let frame_bytes = oxssh_term::encode_motion_frame(&eng.render_motion_frame().unwrap());
    assert!(inner.on_screen_diff_bytes(&frame_bytes).unwrap());

    // Outer presses `~D` OFF / `~0` -> Jump1 pushes outer_screen_diff_wanted=false.
    jump1.set_outer_feature_intent(false, false, false);
    let push = jump1.feature_update_for_direct_hop().expect("push");
    assert!(inner.nested_client.handle_socket_message(push).outer_features_updated);
    let trans = inner.reconcile_nested_outer_features();
    assert!(trans.disable_screen_diff && !trans.enable_screen_diff);
    assert!(!inner.screen_diff_active && inner.screen_diff_mode == ScreenDiffMode::No);
    assert!(inner.nested_client.term_mirror.as_ref().is_some_and(|m| {
        oxssh_term::is_password_prompt_snapshot(&m.snapshot())
    }));
}

#[test]
fn audit3a_7_live_shell_assist_on_over_disabled_jump1_initializes_readline_for_deep_target() {
    let win = WindowSize::default();
    let opts = make_audit_opts(ScreenDiffMode::No, PredictiveEchoConfigMode::No, false, true);
    let mut outer = InteractiveEnhanceState::new(&opts, win);
    let (w_tx, mut w_rx) = mpsc::channel::<SessionWriteCmd>(16);
    let mut pending = VecDeque::new();
    let mut tab_gen = 0u64;

    let mut disabled_sa = oxssh_proto::Capabilities::all();
    disabled_sa.shell_assist = false;
    let reply = outer.apply_live_feature_toggle(
        EscapeFeature::ShellAssist, Some(true), disabled_sa, &w_tx, &mut pending, &mut tab_gen, false,
    );
    assert!(reply.contains("disabled by server") && reply.contains("deeper capable hop"));
    assert!(outer.shell_assist_enabled);
    assert!(outer.local_readline.is_some() && !outer.local_readline.as_ref().unwrap().is_active());
    assert!(outer.shell_mirror.is_some());
    assert!(outer.status_summary().contains("shell-assist=standby(server-disabled)"));
    assert!(matches!(
        w_rx.try_recv(),
        Ok(SessionWriteCmd::ShellAssistConfig { enabled: false, nested_passthrough: true, .. })
    ));
    expect_nested_host_config(&mut w_rx, false, false, true);

    // Deeper capable Target2 relays HistorySync, CompletionCacheUpdate, and ShellAssistStatus!
    for msg in [
        AnsiExtMessage::NestedSessionBegin {
            session_nonce: 9201,
            hop_depth: 1,
            inner_shell_assist: true,
        },
        AnsiExtMessage::HistorySync {
            epoch: 1,
            total_available: 1,
            entries: vec!["target2-deploy".into()],
            incremental: false,
        },
        AnsiExtMessage::CompletionCacheUpdate {
            prefix: "git ".into(),
            level: 1,
            is_filepath: false,
            candidates: vec![CompletionCandidate::new("status")],
            exhausted: true,
        },
        AnsiExtMessage::ShellAssistStatus {
            active: true,
            shell: ShellKind::Bash,
        },
    ] {
        let _ = outer.on_shell_assist_message_with_metrics(&msg, 5.0, 0.0).unwrap();
    }
    let rl = outer.local_readline.as_ref().unwrap();
    assert!(rl.is_active(), "deeper Target2 ShellAssist must activate LocalReadline");
    assert_eq!(rl.history(), &["target2-deploy".to_owned()]);
    assert!(!rl.completion_cache().lookup("git ").is_empty());
    assert!(outer.status_summary().contains("shell-assist=on"));
}

#[test]
fn audit3a_5_and_8_resize_extreme_shrink_dismisses_ghost_alerts_and_stderr_sanitizes_apc() {
    // 5a. LegacyAlertState: resize 80x24 -> 80x30 -> 80x16 -> 10x3 -> 1x1 erases old box & clears deadlines.
    let sz = |c, r| WindowSize { cols: c, rows: r, pixel_width: 0, pixel_height: 0 };
    let cleanup = Arc::new(OverlayCleanupFlags::new());
    let mut legacy = LegacyAlertState::new(sz(80, 24), cleanup);
    let mut term = TerminalMirror::new(sz(80, 24));
    term.feed(&legacy.on_stdout(b"alice@host:~$ ", None));
    let t0 = Instant::now();
    term.feed(&legacy.open_alert("Alert", "Port bind failed", false, t0, None));
    assert!(legacy.has_active_overlay() && legacy.is_alert_active());

    for (cols, rows) in [(80, 30), (80, 16)] {
        term.resize(sz(cols, rows));
        let ansi = legacy.on_resize(sz(cols, rows), None);
        assert!(!String::from_utf8_lossy(&ansi).contains("\x1b[2J"));
        term.feed(&ansi);
        assert!(legacy.has_active_overlay());
    }
    for (cols, rows) in [(10, 3), (1, 1)] {
        if !legacy.has_active_overlay() {
            term.resize(sz(80, 24));
            let _ = legacy.on_resize(sz(80, 24), None);
            term.feed(&legacy.open_alert("Alert", "Again", false, t0, None));
        }
        term.resize(sz(cols, rows));
        let ansi = legacy.on_resize(sz(cols, rows), None);
        assert!(!String::from_utf8_lossy(&ansi).contains("\x1b[2J"));
        term.feed(&ansi);
        assert!(!legacy.has_active_overlay() && !legacy.is_alert_active());
        assert!(legacy.next_deadline().is_none());
        let text: String = (0..term.snapshot().rows)
            .map(|r| term.snapshot().row_text(r))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!text.contains('╭') && !text.contains('│') && !text.contains("Port bind"));
    }

    // 5b. InteractiveEnhanceState: resize to 10x3 dismisses ghost alert_overlay in screen_diff=no.
    let opts = make_audit_opts(ScreenDiffMode::No, PredictiveEchoConfigMode::No, false, false);
    let mut enh = InteractiveEnhanceState::new(&opts, sz(80, 24));
    enh.local_viewport_mirror.as_mut().unwrap().feed(b"prompt$ ");
    let dec = enh.local_viewport_mirror.as_ref().unwrap().to_screen_decoder();
    enh.screen_decoder = Some(dec);
    let eff = enh.alert_overlay.open_or_update(
        "Notice", "Body", enh.current_remote_modes(), t0, &enh.overlay_cleanup,
    );
    let _ = enh.screen_decoder.as_mut().unwrap().show_overlay(eff.overlay, None);
    assert!(enh.has_active_overlay() && enh.alert_overlay.is_active());
    enh.on_resize(sz(10, 3));
    assert!(!enh.has_active_overlay() && !enh.alert_overlay.is_active());

    // 8. Subsystem & rich stderr sanitization strips split OXSSH1 APC + tmux DCS when TTY, raw when pipe.
    let apc = encode_apc_frame(&AnsiExtMessage::NestedAlert {
        session_nonce: 1, title: "x".into(), body: "y".into(),
    }).unwrap();
    let dcs = encode_tmux_passthrough_frame(&AnsiExtMessage::ClientBeacon {
        protocol_version: ANSI_EXT_PROTOCOL_VERSION,
        session_nonce: 2, advertised_cols: 80, advertised_rows: 24,
        shell_assist_opt_in: true, nested_passthrough_opt_in: true, hop_depth: 0,
    }).unwrap();
    let mut hostile = b"pre:".to_vec();
    hostile.extend_from_slice(&apc);
    hostile.extend_from_slice(b":mid:");
    hostile.extend_from_slice(&dcs);
    hostile.extend_from_slice(b":post\x1b");
    let mid = hostile.len() / 2;

    let mut tty_san = Some(AnsiExtStreamParser::new(true));
    let mut out = sanitize_stderr_chunk(&hostile[..mid], &mut tty_san);
    out.extend_from_slice(&sanitize_stderr_chunk(&hostile[mid..], &mut tty_san));
    out.extend_from_slice(&tty_san.as_mut().unwrap().flush_pending_if_unconfirmed());
    assert_eq!(out, b"pre::mid::post\x1b");

    let mut pipe_san = None;
    assert_eq!(sanitize_stderr_chunk(&hostile, &mut pipe_san), hostile);
    assert_eq!(mux_slave_session::input::sanitize_mux_stderr_bytes(&hostile, &mut pipe_san), hostile);
}
