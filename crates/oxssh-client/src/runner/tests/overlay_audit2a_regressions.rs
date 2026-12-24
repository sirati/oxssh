use super::*;

fn test_opts(screen_diff: ScreenDiffMode, predict: PredictiveEchoConfigMode) -> PrimarySessionOptions {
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
        persist_session: false,
        attach_name: None,
        saved_attach: None,
        zero_rtt: false,
        host: "overlay-audit".into(),
        quic_port: 22,
        screen_diff,
        predictive_echo: predict,
        predict_underline: false,
        predict_threshold_ms: 40,
        shell_assist: false,
        shell_assist_max_history: 1000,
        nested_terminal_passthrough: false,
        tcp_companion: TcpCompanionMode::No,
    }
}

fn win(cols: u32, rows: u32) -> WindowSize {
    WindowSize {
        cols,
        rows,
        pixel_width: 0,
        pixel_height: 0,
    }
}

fn make_overlay(kind: OverlayKind, msg: &str) -> FloatingOverlay {
    FloatingOverlay {
        kind,
        title: "Notice".into(),
        lines: vec![msg.into()],
        footer: Some("Press any key".into()),
        compact_line: Some(format!("Notice: {msg}")),
        anchor: None,
        capture_mouse: kind == OverlayKind::StatsHud,
    }
}

#[test]
fn on_resize_screen_diff_no_re_seeds_decoder_from_mirror_without_wiping_to_blank() {
    let opts = test_opts(ScreenDiffMode::No, PredictiveEchoConfigMode::No);
    let mut enhance = InteractiveEnhanceState::new(&opts, win(80, 24));
    enhance
        .local_viewport_mirror
        .as_mut()
        .unwrap()
        .feed(b"KEEP_LINE_ALPHA\r\nKEEP_LINE_BETA\r\nuser@host:~$ ");

    let dec = enhance
        .local_viewport_mirror
        .as_ref()
        .unwrap()
        .to_screen_decoder();
    enhance.screen_decoder = Some(dec);
    let _ = enhance
        .screen_decoder
        .as_mut()
        .unwrap()
        .show_overlay(make_overlay(OverlayKind::AlertModal, "Initial alert"), None);
    assert!(enhance.has_active_overlay());

    // Resize taller (80x30) and shorter (80x16): shadow must never wipe to blank and must not panic.
    for next in [win(80, 30), win(80, 16)] {
        enhance.on_resize(next);
        assert!(enhance.has_active_overlay());
        let snap = enhance.screen_decoder.as_ref().unwrap().snapshot();
        assert_eq!((snap.cols, snap.rows), (next.cols as u16, next.rows as u16));
        let full_text: String = (0..snap.rows)
            .map(|r| snap.row_text(r))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            full_text.contains("KEEP_LINE_ALPHA") || full_text.contains("user@host:~$"),
            "screen_diff=no resize {next:?} wiped shadow to blank: {full_text:?}"
        );
        enhance
            .update_floating_overlay(make_overlay(OverlayKind::AlertModal, "Updated"))
            .unwrap();
    }
    enhance.dismiss_floating_overlay().unwrap();
    assert!(!enhance.has_active_overlay());
}

#[test]
fn on_resize_screen_diff_yes_with_overlays_open_never_panics_on_grow_or_shrink() {
    for kind in [
        OverlayKind::AlertModal,
        OverlayKind::StatsHud,
        OverlayKind::HelpModal,
    ] {
        for next in [win(80, 30), win(80, 16)] {
            let opts = test_opts(ScreenDiffMode::Yes, PredictiveEchoConfigMode::No);
            let mut enhance = InteractiveEnhanceState::new(&opts, win(80, 24));
            enhance.screen_diff_active = true;

            let mut engine = ScreenDiffEngine::new(win(80, 24));
            engine.feed_pty_output(b"sd_line_1\r\nsd_line_2\r\nhost:~$ ");
            let frame_bytes = oxssh_term::encode_motion_frame(&engine.render_motion_frame().unwrap());
            assert!(enhance.on_screen_diff_bytes(&frame_bytes).unwrap());

            let _ = enhance
                .screen_decoder
                .as_mut()
                .unwrap()
                .show_overlay(make_overlay(kind, "Before resize"), None);
            assert!(enhance.has_active_overlay());

            enhance.on_resize(next);
            enhance
                .update_floating_overlay(make_overlay(kind, "During resize"))
                .unwrap();

            engine.resize(next);
            engine.feed_pty_output(b"resized_sd_output\r\nhost:~$ ");
            let next_bytes = oxssh_term::encode_motion_frame(&engine.render_motion_frame().unwrap());
            assert!(enhance.on_screen_diff_bytes(&next_bytes).unwrap());
            enhance
                .update_floating_overlay(make_overlay(kind, "After resize"))
                .unwrap();
            enhance.dismiss_floating_overlay().unwrap();
            assert!(!enhance.has_active_overlay());
        }
    }
}

#[tokio::test]
async fn pending_cpr_window_refreshes_local_viewport_mirror_snapshot_before_showing_alert() {
    let opts = test_opts(ScreenDiffMode::No, PredictiveEchoConfigMode::No);
    let mut enhance = InteractiveEnhanceState::new(&opts, win(80, 24));
    enhance.force_stdout_tty_for_test = true;
    enhance
        .local_viewport_mirror
        .as_mut()
        .unwrap()
        .feed(b"BEFORE_CPR_LINE\r\nuser@host:~$ ");

    // Simulate open_alert_overlay entering the 35ms pending_cpr_overlay window.
    let (ev_tx, _ev_rx) = mpsc::channel::<OxSessionEvent>(8);
    assert!(
        enhance
            .open_alert_overlay("Alert", "Waiting for CPR", &ev_tx)
            .unwrap()
    );
    assert!(
        enhance.pending_cpr_overlay.is_some(),
        "partially filled primary screen must defer to pending_cpr_overlay"
    );
    assert!(!enhance.has_active_overlay());

    // Remote stdout arrives during the 35ms CPR wait, advancing LocalViewportMirror only.
    enhance
        .local_viewport_mirror
        .as_mut()
        .unwrap()
        .feed(b"echo ok\r\nARRIVED_DURING_CPR_WINDOW\r\nuser@host:~$ ");

    // CPR reply or timeout now opens the pending overlay.
    let ov = enhance.pending_cpr_overlay.take().unwrap();
    assert!(enhance.open_floating_overlay(ov, Some(4)).unwrap());
    assert!(enhance.has_active_overlay());

    let snap = enhance.screen_decoder.as_ref().unwrap().snapshot();
    let text: String = (0..snap.rows)
        .map(|r| snap.row_text(r))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        text.contains("ARRIVED_DURING_CPR_WINDOW"),
        "open_floating_overlay must refresh screen_decoder from LocalViewportMirror after CPR wait; got: {text:?}"
    );
}
