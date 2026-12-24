use super::*;

#[test]
fn live_escape_toggles_disable_and_reenable_features_and_emit_control_frames() {
    let opts = PrimarySessionOptions {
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
        host: "test".into(),
        quic_port: 22,
        screen_diff: ScreenDiffMode::Yes,
        predictive_echo: PredictiveEchoConfigMode::Yes,
        predict_underline: false,
        predict_threshold_ms: 40,
        shell_assist: true,
        shell_assist_max_history: 1000,
        nested_terminal_passthrough: true,
        tcp_companion: TcpCompanionMode::No,
    };
    let mut enhance = InteractiveEnhanceState::new(&opts, WindowSize::default());
    enhance.screen_diff_active = true;
    let caps = oxssh_proto::Capabilities {
        screen_diff: true,
        shell_assist: true,
        ..oxssh_proto::Capabilities::default()
    };
    let (writer_tx, mut writer_rx) = mpsc::channel::<SessionWriteCmd>(16);
    let mut pending_writes = VecDeque::new();
    let mut pending_tab_gen = 0u64;

    // `~D`: disable screen-diff buffering live.
    let msg = enhance.apply_live_feature_toggle(
        EscapeFeature::ScreenDiff,
        None,
        caps,
        &writer_tx,
        &mut pending_writes,
        &mut pending_tab_gen,
        false,
    );
    assert!(msg.contains("OFF"));
    assert!(!enhance.screen_diff_active);
    assert_eq!(enhance.screen_diff_mode, ScreenDiffMode::No);
    assert!(matches!(
        writer_rx.try_recv(),
        Ok(SessionWriteCmd::ScreenDiffControl { enabled: false, .. })
    ));
    expect_nested_host_config(&mut writer_rx, true, false, true);

    // `~P`: disable predictive echo live.
    let msg = enhance.apply_live_feature_toggle(
        EscapeFeature::PredictiveEcho,
        None,
        caps,
        &writer_tx,
        &mut pending_writes,
        &mut pending_tab_gen,
        false,
    );
    assert!(msg.contains("OFF"));
    assert!(enhance.predictor.is_none());
    assert_eq!(enhance.predict_mode, PredictiveEchoConfigMode::No);
    expect_nested_host_config(&mut writer_rx, false, false, true);

    // `~H`: disable shell-assist history/completion live.
    let msg = enhance.apply_live_feature_toggle(
        EscapeFeature::ShellAssist,
        None,
        caps,
        &writer_tx,
        &mut pending_writes,
        &mut pending_tab_gen,
        false,
    );
    assert!(msg.contains("OFF"));
    assert!(!enhance.shell_assist_enabled);
    assert!(enhance.local_readline.is_none());
    assert!(matches!(
        writer_rx.try_recv(),
        Ok(SessionWriteCmd::ShellAssistConfig { enabled: false, .. })
    ));
    expect_nested_host_config(&mut writer_rx, false, false, false);

    // Re-enable all three via `~D`, `~P`, `~H`, then kill all at once with `~0`!
    let _ = enhance.apply_live_feature_toggle(
        EscapeFeature::ScreenDiff,
        Some(true),
        caps,
        &writer_tx,
        &mut pending_writes,
        &mut pending_tab_gen,
        false,
    );
    let _ = enhance.apply_live_feature_toggle(
        EscapeFeature::PredictiveEcho,
        Some(true),
        caps,
        &writer_tx,
        &mut pending_writes,
        &mut pending_tab_gen,
        false,
    );
    let _ = enhance.apply_live_feature_toggle(
        EscapeFeature::ShellAssist,
        Some(true),
        caps,
        &writer_tx,
        &mut pending_writes,
        &mut pending_tab_gen,
        false,
    );
    assert!(enhance.screen_diff_active);
    assert!(enhance.predictor.is_some());
    assert!(enhance.shell_assist_enabled);
    while writer_rx.try_recv().is_ok() {}

    let msg = enhance.apply_live_feature_toggle(
        EscapeFeature::All,
        Some(false),
        caps,
        &writer_tx,
        &mut pending_writes,
        &mut pending_tab_gen,
        false,
    );
    assert!(msg.contains("raw passthrough"));
    assert!(!enhance.screen_diff_active);
    assert_eq!(enhance.screen_diff_mode, ScreenDiffMode::No);
    assert!(enhance.predictor.is_none());
    assert!(!enhance.shell_assist_enabled);
    assert!(enhance.local_readline.is_none());
    assert!(matches!(
        writer_rx.try_recv(),
        Ok(SessionWriteCmd::ScreenDiffControl { enabled: false, .. })
    ));
    assert!(matches!(
        writer_rx.try_recv(),
        Ok(SessionWriteCmd::ShellAssistConfig { enabled: false, .. })
    ));
    expect_nested_host_config(&mut writer_rx, false, false, false);
}

#[test]
fn emergency_disconnect_scanner_matches_openssh_rules() {
    // Immediate `~.` at session start triggers.
    let mut sc = EmergencyDisconnectScanner::new(b'~');
    assert!(sc.feed(b"~."));

    // Split across reads after `\r` or `\n` triggers.
    let mut sc = EmergencyDisconnectScanner::new(b'~');
    assert!(!sc.feed(b"ls -la"));
    assert!(!sc.feed(b"~."));
    assert!(!sc.feed(b"\r"));
    assert!(!sc.feed(b"~"));
    assert!(sc.feed(b"."));

    // `~~.` must NOT trigger so nested SSH hops still receive `~.`.
    let mut sc = EmergencyDisconnectScanner::new(b'~');
    assert!(!sc.feed(b"~~."));
    assert!(!sc.feed(b"foo\n~~."));
    assert!(sc.feed(b"\n~."));

    // Recognized escapes (`~?`, `~D`, `~P`, `~H`, `~0`) keep line-start state.
    let mut sc = EmergencyDisconnectScanner::new(b'~');
    assert!(!sc.feed(b"~?"));
    assert!(!sc.feed(b"~D~P~H~0"));
    assert!(sc.feed(b"~."));

    // Unrecognized `~x` leaves line-start state unless followed by `\r`/`\n`.
    let mut sc = EmergencyDisconnectScanner::new(b'~');
    assert!(!sc.feed(b"~x~."));
    assert!(sc.feed(b"~\r~."));

    // RAII `EscapePauseGuard` toggles `paused` and arms `reset_line_start` on drop.
    let ctrl = StdinEscapeControl::new();
    assert!(!ctrl.paused.load(Ordering::Acquire));
    {
        let _guard = EscapePauseGuard::enter(&ctrl);
        assert!(ctrl.paused.load(Ordering::Acquire));
    }
    assert!(!ctrl.paused.load(Ordering::Acquire));
    assert!(ctrl.reset_line_start.swap(false, Ordering::AcqRel));
}

#[tokio::test]
async fn race_with_user_disconnect_aborts_stalled_future_immediately() {
    // Pre-triggered signal returns immediately without blocking.
    let (tx, rx) = watch::channel(true);
    let outcome = race_with_user_disconnect(rx, std::future::pending::<()>()).await;
    assert!(matches!(outcome, DisconnectRace::UserDisconnect));
    drop(tx);

    // Signal fired while inner future is permanently stalled aborts immediately.
    let (tx, rx) = watch::channel(false);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(15)).await;
        tx.send_replace(true);
    });
    let started = Instant::now();
    let outcome = tokio::time::timeout(
        Duration::from_secs(2),
        race_with_user_disconnect(rx, std::future::pending::<()>()),
    )
    .await
    .expect("race_with_user_disconnect must abort stalled future promptly");
    assert!(matches!(outcome, DisconnectRace::UserDisconnect));
    assert!(started.elapsed() < Duration::from_millis(500));
}

#[test]
fn live_toggles_respect_server_capabilities_and_enable_when_permitted() {
    let opts = super::audit_regressions::make_audit_opts(
        ScreenDiffMode::No,
        PredictiveEchoConfigMode::No,
        false,
        false,
    );
    let mut enhance = InteractiveEnhanceState::new(&opts, WindowSize::default());
    let disabled_caps = oxssh_proto::Capabilities::client_default();
    assert!(!disabled_caps.screen_diff);
    assert!(!disabled_caps.shell_assist);
    let (writer_tx, mut writer_rx) = mpsc::channel::<SessionWriteCmd>(16);
    let mut pending_writes = VecDeque::new();
    let mut pending_tab_gen = 0u64;

    // 1. Server disabled screen_diff & shell_assist -> ~D / ~H must NOT force-enable them.
    let msg_d = enhance.apply_live_feature_toggle(
        EscapeFeature::ScreenDiff,
        None,
        disabled_caps,
        &writer_tx,
        &mut pending_writes,
        &mut pending_tab_gen,
        false,
    );
    assert!(msg_d.contains("disabled by server"), "unexpected ~D message: {msg_d}");
    assert!(!enhance.screen_diff_active && writer_rx.try_recv().is_err());

    let msg_h = enhance.apply_live_feature_toggle(
        EscapeFeature::ShellAssist,
        None,
        disabled_caps,
        &writer_tx,
        &mut pending_writes,
        &mut pending_tab_gen,
        false,
    );
    assert!(msg_h.contains("disabled by server"), "unexpected ~H message: {msg_h}");
    assert!(!enhance.shell_assist_enabled && writer_rx.try_recv().is_err());

    // 2. When server capabilities permit them, a default-off client CAN toggle ~D / ~H ON live.
    let enabled_caps = oxssh_proto::Capabilities::all();
    enhance.server_screen_diff_disabled = false;
    enhance.server_shell_assist_disabled = false;
    let msg_d_ok = enhance.apply_live_feature_toggle(
        EscapeFeature::ScreenDiff,
        None,
        enabled_caps,
        &writer_tx,
        &mut pending_writes,
        &mut pending_tab_gen,
        false,
    );
    assert!(msg_d_ok.contains("ON") && enhance.screen_diff_active);
    assert!(matches!(
        writer_rx.try_recv(),
        Ok(SessionWriteCmd::ScreenDiffControl {
            enabled: true,
            request_full_resync: true,
        })
    ));
    expect_nested_host_config(&mut writer_rx, false, true, false);

    let msg_h_ok = enhance.apply_live_feature_toggle(
        EscapeFeature::ShellAssist,
        None,
        enabled_caps,
        &writer_tx,
        &mut pending_writes,
        &mut pending_tab_gen,
        false,
    );
    assert!(msg_h_ok.contains("ON") && enhance.shell_assist_enabled);
    assert!(matches!(
        writer_rx.try_recv(),
        Ok(SessionWriteCmd::ShellAssistConfig { enabled: true, .. })
    ));
    expect_nested_host_config(&mut writer_rx, false, true, true);
}
