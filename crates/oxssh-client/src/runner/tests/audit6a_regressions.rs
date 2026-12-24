//! Regression tests for Audit 6A findings #1, #3, and #4 in `oxssh-client`.

use oxssh_shell::{ANSI_EXT_PROTOCOL_VERSION, AnsiExtMessage, BandwidthTier, NestedRelayState};

use super::audit_regressions::make_audit_opts;
use super::legacy_input_nested::route_legacy_client_alert;
use super::*;
use crate::overlay_input::LegacyAlertState;

fn win_sz(cols: u32, rows: u32) -> WindowSize {
    WindowSize {
        cols,
        rows,
        pixel_width: 0,
        pixel_height: 0,
    }
}

#[tokio::test]
async fn audit6a_1_narrow_oxssh1_alerts_never_flash_or_drop_including_mid_cpr_resize() {
    let (ev_tx, _ev_rx) = mpsc::channel::<OxSessionEvent>(8);
    let t0 = Instant::now();

    // 1. Narrow terminals (10x24 partially filled AND 10x3 full) on sd=no and sd=yes:
    //    must reject before open_or_update (zero flash, zero cooldown burn) and return Ok(false).
    for (cols, rows, seed) in [(10, 24, b"$ ".as_slice()), (10, 3, b"r0\r\nr1\r\n$ ".as_slice())] {
        let opts_no = make_audit_opts(ScreenDiffMode::No, PredictiveEchoConfigMode::No, false, false);
        let mut enh_no = InteractiveEnhanceState::new(&opts_no, win_sz(cols, rows));
        enh_no.local_viewport_mirror.as_mut().unwrap().feed(seed);
        assert!(!enh_no.can_render_overlay_kind(OverlayKind::AlertModal));
        assert!(!enh_no.open_alert_overlay("Alert", "Narrow sd=no", &ev_tx).unwrap());
        assert!(!enh_no.has_active_overlay() && enh_no.pending_cpr_overlay.is_none());
        assert!(!enh_no.alert_overlay.is_active() && !enh_no.alert_overlay.is_flash_active());
        assert!(enh_no.screen_decoder.is_none());
        assert!(enh_no.overlay_cleanup.take_teardown_ansi().is_empty());

        // Flash cooldown MUST NOT have been burned: immediately opening at same `t0` flashes!
        let eff = enh_no.alert_overlay.open_or_update(
            "After", "Wide", enh_no.current_remote_modes(), t0, &enh_no.overlay_cleanup,
        );
        assert_eq!(eff.attention_ansi, b"\x07\x1b[?5h");
        assert!(eff.arm_flash_timer.is_some());

        let opts_yes = make_audit_opts(ScreenDiffMode::Yes, PredictiveEchoConfigMode::No, false, false);
        let mut enh_yes = InteractiveEnhanceState::new(&opts_yes, win_sz(cols, rows));
        enh_yes.screen_diff_active = true;
        let mut engine = ScreenDiffEngine::new(win_sz(cols, rows));
        engine.feed_pty_output(seed);
        let bytes = oxssh_term::encode_motion_frame(&engine.render_motion_frame().unwrap());
        assert!(enh_yes.on_screen_diff_bytes(&bytes).unwrap());
        assert!(!enh_yes.can_render_floating_overlay());
        assert!(!enh_yes.can_render_overlay_kind(OverlayKind::AlertModal));
        assert!(!enh_yes.needs_cpr_for_overlay_kind(OverlayKind::AlertModal));
        assert!(!enh_yes.open_alert_overlay("Alert", "Narrow sd=yes", &ev_tx).unwrap());
        assert!(!enh_yes.has_active_overlay() && enh_yes.pending_cpr_overlay.is_none());
        assert!(!enh_yes.alert_overlay.is_active() && !enh_yes.alert_overlay.is_flash_active());
        assert!(enh_yes.overlay_cleanup.take_teardown_ansi().is_empty());
    }

    // 2. Race: start >= 12 cols (pending CPR), resize to 10 cols before CPR reply or timeout ->
    //    finish_pending_cpr_overlay must emit stderr fallback and tear down alert/flash cleanly!
    for cpr_row in [Some(2u16), None] {
        let opts = make_audit_opts(ScreenDiffMode::No, PredictiveEchoConfigMode::No, false, false);
        let mut enh = InteractiveEnhanceState::new(&opts, win_sz(80, 24));
        enh.local_viewport_mirror.as_mut().unwrap().feed(b"user@host:~$ ");
        enh.screen_decoder = Some(enh.local_viewport_mirror.as_ref().unwrap().to_screen_decoder());
        let eff = enh.alert_overlay.open_or_update(
            "Forward failed", "bind refused", enh.current_remote_modes(), t0, &enh.overlay_cleanup,
        );
        enh.pending_cpr_overlay = Some(eff.overlay);

        enh.on_resize(win_sz(10, 24));
        let ov = enh.pending_cpr_overlay.take().unwrap();
        let (shown, fallback) = finish_pending_cpr_overlay(&mut enh, ov, cpr_row).unwrap();
        assert!(!shown);
        let text = fallback.expect("narrow mid-CPR AlertModal must emit stderr fallback");
        assert!(text.contains("Forward failed") && text.contains("bind refused"));
        assert!(!enh.has_active_overlay() && !enh.alert_overlay.is_active());
        assert!(!enh.alert_overlay.is_flash_active() && enh.screen_decoder.is_none());
        assert!(enh.overlay_cleanup.take_teardown_ansi().is_empty());
    }
}

#[test]
fn audit6a_1_narrow_legacy_alert_and_keyboard_fallback_and_mid_cpr_resize() {
    let t0 = Instant::now();

    // 1. Initially narrow (10x24 partial and 10x3 full): zero BEL/flash/CPR, cooldown intact,
    //    and Keyboard routing emits stderr fallback!
    for (cols, rows, seed) in [(10, 24, b"$ ".as_slice()), (10, 3, b"r0\r\nr1\r\n$ ".as_slice())] {
        let cleanup = Arc::new(OverlayCleanupFlags::new());
        let mut alert = LegacyAlertState::new(win_sz(cols, rows), Arc::clone(&cleanup));
        let _ = alert.on_stdout(seed, None);
        assert!(!alert.can_render());
        let (stdout_ansi, stderr_fallback) = route_legacy_client_alert(
            true,
            Some(&mut alert),
            None,
            "Forward failed".into(),
            "narrow legacy".into(),
            t0,
        );
        assert!(stdout_ansi.is_empty(), "narrow terminal must emit zero BEL/flash/CPR");
        assert!(String::from_utf8_lossy(&stderr_fallback).contains("narrow legacy"));
        assert!(!alert.has_active_or_pending() && !alert.is_alert_active());
        assert!(alert.next_deadline().is_none());
        assert!(cleanup.take_teardown_ansi().is_empty());

        // Resize wide and open at same `t0`: flash MUST still fire (cooldown not burned)!
        let _ = alert.on_resize(win_sz(80, 24), None);
        let wide_ansi = alert.open_alert("Now wide", "flashes", false, t0, None);
        assert!(wide_ansi.starts_with(b"\x07\x1b[?5h"));
        assert!(alert.has_active_overlay());
    }

    // 2. Mid-CPR resize (80x24 partial -> 10x24) before CPR reply AND before CPR timeout.
    for via_cpr_reply in [true, false] {
        let cleanup = Arc::new(OverlayCleanupFlags::new());
        let mut alert = LegacyAlertState::new(win_sz(80, 24), Arc::clone(&cleanup));
        let _ = alert.on_stdout(b"host:~$ ", None);
        let open = alert.open_alert("Alert One", "mid-cpr body", true, t0, None);
        assert!(open.starts_with(b"\x07\x1b[?5h") && open.ends_with(b"\x1b[6n"));
        assert!(alert.has_active_or_pending() && !alert.has_active_overlay());

        let _ = alert.on_resize(win_sz(10, 24), None);
        // A second alert arriving while narrow immediately falls back to stderr without dropping!
        let (out2, err2) = route_legacy_client_alert(
            true, Some(&mut alert), None, "Alert Two".into(), "second".into(), t0,
        );
        assert!(out2.is_empty() && String::from_utf8_lossy(&err2).contains("Alert Two"));

        let (stdout_ansi, stderr_fallback) = if via_cpr_reply {
            let res = alert.filter_input(b"\x1b[3;1R", t0 + Duration::from_millis(5), None);
            (res.stdout_ansi, res.stderr_fallback)
        } else {
            let res = alert.poll_timers_with_fallback(t0 + Duration::from_millis(40), None);
            (res.stdout_ansi, res.stderr_fallback)
        };
        assert!(stdout_ansi.windows(b"\x1b[?5l".len()).any(|w| w == b"\x1b[?5l"));
        let fb = String::from_utf8_lossy(&stderr_fallback);
        assert!(fb.contains("Alert One") && fb.contains("mid-cpr body"), "got: {fb:?}");
        assert!(!alert.has_active_or_pending() && !alert.is_alert_active());
        assert!(alert.next_deadline().is_none());
        assert!(cleanup.take_teardown_ansi().is_empty());
    }
}

#[test]
fn audit6a_3_nested_hop_reattach_upgrades_and_downgrades_outer_opt_in() {
    let win = WindowSize::default();
    let mut jump1 = NestedRelayState::new(false, 80, 24, 500);
    jump1.set_outer_coordination(true);
    jump1.set_local_screen_diff_active(false);
    jump1.set_local_shell_assist_active(false);
    jump1.set_outer_feature_intent(true, false, false);

    let ack_act = jump1.handle_inner_message_from(
        AnsiExtMessage::ClientBeacon {
            protocol_version: ANSI_EXT_PROTOCOL_VERSION,
            session_nonce: 6301, advertised_cols: 80, advertised_rows: 24,
            shell_assist_opt_in: false, nested_passthrough_opt_in: true, hop_depth: 0,
        },
        None, true,
    );
    let q_act = jump1.handle_inner_message_from(
        AnsiExtMessage::NestedFeatureQuery { session_nonce: 6301 }, None, true,
    );

    let inner_opts = make_audit_opts(ScreenDiffMode::No, PredictiveEchoConfigMode::No, false, true);
    let mut inner = InteractiveEnhanceState::new(&inner_opts, win);
    inner.nested_client = NestedHopClient::with_nonce(
        true, false, win, Some(25), 6301, Arc::new(NestedEndGuard::new(false)),
    );
    for msg in ack_act.reply_to_inner.into_iter().chain(q_act.reply_to_inner) {
        let _ = inner.nested_client.handle_socket_message(msg);
    }
    assert!(inner.nested_client.is_hosted() && !inner.nested_client.outer_opt_in());
    assert!(!inner.apply_nested_host_detected().unwrap().enable_shell_assist);
    assert!(!inner.shell_assist_enabled);

    // Outer detaches & re-attaches with --attach --shell-assist --nested-passthrough:
    // Jump1 pushes NestedOuterFeatures without replaying ServerAck -> inner upgrades outer_opt_in!
    jump1.set_outer_opt_in(true);
    jump1.set_outer_feature_intent(true, false, true);
    let upgrade_push = jump1.feature_update_for_direct_hop().expect("upgrade push");
    assert!(inner.nested_client.handle_socket_message(upgrade_push).outer_features_updated);
    assert!(inner.nested_client.outer_opt_in());
    let up_trans = inner.reconcile_nested_outer_features();
    assert!(up_trans.enable_shell_assist && !up_trans.disable_shell_assist);
    assert!(inner.shell_assist_enabled);

    // Outer later toggles ~0 OFF / re-attaches without --nested-passthrough -> downgrades cleanly!
    jump1.set_outer_opt_in(false);
    jump1.set_outer_feature_intent(false, false, false);
    let down_push = jump1.feature_update_for_direct_hop().expect("downgrade push");
    assert!(inner.nested_client.handle_socket_message(down_push).outer_features_updated);
    assert!(!inner.nested_client.outer_opt_in());
    let down_trans = inner.reconcile_nested_outer_features();
    assert!(down_trans.disable_shell_assist && !down_trans.enable_shell_assist);
    assert!(!inner.shell_assist_enabled);

    // Legacy outer peer (outer_opt_in: None + outer_shell_assist_wanted: true) also upgrades!
    let mut legacy = InteractiveEnhanceState::new(&inner_opts, win);
    legacy.nested_client = NestedHopClient::with_nonce(
        true, false, win, Some(25), 6302, Arc::new(NestedEndGuard::new(false)),
    );
    let _ = legacy.nested_client.handle_socket_message(AnsiExtMessage::ServerAck {
        session_nonce: 6302, outer_opt_in: false, outer_cols: 80, outer_rows: 24,
        is_tmux_suspected: false, request_grid_probe: false, max_history: 500,
        bandwidth_tier: BandwidthTier::Fast,
    });
    assert!(!legacy.nested_client.outer_opt_in());
    let res = legacy.nested_client.handle_socket_message(AnsiExtMessage::NestedOuterFeatures {
        session_nonce: 6302,
        outer_screen_diff_active: false,
        outer_screen_diff_wanted: false,
        outer_predict_active: true,
        outer_shell_assist_active: false,
        outer_shell_assist_wanted: true,
        outer_opt_in: None,
    });
    assert!(res.outer_features_updated && legacy.nested_client.outer_opt_in());
    let leg_trans = legacy.reconcile_nested_outer_features();
    assert!(leg_trans.enable_shell_assist && legacy.shell_assist_enabled);
}

#[test]
fn audit6a_4_exit_drains_pending_cpr_overlay_for_reconnect_narrow_and_terminal_exits() {
    let t0 = Instant::now();
    let seed_pending = |cols: u32, rows: u32| {
        let opts = make_audit_opts(ScreenDiffMode::No, PredictiveEchoConfigMode::No, false, false);
        let mut enh = InteractiveEnhanceState::new(&opts, win_sz(cols, rows));
        enh.local_viewport_mirror.as_mut().unwrap().feed(b"host:~$ ");
        enh.screen_decoder = Some(enh.local_viewport_mirror.as_ref().unwrap().to_screen_decoder());
        let eff = enh.alert_overlay.open_or_update(
            "Reconnect Alert", "still pending", enh.current_remote_modes(), t0, &enh.overlay_cleanup,
        );
        enh.pending_cpr_overlay = Some(eff.overlay);
        enh
    };

    // 1. Reconnect on wide terminal materializes pending overlay immediately & clears pending_cpr_overlay.
    let mut enh_wide = seed_pending(80, 24);
    let recon = Ok(OxIoOutcome::ReconnectNeeded {
        retry_after: None, reason: Some("stall".into()), prefer_tcp_qmux: false,
    });
    assert!(drain_pending_cpr_overlay_on_exit(&mut enh_wide, &recon, true).is_none());
    assert!(enh_wide.pending_cpr_overlay.is_none() && enh_wide.has_active_overlay());

    // 2. Reconnect after mid-CPR shrink to 10x24 emits stderr fallback & clears alert/flash state!
    let mut enh_narrow = seed_pending(80, 24);
    enh_narrow.on_resize(win_sz(10, 24));
    let fb = drain_pending_cpr_overlay_on_exit(&mut enh_narrow, &recon, true)
        .expect("narrow AlertModal on reconnect must fall back to stderr");
    assert!(fb.contains("Reconnect Alert") && fb.contains("still pending"));
    assert!(enh_narrow.pending_cpr_overlay.is_none() && !enh_narrow.has_active_overlay());
    assert!(!enh_narrow.alert_overlay.is_active() && !enh_narrow.alert_overlay.is_flash_active());

    // 3. Terminal exits (Exited, UserDisconnect, LocalDetached, Err, non-persist ReconnectNeeded)
    //    clear pending_cpr_overlay, flash, and cleanup flags without stranding state!
    let terminal_cases: Vec<(Result<OxIoOutcome>, bool)> = vec![
        (Ok(OxIoOutcome::Exited(0)), true),
        (Ok(OxIoOutcome::UserDisconnect), true),
        (Ok(OxIoOutcome::LocalDetached), true),
        (Err(OxError::Transport("lost".into())), true),
        (
            Ok(OxIoOutcome::ReconnectNeeded {
                retry_after: None, reason: None, prefer_tcp_qmux: false,
            }),
            false,
        ),
    ];
    for (outcome, persist) in terminal_cases {
        let mut enh = seed_pending(80, 24);
        assert!(drain_pending_cpr_overlay_on_exit(&mut enh, &outcome, persist).is_none());
        assert!(enh.pending_cpr_overlay.is_none());
        assert!(!enh.has_active_overlay() && !enh.alert_overlay.is_active());
        assert!(!enh.alert_overlay.is_flash_active() && enh.screen_decoder.is_none());
        assert!(enh.overlay_cleanup.take_teardown_ansi().is_empty());
    }
}
