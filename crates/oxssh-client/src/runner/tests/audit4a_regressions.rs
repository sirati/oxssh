//! Regression tests for Audit 4A findings #1, #2, #5, and #7 in `oxssh-client`.

use oxssh_shell::{
    ANSI_EXT_PROTOCOL_VERSION, AnsiExtMessage, CompletionCandidate, NestedRelayState, ShellKind,
};

use super::audit_regressions::make_audit_opts;
use super::*;

#[path = "audit5a_regressions.rs"]
mod audit5a_regressions;

#[test]
fn audit4a_1_hosted_inner_hop_does_not_latch_shell_assist_on_outer_disable_or_attach() {
    let win = WindowSize::default();
    let mut jump1 = NestedRelayState::new(true, 80, 24, 500);
    jump1.set_outer_coordination(true);
    jump1.set_local_screen_diff_active(false);
    jump1.set_local_shell_assist_active(false);
    jump1.set_outer_feature_intent(true, false, true);

    let _ = jump1.handle_inner_message_from(
        AnsiExtMessage::ClientBeacon {
            protocol_version: ANSI_EXT_PROTOCOL_VERSION,
            session_nonce: 8401, advertised_cols: 80, advertised_rows: 24,
            shell_assist_opt_in: false, nested_passthrough_opt_in: true, hop_depth: 0,
        },
        None, true,
    );
    let q = jump1.handle_inner_message_from(
        AnsiExtMessage::NestedFeatureQuery { session_nonce: 8401 }, None, true,
    );

    let inner_opts = make_audit_opts(ScreenDiffMode::No, PredictiveEchoConfigMode::No, false, true);
    let mut inner = InteractiveEnhanceState::new(&inner_opts, win);
    inner.nested_client = NestedHopClient::with_nonce(
        true, false, win, Some(30), 8401, Arc::new(NestedEndGuard::new(false)),
    );
    inner.nested_client.hosted_by_outer = true;
    inner.nested_client.outer_opt_in = true;
    for msg in q.reply_to_inner {
        let _ = inner.nested_client.handle_socket_message(msg);
    }
    let init_trans = inner.apply_nested_host_detected().unwrap();
    assert!(init_trans.enable_shell_assist && inner.shell_assist_enabled);
    assert_eq!(
        decode_shell_assist_payload(&inner.encode_nested_host_config_payload().unwrap()),
        Some(AnsiExtMessage::NestedHostConfig {
            predict_active: true,
            screen_diff_active: false,
            shell_assist_active: true,
            upstream_screen_diff_active: false,
        })
    );

    // Outer presses ~H OFF / ~0 / SA=OFF --attach: Jump1 pushes outer_shell_assist_wanted=false
    // while outer_opt_in remains true. Hosted inner hop MUST disable Target2 ShellAssist!
    jump1.set_outer_feature_intent(true, false, false);
    let push_off = jump1.feature_update_for_direct_hop().expect("push SA=OFF");
    assert!(inner.nested_client.handle_socket_message(push_off).outer_features_updated);
    let off_trans = inner.reconcile_nested_outer_features();
    assert!(off_trans.disable_shell_assist && !off_trans.enable_shell_assist);
    assert!(!inner.shell_assist_enabled);
    assert_eq!(
        decode_shell_assist_payload(&inner.encode_nested_host_config_payload().unwrap()),
        Some(AnsiExtMessage::NestedHostConfig {
            predict_active: true,
            screen_diff_active: false,
            shell_assist_active: false,
            upstream_screen_diff_active: false,
        })
    );

    // Outer presses ~H back ON -> hosted inner hop re-enables Target2 ShellAssist.
    jump1.set_outer_feature_intent(true, false, true);
    let push_on = jump1.feature_update_for_direct_hop().expect("push SA=ON");
    assert!(inner.nested_client.handle_socket_message(push_on).outer_features_updated);
    let on_trans = inner.reconcile_nested_outer_features();
    assert!(on_trans.enable_shell_assist && !on_trans.disable_shell_assist);
    assert!(inner.shell_assist_enabled);

    // Inner started with --shell-assist behind outer SA=OFF (outer_features_known=true) disables SA.
    let inner_sa_opts =
        make_audit_opts(ScreenDiffMode::No, PredictiveEchoConfigMode::No, true, true);
    let mut inner_sa = InteractiveEnhanceState::new(&inner_sa_opts, win);
    inner_sa.nested_client = NestedHopClient::with_nonce(
        true, false, win, Some(20), 8402, Arc::new(NestedEndGuard::new(false)),
    );
    inner_sa.nested_client.hosted_by_outer = true;
    inner_sa.nested_client.outer_opt_in = true;
    let _ = inner_sa.nested_client.handle_socket_message(AnsiExtMessage::NestedOuterFeatures {
        session_nonce: 8402,
        outer_screen_diff_active: false,
        outer_screen_diff_wanted: false,
        outer_predict_active: true,
        outer_shell_assist_active: false,
        outer_shell_assist_wanted: false,
        outer_opt_in: Some(true),
    });
    let det = inner_sa.apply_nested_host_detected().unwrap();
    assert!(det.disable_shell_assist && !inner_sa.shell_assist_enabled);
    assert_eq!(
        decode_shell_assist_payload(&inner_sa.encode_nested_host_config_payload().unwrap()),
        Some(AnsiExtMessage::NestedHostConfig {
            predict_active: true,
            screen_diff_active: false,
            shell_assist_active: false,
            upstream_screen_diff_active: false,
        })
    );

    // Legacy outer oxsshd (!outer_features_known) preserves local shell_assist_enabled fallback.
    let mut legacy_inner = InteractiveEnhanceState::new(&inner_sa_opts, win);
    legacy_inner.nested_client.hosted_by_outer = true;
    legacy_inner.nested_client.outer_opt_in = true;
    assert!(!legacy_inner.nested_client.outer_features_known);
    let leg_det = legacy_inner.apply_nested_host_detected().unwrap();
    assert!(!leg_det.disable_shell_assist && legacy_inner.shell_assist_enabled);
}

#[test]
fn audit4a_2_nested_session_end_resets_readline_for_disabled_jump1_and_sa_off_jump2() {
    let win = WindowSize::default();
    let opts = make_audit_opts(ScreenDiffMode::No, PredictiveEchoConfigMode::No, true, true);

    // 1. 2-hop: disabled Jump1 -> capable Target2 -> exit Target2.
    let mut outer = InteractiveEnhanceState::new(&opts, win);
    outer.server_shell_assist_disabled = true;
    outer.init_local_readline_for_shell_assist(false);
    assert!(!outer.local_readline.as_ref().unwrap().is_active());
    assert!(outer.status_summary().contains("shell-assist=standby(server-disabled)"));

    for msg in [
        AnsiExtMessage::NestedSessionBegin { session_nonce: 9301, hop_depth: 1, inner_shell_assist: true },
        AnsiExtMessage::HistorySync {
            epoch: 1, total_available: 1, entries: vec!["target2-deploy".into()], incremental: false,
        },
        AnsiExtMessage::CompletionCacheUpdate {
            prefix: "kubectl ".into(), level: 1, is_filepath: false,
            candidates: vec![CompletionCandidate::new("get")], exhausted: true,
        },
        AnsiExtMessage::ShellAssistStatus { active: true, shell: ShellKind::Bash },
    ] {
        let _ = outer.on_shell_assist_message_with_metrics(&msg, 5.0, 0.0).unwrap();
    }
    let rl = outer.local_readline.as_ref().unwrap();
    assert!(rl.is_active() && rl.history() == ["target2-deploy".to_owned()]);
    assert!(!rl.completion_cache().lookup("kubectl ").is_empty());

    // Exiting Target2 back to disabled Jump1 MUST reset LocalReadline to standby and clear caches!
    let _ = outer
        .on_shell_assist_message_with_metrics(
            &AnsiExtMessage::NestedSessionEnd { session_nonce: 9301 },
            5.0,
            0.0,
        )
        .unwrap();
    let rl = outer.local_readline.as_ref().unwrap();
    assert!(!rl.is_active(), "LocalReadline must deactivate on return to disabled Jump1");
    assert!(rl.history().is_empty(), "stale Target2 history must be cleared");
    assert!(rl.completion_cache().lookup("kubectl ").is_empty());
    assert!(outer.status_summary().contains("shell-assist=standby(server-disabled)"));

    // 2. 3-hop: Jump1 (SA=ON) -> SA=OFF Jump2 (9401) -> Target2 (9402) -> exit Target2.
    let mut outer3 = InteractiveEnhanceState::new(&opts, win);
    outer3.init_local_readline_for_shell_assist(true);
    for msg in [
        AnsiExtMessage::NestedSessionBegin {
            session_nonce: 9401,
            hop_depth: 1,
            inner_shell_assist: false,
        },
        AnsiExtMessage::NestedSessionBegin {
            session_nonce: 9402,
            hop_depth: 2,
            inner_shell_assist: true,
        },
        AnsiExtMessage::HistorySync {
            epoch: 2,
            total_available: 1,
            entries: vec!["deep-cmd".into()],
            incremental: false,
        },
        AnsiExtMessage::ShellAssistStatus { active: true, shell: ShellKind::Zsh },
    ] {
        let _ = outer3.on_shell_assist_message_with_metrics(&msg, 5.0, 0.0).unwrap();
    }
    assert!(outer3.local_readline.as_ref().unwrap().is_active());

    let _ = outer3
        .on_shell_assist_message_with_metrics(
            &AnsiExtMessage::NestedSessionEnd { session_nonce: 9402 },
            5.0,
            0.0,
        )
        .unwrap();
    assert!(outer3.nested_downstream.has_non_shell_assist_hop());
    assert!(
        !outer3.local_readline.as_ref().unwrap().is_active(),
        "LocalReadline must suspend on return to SA=OFF Jump2"
    );

    // 3. Outer with ShellAssist OFF never fabricates a LocalReadline on NestedSessionEnd.
    let no_sa_opts = make_audit_opts(ScreenDiffMode::No, PredictiveEchoConfigMode::No, false, true);
    let mut no_sa = InteractiveEnhanceState::new(&no_sa_opts, win);
    no_sa.server_shell_assist_disabled = true;
    let _ = no_sa.on_shell_assist_message_with_metrics(
        &AnsiExtMessage::NestedSessionBegin {
            session_nonce: 9501,
            hop_depth: 1,
            inner_shell_assist: false,
        },
        5.0,
        0.0,
    );
    let _ = no_sa.on_shell_assist_message_with_metrics(
        &AnsiExtMessage::NestedSessionEnd { session_nonce: 9501 },
        5.0,
        0.0,
    );
    assert!(no_sa.local_readline.is_none());
}

#[test]
fn audit4a_5_live_shell_assist_off_preserves_nested_passthrough_over_disabled_and_enabled_jump1() {
    let win = WindowSize::default();
    let (w_tx, mut w_rx) = mpsc::channel::<SessionWriteCmd>(32);
    let mut pending = VecDeque::new();
    let mut tab_gen = 0u64;

    // 1. Over SA-disabled & SD-disabled Jump1: ~H OFF preserves nested_passthrough_enabled,
    //    so ~D standby and ~H back ON still succeed cleanly!
    let opts = make_audit_opts(ScreenDiffMode::No, PredictiveEchoConfigMode::No, true, true);
    let mut disabled_outer = InteractiveEnhanceState::new(&opts, win);
    disabled_outer.server_shell_assist_disabled = true;
    disabled_outer.server_screen_diff_disabled = true;
    let disabled_caps = oxssh_proto::Capabilities::client_default();

    let h_off = disabled_outer.apply_live_feature_toggle(
        EscapeFeature::ShellAssist, Some(false), disabled_caps, &w_tx, &mut pending, &mut tab_gen, false,
    );
    assert!(h_off.contains("OFF"));
    assert!(!disabled_outer.shell_assist_enabled && disabled_outer.nested_passthrough_enabled);
    assert!(matches!(
        w_rx.try_recv(),
        Ok(SessionWriteCmd::ShellAssistConfig { enabled: false, nested_passthrough: true, max_history: 0 })
    ));
    expect_nested_host_config(&mut w_rx, false, false, false);

    let d_standby = disabled_outer.apply_live_feature_toggle(
        EscapeFeature::ScreenDiff, Some(true), disabled_caps, &w_tx, &mut pending, &mut tab_gen, false,
    );
    assert!(d_standby.contains("waiting for deeper capable hop"));
    expect_nested_host_config(&mut w_rx, false, true, false);

    let h_on = disabled_outer.apply_live_feature_toggle(
        EscapeFeature::ShellAssist, Some(true), disabled_caps, &w_tx, &mut pending, &mut tab_gen, false,
    );
    assert!(h_on.contains("waiting for deeper capable hop"));
    assert!(disabled_outer.shell_assist_enabled && disabled_outer.local_readline.is_some());
    assert!(matches!(
        w_rx.try_recv(),
        Ok(SessionWriteCmd::ShellAssistConfig { enabled: false, nested_passthrough: true, .. })
    ));
    expect_nested_host_config(&mut w_rx, false, true, true);

    // 2. Over enabled Jump1: ~H OFF -> ~H ON keeps nested_passthrough=true in both frames!
    let mut enabled_outer = InteractiveEnhanceState::new(&opts, win);
    let all_caps = oxssh_proto::Capabilities::all();
    assert!(enabled_outer.apply_live_feature_toggle(
        EscapeFeature::ShellAssist, Some(false), all_caps, &w_tx, &mut pending, &mut tab_gen, false,
    ).contains("OFF"));
    assert!(enabled_outer.nested_passthrough_enabled);
    assert!(matches!(
        w_rx.try_recv(),
        Ok(SessionWriteCmd::ShellAssistConfig { enabled: false, nested_passthrough: true, max_history: 0 })
    ));
    expect_nested_host_config(&mut w_rx, false, false, false);

    assert!(enabled_outer.apply_live_feature_toggle(
        EscapeFeature::ShellAssist, Some(true), all_caps, &w_tx, &mut pending, &mut tab_gen, false,
    ).contains("ON"));
    assert!(matches!(
        w_rx.try_recv(),
        Ok(SessionWriteCmd::ShellAssistConfig { enabled: true, nested_passthrough: true, .. })
    ));
    expect_nested_host_config(&mut w_rx, false, false, true);
}
