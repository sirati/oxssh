use oxssh_shell::{ANSI_EXT_PROTOCOL_VERSION, BandwidthTier, NestedRelayState, ShellKind};

use super::audit_regressions::make_audit_opts;
use super::*;

fn handshake_inner_with_relay(
    relay: &mut NestedRelayState,
    nonce: u64,
    inner_opts: &PrimarySessionOptions,
    sa_opt_in: bool,
    np_opt_in: bool,
) -> (InteractiveEnhanceState, Vec<AnsiExtMessage>) {
    let win = WindowSize::default();
    let ack = relay.handle_inner_message_from(
        AnsiExtMessage::ClientBeacon {
            protocol_version: ANSI_EXT_PROTOCOL_VERSION,
            session_nonce: nonce,
            advertised_cols: 80,
            advertised_rows: 24,
            shell_assist_opt_in: sa_opt_in,
            nested_passthrough_opt_in: np_opt_in,
            hop_depth: 0,
        },
        None,
        true,
    );
    let feat = relay.handle_inner_message_from(
        AnsiExtMessage::NestedFeatureQuery {
            session_nonce: nonce,
        },
        None,
        true,
    );
    let mut inner = InteractiveEnhanceState::new(inner_opts, win);
    inner.nested_client = NestedHopClient::with_nonce(
        true,
        false,
        win,
        Some(120),
        nonce,
        Arc::new(NestedEndGuard::new(false)),
    );
    for msg in ack.reply_to_inner.into_iter().chain(feat.reply_to_inner) {
        let _ = inner.nested_client.handle_socket_message(msg);
    }
    (inner, ack.forward_upstream)
}

#[test]
fn supported_jump_to_disabled_target_keeps_outer_screen_diff_predict_and_toggles() {
    let win = WindowSize::default();
    let outer_opts = make_audit_opts(
        ScreenDiffMode::Yes,
        PredictiveEchoConfigMode::Auto,
        true,
        false,
    );
    let mut outer = InteractiveEnhanceState::new(&outer_opts, win);
    outer.screen_diff_active = true;

    let mut jump1 = NestedRelayState::new(false, 80, 24, 500);
    jump1.set_outer_coordination(true);
    jump1.set_local_screen_diff_active(true);
    jump1.set_local_shell_assist_active(true);
    jump1.set_outer_feature_intent(true, true, true);

    let inner_opts = make_audit_opts(
        ScreenDiffMode::No,
        PredictiveEchoConfigMode::Yes,
        false,
        false,
    );
    let (mut inner, upstream) = handshake_inner_with_relay(&mut jump1, 3001, &inner_opts, false, false);
    assert!(inner.nested_client.outer_screen_diff_active());
    let trans = inner.apply_nested_host_detected().unwrap();
    assert!(!trans.enable_screen_diff);
    assert!(inner.predictor.is_none());
    assert!(!inner.screen_diff_active);

    // Target lacks OxSSH features: OuterClient keeps Jump1's ScreenDiff + combined RTT + ~D/~P/~H!
    for up in upstream {
        let _ = outer.on_shell_assist_message_with_metrics(&up, 5.0, 0.0);
    }
    let _ = outer.on_shell_assist_message_with_metrics(
        &AnsiExtMessage::LinkMetricsHint {
            session_nonce: Some(3001),
            rtt_ms: 140,
            loss_ppm: 0,
            bandwidth_tier: BandwidthTier::Medium,
        },
        5.0,
        0.0,
    );
    assert!(outer.screen_diff_active);
    assert_eq!(outer.screen_diff_mode, ScreenDiffMode::Yes);
    assert!(outer.shell_assist_enabled);
    assert_eq!(outer.effective_predict_metrics(5.0, 0.0), (145.0, 0.0));

    let (w_tx, _w_rx) = mpsc::channel::<SessionWriteCmd>(16);
    let mut pending = VecDeque::new();
    let mut tab_gen = 0u64;
    let d_off = outer.apply_live_feature_toggle(
        EscapeFeature::ScreenDiff,
        Some(false),
        oxssh_proto::Capabilities::all(),
        &w_tx,
        &mut pending,
        &mut tab_gen,
        false,
    );
    assert!(d_off.contains("OFF"));
    let d_on = outer.apply_live_feature_toggle(
        EscapeFeature::ScreenDiff,
        Some(true),
        oxssh_proto::Capabilities::all(),
        &w_tx,
        &mut pending,
        &mut tab_gen,
        false,
    );
    assert!(d_on.contains("ON") && outer.screen_diff_active);
}

#[test]
fn disabled_jump_to_supported_target_enables_deepest_screen_diff_and_relays_shell_assist() {
    let win = WindowSize::default();
    let outer_opts = make_audit_opts(
        ScreenDiffMode::Yes,
        PredictiveEchoConfigMode::Auto,
        true,
        true,
    );
    let mut outer = InteractiveEnhanceState::new(&outer_opts, win);
    outer.server_screen_diff_disabled = true;
    outer.server_shell_assist_disabled = true;
    outer.screen_diff_active = false;

    // User toggles stay preserved and NestedHostConfig advertises what the user WANTS!
    assert_eq!(outer.screen_diff_mode, ScreenDiffMode::Yes);
    assert!(outer.shell_assist_enabled);
    assert!(outer.status_summary().contains("standby(server-disabled)"));
    let cfg_bytes = outer.encode_nested_host_config_payload().unwrap();
    assert_eq!(
        decode_shell_assist_payload(&cfg_bytes),
        Some(AnsiExtMessage::NestedHostConfig {
            predict_active: true,
            screen_diff_active: true,
            shell_assist_active: true,
            upstream_screen_diff_active: false,
        })
    );

    // Jump1 disabled local ScreenDiff & ShellAssist -> reports outer_screen_diff_active=false, wanted=true.
    let mut jump1 = NestedRelayState::new(true, 80, 24, 500);
    jump1.set_outer_coordination(true);
    jump1.set_local_screen_diff_active(false);
    jump1.set_local_shell_assist_active(false);
    jump1.set_outer_feature_intent(true, true, true);

    let inner_opts = make_audit_opts(ScreenDiffMode::No, PredictiveEchoConfigMode::No, false, true);
    let (mut inner, _) = handshake_inner_with_relay(&mut jump1, 4001, &inner_opts, true, true);
    assert!(!inner.nested_client.outer_screen_diff_active());
    assert!(inner.nested_client.outer_screen_diff_wanted());

    let trans = inner.apply_nested_host_detected().unwrap();
    assert!(!trans.disable_screen_diff && trans.enable_screen_diff);
    assert!(inner.screen_diff_active && inner.predictor.is_none());
    assert!(inner.status_summary().contains("screen-diff=on"));

    // ~D on InnerOxssh stays functional when Jump1 doesn't provide ScreenDiff.
    let (w_tx, _w_rx) = mpsc::channel::<SessionWriteCmd>(8);
    let mut pending = VecDeque::new();
    let mut tab_gen = 0u64;
    assert!(
        inner
            .apply_live_feature_toggle(
                EscapeFeature::ScreenDiff,
                Some(false),
                oxssh_proto::Capabilities::all(),
                &w_tx,
                &mut pending,
                &mut tab_gen,
                false,
            )
            .contains("OFF")
    );
    assert!(
        inner
            .apply_live_feature_toggle(
                EscapeFeature::ScreenDiff,
                Some(true),
                oxssh_proto::Capabilities::all(),
                &w_tx,
                &mut pending,
                &mut tab_gen,
                false,
            )
            .contains("ON")
    );

    // Live Jump1 ScreenDiff activation pushes update -> InnerOxssh drops duplicate ScreenDiff.
    jump1.set_local_screen_diff_active(true);
    let push = jump1.feature_update_for_direct_hop().expect("push update");
    assert!(inner.nested_client.handle_socket_message(push).outer_features_updated);
    assert!(inner.reconcile_nested_outer_features().disable_screen_diff);
    assert!(!inner.screen_diff_active);

    // 3-hop mixed ShellAssist: Jump2 (SA disabled) -> Target2 (SA enabled) cooperates with Target2!
    let mut jump_sa = NestedRelayState::new(true, 80, 24, 500);
    jump_sa.set_outer_coordination(true);
    let (_, h1_up) = handshake_inner_with_relay(&mut jump_sa, 5001, &inner_opts, false, true);
    for up in h1_up {
        let _ = outer.on_shell_assist_message_with_metrics(&up, 5.0, 0.0);
    }
    assert!(outer.nested_downstream.has_non_shell_assist_hop());

    let h2 = jump_sa.handle_inner_message_from(
        AnsiExtMessage::NestedSessionBegin {
            session_nonce: 5002,
            hop_depth: 1,
            inner_shell_assist: true,
        },
        None,
        true,
    );
    for up in h2.forward_upstream {
        let _ = outer.on_shell_assist_message_with_metrics(&up, 5.0, 0.0);
    }
    assert!(!outer.nested_downstream.has_non_shell_assist_hop());
    let _ = outer.on_shell_assist_message_with_metrics(
        &AnsiExtMessage::ShellAssistStatus {
            active: true,
            shell: ShellKind::Bash,
        },
        5.0,
        0.0,
    );
    assert!(outer.local_readline.as_ref().unwrap().is_active());

    let end2 = jump_sa.handle_inner_message_from(
        AnsiExtMessage::NestedSessionEnd {
            session_nonce: 5002,
        },
        None,
        true,
    );
    for up in end2.forward_upstream {
        let _ = outer.on_shell_assist_message_with_metrics(&up, 5.0, 0.0);
    }
    assert!(outer.nested_downstream.has_non_shell_assist_hop());
}
