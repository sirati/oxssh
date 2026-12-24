//! Regression tests for Audit 2A findings in `oxssh-shell`:
//! - #2: Reject raw PTY `ClientBeacon` when `OXSSH_NESTED_SOCK` is bound without `--nested-passthrough`.
//! - #3: 3+ hop `upstream_screen_diff_active` prevents double `ScreenDiff` while deepest-capable still works.
//! - #4: Deepest-capable `ShellAssist` opt-in update via socket `ClientBeacon`.
//! - #5: `restore_hops` preserves `inner_nested_passthrough` & `feature_query_seen` across reconnect.
//! - #10: `NestedAlert` validates `from_socket` + active `session_nonce` and caps title/body lengths.

#![forbid(unsafe_code)]

use oxssh_shell::{
    ANSI_EXT_PROTOCOL_VERSION, AnsiExtMessage, NestedHopRecord, NestedRelayState,
};

fn beacon(nonce: u64, sa: bool, np: bool) -> AnsiExtMessage {
    AnsiExtMessage::ClientBeacon {
        protocol_version: ANSI_EXT_PROTOCOL_VERSION,
        session_nonce: nonce,
        advertised_cols: 80,
        advertised_rows: 24,
        shell_assist_opt_in: sa,
        nested_passthrough_opt_in: np,
        hop_depth: 0,
    }
}

#[test]
fn finding2_rejects_raw_pty_beacon_when_nested_sock_bound_without_passthrough() {
    let mut relay = NestedRelayState::new(false, 80, 24, 500);
    relay.set_outer_coordination(true);
    relay.set_nested_sock_bound(true);

    // Raw PTY ClientBeacon (from_socket=false) is REJECTED when nested_sock_bound && !outer_opt_in!
    let spoof = relay.handle_inner_message_from(beacon(101, false, false), None, false);
    assert!(spoof.reply_to_inner.is_empty());
    assert!(spoof.forward_upstream.is_empty());
    assert!(!relay.has_active_session());

    // Socket ClientBeacon (from_socket=true) SUCCEEDS!
    let legit = relay.handle_inner_message_from(beacon(102, false, false), None, true);
    assert!(matches!(
        legit.reply_to_inner.as_slice(),
        [AnsiExtMessage::ServerAck { session_nonce: 102, .. }]
    ));
    assert!(relay.has_socket_direct_hop());

    // Explicit --nested-passthrough (`outer_opt_in=true`) still allows APC fallback when no socket hop.
    let mut relay_pt = NestedRelayState::new(true, 80, 24, 500);
    relay_pt.set_nested_sock_bound(true);
    let fallback = relay_pt.handle_inner_message_from(beacon(103, false, true), None, false);
    assert!(matches!(
        fallback.reply_to_inner.as_slice(),
        [AnsiExtMessage::ServerAck { session_nonce: 103, outer_opt_in: true, .. }]
    ));
}

#[test]
fn finding3_upstream_screen_diff_active_prevents_double_encoding_across_disabled_jump2() {
    // Jump2 disabled local ScreenDiff, but Jump1 upstream ALREADY provides ScreenDiff!
    let mut jump2 = NestedRelayState::new(false, 80, 24, 500);
    jump2.set_outer_coordination(true);
    jump2.set_local_screen_diff_active(false);
    jump2.set_upstream_screen_diff_active(true);
    jump2.set_outer_feature_intent(true, true, false);

    let _ = jump2.handle_inner_message_from(beacon(201, false, false), None, true);
    let q = jump2.handle_inner_message_from(
        AnsiExtMessage::NestedFeatureQuery { session_nonce: 201 },
        None,
        true,
    );
    assert_eq!(
        q.reply_to_inner,
        vec![AnsiExtMessage::NestedOuterFeatures {
            session_nonce: 201,
            outer_screen_diff_active: true,
            outer_screen_diff_wanted: true,
            outer_predict_active: true,
            outer_shell_assist_active: false,
            outer_shell_assist_wanted: false,
            outer_opt_in: Some(false),
        }]
    );

    // If Jump1 disables ScreenDiff (`upstream_screen_diff_active = false`), Jump2 pushes active=false!
    jump2.set_upstream_screen_diff_active(false);
    assert_eq!(
        jump2.feature_update_for_direct_hop(),
        Some(AnsiExtMessage::NestedOuterFeatures {
            session_nonce: 201,
            outer_screen_diff_active: false,
            outer_screen_diff_wanted: true,
            outer_predict_active: true,
            outer_shell_assist_active: false,
            outer_shell_assist_wanted: false,
            outer_opt_in: Some(false),
        })
    );
}

#[test]
fn finding4_socket_beacon_refresh_enables_shell_assist_relay_for_deepest_capable_target() {
    let mut jump1 = NestedRelayState::new(true, 80, 24, 500);
    jump1.set_local_shell_assist_active(false);
    jump1.set_outer_feature_intent(true, false, true);

    // Inner initially connects with shell_assist_opt_in=false, nested_passthrough_opt_in=true.
    let _ = jump1.handle_inner_message_from(beacon(301, false, true), None, true);
    assert!(jump1.is_relay_active());
    assert!(!jump1.active_hop_shell_assist_opt_in());
    let blocked = jump1.handle_inner_message_from(
        AnsiExtMessage::HistorySync {
            epoch: 1,
            total_available: 1,
            entries: vec!["blocked".into()],
            incremental: false,
        },
        None,
        true,
    );
    assert!(blocked.forward_upstream.is_empty());

    // After reconciling NestedOuterFeatures, inner refreshes ClientBeacon over socket with sa=true!
    let refreshed = jump1.handle_inner_message_from(beacon(301, true, true), None, true);
    assert!(jump1.active_hop_shell_assist_opt_in());
    assert!(refreshed.forward_upstream.iter().any(|m| matches!(
        m,
        AnsiExtMessage::NestedSessionBegin {
            session_nonce: 301,
            inner_shell_assist: true,
            ..
        }
    )));
    let allowed = jump1.handle_inner_message_from(
        AnsiExtMessage::HistorySync {
            epoch: 2,
            total_available: 1,
            entries: vec!["target2-cmd".into()],
            incremental: false,
        },
        None,
        true,
    );
    assert_eq!(allowed.forward_upstream.len(), 1);
}

#[test]
fn finding5_restore_hops_preserves_passthrough_and_feature_query_regardless_of_order() {
    let direct_hop = NestedHopRecord::from_persisted(
        401, 1, false, true, true, Some(45), 0, false, false, true, false, true,
    );
    let deep_hop = NestedHopRecord::from_persisted(
        402, 2, true, true, false, Some(90), 0, false, false, true, false, true,
    );

    // Order A: restore_hops BEFORE set_outer_opt_in(true).
    let mut relay_a = NestedRelayState::new(false, 80, 24, 500);
    relay_a.restore_hops(vec![direct_hop.clone(), deep_hop.clone()]);
    assert!(!relay_a.is_relay_active());
    relay_a.set_outer_opt_in(true);
    assert!(relay_a.is_relay_active());
    assert!(relay_a.active_hop_shell_assist_opt_in());
    assert!(relay_a.feature_update_for_direct_hop().is_some());

    // Order B: set_outer_opt_in(true) BEFORE restore_hops.
    let mut relay_b = NestedRelayState::new(true, 80, 24, 500);
    relay_b.restore_hops(vec![direct_hop, deep_hop]);
    assert!(relay_b.is_relay_active());
    assert!(relay_b.active_hop_shell_assist_opt_in());
    assert!(relay_b.feature_update_for_direct_hop().is_some());
}

#[test]
fn finding10_nested_alert_requires_socket_and_known_nonce_and_caps_lengths() {
    let mut relay = NestedRelayState::new(false, 80, 24, 500);
    relay.set_outer_coordination(true);
    let _ = relay.handle_inner_message_from(beacon(501, false, false), None, true);

    let big_title = "T".repeat(400);
    let big_body = "B".repeat(3000);
    let alert = AnsiExtMessage::NestedAlert {
        session_nonce: 501,
        title: big_title,
        body: big_body,
    };

    // Raw PTY (from_socket=false) MUST be rejected!
    let pty_act = relay.handle_inner_message_from(alert.clone(), None, false);
    assert!(pty_act.forward_upstream.is_empty());

    // Unknown nonce over socket MUST be rejected!
    let bad_nonce = relay.handle_inner_message_from(
        AnsiExtMessage::NestedAlert {
            session_nonce: 999,
            title: "spoof".into(),
            body: "spoof".into(),
        },
        None,
        true,
    );
    assert!(bad_nonce.forward_upstream.is_empty());

    // Valid socket + active nonce MUST forward upstream with bounded lengths!
    let ok = relay.handle_inner_message_from(alert, None, true);
    assert_eq!(ok.forward_upstream.len(), 1);
    match &ok.forward_upstream[0] {
        AnsiExtMessage::NestedAlert {
            session_nonce,
            title,
            body,
        } => {
            assert_eq!(*session_nonce, 501);
            assert_eq!(title.len(), 256);
            assert_eq!(body.len(), 2048);
        }
        other => panic!("expected NestedAlert, got {other:?}"),
    }
}
