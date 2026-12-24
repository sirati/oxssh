use super::*;
use oxssh_core::WindowSize;

#[path = "coordination_tests.rs"]
mod coordination_tests;

fn win_size(cols: u32, rows: u32) -> WindowSize {
    WindowSize {
        cols,
        rows,
        pixel_width: 0,
        pixel_height: 0,
    }
}

#[test]
fn reject_oversized_nested_payload_and_overflowing_viewport() {
    let viewport = NestedViewport {
        col: u16::MAX - 1,
        ..NestedViewport::full(3, 1)
    };
    assert!(!viewport.fits_within(u16::MAX, 1));
    let msg = AnsiExtMessage::NestedScreenDiff {
        hop_depth: 1,
        viewport,
        generation: 1,
        full_resync: true,
        ansi_diff_b64: "a".repeat(MAX_ANSI_FRAME_BYTES + 1),
    };
    assert!(matches!(
        decode_nested_screen_diff(&msg),
        Err(OxError::FrameTooLarge { .. })
    ));
}

#[test]
fn relay_requires_shell_assist_for_history() {
    let mut relay = NestedRelayState::new(true, 80, 24, 1000);
    relay.handle_inner_message(
        AnsiExtMessage::ClientBeacon {
            protocol_version: 1,
            session_nonce: 1,
            advertised_cols: 80,
            advertised_rows: 24,
            shell_assist_opt_in: false,
            nested_passthrough_opt_in: true,
            hop_depth: 0,
        },
        None,
    );
    assert!(relay.is_relay_active());
    let history = AnsiExtMessage::HistorySync {
        epoch: 1,
        total_available: 1,
        entries: vec!["ls".into()],
        incremental: true,
    };
    assert!(
        relay
            .handle_inner_message(history, None)
            .forward_upstream
            .is_empty()
    );
    let diff = encode_nested_screen_diff(0, NestedViewport::full(81, 24), 1, true, b"");
    assert!(
        relay
            .handle_inner_message(diff, None)
            .forward_upstream
            .is_empty()
    );
}

#[test]
fn bandwidth_tier_and_history_caps() {
    assert_eq!(BandwidthTier::from_metrics(300, 0), BandwidthTier::Slow);
    assert_eq!(BandwidthTier::from_metrics(20, 60_000), BandwidthTier::Slow);
    assert_eq!(
        BandwidthTier::from_metrics(120, 5_000),
        BandwidthTier::Medium
    );
    assert_eq!(BandwidthTier::from_metrics(15, 1_000), BandwidthTier::Fast);

    assert_eq!(effective_history_limit(BandwidthTier::Slow, 1000), 50);
    assert_eq!(effective_history_limit(BandwidthTier::Slow, 20), 20);
    assert_eq!(effective_history_limit(BandwidthTier::Medium, 1000), 250);
    assert_eq!(effective_history_limit(BandwidthTier::Fast, 1000), 1000);
}

#[test]
fn csi_18t_roundtrip() {
    let resp = format_csi_18t_response(40, 120);
    assert_eq!(resp, b"\x1b[8;40;120t");
    assert_eq!(parse_csi_18t_response(&resp), Some((120, 40)));
    assert_eq!(
        parse_csi_18t_response(b"noise\x1b[8;24;80tmore"),
        Some((80, 24))
    );
    assert_eq!(parse_csi_18t_response(b"\x1b[8;0;80t"), None);
}

#[test]
fn full_screen_grid_probe_detected() {
    let mut mirror = TerminalMirror::new(win_size(80, 24));
    let grid = render_discovery_grid(0x1234_ABCD, 80, 24);
    mirror.feed(&grid);

    let vp = detect_viewport_in_mirror(&mirror, 0x1234_ABCD, 80, 24)
        .expect("full-screen viewport detected");
    assert_eq!(vp, NestedViewport::full(80, 24));
    assert!(detect_viewport_in_mirror(&mirror, 0x9999_9999, 80, 24).is_none());

    mirror.feed(render_discovery_grid_restore());
    assert!(!mirror.is_alt_screen());
}

#[test]
fn offset_tmux_pane_grid_probe_detected() {
    let mut inner = TerminalMirror::new(win_size(78, 30));
    inner.feed(&render_discovery_grid(0xCAFE_BABE, 78, 30));
    let inner_snap = inner.snapshot();

    let mut outer = TerminalMirror::new(win_size(120, 40));
    // Fill outer terminal with simulated tmux border/status noise first.
    outer.feed(b"\x1b[1;1Hleft-pane-content\x1b[40;1H[0] 0:bash*");
    // Blit inner pane snapshot into outer terminal at (col=41, row=5).
    let mut blit = String::from("\x1b[?7l");
    for r in 0..inner_snap.rows {
        let outer_r = 5 + r + 1;
        let outer_c = 41 + 1;
        let _ = write!(blit, "\x1b[{outer_r};{outer_c}H");
        for c in 0..inner_snap.cols {
            blit.push(inner_snap.cell(c, r).unwrap().ch);
        }
    }
    blit.push_str("\x1b[?7h");
    outer.feed(blit.as_bytes());

    let vp = detect_viewport_in_mirror(&outer, 0xCAFE_BABE, 78, 30)
        .expect("tmux pane viewport detected");
    assert_eq!(
        vp,
        NestedViewport {
            col: 41,
            row: 5,
            cols: 78,
            rows: 30,
            full_screen: false,
        }
    );
}

#[test]
fn dual_opt_in_gate_blocks_unilateral_activation() {
    let beacon_on = AnsiExtMessage::ClientBeacon {
        protocol_version: 1,
        session_nonce: 100,
        advertised_cols: 80,
        advertised_rows: 24,
        shell_assist_opt_in: true,
        nested_passthrough_opt_in: true,
        hop_depth: 0,
    };
    let beacon_off = AnsiExtMessage::ClientBeacon {
        protocol_version: 1,
        session_nonce: 101,
        advertised_cols: 80,
        advertised_rows: 24,
        shell_assist_opt_in: true,
        nested_passthrough_opt_in: false,
        hop_depth: 0,
    };

    // Case 1: outer OFF, inner ON -> must NOT activate.
    let mut s1 = NestedRelayState::new(false, 80, 24, 1000);
    let a1 = s1.handle_inner_message(beacon_on.clone(), None);
    assert!(!s1.is_relay_active());
    assert!(matches!(
        a1.reply_to_inner.as_slice(),
        [AnsiExtMessage::ServerAck {
            outer_opt_in: false,
            request_grid_probe: false,
            ..
        }]
    ));
    let fwd = s1.handle_inner_message(
        AnsiExtMessage::HistorySync {
            epoch: 1,
            total_available: 1,
            entries: vec!["ls".into()],
            incremental: false,
        },
        None,
    );
    assert!(fwd.forward_upstream.is_empty());

    // Case 2: outer ON, inner OFF -> must NOT activate.
    let mut s2 = NestedRelayState::new(true, 80, 24, 1000);
    let a2 = s2.handle_inner_message(beacon_off, None);
    assert!(!s2.is_relay_active());
    assert!(matches!(
        a2.reply_to_inner.as_slice(),
        [AnsiExtMessage::ServerAck {
            outer_opt_in: true,
            request_grid_probe: false,
            ..
        }]
    ));

    // Case 3: BOTH ON -> activates!
    let mut s3 = NestedRelayState::new(true, 120, 40, 1000);
    let a3 = s3.handle_inner_message(beacon_on, None);
    assert!(s3.is_relay_active());
    assert!(s3.is_tmux_suspected());
    assert!(matches!(
        a3.reply_to_inner.as_slice(),
        [AnsiExtMessage::ServerAck {
            outer_opt_in: true,
            is_tmux_suspected: true,
            request_grid_probe: false,
            ..
        }]
    ));
}

#[test]
fn outer_features_gates_shell_assist_wanted_on_outer_opt_in() {
    // 1. `--attach --shell-assist` without `--nested-passthrough` (`outer_opt_in == false`).
    let mut relay = NestedRelayState::new(false, 80, 24, 500);
    relay.set_outer_coordination(true);
    relay.set_local_shell_assist_active(true);
    assert_eq!(
        relay.outer_features_message(501),
        AnsiExtMessage::NestedOuterFeatures {
            session_nonce: 501,
            outer_screen_diff_active: true,
            outer_screen_diff_wanted: false,
            outer_predict_active: true,
            outer_shell_assist_active: true,
            outer_shell_assist_wanted: false,
            outer_opt_in: Some(false),
        }
    );

    // 2. Explicit `NestedHostConfig` intent (`~0` then `~H` ON) while `outer_opt_in == false`.
    relay.set_outer_feature_intent(true, false, true);
    assert!(matches!(
        relay.outer_features_message(502),
        AnsiExtMessage::NestedOuterFeatures {
            session_nonce: 502,
            outer_shell_assist_wanted: false,
            outer_opt_in: Some(false),
            ..
        }
    ));

    // 3. Re-enabling `outer_opt_in` advertises `outer_opt_in: Some(true)` and `wanted: true`.
    relay.set_outer_opt_in(true);
    assert!(matches!(
        relay.outer_features_message(503),
        AnsiExtMessage::NestedOuterFeatures {
            session_nonce: 503,
            outer_shell_assist_wanted: true,
            outer_opt_in: Some(true),
            ..
        }
    ));

    // 4. Downgrading `outer_opt_in` back to false advertises `Some(false)` and `wanted: false`.
    relay.set_outer_opt_in(false);
    assert!(matches!(
        relay.outer_features_message(504),
        AnsiExtMessage::NestedOuterFeatures {
            session_nonce: 504,
            outer_shell_assist_wanted: false,
            outer_opt_in: Some(false),
            ..
        }
    ));

    // 5. Legacy JSON without `outer_opt_in` deserializes cleanly as `None`.
    let legacy_json = r#"{"type":"nested_outer_features","session_nonce":505,"outer_screen_diff_active":false,"outer_screen_diff_wanted":false,"outer_predict_active":true,"outer_shell_assist_active":false,"outer_shell_assist_wanted":true}"#;
    let parsed: AnsiExtMessage = serde_json::from_str(legacy_json).expect("legacy parse");
    assert!(matches!(
        parsed,
        AnsiExtMessage::NestedOuterFeatures {
            session_nonce: 505,
            outer_shell_assist_wanted: true,
            outer_opt_in: None,
            ..
        }
    ));
}
