use super::*;

/// 1. APC frame round-trip, split-chunk streaming, CRC corruption rejection,
///    tmux DCS passthrough unwrap (single + double-nested), and strict
///    passthrough when disabled.
#[test]
fn e2e_apc_protocol_streaming_tmux_and_disabled_passthrough() {
    let beacon = AnsiExtMessage::ClientBeacon {
        protocol_version: ANSI_EXT_PROTOCOL_VERSION,
        session_nonce: 0x1122_3344_5566_7788,
        advertised_cols: 78,
        advertised_rows: 30,
        shell_assist_opt_in: true,
        nested_passthrough_opt_in: true,
        hop_depth: 1,
    };
    let hook = AnsiExtMessage::ShellHookHello {
        shell: ShellKind::Zsh,
        shell_binary_path: Some("/usr/bin/zsh".into()),
        cwd: Some("/srv/app".into()),
        prompt_epoch: 12,
        recent_history: vec!["git status".into(), "cargo check".into()],
    };
    let metrics = AnsiExtMessage::LinkMetricsHint {
        session_nonce: Some(0x1122_3344_5566_7788),
        rtt_ms: 14,
        loss_ppm: 200,
        bandwidth_tier: BandwidthTier::Fast,
    };

    let raw_beacon = encode_apc_frame(&beacon).expect("encode beacon");
    let tmux_hook = encode_tmux_passthrough_frame(&hook).expect("encode tmux hook");
    let double_tmux_metrics =
        wrap_tmux_passthrough(&encode_tmux_passthrough_frame(&metrics).unwrap());

    assert_eq!(decode_apc_frame(&raw_beacon).unwrap(), beacon);
    assert_eq!(decode_apc_frame(&tmux_hook).unwrap(), hook);
    assert_eq!(decode_apc_frame(&double_tmux_metrics).unwrap(), metrics);

    // Corrupt a payload byte -> CRC must reject it.
    let mut corrupted = raw_beacon.clone();
    corrupted[12] = if corrupted[12] == b'Z' { b'Y' } else { b'Z' };
    assert!(decode_apc_frame(&corrupted).is_err());

    // Stream mixed normal terminal bytes, Kitty APC, tmux OSC 52, valid frames, and a corrupted frame.
    let mut wire = Vec::new();
    wire.extend_from_slice(b"prompt$ ");
    wire.extend_from_slice(b"\x1b_Ga=T,f=32;ABCD\x1b\\");
    wire.extend_from_slice(&raw_beacon);
    wire.extend_from_slice(&corrupted);
    wire.extend_from_slice(b"\x1b[1;32mOK\x1b[0m");
    wire.extend_from_slice(&tmux_hook);
    wire.extend_from_slice(b"\x1bPtmux;\x1b\x1b]52;c;dGVzdA==\x07\x1b\\");
    wire.extend_from_slice(&double_tmux_metrics);
    wire.extend_from_slice(b"\r\n");

    // Disabled parser must pass 100% of bytes through untouched.
    let mut disabled = AnsiExtStreamParser::default();
    assert!(!disabled.intercept_enabled());
    let (untouched, none_msgs) = disabled.feed(&wire);
    assert_eq!(untouched, wire);
    assert!(none_msgs.is_empty());

    // Enabled parser fed in awkward 3-byte splits extracts all 3 valid frames, drops corrupted one,
    // and preserves every non-OXSSH byte & escape sequence intact.
    let mut enabled = AnsiExtStreamParser::new(true);
    let mut clean = Vec::new();
    let mut decoded = Vec::new();
    for chunk in wire.chunks(3) {
        let (c, m) = enabled.feed(chunk);
        clean.extend_from_slice(&c);
        decoded.extend(m);
    }

    let expected_clean = b"prompt$ \x1b_Ga=T,f=32;ABCD\x1b\\\x1b[1;32mOK\x1b[0m\x1bPtmux;\x1b\x1b]52;c;dGVzdA==\x07\x1b\\\r\n";
    assert_eq!(clean, expected_clean);
    assert_eq!(decoded, vec![beacon, hook, metrics]);
    assert_eq!(enabled.malformed_frames(), 1);
}

/// 2. Tmux vs full-screen size mismatch + discovery grid rendered inside a
///    simulated 120x40 tmux terminal at `(col=41, row=5, w=78, h=30)` recovers
///    exact `NestedViewport { col: 41, row: 5, cols: 78, rows: 30, full_screen: false }`.
#[test]
fn e2e_tmux_size_mismatch_and_offset_grid_probe_viewport_recovery() {
    let outer_cols = 120u16;
    let outer_rows = 40u16;
    let pane_col = 41u16;
    let pane_row = 5u16;
    let pane_cols = 78u16;
    let pane_rows = 30u16;
    let probe_id = 0x51A7_9C2Eu32;
    let nonce = 777u64;

    // CSI 18t report check.
    let csi_reply = format_csi_18t_response(pane_rows, pane_cols);
    assert_eq!(
        parse_csi_18t_response(&csi_reply),
        Some((pane_cols, pane_rows))
    );
    assert!(is_tmux_or_pane_suspected(
        pane_cols, pane_rows, outer_cols, outer_rows
    ));
    assert!(!is_tmux_or_pane_suspected(
        outer_cols, outer_rows, outer_cols, outer_rows
    ));

    // Set up outer intermediate server relay (outer opted in = true).
    let mut relay = NestedRelayState::new(true, outer_cols, outer_rows, 1000);
    let ack_action = relay.handle_inner_message(
        AnsiExtMessage::ClientBeacon {
            protocol_version: ANSI_EXT_PROTOCOL_VERSION,
            session_nonce: nonce,
            advertised_cols: pane_cols,
            advertised_rows: pane_rows,
            shell_assist_opt_in: true,
            nested_passthrough_opt_in: true,
            hop_depth: 0,
        },
        None,
    );
    assert!(relay.is_relay_active());
    assert!(relay.is_tmux_suspected());
    assert!(matches!(
        ack_action.reply_to_inner.as_slice(),
        [AnsiExtMessage::ServerAck {
            is_tmux_suspected: true,
            request_grid_probe: false,
            ..
        }]
    ));

    // Inner client begins grid probe.
    relay.handle_inner_message(
        AnsiExtMessage::GridProbeBegin {
            session_nonce: nonce,
            probe_id,
            cols: pane_cols,
            rows: pane_rows,
        },
        None,
    );

    // Simulate tmux: inner client writes discovery grid into its 78x30 pane,
    // and tmux composites that pane at (col=41, row=5) inside the outer 120x40 terminal.
    let mut inner_pane = TerminalMirror::new(win_size(u32::from(pane_cols), u32::from(pane_rows)));
    inner_pane.feed(&render_discovery_grid(probe_id, pane_cols, pane_rows));
    let pane_snap = inner_pane.snapshot();

    let mut outer_mirror =
        TerminalMirror::new(win_size(u32::from(outer_cols), u32::from(outer_rows)));
    // Populate outer terminal with other tmux panes, dividers, and status bar.
    outer_mirror.feed(b"\x1b[1;1Hleft-pane$ vim Cargo.toml");
    outer_mirror.feed(b"\x1b[40;1H[tmux] 0:oxssh* 1:logs");
    let mut composite = String::from("\x1b[?7l");
    for r in 0..pane_rows {
        let _ = write!(composite, "\x1b[{};{}H", pane_row + r + 1, pane_col + 1);
        for c in 0..pane_cols {
            composite.push(pane_snap.cell(c, r).expect("pane cell").ch);
        }
    }
    composite.push_str("\x1b[?7h");
    outer_mirror.feed(composite.as_bytes());

    let direct_vp = detect_viewport_in_mirror(&outer_mirror, probe_id, pane_cols, pane_rows)
        .expect("direct viewport scan");
    assert_eq!(
        direct_vp,
        NestedViewport {
            col: 41,
            row: 5,
            cols: 78,
            rows: 30,
            full_screen: false,
        }
    );

    // Inner client finishes grid probe; relay detects exact viewport and notifies inner + upstream.
    let end_action = relay.handle_inner_message(
        AnsiExtMessage::GridProbeEnd {
            session_nonce: nonce,
            probe_id,
        },
        Some(&outer_mirror),
    );
    assert_eq!(relay.viewport(), Some(direct_vp));
    assert_eq!(
        end_action.reply_to_inner,
        vec![AnsiExtMessage::ViewportResolved {
            session_nonce: nonce,
            viewport: direct_vp,
        }]
    );
    assert_eq!(end_action.forward_upstream, end_action.reply_to_inner);

    // Inner client restores cleanly after GridProbeEnd.
    inner_pane.feed(render_discovery_grid_restore());
    assert!(!inner_pane.is_alt_screen());

    // Downstream NestedScreenDiff is composed into outer coordinates and relayed upstream.
    let inner_diff = encode_nested_screen_diff(
        1,
        NestedViewport {
            col: 2,
            row: 3,
            cols: 40,
            rows: 10,
            full_screen: false,
        },
        55,
        false,
        b"\x1b[1;1Hnested-update",
    );
    let fwd = relay.handle_inner_message(inner_diff, None);
    assert_eq!(fwd.forward_upstream.len(), 1);
    match &fwd.forward_upstream[0] {
        AnsiExtMessage::NestedScreenDiff {
            hop_depth,
            viewport,
            generation,
            ..
        } => {
            assert_eq!(*hop_depth, 2);
            assert_eq!(*generation, 55);
            assert_eq!(
                *viewport,
                NestedViewport {
                    col: 43,
                    row: 8,
                    cols: 40,
                    rows: 10,
                    full_screen: false,
                }
            );
            assert_eq!(
                decode_nested_screen_diff(&fwd.forward_upstream[0]).unwrap(),
                Some(b"\x1b[1;1Hnested-update".to_vec())
            );
        }
        other => panic!("unexpected forwarded message: {other:?}"),
    }
}
