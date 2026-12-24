use oxssh_core::WindowSize;
use oxssh_term::TerminalMirror;

use crate::ansi_proto::{
    ANSI_EXT_PROTOCOL_VERSION, AnsiExtMessage, AnsiExtStreamParser, encode_apc_frame,
    encode_tmux_passthrough_frame,
};
use crate::nested::{BandwidthTier, NestedRelayState, NestedViewport, encode_nested_screen_diff};
use crate::probe::{CompletionCandidate, is_password_prompt_snapshot};

#[test]
fn nested_coordination_messages_roundtrip_raw_and_tmux_apc() {
    let msgs = [
        AnsiExtMessage::NestedHostConfig {
            predict_active: true,
            screen_diff_active: true,
            shell_assist_active: false,
            upstream_screen_diff_active: false,
        },
        AnsiExtMessage::NestedSessionBegin {
            session_nonce: 0xDEAD_BEEF,
            hop_depth: 1,
            inner_shell_assist: false,
        },
        AnsiExtMessage::NestedTermState {
            session_nonce: 0xDEAD_BEEF,
            alt_screen: false,
            password_prompt: true,
            cursor_visible: true,
            mouse_mode: false,
        },
        AnsiExtMessage::NestedSessionEnd {
            session_nonce: 0xDEAD_BEEF,
        },
    ];

    for msg in &msgs {
        let raw = encode_apc_frame(msg).expect("encode raw apc");
        let mut p1 = AnsiExtStreamParser::new(true);
        let (clean1, decoded1) = p1.feed(&raw);
        assert!(clean1.is_empty());
        assert_eq!(decoded1, vec![msg.clone()]);

        let wrapped = encode_tmux_passthrough_frame(msg).expect("encode tmux apc");
        let mut p2 = AnsiExtStreamParser::new(true);
        let (clean2, decoded2) = p2.feed(&wrapped);
        assert!(clean2.is_empty());
        assert_eq!(decoded2, vec![msg.clone()]);
    }
}

#[test]
fn outer_coordination_relays_telemetry_while_preserving_dual_opt_in_gate() {
    let mut relay = NestedRelayState::new(false, 80, 24, 500);
    relay.set_outer_coordination(true);
    assert!(!relay.has_active_session());

    // Inner SSHv2 client connects without nested_passthrough_opt_in or shell_assist_opt_in.
    let a = relay.handle_inner_message(
        AnsiExtMessage::ClientBeacon {
            protocol_version: ANSI_EXT_PROTOCOL_VERSION,
            session_nonce: 4242,
            advertised_cols: 80,
            advertised_rows: 24,
            shell_assist_opt_in: false,
            nested_passthrough_opt_in: false,
            hop_depth: 0,
        },
        None,
    );
    assert!(relay.has_active_session());
    assert!(!relay.is_relay_active());
    assert!(matches!(
        a.reply_to_inner.as_slice(),
        [AnsiExtMessage::ServerAck {
            session_nonce: 4242,
            outer_opt_in: false,
            request_grid_probe: false,
            ..
        }]
    ));
    assert_eq!(
        a.forward_upstream,
        vec![AnsiExtMessage::NestedSessionBegin {
            session_nonce: 4242,
            hop_depth: 1,
            inner_shell_assist: false,
        }]
    );

    // LinkMetricsHint and NestedTermState MUST relay upstream for outer predictive echo.
    let m = relay.handle_inner_message(
        AnsiExtMessage::LinkMetricsHint {
            session_nonce: Some(4242),
            rtt_ms: 175,
            loss_ppm: 2500,
            bandwidth_tier: BandwidthTier::Medium,
        },
        None,
    );
    assert_eq!(
        m.forward_upstream,
        vec![AnsiExtMessage::LinkMetricsHint {
            session_nonce: Some(4242),
            rtt_ms: 175,
            loss_ppm: 2500,
            bandwidth_tier: BandwidthTier::Medium,
        }]
    );

    let ts = AnsiExtMessage::NestedTermState {
        session_nonce: 4242,
        alt_screen: false,
        password_prompt: true,
        cursor_visible: true,
        mouse_mode: false,
    };
    let t = relay.handle_inner_message(ts.clone(), None);
    assert_eq!(t.forward_upstream, vec![ts]);

    // Dual-opt-in payloads MUST remain blocked when outer_opt_in == false.
    let blocked_diff = encode_nested_screen_diff(0, NestedViewport::full(80, 24), 1, true, b"x");
    assert!(
        relay
            .handle_inner_message(blocked_diff, None)
            .forward_upstream
            .is_empty()
    );
    let blocked_hist = AnsiExtMessage::HistorySync {
        epoch: 1,
        total_available: 1,
        entries: vec!["ls".into()],
        incremental: false,
    };
    assert!(
        relay
            .handle_inner_message(blocked_hist, None)
            .forward_upstream
            .is_empty()
    );
    let blocked_comp = AnsiExtMessage::CompletionCacheUpdate {
        prefix: "git ".into(),
        level: 1,
        is_filepath: false,
        candidates: vec![CompletionCandidate::new("status")],
        exhausted: false,
    };
    assert!(
        relay
            .handle_inner_message(blocked_comp, None)
            .forward_upstream
            .is_empty()
    );

    // NestedSessionEnd relays upstream and resets active session state cleanly.
    let end = relay.handle_inner_message(
        AnsiExtMessage::NestedSessionEnd {
            session_nonce: 4242,
        },
        None,
    );
    assert_eq!(
        end.forward_upstream,
        vec![AnsiExtMessage::NestedSessionEnd {
            session_nonce: 4242,
        }]
    );
    assert!(!relay.has_active_session());
}

#[test]
fn password_prompt_snapshot_matches_secret_prompts_without_shell_false_positives() {
    let win = WindowSize {
        cols: 80,
        rows: 24,
        pixel_width: 0,
        pixel_height: 0,
    };
    for secret in [
        b"Password: ".as_slice(),
        b"alice@target-sshd's password: ",
        b"[sudo] password for alice: ",
        b"Enter passphrase for key '/home/alice/.ssh/id_ed25519': ",
        b"Verification code: ",
    ] {
        let mut mirror = TerminalMirror::new(win);
        mirror.feed(secret);
        assert!(
            is_password_prompt_snapshot(&mirror.snapshot()),
            "expected password prompt match for {:?}",
            String::from_utf8_lossy(secret)
        );
    }

    for normal in [
        b"alice@jump-host:~$ ".as_slice(),
        b"alice@jump-host:~$ cat password.txt",
        b"alice@jump-host:~$ echo password:",
        b"alice@jump-host:% echo passphrase:",
        b"\x1b[?1049hPassword: ",
    ] {
        let mut mirror = TerminalMirror::new(win);
        mirror.feed(normal);
        assert!(
            !is_password_prompt_snapshot(&mirror.snapshot()),
            "unexpected password prompt false positive for {:?}",
            String::from_utf8_lossy(normal)
        );
    }
}

#[test]
fn deepest_capable_nested_feature_query_and_multihop_shell_assist_relay() {
    let mut relay = NestedRelayState::new(true, 80, 24, 500);
    relay.set_outer_coordination(true);
    relay.set_local_screen_diff_active(false);
    relay.set_local_shell_assist_active(false);
    relay.set_outer_feature_intent(true, true, true);

    // Direct hop (Jump2) lacks ShellAssist, but opts into nested_passthrough.
    let _ = relay.handle_inner_message_from(
        AnsiExtMessage::ClientBeacon {
            protocol_version: ANSI_EXT_PROTOCOL_VERSION,
            session_nonce: 7001,
            advertised_cols: 80,
            advertised_rows: 24,
            shell_assist_opt_in: false,
            nested_passthrough_opt_in: true,
            hop_depth: 0,
        },
        None,
        true,
    );
    assert!(relay.is_relay_active());
    assert!(!relay.active_hop_shell_assist_opt_in());

    // Socket feature query reports disabled local ScreenDiff + wanted user intent.
    let q = relay.handle_inner_message_from(
        AnsiExtMessage::NestedFeatureQuery {
            session_nonce: 7001,
        },
        None,
        true,
    );
    assert_eq!(
        q.reply_to_inner,
        vec![AnsiExtMessage::NestedOuterFeatures {
            session_nonce: 7001,
            outer_screen_diff_active: false,
            outer_screen_diff_wanted: true,
            outer_predict_active: true,
            outer_shell_assist_active: false,
            outer_shell_assist_wanted: true,
            outer_opt_in: Some(true),
        }]
    );

    // Deeper hop (Target2) supports ShellAssist -> relay forwards its history & completions.
    let _ = relay.handle_inner_message_from(
        AnsiExtMessage::NestedSessionBegin {
            session_nonce: 7002,
            hop_depth: 1,
            inner_shell_assist: true,
        },
        None,
        true,
    );
    assert!(relay.active_hop_shell_assist_opt_in());
    let hist = AnsiExtMessage::HistorySync {
        epoch: 1,
        total_available: 1,
        entries: vec!["deep-target-cmd".into()],
        incremental: false,
    };
    assert_eq!(
        relay
            .handle_inner_message_from(hist.clone(), None, true)
            .forward_upstream,
        vec![hist]
    );

    // Exiting Target2 restores Jump2's non-ShellAssist gate cleanly.
    let _ = relay.handle_inner_message_from(
        AnsiExtMessage::NestedSessionEnd {
            session_nonce: 7002,
        },
        None,
        true,
    );
    assert!(!relay.active_hop_shell_assist_opt_in());
}
