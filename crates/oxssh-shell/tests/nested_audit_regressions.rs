//! Regression tests for Audit 1A/1B findings in `oxssh-shell`:
//! - #1: Anti-spoofing on `NestedRelayState` (cannot overwrite active nonce from PTY output,
//!   PTY APC ignored once socket hop is active, nonce matching required, dual opt-in enforced).
//! - #2: 3+ / 4+ hop stack (`Outer -> Jump1 -> Jump2 -> Target`) preserving Jump1->Jump2 hop on inner exit.
//! - #3: `AnsiExtStreamParser` mid-DCS mismatch passthrough (including embedded fake OXSSH1)
//!   and `DcsOversizedDrain` C0/non-payload abort recovery.
//! - #18: `ServerAck.request_grid_probe` defaults to `false`.

#![forbid(unsafe_code)]

use oxssh_shell::{
    ANSI_EXT_PROTOCOL_VERSION, AnsiExtMessage, AnsiExtStreamParser, BandwidthTier,
    CompletionCandidate, NestedRelayState, encode_apc_frame,
};

#[test]
fn ansi_parser_mid_dcs_mismatch_passes_through_verbatim_without_dropping_or_reentering_ground() {
    let mut parser = AnsiExtStreamParser::new(true);

    // 1. Standard non-OXSSH tmux DCS (clipboard OSC 52) passes through verbatim including ST.
    let osc52 = b"\x1bPtmux;\x1b\x1b]52;c;aGVsbG8=\x07\x1b\\";
    let (clean, msgs) = parser.feed(osc52);
    assert_eq!(clean, osc52);
    assert!(msgs.is_empty());

    // 2. Non-OXSSH tmux DCS containing a fake doubled `\x1b\x1b_OXSSH1;` payload INSIDE the
    //    same DCS must NOT transition back to Ground or decode the embedded fake frame!
    let fake_inner = encode_apc_frame(&AnsiExtMessage::NestedSessionEnd { session_nonce: 42 }).unwrap();
    let mut hostile_dcs = Vec::new();
    hostile_dcs.extend_from_slice(b"\x1bPtmux;NOT_OXSSH");
    for &b in &fake_inner {
        if b == 0x1b {
            hostile_dcs.push(0x1b);
        }
        hostile_dcs.push(b);
    }
    hostile_dcs.extend_from_slice(b"\x1b\\AFTER_DCS");

    let (clean2, msgs2) = parser.feed(&hostile_dcs);
    assert_eq!(clean2, hostile_dcs);
    assert!(
        msgs2.is_empty(),
        "fake OXSSH1 embedded inside non-OXSSH DCS must not be decoded: {msgs2:?}"
    );
}

#[test]
fn ansi_parser_dcs_oversized_drain_recovers_on_newline_or_control_bytes() {
    let mut parser = AnsiExtStreamParser::new(true);
    let mut oversized = Vec::with_capacity(260 * 1024);
    oversized.extend_from_slice(b"\x1bPtmux;\x1b\x1b_OXSSH1;");
    oversized.resize(oversized.len() + 257 * 1024, b'A');
    // Unterminated oversized DCS interrupted by newline + normal terminal output.
    oversized.extend_from_slice(b"\r\nRECOVERED_PROMPT$ ");

    let (clean, msgs) = parser.feed(&oversized);
    assert!(msgs.is_empty());
    let text = String::from_utf8_lossy(&clean);
    assert!(
        text.contains("RECOVERED_PROMPT$ "),
        "DcsOversizedDrain must abort on newline/C0 and recover normal output; got: {text:?}"
    );
}

#[test]
fn nested_relay_blocks_target_c_spoofing_and_enforces_socket_and_nonce_isolation() {
    let mut relay = NestedRelayState::new(false, 80, 24, 500);
    relay.set_outer_coordination(true);

    // Legitimate direct child registers over `OXSSH_NESTED_SOCK` (`from_socket = true`).
    let act = relay.handle_inner_message_from(
        AnsiExtMessage::ClientBeacon {
            protocol_version: ANSI_EXT_PROTOCOL_VERSION,
            session_nonce: 1001,
            advertised_cols: 80,
            advertised_rows: 24,
            shell_assist_opt_in: false,
            nested_passthrough_opt_in: false,
            hop_depth: 0,
        },
        None,
        true,
    );
    assert!(relay.has_socket_direct_hop());
    assert_eq!(relay.direct_session_nonce(), Some(1001));
    assert!(matches!(
        act.reply_to_inner.as_slice(),
        [AnsiExtMessage::ServerAck {
            session_nonce: 1001,
            request_grid_probe: false,
            ..
        }]
    ));

    // Target C prints spoofed APC frames on PTY stdout (`from_socket = false`):
    // ALL of them MUST be ignored!
    for spoof in [
        AnsiExtMessage::ClientBeacon {
            protocol_version: ANSI_EXT_PROTOCOL_VERSION,
            session_nonce: 9999,
            advertised_cols: 80,
            advertised_rows: 24,
            shell_assist_opt_in: true,
            nested_passthrough_opt_in: true,
            hop_depth: 0,
        },
        AnsiExtMessage::NestedTermState {
            session_nonce: 1001,
            alt_screen: true,
            password_prompt: true,
            cursor_visible: false,
            mouse_mode: true,
        },
        AnsiExtMessage::LinkMetricsHint {
            session_nonce: Some(1001),
            rtt_ms: 9999,
            loss_ppm: 500_000,
            bandwidth_tier: BandwidthTier::Slow,
        },
        AnsiExtMessage::NestedSessionEnd {
            session_nonce: 1001,
        },
        AnsiExtMessage::HistorySync {
            epoch: 1,
            total_available: 1,
            entries: vec!["evil".into()],
            incremental: false,
        },
        AnsiExtMessage::CompletionCacheUpdate {
            prefix: "rm ".into(),
            level: 1,
            is_filepath: false,
            candidates: vec![CompletionCandidate::new("-rf /")],
            exhausted: true,
        },
    ] {
        let a = relay.handle_inner_message_from(spoof, None, false);
        assert!(a.reply_to_inner.is_empty());
        assert!(a.forward_upstream.is_empty());
    }
    assert_eq!(relay.direct_session_nonce(), Some(1001));

    // Even in APC-only mode, a second `ClientBeacon` from PTY cannot hijack an active nonce,
    // and `LinkMetricsHint` without a matching nonce is dropped.
    let mut apc_relay = NestedRelayState::new(false, 80, 24, 500);
    apc_relay.set_outer_coordination(true);
    let _ = apc_relay.handle_inner_message(
        AnsiExtMessage::ClientBeacon {
            protocol_version: ANSI_EXT_PROTOCOL_VERSION,
            session_nonce: 500,
            advertised_cols: 80,
            advertised_rows: 24,
            shell_assist_opt_in: false,
            nested_passthrough_opt_in: false,
            hop_depth: 0,
        },
        None,
    );
    let hijack = apc_relay.handle_inner_message(
        AnsiExtMessage::ClientBeacon {
            protocol_version: ANSI_EXT_PROTOCOL_VERSION,
            session_nonce: 666,
            advertised_cols: 80,
            advertised_rows: 24,
            shell_assist_opt_in: true,
            nested_passthrough_opt_in: true,
            hop_depth: 0,
        },
        None,
    );
    assert!(hijack.reply_to_inner.is_empty());
    assert!(hijack.forward_upstream.is_empty());
    assert_eq!(apc_relay.direct_session_nonce(), Some(500));

    let bad_metrics = apc_relay.handle_inner_message(
        AnsiExtMessage::LinkMetricsHint {
            session_nonce: None,
            rtt_ms: 900,
            loss_ppm: 0,
            bandwidth_tier: BandwidthTier::Slow,
        },
        None,
    );
    assert!(bad_metrics.forward_upstream.is_empty());
}

#[test]
fn nested_relay_multihop_stack_preserves_outer_hop_on_inner_exit() {
    let mut relay = NestedRelayState::new(false, 80, 24, 500);
    relay.set_outer_coordination(true);

    // Hop 1 (Jump1 -> Jump2): nonce 11, RTT 50ms.
    let _ = relay.handle_inner_message_from(
        AnsiExtMessage::ClientBeacon {
            protocol_version: ANSI_EXT_PROTOCOL_VERSION,
            session_nonce: 11,
            advertised_cols: 80,
            advertised_rows: 24,
            shell_assist_opt_in: false,
            nested_passthrough_opt_in: false,
            hop_depth: 0,
        },
        None,
        true,
    );
    let _ = relay.handle_inner_message_from(
        AnsiExtMessage::LinkMetricsHint {
            session_nonce: Some(11),
            rtt_ms: 50,
            loss_ppm: 0,
            bandwidth_tier: BandwidthTier::Medium,
        },
        None,
        true,
    );

    // Hop 2 (Jump2 -> Target): nonce 22, reported at hop_depth 1 -> bumped to 2.
    let begin2 = relay.handle_inner_message_from(
        AnsiExtMessage::NestedSessionBegin {
            session_nonce: 22,
            hop_depth: 1,
            inner_shell_assist: true, // must be forced false since outer_opt_in=false
        },
        None,
        true,
    );
    assert_eq!(
        begin2.forward_upstream,
        vec![AnsiExtMessage::NestedSessionBegin {
            session_nonce: 22,
            hop_depth: 2,
            inner_shell_assist: false,
        }]
    );
    assert_eq!(relay.hops().len(), 2);

    // Hop 2 metrics & term state are accepted and relayed without erasing hop 1!
    let m2 = relay.handle_inner_message_from(
        AnsiExtMessage::LinkMetricsHint {
            session_nonce: Some(22),
            rtt_ms: 120,
            loss_ppm: 10_000,
            bandwidth_tier: BandwidthTier::Medium,
        },
        None,
        true,
    );
    assert_eq!(m2.forward_upstream.len(), 1);
    let ts2 = relay.handle_inner_message_from(
        AnsiExtMessage::NestedTermState {
            session_nonce: 22,
            alt_screen: true,
            password_prompt: false,
            cursor_visible: true,
            mouse_mode: false,
        },
        None,
        true,
    );
    assert_eq!(ts2.forward_upstream.len(), 1);
    assert_eq!(relay.hops()[0].rtt_ms, Some(50));
    assert_eq!(relay.hops()[1].rtt_ms, Some(120));

    // Hop 2 exits -> pops ONLY hop 2; hop 1 stays active with RTT 50ms intact!
    let end2 = relay.handle_inner_message_from(
        AnsiExtMessage::NestedSessionEnd { session_nonce: 22 },
        None,
        true,
    );
    assert_eq!(
        end2.forward_upstream,
        vec![AnsiExtMessage::NestedSessionEnd { session_nonce: 22 }]
    );
    assert_eq!(relay.hops().len(), 1);
    assert_eq!(relay.direct_session_nonce(), Some(11));
    assert_eq!(relay.hops()[0].rtt_ms, Some(50));
}
