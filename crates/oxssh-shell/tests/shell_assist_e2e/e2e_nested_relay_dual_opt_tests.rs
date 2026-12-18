use super::*;

/// 3. Dual opt-in gate: nested relay refuses activation if EITHER outer OR inner opt-in is false.
#[test]
fn e2e_nested_relay_dual_opt_in_gate() {
    let history_msg = AnsiExtMessage::HistorySync {
        epoch: 3,
        total_available: 2,
        entries: vec!["ls".into(), "pwd".into()],
        incremental: false,
    };
    let comp_msg = AnsiExtMessage::CompletionCacheUpdate {
        prefix: "git ".into(),
        level: 1,
        is_filepath: false,
        candidates: vec![CompletionCandidate::new("status")],
        exhausted: false,
    };

    // Outer OFF, Inner ON -> MUST refuse.
    let mut r_outer_off = NestedRelayState::new(false, 80, 24, 1000);
    let _ = r_outer_off.handle_inner_message(
        AnsiExtMessage::ClientBeacon {
            protocol_version: 1,
            session_nonce: 1,
            advertised_cols: 80,
            advertised_rows: 24,
            shell_assist_opt_in: true,
            nested_passthrough_opt_in: true,
            hop_depth: 0,
        },
        None,
    );
    assert!(!r_outer_off.is_relay_active());
    assert!(
        r_outer_off
            .handle_inner_message(history_msg.clone(), None)
            .forward_upstream
            .is_empty()
    );
    assert!(
        r_outer_off
            .handle_inner_message(comp_msg.clone(), None)
            .forward_upstream
            .is_empty()
    );

    // Outer ON, Inner OFF -> MUST refuse.
    let mut r_inner_off = NestedRelayState::new(true, 80, 24, 1000);
    let _ = r_inner_off.handle_inner_message(
        AnsiExtMessage::ClientBeacon {
            protocol_version: 1,
            session_nonce: 2,
            advertised_cols: 80,
            advertised_rows: 24,
            shell_assist_opt_in: false,
            nested_passthrough_opt_in: false,
            hop_depth: 0,
        },
        None,
    );
    assert!(!r_inner_off.is_relay_active());
    assert!(
        r_inner_off
            .handle_inner_message(history_msg.clone(), None)
            .forward_upstream
            .is_empty()
    );

    // Outer ON, Inner ON -> activates and adapts history cap to BandwidthTier!
    let mut r_both_on = NestedRelayState::new(true, 80, 24, 1000);
    assert_eq!(r_both_on.update_link_metrics(400, 0), BandwidthTier::Slow);
    let ack = r_both_on.handle_inner_message(
        AnsiExtMessage::ClientBeacon {
            protocol_version: 1,
            session_nonce: 3,
            advertised_cols: 80,
            advertised_rows: 24,
            shell_assist_opt_in: true,
            nested_passthrough_opt_in: true,
            hop_depth: 0,
        },
        None,
    );
    assert!(r_both_on.is_relay_active());
    assert!(matches!(
        ack.reply_to_inner.as_slice(),
        [AnsiExtMessage::ServerAck {
            max_history: 50,
            bandwidth_tier: BandwidthTier::Slow,
            ..
        }]
    ));
    assert_eq!(effective_history_limit(BandwidthTier::Slow, 1000), 50);
    assert_eq!(
        r_both_on
            .handle_inner_message(history_msg.clone(), None)
            .forward_upstream,
        vec![history_msg]
    );
    assert_eq!(
        r_both_on
            .handle_inner_message(comp_msg.clone(), None)
            .forward_upstream,
        vec![comp_msg]
    );
}
