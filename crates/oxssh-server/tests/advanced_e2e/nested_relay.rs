//! Build the nested relay transcript and check both ends of the exchange.
use super::*;

pub(super) fn command(tmp: &TempDirGuard) -> (String, PathBuf) {
    // 3b. Dual Opt-In Nested Relay:
    //     First inner opts OUT -> blocked; then inner opts IN alongside outer opt-in ->
    //     ServerAck(request_grid_probe=true, is_tmux_suspected=true) -> GridProbe ->
    //     ViewportResolved via `snapshot_terminal()` + `detect_viewport_in_snapshot` ->
    //     HistorySync + CompletionCacheUpdate + NestedScreenDiff relayed upstream!
    let beacon_declined = encode_apc_frame(&AnsiExtMessage::ClientBeacon {
        protocol_version: ANSI_EXT_PROTOCOL_VERSION,
        session_nonce: 100,
        advertised_cols: 40,
        advertised_rows: 10,
        shell_assist_opt_in: true,
        nested_passthrough_opt_in: false,
        hop_depth: 0,
    })
    .unwrap();
    let declined_diff = encode_apc_frame(&encode_nested_screen_diff(
        0,
        NestedViewport::full(40, 10),
        1,
        true,
        b"INNER_OPTED_OUT",
    ))
    .unwrap();

    let beacon_accepted = encode_apc_frame(&AnsiExtMessage::ClientBeacon {
        protocol_version: ANSI_EXT_PROTOCOL_VERSION,
        session_nonce: 202,
        advertised_cols: 40,
        advertised_rows: 10,
        shell_assist_opt_in: true,
        nested_passthrough_opt_in: true,
        hop_depth: 0,
    })
    .unwrap();
    let grid_begin = encode_apc_frame(&AnsiExtMessage::GridProbeBegin {
        session_nonce: 202,
        probe_id: 0x1234_5678,
        cols: 40,
        rows: 10,
    })
    .unwrap();
    let grid_bytes = render_discovery_grid(0x1234_5678, 40, 10);
    let grid_end = encode_apc_frame(&AnsiExtMessage::GridProbeEnd {
        session_nonce: 202,
        probe_id: 0x1234_5678,
    })
    .unwrap();
    let relayed_hist = encode_apc_frame(&AnsiExtMessage::HistorySync {
        epoch: 9,
        total_available: 1,
        entries: vec!["nested-cmd".into()],
        incremental: false,
    })
    .unwrap();
    let relayed_comp = encode_apc_frame(&AnsiExtMessage::CompletionCacheUpdate {
        prefix: "git ".into(),
        level: 1,
        is_filepath: false,
        candidates: vec![CompletionCandidate::new("status")],
        exhausted: false,
    })
    .unwrap();
    let relayed_diff = encode_apc_frame(&encode_nested_screen_diff(
        0,
        NestedViewport::full(40, 10),
        42,
        false,
        b"NESTED_DIFF_OK",
    ))
    .unwrap();

    let f_decline = tmp.path().join("decline.bin");
    let mut decline_buf = Vec::new();
    decline_buf.extend_from_slice(&beacon_declined);
    decline_buf.extend_from_slice(&declined_diff);
    std::fs::write(&f_decline, &decline_buf).unwrap();

    let f_accept_1 = tmp.path().join("accept_1.bin");
    let mut a1_buf = Vec::new();
    a1_buf.extend_from_slice(&beacon_accepted);
    a1_buf.extend_from_slice(&grid_begin);
    a1_buf.extend_from_slice(&grid_bytes);
    a1_buf.extend_from_slice(&grid_end);
    std::fs::write(&f_accept_1, &a1_buf).unwrap();

    let f_accept_2 = tmp.path().join("accept_2.bin");
    let mut a2_buf = Vec::new();
    a2_buf.extend_from_slice(&relayed_hist);
    a2_buf.extend_from_slice(&relayed_comp);
    a2_buf.extend_from_slice(&relayed_diff);
    std::fs::write(&f_accept_2, &a2_buf).unwrap();

    let ack_capture_3b = tmp.path().join("ack_3b.bin");
    let cmd_3b = format!(
        "stty -echo raw 2>/dev/null || true; \
         cat '{}'; \
         sleep 0.1; \
         cat '{}'; \
         sleep 0.15; \
         cat '{}'; \
         sleep 0.15; \
         dd bs=8192 count=1 iflag=nonblock of='{}' 2>/dev/null || true",
        f_decline.display(),
        f_accept_1.display(),
        f_accept_2.display(),
        ack_capture_3b.display()
    );

    (cmd_3b, ack_capture_3b)
}

pub(super) fn verify(assist_msgs_3b: &[AnsiExtMessage], ack_capture_3b: &Path) {
    // Inner-declined diff (generation 1) MUST NOT have been relayed!
    assert!(
        !assist_msgs_3b
            .iter()
            .any(|m| matches!(m, AnsiExtMessage::NestedScreenDiff { generation: 1, .. })),
        "NestedScreenDiff from inner with nested_passthrough_opt_in=false must be blocked"
    );

    // Dual-opted-in ViewportResolved MUST have been discovered via snapshot_terminal()!
    assert!(
        assist_msgs_3b.iter().any(|m| matches!(
            m,
            AnsiExtMessage::ViewportResolved {
                session_nonce: 202,
                viewport: NestedViewport {
                    col: 0,
                    row: 0,
                    cols: 40,
                    rows: 10,
                    full_screen: false,
                }
            }
        )),
        "expected ViewportResolved(0,0,40,10,full_screen=false) upstream, got: {assist_msgs_3b:?}"
    );

    // Dual-opted-in HistorySync, CompletionCacheUpdate, and NestedScreenDiff MUST relay upstream!
    assert!(
        assist_msgs_3b.iter().any(|m| matches!(
            m,
            AnsiExtMessage::HistorySync { epoch: 9, entries, .. } if entries == &vec!["nested-cmd".to_owned()]
        )),
        "expected nested HistorySync upstream, got: {assist_msgs_3b:?}"
    );
    assert!(
        assist_msgs_3b.iter().any(|m| matches!(
            m,
            AnsiExtMessage::CompletionCacheUpdate { prefix, candidates, .. }
                if prefix == "git " && candidates.iter().any(|c| c.text == "status")
        )),
        "expected nested CompletionCacheUpdate upstream, got: {assist_msgs_3b:?}"
    );
    assert!(
        assist_msgs_3b.iter().any(|m| matches!(
            m,
            AnsiExtMessage::NestedScreenDiff {
                hop_depth: 1,
                generation: 42,
                viewport: NestedViewport {
                    col: 0,
                    row: 0,
                    cols: 40,
                    rows: 10,
                    full_screen: false,
                },
                ..
            }
        )),
        "expected composed NestedScreenDiff(hop_depth=1, generation=42) upstream, got: {assist_msgs_3b:?}"
    );

    // Inner PTY received ServerAck(is_tmux_suspected=true, request_grid_probe=true) AND ViewportResolved!
    let inner_bytes = std::fs::read(ack_capture_3b).unwrap_or_default();
    let mut inner_parser = AnsiExtStreamParser::new(true);
    let (_, inner_msgs) = inner_parser.feed(&inner_bytes);
    assert!(
        inner_msgs.iter().any(|m| matches!(
            m,
            AnsiExtMessage::ServerAck {
                session_nonce: 202,
                outer_opt_in: true,
                is_tmux_suspected: true,
                request_grid_probe: true,
                ..
            }
        )),
        "expected ServerAck(202, tmux=true, probe=true) in inner PTY, got: {inner_msgs:?}"
    );
    assert!(
        inner_msgs.iter().any(|m| matches!(
            m,
            AnsiExtMessage::ViewportResolved {
                session_nonce: 202,
                viewport: NestedViewport {
                    col: 0,
                    row: 0,
                    cols: 40,
                    rows: 10,
                    full_screen: false,
                }
            }
        )),
        "expected ViewportResolved(202) sent back to inner PTY, got: {inner_msgs:?}"
    );
}
