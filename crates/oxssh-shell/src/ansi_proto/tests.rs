use super::*;

#[test]
fn crc32_matches_ieee_standard_check_vector() {
    assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
    assert_eq!(crc32_ieee(b""), 0x0000_0000);
}

#[test]
fn apc_roundtrip_all_message_variants() {
    let samples = vec![
        AnsiExtMessage::ClientBeacon {
            protocol_version: ANSI_EXT_PROTOCOL_VERSION,
            session_nonce: 42,
            advertised_cols: 80,
            advertised_rows: 24,
            shell_assist_opt_in: true,
            nested_passthrough_opt_in: true,
            hop_depth: 1,
        },
        AnsiExtMessage::ServerAck {
            session_nonce: 42,
            outer_opt_in: true,
            outer_cols: 120,
            outer_rows: 40,
            is_tmux_suspected: true,
            request_grid_probe: true,
            max_history: 1000,
            bandwidth_tier: BandwidthTier::Fast,
        },
        AnsiExtMessage::GridProbeBegin {
            session_nonce: 42,
            probe_id: 0xDEAD_BEEF,
            cols: 78,
            rows: 30,
        },
        AnsiExtMessage::GridProbeEnd {
            session_nonce: 42,
            probe_id: 0xDEAD_BEEF,
        },
        AnsiExtMessage::ViewportResolved {
            session_nonce: 42,
            viewport: NestedViewport {
                col: 41,
                row: 5,
                cols: 78,
                rows: 30,
                full_screen: false,
            },
        },
        AnsiExtMessage::ShellHookHello {
            shell: ShellKind::Bash,
            shell_binary_path: Some("/bin/bash".into()),
            cwd: Some("/home/user".into()),
            prompt_epoch: 7,
            recent_history: vec!["ls -la".into(), "git status".into()],
        },
        AnsiExtMessage::ShellHookRequestFull {
            max_history: 500,
            include_completions: true,
        },
        AnsiExtMessage::HistorySync {
            epoch: 7,
            total_available: 250,
            entries: vec!["cargo test".into()],
            incremental: false,
        },
        AnsiExtMessage::CompletionCacheUpdate {
            prefix: "git ".into(),
            level: 1,
            is_filepath: false,
            candidates: vec![CompletionCandidate {
                text: "status".into(),
                description: Some("Show working tree status".into()),
                is_dir: false,
                is_filepath: false,
            }],
            exhausted: false,
        },
        AnsiExtMessage::NestedScreenDiff {
            hop_depth: 2,
            viewport: NestedViewport::full(80, 24),
            generation: 99,
            full_resync: false,
            ansi_diff_b64: URL_SAFE_NO_PAD.encode(b"\x1b[1;1Hhello"),
        },
        AnsiExtMessage::LinkMetricsHint {
            session_nonce: Some(42),
            rtt_ms: 18,
            loss_ppm: 500,
            bandwidth_tier: BandwidthTier::Fast,
        },
    ];

    for msg in samples {
        let raw = encode_apc_frame(&msg).expect("encode APC");
        assert!(raw.starts_with(APC_PREFIX));
        assert!(raw.ends_with(APC_ST));
        assert_eq!(decode_apc_frame(&raw).expect("decode APC"), msg);

        let tmux = encode_tmux_passthrough_frame(&msg).expect("encode tmux");
        assert!(tmux.starts_with(TMUX_DCS_PREFIX));
        assert!(tmux.ends_with(APC_ST));
        assert_eq!(decode_apc_frame(&tmux).expect("decode tmux"), msg);
    }
}

#[test]
fn one_byte_over_limit_resumes_after_split_terminator() {
    for mut frame in [APC_PREFIX.to_vec(), wrap_tmux_passthrough(APC_PREFIX)] {
        if frame.starts_with(TMUX_DCS_PREFIX) {
            frame.truncate(frame.len() - APC_ST.len());
        }
        frame.resize(MAX_ANSI_FRAME_BYTES - 1, b'a');
        frame.push(0x1b);
        let mut parser = AnsiExtStreamParser::new(true);
        assert_eq!(parser.feed(&frame), (vec![], vec![]));
        assert_eq!(parser.feed(b"\\visible"), (b"visible".to_vec(), vec![]));
        assert_eq!(parser.oversized_frames(), 1);
        assert_eq!(parser.malformed_frames(), 0);
    }
}

#[test]
fn crc_corruption_rejected() {
    let msg = AnsiExtMessage::GridProbeEnd {
        session_nonce: 9,
        probe_id: 1,
    };
    let mut frame = encode_apc_frame(&msg).expect("encode");
    let idx = APC_PREFIX.len() + 2;
    frame[idx] = if frame[idx] == b'A' { b'B' } else { b'A' };
    assert!(decode_apc_frame(&frame).is_err());
}

#[test]
fn streaming_parser_handles_byte_by_byte_and_preserves_other_escapes() {
    let msg1 = AnsiExtMessage::GridProbeBegin {
        session_nonce: 1,
        probe_id: 77,
        cols: 80,
        rows: 24,
    };
    let msg2 = AnsiExtMessage::GridProbeEnd {
        session_nonce: 1,
        probe_id: 77,
    };
    let f1 = encode_apc_frame(&msg1).unwrap();
    let f2 = encode_tmux_passthrough_frame(&msg2).unwrap();

    let kitty_apc = b"\x1b_Ga=T,f=100;AAAA\x1b\\";
    let tmux_osc52 = b"\x1bPtmux;\x1b\x1b]52;c;aGVsbG8=\x07\x1b\\";

    let mut wire = Vec::new();
    wire.extend_from_slice(b"hello ");
    wire.extend_from_slice(kitty_apc);
    wire.extend_from_slice(&f1);
    wire.extend_from_slice(b"\x1b[31mred\x1b[0m");
    wire.extend_from_slice(tmux_osc52);
    wire.extend_from_slice(&f2);
    wire.extend_from_slice(b" world");

    let mut parser = AnsiExtStreamParser::new(true);
    let mut clean_all = Vec::new();
    let mut msgs_all = Vec::new();
    for chunk in wire.chunks(1) {
        let (clean, msgs) = parser.feed(chunk);
        clean_all.extend_from_slice(&clean);
        msgs_all.extend(msgs);
    }

    let mut expected_clean = Vec::new();
    expected_clean.extend_from_slice(b"hello ");
    expected_clean.extend_from_slice(kitty_apc);
    expected_clean.extend_from_slice(b"\x1b[31mred\x1b[0m");
    expected_clean.extend_from_slice(tmux_osc52);
    expected_clean.extend_from_slice(b" world");

    assert_eq!(clean_all, expected_clean);
    assert_eq!(msgs_all, vec![msg1, msg2]);
    assert_eq!(parser.malformed_frames(), 0);
    assert_eq!(parser.oversized_frames(), 0);
}

#[test]
fn disabled_parser_passes_everything_untouched() {
    let msg = AnsiExtMessage::GridProbeEnd {
        session_nonce: 5,
        probe_id: 12,
    };
    let frame = encode_apc_frame(&msg).unwrap();
    let mut parser = AnsiExtStreamParser::new(false);
    let (clean, msgs) = parser.feed(&frame);
    assert_eq!(clean, frame);
    assert!(msgs.is_empty());
}

#[test]
fn oversized_frame_aborts_gracefully() {
    let mut parser = AnsiExtStreamParser::new(true);
    let mut huge = Vec::from(APC_PREFIX);
    huge.resize(MAX_ANSI_FRAME_BYTES + 1024, b'A');
    huge.extend_from_slice(APC_ST);
    huge.extend_from_slice(b"after-huge");

    let (clean, msgs) = parser.feed(&huge);
    assert_eq!(clean, b"after-huge");
    assert!(msgs.is_empty());
    assert_eq!(parser.oversized_frames(), 1);
}
