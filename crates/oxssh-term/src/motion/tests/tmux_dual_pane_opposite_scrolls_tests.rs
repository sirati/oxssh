use super::*;

#[test]
fn tmux_dual_pane_opposite_scrolls_and_diagonal_dialog_and_adversarial_zero_false_ops() {
    let dims = size(100, 26);
    let mut engine = ScreenDiffEngine::new(dims);
    let mut plain_baseline = ScreenDiffEngine::new(dims);
    let mut decoder = ClientScreenDecoder::new(dims);
    let mut local_tty = TerminalMirror::new(dims);

    // Use prime array lengths (11 and 13) so dy=-5 and dy=+3 never alias mod N!
    let left_lines = [
        "fn handshake_quic(cfg: &Config) -> Result<Conn>",
        "let mut workspace = MotionWorkspace::new();",
        "for chunk in pty_stream.drain_nonblocking() {",
        "assert_eq!(server_snap, client_decoded_snap);",
        "if sig.has_decrqm_2026 { send(b\"?2026;2$y\"); }",
        "const SYNC_WATCHDOG_MS: u64 = 150;",
        "pub struct BlockCopyOp { src_col: u16, ... }",
        "let ratio = raw_in as f64 / wire_out as f64;",
        "self.votes.add_weighted(dx, dy, weight);",
        "tier1_heckel_row_fast_path(ws, prev, curr);",
        "split_and_emit_rect(prev, curr, dx, dy, 3);",
    ];
    let right_lines = [
        "[INFO ] quic-0rtt accepted peer=10.0.4.21:54102",
        "[DEBUG] frame-coalescer tier=Mode2026 wait=0.0ms",
        "[INFO ] motion-diff ops=2 saved=1482B cpu=310us",
        "[WARN ] packet loss=2.4% adaptive-fec=2x active",
        "[INFO ] session reattached ring-replay=128KiB",
        "[DEBUG] predictor epoch=7 confirmed=true rtt=84ms",
        "[INFO ] sftp-v6 channel=4 open /var/log/syslog",
        "[DEBUG] ml-kem-768+x25519 rekey complete ok",
        "[INFO ] mux-client attached socket=/run/ox.sock",
        "[DEBUG] decstbm reset explicit 1-based margins",
        "[INFO ] udpmux 20-link bundle fallback ready",
        "[WARN ] peer-bucket rate-limit threshold ok",
        "[INFO ] tun-l3 mtu=1380 rx-pkts=99412 tx=99410",
    ];

    let build_tmux = |left_off: usize, right_off: usize| -> Vec<u8> {
        let mut s = String::with_capacity(4096);
        s.push_str("\x1b[H");
        for r in 0..25 {
            let l_idx = left_off + r;
            let r_idx = right_off + r;
            let l_txt = format!("{l_idx:04} {}", left_lines[l_idx % left_lines.len()]);
            let r_txt = format!("{r_idx:04} {}", right_lines[r_idx % right_lines.len()]);
            let _ = write!(
                s,
                "\x1b[{};1H\x1b[36m{:<49}\x1b[0m│\x1b[33m{:<50}\x1b[0m",
                r + 1,
                &l_txt[..l_txt.len().min(49)],
                &r_txt[..r_txt.len().min(50)],
            );
        }
        let _ = write!(
            s,
            "\x1b[26;1H\x1b[7m{: <100}\x1b[0m",
            " [0] tmux dual-pane "
        );
        s.into_bytes()
    };

    // Frame 1
    let f1 = build_tmux(20, 40);
    engine.feed_pty_output(&f1);
    plain_baseline.feed_pty_output(&f1);
    local_tty.feed(&decoder.decode(&engine.render_motion_frame().unwrap()));
    let _ = plain_baseline.render_diff().unwrap();
    assert_snapshots_equal(&engine.mirror().snapshot(), &local_tty.snapshot());

    // Frame 2: Left pane scrolls UP by 5 (`dy=-5`) while right pane scrolls DOWN by 3 (`dy=+3`)!
    let f2 = build_tmux(25, 37);
    engine.feed_pty_output(&f2);
    plain_baseline.feed_pty_output(&f2);
    let mf2 = engine.render_motion_frame().unwrap();
    let plain2 = plain_baseline.render_diff().unwrap();

    assert!(
        mf2.block_copies
            .iter()
            .any(|op| op.dst_col < 49 && op.src_row == op.dst_row + 5),
        "expected left-pane dy=-5 copy, got {:?}",
        mf2.block_copies
    );
    assert!(
        mf2.block_copies
            .iter()
            .any(|op| op.dst_col >= 50 && op.dst_row == op.src_row + 3),
        "expected right-pane dy=+3 copy, got {:?}",
        mf2.block_copies
    );
    assert!(
        mf2.encoded_len() * 3 < plain2.len(),
        "dual-pane motion ({}) must be <1/3 of plain ({})",
        mf2.encoded_len(),
        plain2.len()
    );
    local_tty.feed(&decoder.decode_bytes(&mf2.encode()).unwrap());
    assert_snapshots_equal(&engine.mirror().snapshot(), decoder.snapshot());
    assert_snapshots_equal(&engine.mirror().snapshot(), &local_tty.snapshot());

    // Frame 3: Adversarial single-cell edit -> zero false BlockCopyOps!
    engine.feed_pty_output(b"\x1b[1;1HX");
    let mf3 = engine.render_motion_frame().unwrap();
    assert!(
        mf3.block_copies.is_empty(),
        "single-cell edit must emit zero false ops, got {:?}",
        mf3.block_copies
    );
    local_tty.feed(&decoder.decode(&mf3));
    assert_snapshots_equal(&engine.mirror().snapshot(), &local_tty.snapshot());
}

#[test]
fn floating_tui_dialog_diagonal_shift_with_live_counter_single_block_copy() {
    let dims = size(80, 24);
    let mut engine = ScreenDiffEngine::new(dims);
    let mut plain_baseline = ScreenDiffEngine::new(dims);
    let mut decoder = ClientScreenDecoder::new(dims);
    let mut local_tty = TerminalMirror::new(dims);

    let draw_box = |col: usize, row: usize, counter: u32| -> Vec<u8> {
        let mut s = String::with_capacity(1024);
        s.push_str("\x1b[0m\x1b[2J");
        let lines = [
            "┌──────────────────────────┐".to_owned(),
            "│  OxSSH Transfer Monitor  │".to_owned(),
            "├──────────────────────────┤".to_owned(),
            "│ Stream: quic-0rtt-active │".to_owned(),
            format!("│ Packets: {counter:06}  OK      │"),
            "│ Cipher: ML-KEM-768+GCM   │".to_owned(),
            "│ [ Esc: Close ] [ Space ] │".to_owned(),
            "└──────────────────────────┘".to_owned(),
        ];
        for (i, line) in lines.iter().enumerate() {
            let _ = write!(
                s,
                "\x1b[{};{}H\x1b[1;37;44m{line}\x1b[0m",
                row + i + 1,
                col + 1
            );
        }
        s.into_bytes()
    };

    let f1 = draw_box(5, 2, 1041);
    engine.feed_pty_output(&f1);
    plain_baseline.feed_pty_output(&f1);
    local_tty.feed(&decoder.decode(&engine.render_motion_frame().unwrap()));
    let _ = plain_baseline.render_diff().unwrap();
    assert_snapshots_equal(&engine.mirror().snapshot(), &local_tty.snapshot());

    // Move diagonally by (dx=+10, dy=+3) while ticking counter 001041 -> 001042.
    let f2 = draw_box(15, 5, 1042);
    engine.feed_pty_output(&f2);
    plain_baseline.feed_pty_output(&f2);

    let mf2 = engine.render_motion_frame().unwrap();
    let wire_motion = mf2.encode();
    let plain_diff = plain_baseline.render_diff().unwrap();

    assert_eq!(
        mf2.block_copies.len(),
        1,
        "floating diagonal box should merge into a single BlockCopyOp, got {:?}",
        mf2.block_copies
    );
    let op = mf2.block_copies[0];
    assert_eq!(op.dst_col as i32 - op.src_col as i32, 10);
    assert_eq!(op.dst_row as i32 - op.src_row as i32, 3);
    assert!(
        op.width >= 26 && op.height >= 7,
        "expected full box rect, got {op:?}"
    );
    assert!(
        wire_motion.len() < plain_diff.len(),
        "diagonal motion frame ({}) must beat plain diff ({})",
        wire_motion.len(),
        plain_diff.len()
    );

    local_tty.feed(&decoder.decode_bytes(&wire_motion).unwrap());
    assert_snapshots_equal(&engine.mirror().snapshot(), decoder.snapshot());
    assert_snapshots_equal(&engine.mirror().snapshot(), &local_tty.snapshot());
}

#[test]
fn screen_diff_preserves_all_queries_osc_dcs_apc_bel_and_custom_modes_end_to_end() {
    let dims = WindowSize {
        cols: 80,
        rows: 24,
        pixel_width: 0,
        pixel_height: 0,
    };
    let mut engine = ScreenDiffEngine::new(dims);
    let mut decoder = ClientScreenDecoder::new(dims);

    // 1. Combined grid + OSC 52 + OSC 11 query + DCS Sixel + APC Kitty + custom private modes.
    let pty_frame1 = concat!(
        "\x1b[2J\x1b[HHello \x1b[?1016;2031;2048h\x1b[>4;2m",
        "\x1b]11;?\x07\x1b]52;c;aGVsbG8=\x1b\\",
        "\x1bPq#0;2;0;0;0#0!4~\x1b\\",
        "\x1b_Ga=T,f=24;AAAA\x1b\\",
        "\x1b[6n\x07",
    );
    engine.feed_pty_output(pty_frame1.as_bytes());
    let mf1 = engine.render_motion_frame().expect("frame 1");
    let wire1 = mf1.encode();
    assert_eq!(wire1.len(), mf1.encoded_len());
    let decoded_frame1 = MotionDiffFrame::decode(&wire1).expect("decode frame 1");
    assert_eq!(decoded_frame1, mf1);

    let local1 = decoder.decode_bytes(&wire1).expect("render frame 1");
    let text1 = String::from_utf8_lossy(&local1);
    for seq in [
        "\x1b[?1016h",
        "\x1b[?2031h",
        "\x1b[?2048h",
        "\x1b[>4;2m",
        "\x1b]11;?\x07",
        "\x1b]52;c;aGVsbG8=\x1b\\",
        "\x1bPq#0;2;0;0;0#0!4~\x1b\\",
        "\x1b_Ga=T,f=24;AAAA\x1b\\",
        "\x1b[6n",
        "\x07",
    ] {
        assert!(
            text1.contains(seq),
            "expected passthrough sequence {seq:?} in local output {text1:?}"
        );
    }
    // Passthrough MUST appear AFTER SYNC_OUTPUT_END so cursor position is updated first!
    let sync_end_pos = text1.find("\x1b[?2026l").expect("sync end");
    let cpr_pos = text1.find("\x1b[6n").expect("cpr");
    assert!(cpr_pos > sync_end_pos);

    // 2. Pure query frame with ZERO visible cell change MUST still emit a frame!
    engine.feed_pty_output(b"\x1b[c\x1b[>q\x1b[?2048$p\x1b[18t");
    let mf2 = engine
        .render_motion_frame()
        .expect("query-only frame must not be dropped");
    let local2 = decoder.decode_bytes(&mf2.encode()).expect("render frame 2");
    let text2 = String::from_utf8_lossy(&local2);
    assert!(text2.contains("\x1b[c"));
    assert!(text2.contains("\x1b[>q"));
    assert!(text2.contains("\x1b[?2048$p"));
    assert!(text2.contains("\x1b[18t"));

    // 3. Reconnect full resync MUST restore active custom modes & modifyOtherKeys!
    let resync = engine.render_full_resync_motion_frame();
    let mut decoder2 = ClientScreenDecoder::new(dims);
    let local3 = decoder2
        .decode_bytes(&resync.encode())
        .expect("render resync");
    let text3 = String::from_utf8_lossy(&local3);
    assert!(text3.contains("\x1b[?1016h"));
    assert!(text3.contains("\x1b[?2031h"));
    assert!(text3.contains("\x1b[?2048h"));
    assert!(text3.contains("\x1b[>4;2m"));
}
