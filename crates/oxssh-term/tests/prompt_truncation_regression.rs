use oxssh_core::WindowSize;
use oxssh_term::{
    ClientScreenDecoder, FrameCoalescer, FrameDecision, LocalEchoPredictor, PredictiveEchoMode,
    ScreenDiffEngine, StreamingSignalScanner, TermColor, TerminalMirror,
};

const DONE_LINE: &[u8] = b"Done. The new configuration is /nix/store/7x8ssqk1gi9ws1469x8xx3lkb27dgclc-nixos-system-papa-nixos-desktop2026-26.11.20261111.d4f25a3\r\n";

const BRACKETED_PASTE_ON: &[u8] = b"\x1b[?2004h";

const PS1_SINGLE: &[u8] = concat!(
    "\x1b]0;sirati@papa-nixos-desktop2026: ~/sirati-nixos\x07",
    "@\x1b[32;1mpapa-nixos-desktop2026\x1b[0m:",
    "\x1b[34;1m~\x1b[0m\x1b[34;1m/\x1b[0m\x1b[33;1msirati-nixos/\x1b[0m\x1b[0m ",
    "\x1b[31m\u{25cf}10\x1b[0m",
    "\x1b[34m\u{271a}24\x1b[0m",
    "\x1b[36m\u{2026}2\x1b[0m",
    "\x1b[34;1m\u{2691}1\x1b[0m$ ",
)
.as_bytes();

const EXPECTED_PROMPT_TEXT: &str = "@papa-nixos-desktop2026:~/sirati-nixos/ ●10✚24…2⚑1$";

fn size(cols: u32, rows: u32) -> WindowSize {
    WindowSize {
        cols,
        rows,
        pixel_width: 0,
        pixel_height: 0,
    }
}

fn ps1_double_cr() -> Vec<u8> {
    let mut v = Vec::with_capacity(PS1_SINGLE.len() * 2 + 1);
    v.extend_from_slice(PS1_SINGLE);
    v.push(b'\r');
    v.extend_from_slice(PS1_SINGLE);
    v
}

fn split_after_colon_offset() -> usize {
    let marker = b"papa-nixos-desktop2026\x1b[0m:";
    PS1_SINGLE
        .windows(marker.len())
        .position(|w| w == marker)
        .expect("colon marker in captured PS1")
        + marker.len()
}

#[test]
fn nixos_rebuild_done_and_ps1_single_chunk_and_chunked_across_widths() {
    let widths = [80u32, 100, 120, 127, 128, 132, 160];
    let ps1_real = ps1_double_cr();
    let colon_split = split_after_colon_offset();

    for &cols in &widths {
        for &rows in &[24u32, 30] {
            let dims = size(cols, rows);
            let mut server = ScreenDiffEngine::new(dims);
            let mut decoder = ClientScreenDecoder::new(dims);
            let mut predictor =
                LocalEchoPredictor::new(dims).with_mode(PredictiveEchoMode::Auto);
            let mut local_tty = TerminalMirror::new(dims);

            // Fill viewport so cursor is on the bottom row (scrolling path).
            let mut prelude = Vec::new();
            prelude.extend_from_slice(PS1_SINGLE);
            prelude.extend_from_slice(b"sudo nixos-rebuild switch\r\n");
            for i in 0..rows + 5 {
                prelude.extend_from_slice(
                    format!("building '/nix/store/aaaa{i:04}-unit-test.drv'...\r\n").as_bytes(),
                );
            }
            server.feed_pty_output(&prelude);
            let f0 = server.render_motion_frame().expect("prelude frame");
            let a0 = decoder.decode_bytes(&f0.encode()).expect("decode prelude");
            local_tty.feed(&predictor.on_server_output(&a0));
            assert_eq!(
                server.mirror().snapshot(),
                local_tty.snapshot(),
                "prelude mismatch at {cols}x{rows}"
            );

            // Step 1: Long `Done. The new configuration is /nix/store/...` line arrives.
            server.feed_pty_output(DONE_LINE);
            let f1 = server.render_motion_frame().expect("done line frame");
            let a1 = decoder.decode_bytes(&f1.encode()).expect("decode done line");
            local_tty.feed(&predictor.on_server_output(&a1));
            assert_eq!(
                server.mirror().snapshot(),
                local_tty.snapshot(),
                "done line mismatch at {cols}x{rows}"
            );

            // Step 2: Real bash prompt emission (`?2004h`, then double `\r`-separated PS1).
            server.feed_pty_output(BRACKETED_PASTE_ON);
            if let Some(f2a) = server.render_motion_frame() {
                let a2a = decoder.decode_bytes(&f2a.encode()).expect("decode ?2004h");
                local_tty.feed(&predictor.on_server_output(&a2a));
            }
            server.feed_pty_output(&ps1_real);
            let f2 = server.render_motion_frame().expect("ps1 frame");
            let a2 = decoder.decode_bytes(&f2.encode()).expect("decode ps1");
            local_tty.feed(&predictor.on_server_output(&a2));

            let srv_snap = server.mirror().snapshot();
            let loc_snap = local_tty.snapshot();
            assert_eq!(srv_snap, loc_snap, "ps1 single-chunk mismatch at {cols}x{rows}");
            assert_eq!(
                loc_snap.row_text(loc_snap.cursor.row),
                EXPECTED_PROMPT_TEXT,
                "prompt text truncated at {cols}x{rows}"
            );
            // Verify key SGR colors after `@papa-nixos-desktop2026:` are preserved.
            let row = loc_snap.cursor.row;
            assert_eq!(loc_snap.cell(24, row).unwrap().ch, '~');
            assert_eq!(loc_snap.cell(24, row).unwrap().style.fg, TermColor::Named(4));
            assert!(loc_snap.cell(24, row).unwrap().style.bold);
            assert_eq!(loc_snap.cell(26, row).unwrap().ch, 's');
            assert_eq!(loc_snap.cell(26, row).unwrap().style.fg, TermColor::Named(3));

            // Step 3: User presses Enter -> newline + second prompt.
            server.feed_pty_output(b"\r\n");
            server.feed_pty_output(BRACKETED_PASTE_ON);
            server.feed_pty_output(&ps1_real);
            let f3 = server.render_motion_frame().expect("post-enter frame");
            let a3 = decoder.decode_bytes(&f3.encode()).expect("decode post-enter");
            local_tty.feed(&predictor.on_server_output(&a3));
            assert_eq!(
                server.mirror().snapshot(),
                local_tty.snapshot(),
                "post-enter mismatch at {cols}x{rows}"
            );
            let post = local_tty.snapshot();
            assert_eq!(post.row_text(post.cursor.row), EXPECTED_PROMPT_TEXT);
            assert_eq!(
                post.row_text(post.cursor.row.saturating_sub(1)),
                EXPECTED_PROMPT_TEXT
            );
        }

        // Chunked right after `@papa-nixos-desktop2026:` at every required width.
        let dims = size(cols, 24);
        let mut server = ScreenDiffEngine::new(dims);
        let mut decoder = ClientScreenDecoder::new(dims);
        let mut predictor = LocalEchoPredictor::new(dims).with_mode(PredictiveEchoMode::Always);
        let mut local_tty = TerminalMirror::new(dims);

        server.feed_pty_output(DONE_LINE);
        let f1 = server.render_motion_frame().expect("done frame");
        let a1 = decoder.decode_bytes(&f1.encode()).expect("decode done");
        local_tty.feed(&predictor.on_server_output(&a1));

        server.feed_pty_output(BRACKETED_PASTE_ON);
        server.feed_pty_output(&PS1_SINGLE[..colon_split]);
        if let Some(f2a) = server.render_motion_frame() {
            let a2a = decoder.decode_bytes(&f2a.encode()).expect("decode half 1");
            local_tty.feed(&predictor.on_server_output(&a2a));
        }
        server.feed_pty_output(&PS1_SINGLE[colon_split..]);
        if let Some(f2b) = server.render_motion_frame() {
            let a2b = decoder.decode_bytes(&f2b.encode()).expect("decode half 2");
            local_tty.feed(&predictor.on_server_output(&a2b));
        }
        assert_eq!(
            server.mirror().snapshot(),
            local_tty.snapshot(),
            "chunked-after-colon mismatch at cols={cols}"
        );
        let snap = local_tty.snapshot();
        assert_eq!(snap.row_text(snap.cursor.row), EXPECTED_PROMPT_TEXT);
    }
}

#[test]
fn frame_coalescer_tracks_split_osc_titles_and_never_stalls_on_unterminated_osc() {
    let mut scanner = StreamingSignalScanner::new();
    // Split right in the middle of the prompt's OSC 0 title (`\x1b]0;sirati@papa-nixos-desktop2026: `).
    let sig1 = scanner.scan(b"\x1b]0;sirati@papa-nixos-desktop2026: ");
    assert!(
        sig1.has_incomplete_tail,
        "split OSC title must report incomplete tail so FrameCoalescer coalesces it with the prompt"
    );
    let sig2 = scanner.scan(b"~/sirati-nixos\x07@\x1b[32;1mpapa-nixos-desktop2026\x1b[0m:$ ");
    assert!(
        !sig2.has_incomplete_tail,
        "terminated OSC + complete prompt must clear incomplete tail"
    );

    // FrameCoalescer holds the split OSC fragment briefly and never exceeds bounded hold cap.
    let mut fc = FrameCoalescer::new(24);
    let d0 = fc.on_chunk_us(0, DONE_LINE);
    assert_eq!(d0, FrameDecision::EmitNow);
    fc.on_flush_us(0);

    let d1 = fc.on_chunk_us(53_000, b"\x1b]0;sirati@papa-nixos-desktop2026: ");
    assert!(
        matches!(d1, FrameDecision::HoldUntil(w) if w.as_millis() <= 10),
        "split OSC title should hold briefly for coalescing, got {d1:?}"
    );
    let d2 = fc.on_chunk_us(53_200, &PS1_SINGLE[35..]);
    assert!(
        matches!(d2, FrameDecision::EmitNow | FrameDecision::HoldUntil(_)),
        "second half of prompt must either emit or bound hold, got {d2:?}"
    );
    if let FrameDecision::HoldUntil(w) = d2 {
        assert!(w.as_millis() <= 10);
        fc.on_flush_us(53_200 + w.as_micros() as u64);
    }

    // Unterminated giant OSC (> 4096 bytes) must hit safety cap and clear `has_incomplete_tail`.
    let mut cap_scanner = StreamingSignalScanner::new();
    let mut huge_osc = Vec::with_capacity(5000);
    huge_osc.extend_from_slice(b"\x1b]0;");
    huge_osc.resize(5000, b'x');
    let sig_huge = cap_scanner.scan(&huge_osc);
    assert!(
        !sig_huge.has_incomplete_tail,
        "oversized unterminated OSC must cap out cleanly rather than stalling coalescing"
    );
}

#[test]
fn decoder_note_local_output_persists_style_and_reanchors_cursor_with_cup() {
    let dims = size(100, 24);
    let mut server = ScreenDiffEngine::new(dims);
    let mut decoder = ClientScreenDecoder::new(dims);
    let mut local_tty = TerminalMirror::new(dims);

    // Initial full prompt rendered from server.
    server.feed_pty_output(DONE_LINE);
    server.feed_pty_output(PS1_SINGLE);
    let f1 = server.render_motion_frame().expect("frame 1");
    let a1 = decoder.decode_bytes(&f1.encode()).expect("decode frame 1");
    local_tty.feed(&a1);
    assert_eq!(server.mirror().snapshot(), local_tty.snapshot());

    // Two consecutive local writes (e.g. LocalReadline setting SGR in write 1 and printing
    // text in write 2, plus erasing from column 25 onward simulating a stale overwrite).
    let local1 = b"\x1b[25G\x1b[35m";
    let local2 = b"stale\x1b[K";
    local_tty.feed(local1);
    decoder.note_local_output(local1);
    local_tty.feed(local2);
    decoder.note_local_output(local2);

    // Local display now has magenta "stale" instead of `~/sirati-nixos/ ●10✚24…2⚑1$ `.
    let row = local_tty.snapshot().cursor.row;
    assert_eq!(local_tty.snapshot().cell(24, row).unwrap().ch, 's');
    assert_eq!(
        local_tty.snapshot().cell(24, row).unwrap().style.fg,
        TermColor::Named(5)
    );

    // Server emits next frame (e.g. user pressed Enter -> second prompt below).
    server.feed_pty_output(b"\r\n");
    server.feed_pty_output(PS1_SINGLE);
    let f2 = server.render_motion_frame().expect("frame 2");
    let a2 = decoder.decode_bytes(&f2.encode()).expect("decode frame 2");

    // On the primary screen, after local output divergence, the emitted diff MUST
    // re-anchor the column explicitly via CHA (`\x1b[...G`) and reset SGR (`\x1b[0;...m`)
    // WITHOUT emitting absolute row CUP (`H`) or `\x1b[2J` that would overwrite pre-SSH lines.
    let a2_str = String::from_utf8_lossy(&a2);
    assert!(
        a2_str.contains("\x1b[25G"),
        "diff after local output must emit explicit CHA column re-anchor, got {a2_str:?}"
    );
    assert!(
        !a2_str.contains('H') && !a2_str.contains("\x1b[2J"),
        "primary-screen diff after local output must never emit absolute row CUP or ED 2, got {a2_str:?}"
    );

    local_tty.feed(&a2);
    assert_eq!(
        server.mirror().snapshot(),
        local_tty.snapshot(),
        "local terminal must converge 100% with server after local output divergence"
    );
    let final_snap = local_tty.snapshot();
    assert_eq!(final_snap.row_text(final_snap.cursor.row), EXPECTED_PROMPT_TEXT);
    assert_eq!(
        final_snap.row_text(final_snap.cursor.row - 1),
        EXPECTED_PROMPT_TEXT
    );
}
