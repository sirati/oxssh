use super::*;

#[test]
fn frame_coalescer_is_send() {
    fn assert_send<T: Send>() {}
    assert_send::<FrameCoalescer>();
}

#[test]
fn tier1_mode2026_and_iterm2_dcs_split_across_4k_chunks_with_decrqm() {
    let mut fc = FrameCoalescer::new(60);

    // DECRQM before sync -> Reset (2).
    let _ = fc.on_chunk_us(0, b"\x1b[?2026$p");
    assert_eq!(fc.take_decrqm_2026_reply(), Some(DECRQM_2026_IDLE_REPLY));

    // Split `\x1b[?2026h` across chunk boundary (`\x1b[?20` + `26h`).
    let d0 = fc.on_chunk_us(1_000, b"\x1b[?20");
    assert!(matches!(d0, FrameDecision::HoldUntil(_)));
    let d1 = fc.on_chunk_us(1_200, b"26hhello-frame-body");
    assert!(matches!(d1, FrameDecision::HoldUntil(w) if w == SYNC_2026_WATCHDOG));
    assert!(fc.is_sync_mode_2026_active());

    // DECRQM while sync active -> Set (1).
    let d2 = fc.on_chunk_us(2_000, b"\x1b[?2026$p");
    assert!(matches!(d2, FrameDecision::HoldUntil(_)));
    assert_eq!(fc.take_decrqm_2026_reply(), Some(DECRQM_2026_ACTIVE_REPLY));

    // Split `\x1b[?2026l` across chunk boundary (`\x1b[?20` + `26l`) -> immediate EmitNow!
    let d3 = fc.on_chunk_us(2_400, b"more-body\x1b[?20");
    assert!(matches!(d3, FrameDecision::HoldUntil(_)));
    let d4 = fc.on_chunk_us(2_600, b"26l");
    assert_eq!(d4, FrameDecision::EmitNow);
    assert!(!fc.is_sync_mode_2026_active());

    // iTerm2 DCS `=1s` / `=2s` split across chunks.
    let i0 = fc.on_chunk_us(10_000, b"\x1bP=1s\x1b\\payload-1");
    assert!(matches!(i0, FrameDecision::HoldUntil(_)));
    assert!(fc.is_sync_mode_2026_active());
    let i1 = fc.on_chunk_us(10_300, b"payload-2\x1bP=2s\x1b");
    assert!(matches!(i1, FrameDecision::HoldUntil(_)));
    let i2 = fc.on_chunk_us(10_500, b"\\");
    assert_eq!(i2, FrameDecision::EmitNow);
    assert!(!fc.is_sync_mode_2026_active());
}

#[test]
fn tier1_watchdog_and_1mib_cap_never_stall_and_preserve_decrqm_bit() {
    let mut fc = FrameCoalescer::new(60);

    let d0 = fc.on_chunk_us(0, b"\x1b[?2026hstart");
    assert!(matches!(d0, FrameDecision::HoldUntil(w) if w == SYNC_2026_WATCHDOG));

    // Watchdog expires at 150 ms -> flushes, yet DEC mode 2026 bit stays true until `?2026l`!
    let d1 = fc.on_chunk_us(150_000, b"late");
    assert_eq!(d1, FrameDecision::EmitNow);
    assert!(fc.is_sync_mode_2026_active());
    assert_eq!(fc.decrqm_2026_reply(), DECRQM_2026_ACTIVE_REPLY);

    // Close sync cleanly, then test 1 MiB cap.
    assert_eq!(
        fc.on_chunk_us(160_000, b"\x1b[?2026l"),
        FrameDecision::EmitNow
    );
    assert!(!fc.is_sync_mode_2026_active());

    let big = vec![b'A'; SYNC_2026_BYTE_CAP];
    let _ = fc.on_chunk_us(200_000, b"\x1b[?2026h");
    assert_eq!(fc.on_chunk_us(200_100, &big), FrameDecision::EmitNow);
}

#[test]
fn tier2_edge_triggered_dectcem_and_permanent_hidden_cursor_self_disarm() {
    let mut fc = FrameCoalescer::new(60);

    // Normal bracketed `?25l` .. `?25h` (htop/vim/less): holds mid-frame, emits immediately on `?25h`.
    let h0 = fc.on_chunk_us(0, b"\x1b[?25l\x1b[Hrow1...");
    assert!(matches!(h0, FrameDecision::HoldUntil(w) if w == DECTCEM_BRACKET_TIMEOUT));
    let h1 = fc.on_chunk_us(250, b"row20...");
    assert!(matches!(h1, FrameDecision::HoldUntil(_)));
    let h2 = fc.on_chunk_us(500, b"row60\x1b[?25h");
    assert_eq!(h2, FrameDecision::EmitNow);

    // Permanently hidden cursor TUI: emits `?25l` once, never emits `?25h`.
    let p0 = fc.on_chunk_us(100_000, b"\x1b[?25l\x1b[Hframe1");
    assert!(matches!(p0, FrameDecision::HoldUntil(w) if w == DECTCEM_BRACKET_TIMEOUT));
    // 12ms timeout fires -> flushes and sets `cursor_persistently_hidden = true`.
    fc.on_flush_us(112_000);

    // Next frame has NO `?25h` and another `?25l` -> must NOT arm 12ms hold again (uses fast EWMA gap <= 4ms)!
    let p1 = fc.on_chunk_us(250_000, b"\x1b[?25l\x1b[Hframe2");
    assert!(
        matches!(p1, FrameDecision::HoldUntil(w) if w <= Duration::from_micros(MAX_ADAPTIVE_GAP_US)),
        "persistently hidden cursor must bypass 12ms DECTCEM hold, got {p1:?}"
    );
}

#[test]
fn tier3_interactive_keystrokes_bypass_at_0ms_latency() {
    let mut fc = FrameCoalescer::new(24);
    let mut t = 0u64;
    for b in b"cargo test -p oxssh-term" {
        let decision = fc.on_chunk_us(t, &[*b]);
        assert_eq!(
            decision,
            FrameDecision::EmitNow,
            "single interactive byte {:?} must emit immediately at 0ms latency",
            *b as char
        );
        fc.on_flush_us(t);
        t += 90_000;
    }
}

#[test]
fn tier4_scanline_sweep_loop_around_and_ewma_regime_adaptation() {
    let mut fc = FrameCoalescer::new(24);

    // Frame 1: multi-chunk sweep rows 1..20 without Mode 2026 or DECTCEM.
    let chunk_a = format!("\x1b[H\x1b[1;1H{}\x1b[12;1Hmid", "x".repeat(1200));
    let chunk_b = format!("\x1b[20;1H{}", "y".repeat(1200));
    assert!(matches!(
        fc.on_chunk_us(0, chunk_a.as_bytes()),
        FrameDecision::HoldUntil(_)
    ));
    assert!(matches!(
        fc.on_chunk_us(300, chunk_b.as_bytes()),
        FrameDecision::HoldUntil(_)
    ));

    // Frame 2 starts immediately with `\x1b[H` before quiet timer fires -> FlushPrevThenHold!
    let chunk_next = format!("\x1b[H\x1b[1;1H{}", "z".repeat(1200));
    let loop_dec = fc.on_chunk_us(600, chunk_next.as_bytes());
    assert!(
        matches!(loop_dec, FrameDecision::FlushPrevThenHold(w) if w >= Duration::from_micros(CLEAR_HOLD_FLOOR_US)),
        "loop-around must emit FlushPrevThenHold, got {loop_dec:?}"
    );
    // Bottom row < 2048 B finishes frame 2 immediately!
    let end_dec = fc.on_chunk_us(900, b"\x1b[24;1Hfooter");
    assert_eq!(end_dec, FrameDecision::EmitNow);

    // Slow 2.2 ms script painter -> EWMA adapts upward above 2.2 ms so chunks never tear!
    let mut t = 200_000u64;
    for _ in 0..8 {
        let _ = fc.on_chunk_us(t, chunk_a.as_bytes());
        t += 2_200;
        let _ = fc.on_chunk_us(t, chunk_b.as_bytes());
        t += 2_200;
        let _ = fc.on_chunk_us(t, b"\x1b[24;1Hdone");
        t += 150_000;
    }
    assert!(
        fc.ewma_gap_us() > 1_500.0,
        "EWMA should adapt upward for slow 2.2ms painter, got {:.1} us",
        fc.ewma_gap_us()
    );

    // Alt-screen toggle (program switch) resets regime immediately + Ctrl+C bypasses flood!
    let _ = fc.on_chunk_us(t, b"\x1b[?1049h");
    assert!((fc.ewma_gap_us() - 600.0).abs() < 1.0);

    // Sustained flood escalation -> Ctrl+C priority bypass triggers urgent flush!
    let big = vec![b'F'; 4096];
    let mut ft = t + 10_000;
    for _ in 0..4 {
        let _ = fc.on_chunk_us(ft, &big);
        ft += 9_000;
        fc.on_flush_us(ft);
        ft += 100;
    }
    let _ = fc.on_chunk_us(ft, &big);
    assert!(
        fc.on_user_input(b"\x03"),
        "Ctrl+C must trigger immediate priority bypass during flood pacing"
    );
}
