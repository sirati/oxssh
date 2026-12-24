use super::*;

#[test]
fn audit6a_1_needs_cpr_for_overlay_requires_min_overlay_cols() {
    assert_eq!(MIN_OVERLAY_COLS, 12);

    for (cols, rows, expected_cpr) in [(10, 24, false), (11, 24, false), (12, 24, true), (80, 24, true)] {
        let dims = size(cols, rows);
        let mut mirror = LocalViewportMirror::new(dims);
        mirror.feed(b"$ ");
        assert_eq!(mirror.cols(), cols as u16);
        let local_dec = mirror.to_screen_decoder();
        assert_eq!(
            local_dec.needs_cpr_for_overlay(),
            expected_cpr,
            "LocalViewportMirror decoder {cols}x{rows} partially filled"
        );

        let mut engine = ScreenDiffEngine::new(dims);
        let mut sd_dec = ClientScreenDecoder::new(dims);
        engine.feed_pty_output(b"$ ");
        let _ = sd_dec.decode(&engine.render_motion_frame().unwrap());
        assert_eq!(
            sd_dec.needs_cpr_for_overlay(),
            expected_cpr,
            "ScreenDiff decoder {cols}x{rows} partially filled"
        );
    }
}

#[test]
fn audit6a_2a_screen_diff_no_resize_into_alt_screen_repaints_primary_cleanly_on_exit() {
    let init_dims = size(80, 24);
    let next_dims = size(80, 16);
    let mut mirror = LocalViewportMirror::new(init_dims);
    let mut client_term = TerminalMirror::new(init_dims);

    let mut seed = String::new();
    for i in 0..24 {
        let _ = write!(seed, "primary_line_{i:02}\r\n");
    }
    seed.push_str("user@host:~$ ");
    mirror.feed(seed.as_bytes());
    client_term.feed(seed.as_bytes());

    let mut decoder = mirror.to_screen_decoder();
    client_term.feed(&decoder.show_overlay(overlay_of(OverlayKind::AlertModal, "Alert", "Primary box"), None));
    assert!(decoder.has_active_overlay() && !decoder.overlay_uses_alt_screen_modal());
    assert!(snapshot_text(&client_term.snapshot()).contains('╭'));

    // Resize primary + enter alt-screen simultaneously while InPlace overlay is open:
    // client_term's primary buffer retains pre-resize box glyphs while alt-screen paints.
    mirror.resize(next_dims);
    client_term.resize(next_dims);
    let enter_alt = mirror.feed_with_overlay(b"\x1b[?1049h\x1b[2J\x1b[HALT_TUI_HEADER\r\nALT_BODY", &mut decoder);
    client_term.feed(&enter_alt);
    assert!(client_term.snapshot().alt_screen);
    assert!(decoder.has_active_overlay());
    assert!(decoder.pending_overlay_resize_repaint);

    // Exit alt-screen at the SAME dimensions (80x16): must repaint primary without \x1b[2J,
    // erase every stale pre-resize overlay glyph, and clear pending_overlay_resize_repaint.
    let exit_alt = mirror.feed_with_overlay(b"\x1b[?1049lprimary_after_exit\r\n", &mut decoder);
    let exit_str = String::from_utf8_lossy(&exit_alt);
    assert!(exit_str.contains("\x1b[?1049l"), "must emit \\x1b[?1049l: {exit_str:?}");
    assert!(!exit_str.contains("\x1b[2J"), "must not emit \\x1b[2J: {exit_str:?}");
    client_term.feed(&exit_alt);
    assert!(!client_term.snapshot().alt_screen);
    assert!(decoder.has_active_overlay());
    assert!(
        !decoder.pending_overlay_resize_repaint,
        "pending_overlay_resize_repaint must be cleared after primary repaint"
    );

    let dismissed = decoder.dismiss_overlay();
    assert!(!String::from_utf8_lossy(&dismissed).contains("\x1b[2J"));
    client_term.feed(&dismissed);
    assert!(!decoder.has_active_overlay());
    assert_clean_terminal_after_overlay(
        &client_term,
        decoder.snapshot(),
        "audit6a_2a sd=no resize+enter-alt -> exit-alt same dims",
    );
}

#[test]
fn audit6a_2b_screen_diff_no_alt_screen_inplace_resize_a_b_a_exits_alt_screen_on_primary() {
    let size_a = size(80, 24);
    let size_b = size(80, 16);
    let mut mirror = LocalViewportMirror::new(size_a);
    let mut client_term = TerminalMirror::new(size_a);

    let init = b"primary_before_alt\r\n\x1b[?1049h\x1b[2J\x1b[HALT_SCREEN_A\r\nALT_LINE_2";
    mirror.feed(init);
    client_term.feed(init);
    assert!(client_term.snapshot().alt_screen);

    let mut decoder = mirror.to_screen_decoder();
    client_term.feed(&decoder.show_overlay(overlay_of(OverlayKind::AlertModal, "Alert", "Alt box"), None));
    assert!(decoder.has_active_overlay() && !decoder.overlay_uses_alt_screen_modal());
    assert!(snapshot_text(&client_term.snapshot()).contains('╭'));

    // Resize A -> B -> A while InPlace overlay is on alt-screen (leaves initialized == false
    // and pending_exit_alt_screen == true even though final dims equal prev_displayed dims!).
    decoder.resize(size_b);
    mirror.resize(size_b);
    client_term.resize(size_b);
    decoder.resize(size_a);
    mirror.resize(size_a);
    client_term.resize(size_a);
    assert!(!decoder.is_initialized());
    assert!(decoder.pending_exit_alt_screen);

    // Next snapshot is on primary at size A: must consume pending_exit_alt_screen and emit \x1b[?1049l!
    let back = mirror.feed_with_overlay(b"\x1b[?1049lreturned_primary_after_aba\r\n", &mut decoder);
    let back_str = String::from_utf8_lossy(&back);
    assert!(
        back_str.contains("\x1b[?1049l"),
        "A -> B -> A resize back to primary must emit \\x1b[?1049l, got: {back_str:?}"
    );
    assert!(!back_str.contains("\x1b[2J"), "must not emit \\x1b[2J: {back_str:?}");
    client_term.feed(&back);
    assert!(!client_term.snapshot().alt_screen);
    assert!(!decoder.pending_exit_alt_screen);
    assert!(decoder.has_active_overlay());

    let dismissed = decoder.dismiss_overlay();
    assert!(!String::from_utf8_lossy(&dismissed).contains("\x1b[2J"));
    client_term.feed(&dismissed);
    assert_clean_terminal_after_overlay(
        &client_term,
        decoder.snapshot(),
        "audit6a_2b sd=no alt-screen resize A->B->A -> primary",
    );
}
