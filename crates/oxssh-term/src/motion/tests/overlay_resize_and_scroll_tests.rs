use super::*;

fn overlay_of(kind: OverlayKind, title: &str, msg: &str) -> FloatingOverlay {
    FloatingOverlay {
        kind,
        title: title.into(),
        lines: vec![msg.into()],
        footer: Some("Press any key".into()),
        compact_line: Some(format!("{title}: {msg}")),
        anchor: None,
        capture_mouse: kind == OverlayKind::StatsHud,
    }
}

fn snapshot_text(snap: &ScreenSnapshot) -> String {
    (0..snap.rows)
        .map(|r| snap.row_text(r))
        .collect::<Vec<_>>()
        .join("\n")
}

fn assert_clean_terminal_after_overlay(
    term: &TerminalMirror,
    expected: &ScreenSnapshot,
    ctx: &str,
) {
    let snap = term.snapshot();
    let text = snapshot_text(&snap);
    for stale in [
        "╭", "╮", "╰", "╯", "│", "Before resize", "Updated during resize",
        "Initial", "Mid-resize", "Post-output", "Press any key",
    ] {
        assert!(!text.contains(stale), "stale overlay glyph {stale:?} ({ctx}):\n{text}");
    }
    assert!(!snap.modes.mouse_drag && !snap.modes.sgr_mouse, "mouse leaked ({ctx}): {:?}", snap.modes);
    assert!(snap.cursor.visible, "hidden overlay cursor leaked ({ctx})");
    assert_eq!(snap, *expected, "live terminal diverged from shadow ({ctx})");
}

fn seed_primary_24_rows(engine: &mut ScreenDiffEngine) {
    let mut seed = String::new();
    for i in 0..24 {
        let _ = write!(seed, "seed_row_{i:02}\r\n");
    }
    seed.push_str("host:~$ ");
    engine.feed_pty_output(seed.as_bytes());
}

#[test]
fn resize_taller_and_shorter_while_overlays_open_screen_diff_yes_never_panics() {
    for kind in [OverlayKind::AlertModal, OverlayKind::StatsHud, OverlayKind::HelpModal] {
        for (new_cols, new_rows) in [(80, 30), (80, 16), (10, 3), (1, 1)] {
            let (init_dims, next_dims) = (size(80, 24), size(new_cols, new_rows));
            let mut engine = ScreenDiffEngine::new(init_dims);
            let mut decoder = ClientScreenDecoder::new(init_dims);
            let mut client_term = TerminalMirror::new(init_dims);

            seed_primary_24_rows(&mut engine);
            client_term.feed(&decoder.decode(&engine.render_motion_frame().unwrap()));

            let ov = overlay_of(kind, "Status", "Before resize");
            client_term.feed(&decoder.show_overlay(ov, None));
            assert!(decoder.has_active_overlay());

            // Resize decoder while overlay is open (grow, shrink, and extreme cols < 12).
            decoder.resize(next_dims);
            engine.resize(next_dims);
            client_term.resize(next_dims);

            let updated = overlay_of(kind, "Status", "Updated during resize");
            client_term.feed(&decoder.update_overlay(updated.clone()));

            engine.feed_pty_output(b"after_resize_output\r\nhost:~$ ");
            let frame = engine.render_motion_frame().unwrap();
            let decoded = decoder.decode(&frame);
            assert!(!String::from_utf8_lossy(&decoded).contains("\x1b[2J"));
            client_term.feed(&decoded);

            let ctx = format!("sd=yes {kind:?} -> {new_cols}x{new_rows}");
            if new_cols >= 12 {
                assert!(decoder.has_active_overlay(), "{ctx}");
                client_term.feed(&decoder.update_overlay(updated));
                let dismissed = decoder.dismiss_overlay();
                assert!(!String::from_utf8_lossy(&dismissed).contains("\x1b[2J"));
                client_term.feed(&dismissed);
                assert!(!decoder.has_active_overlay(), "{ctx}");
                assert!(
                    snapshot_text(decoder.snapshot()).contains("after_resize_output"),
                    "resized content missing ({ctx})"
                );
            } else {
                assert!(!decoder.has_active_overlay(), "cols < 12 must drop overlay ({ctx})");
            }
            assert_clean_terminal_after_overlay(&client_term, decoder.snapshot(), &ctx);
        }
    }
}

#[test]
fn resize_taller_and_shorter_while_overlays_open_screen_diff_no_preserves_content() {
    for kind in [OverlayKind::AlertModal, OverlayKind::StatsHud, OverlayKind::HelpModal] {
        for (new_cols, new_rows) in [(80, 30), (80, 16), (10, 3), (1, 1)] {
            let (init_dims, next_dims) = (size(80, 24), size(new_cols, new_rows));
            let mut mirror = LocalViewportMirror::new(init_dims);
            let mut client_term = TerminalMirror::new(init_dims);
            let mut seed = String::new();
            for i in 0..24 {
                let _ = write!(seed, "local_row_{i:02}\r\n");
            }
            seed.push_str("user@host:~$ ");
            mirror.feed(seed.as_bytes());
            client_term.feed(seed.as_bytes());

            let mut decoder = mirror.to_screen_decoder();
            let ov = overlay_of(kind, "Notice", "Initial");
            client_term.feed(&decoder.show_overlay(ov, None));
            assert!(decoder.has_active_overlay());

            // Resize directly before mirror.feed_with_overlay(): zero panics, zero stale cells.
            decoder.resize(next_dims);
            mirror.resize(next_dims);
            client_term.resize(next_dims);
            client_term.feed(&decoder.update_overlay(overlay_of(kind, "Notice", "Mid-resize")));

            let ansi = mirror.feed_with_overlay(b"live_after_resize\r\n", &mut decoder);
            assert!(!String::from_utf8_lossy(&ansi).contains("\x1b[2J"));
            client_term.feed(&ansi);

            let ctx = format!("sd=no {kind:?} -> {new_cols}x{new_rows}");
            if new_cols >= 12 {
                assert!(decoder.has_active_overlay(), "{ctx}");
                client_term.feed(&decoder.update_overlay(overlay_of(kind, "Notice", "Post-output")));
                let dismissed = decoder.dismiss_overlay();
                assert!(!String::from_utf8_lossy(&dismissed).contains("\x1b[2J"));
                client_term.feed(&dismissed);
                assert!(!decoder.has_active_overlay(), "{ctx}");
                assert!(
                    snapshot_text(decoder.snapshot()).contains("live_after_resize"),
                    "content missing ({ctx})"
                );
            } else {
                assert!(!decoder.has_active_overlay(), "cols < 12 must drop overlay ({ctx})");
            }
            assert_clean_terminal_after_overlay(&client_term, decoder.snapshot(), &ctx);
        }
    }
}

#[test]
fn resize_then_immediate_dismiss_and_alt_modal_extreme_shrink_clean_teardown() {
    let dims = size(80, 24);
    let mut engine = ScreenDiffEngine::new(dims);
    let mut decoder = ClientScreenDecoder::new(dims);
    engine.feed_pty_output(b"prompt$ hello\r\nprompt$ ");
    let _ = decoder.decode(&engine.render_motion_frame().unwrap());
    let _ = decoder.show_overlay(overlay_of(OverlayKind::AlertModal, "Alert", "Body"), None);

    decoder.resize(size(80, 30));
    let _ = decoder.update_overlay(overlay_of(OverlayKind::AlertModal, "Alert", "Updated"));
    let dismissed = decoder.dismiss_overlay();
    assert!(!String::from_utf8_lossy(&dismissed).contains("\x1b[2J"));
    assert!(!decoder.has_active_overlay());

    // Partially filled primary screen -> HelpModal uses temporary AltScreenModal -> shrink to 10x3
    // must exit alt-screen, restore visible cursor, and drop overlay cleanly!
    let mut eng2 = ScreenDiffEngine::new(dims);
    let mut dec2 = ClientScreenDecoder::new(dims);
    let mut term2 = TerminalMirror::new(dims);
    eng2.feed_pty_output(b"prompt$ ");
    term2.feed(&dec2.decode(&eng2.render_motion_frame().unwrap()));
    term2.feed(&dec2.show_overlay(overlay_of(OverlayKind::HelpModal, "Help", "Line"), None));
    assert!(dec2.overlay_uses_alt_screen_modal());
    dec2.resize(size(10, 3));
    eng2.resize(size(10, 3));
    term2.resize(size(10, 3));
    eng2.feed_pty_output(b"ok\r\n");
    let out = dec2.decode(&eng2.render_motion_frame().unwrap());
    assert!(!String::from_utf8_lossy(&out).contains("\x1b[2J"));
    term2.feed(&out);
    assert!(!dec2.has_active_overlay() && !term2.snapshot().alt_screen);
    assert_clean_terminal_after_overlay(&term2, dec2.snapshot(), "alt-modal HelpModal -> 10x3");
}

#[test]
fn inplace_dismiss_after_resize_before_frame_leaves_zero_stale_box_glyphs() {
    for kind in [OverlayKind::AlertModal, OverlayKind::StatsHud] {
        for (new_cols, new_rows) in [(80, 30), (80, 16), (10, 3), (1, 1)] {
            let (init_dims, next_dims) = (size(80, 24), size(new_cols, new_rows));
            let mut engine = ScreenDiffEngine::new(init_dims);
            let mut decoder = ClientScreenDecoder::new(init_dims);
            let mut client_term = TerminalMirror::new(init_dims);

            seed_primary_24_rows(&mut engine);
            client_term.feed(&decoder.decode(&engine.render_motion_frame().unwrap()));

            client_term.feed(&decoder.show_overlay(overlay_of(kind, "Alert", "Before resize"), None));
            assert!(decoder.has_active_overlay() && !decoder.overlay_uses_alt_screen_modal());
            assert!(snapshot_text(&client_term.snapshot()).contains('╭'));

            // Resize then dismiss BEFORE the resized ScreenDiffFrame arrives.
            decoder.resize(next_dims);
            engine.resize(next_dims);
            client_term.resize(next_dims);
            let dismissed = decoder.dismiss_overlay();
            assert!(!String::from_utf8_lossy(&dismissed).contains("\x1b[2J"));
            client_term.feed(&dismissed);
            assert!(!decoder.has_active_overlay());

            // Next resized ScreenDiffFrame repaints primary viewport cleanly (zero \x1b[2J, zero box glyphs).
            engine.feed_pty_output(b"post_dismiss_ok\r\n");
            let decoded = decoder.decode(&engine.render_motion_frame().unwrap());
            assert!(!String::from_utf8_lossy(&decoded).contains("\x1b[2J"));
            client_term.feed(&decoded);
            assert_clean_terminal_after_overlay(
                &client_term,
                decoder.snapshot(),
                &format!("dismiss-before-frame {kind:?} -> {new_cols}x{new_rows}"),
            );
        }
    }
}

mod scroll_tests;

#[test]
fn primary_inplace_resize_dismiss_across_alt_screen_repaints_primary_cleanly() {
    for kind in [OverlayKind::AlertModal, OverlayKind::StatsHud] {
        for (new_cols, new_rows) in [(80, 16), (80, 30), (60, 20)] {
            let (init_dims, next_dims) = (size(80, 24), size(new_cols, new_rows));
            let mut engine = ScreenDiffEngine::new(init_dims);
            let mut decoder = ClientScreenDecoder::new(init_dims);
            let mut client_term = TerminalMirror::new(init_dims);

            seed_primary_24_rows(&mut engine);
            client_term.feed(&decoder.decode(&engine.render_motion_frame().unwrap()));
            client_term.feed(&decoder.show_overlay(overlay_of(kind, "Alert", "Before resize"), None));
            assert!(snapshot_text(&client_term.snapshot()).contains('╭'));

            // Resize, dismiss before frame, enter alt-screen for 2 frames, then exit to primary.
            decoder.resize(next_dims);
            engine.resize(next_dims);
            client_term.resize(next_dims);
            client_term.feed(&decoder.dismiss_overlay());
            assert!(!decoder.has_active_overlay());

            engine.feed_pty_output(b"\x1b[?1049h\x1b[2J\x1b[HALT_SCREEN_BODY");
            client_term.feed(&decoder.decode(&engine.render_motion_frame().unwrap()));
            assert!(client_term.snapshot().alt_screen);
            engine.feed_pty_output(b"\r\nALT_SCREEN_LINE_2");
            client_term.feed(&decoder.decode(&engine.render_motion_frame().unwrap()));

            engine.feed_pty_output(b"\x1b[?1049lreturned_primary_ok\r\n");
            let back = decoder.decode(&engine.render_motion_frame().unwrap());
            let back_str = String::from_utf8_lossy(&back);
            assert!(back_str.contains("\x1b[?1049l") && !back_str.contains("\x1b[2J"));
            client_term.feed(&back);
            assert!(!client_term.snapshot().alt_screen);
            assert_clean_terminal_after_overlay(
                &client_term,
                decoder.snapshot(),
                &format!("primary-resize-dismiss-alt {kind:?} -> {new_cols}x{new_rows}"),
            );
        }
    }
}

#[test]
fn alt_screen_inplace_resize_dismiss_before_primary_frame_exits_alt_screen() {
    for kind in [OverlayKind::AlertModal, OverlayKind::StatsHud] {
        for (new_cols, new_rows) in [(80, 16), (80, 30), (10, 3)] {
            let (init_dims, next_dims) = (size(80, 24), size(new_cols, new_rows));
            let mut engine = ScreenDiffEngine::new(init_dims);
            let mut decoder = ClientScreenDecoder::new(init_dims);
            let mut client_term = TerminalMirror::new(init_dims);

            engine.feed_pty_output(b"primary_prompt$ \x1b[?1049h\x1b[2J\x1b[HALT_HEADER\r\nALT_ROW");
            client_term.feed(&decoder.decode(&engine.render_motion_frame().unwrap()));
            assert!(client_term.snapshot().alt_screen);
            client_term.feed(&decoder.show_overlay(overlay_of(kind, "Alert", "Before resize"), None));
            assert!(snapshot_text(&client_term.snapshot()).contains('╭'));

            // Resize while on alt-screen, dismiss before frame, then receive a primary frame.
            decoder.resize(next_dims);
            engine.resize(next_dims);
            client_term.resize(next_dims);
            client_term.feed(&decoder.dismiss_overlay());
            assert!(!decoder.has_active_overlay());

            engine.feed_pty_output(b"\x1b[?1049lprimary_after_alt_resize\r\n");
            let decoded = decoder.decode(&engine.render_motion_frame().unwrap());
            let dec_str = String::from_utf8_lossy(&decoded);
            assert!(dec_str.contains("\x1b[?1049l"), "must emit \\x1b[?1049l, got: {dec_str:?}");
            assert!(!dec_str.contains("\x1b[2J"));
            client_term.feed(&decoded);
            assert!(!client_term.snapshot().alt_screen);
            let ctx = format!("alt-resize-dismiss-primary {kind:?} -> {new_cols}x{new_rows}");
            assert_clean_terminal_after_overlay(&client_term, decoder.snapshot(), &ctx);
        }
    }
}
