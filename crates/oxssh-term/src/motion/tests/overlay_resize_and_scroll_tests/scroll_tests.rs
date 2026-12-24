use super::*;

#[path = "audit6a_tests.rs"]
mod audit6a_tests;

#[test]
fn scroll_behind_overlay_exits_absolute_cup_mode_and_emits_scrollback_screen_diff_no() {
    let dims = size(80, 24);
    let mut mirror = LocalViewportMirror::new(dims);
    let mut client_term = TerminalMirror::new(dims);
    let mut control_term = TerminalMirror::new(dims);

    let cup_init = b"\x1b[1;1HHEADER_LINE\x1b[24;1Hprompt$ ";
    mirror.feed(cup_init);
    client_term.feed(cup_init);
    control_term.feed(cup_init);

    let mut decoder = mirror.to_screen_decoder();
    let alert = overlay_of(OverlayKind::AlertModal, "Alert", "Fast scroll test");
    client_term.feed(&decoder.show_overlay(alert, None));
    assert!(decoder.has_active_overlay());

    for i in 0..35 {
        let line = format!("scroll_tree_item_{i:02}\r\n");
        control_term.feed(line.as_bytes());
        let ansi = mirror.feed_with_overlay(line.as_bytes(), &mut decoder);
        assert!(!String::from_utf8_lossy(&ansi).contains("\x1b[2J"));
        client_term.feed(&ansi);
    }

    client_term.feed(&decoder.dismiss_overlay());
    assert!(client_term.history_size() > 0);
    assert_eq!(client_term.history_size(), control_term.history_size());
    for above in 1..=control_term.history_size() {
        assert_eq!(
            client_term.scrollback_row_cells(above),
            control_term.scrollback_row_cells(above)
        );
    }
    assert_eq!(client_term.snapshot(), control_term.snapshot());
}

#[test]
fn scroll_behind_overlay_exits_absolute_cup_mode_and_emits_scrollback_screen_diff_yes() {
    let dims = size(80, 24);
    let mut engine = ScreenDiffEngine::new(dims);
    let mut decoder = ClientScreenDecoder::new(dims);
    let mut client_term = TerminalMirror::new(dims);
    let mut control_term = TerminalMirror::new(dims);

    let cup_init = b"\x1b[1;1HHEADER_LINE\x1b[24;1Hprompt$ ";
    engine.feed_pty_output(cup_init);
    control_term.feed(cup_init);
    client_term.feed(&decoder.decode(&engine.render_motion_frame().unwrap()));

    let stats = overlay_of(OverlayKind::StatsHud, "Stats", "RTT 12 ms");
    client_term.feed(&decoder.show_overlay(stats, None));
    assert!(decoder.has_active_overlay());

    for i in 0..35 {
        let line = format!("sd_scroll_item_{i:02}\r\n");
        engine.feed_pty_output(line.as_bytes());
        control_term.feed(line.as_bytes());
        let ansi = decoder.decode(&engine.render_motion_frame().unwrap());
        assert!(!String::from_utf8_lossy(&ansi).contains("\x1b[2J"));
        client_term.feed(&ansi);
    }

    client_term.feed(&decoder.dismiss_overlay());
    assert!(client_term.history_size() > 0 && client_term.history_size() == control_term.history_size());
    for above in 1..=control_term.history_size() {
        assert_eq!(
            client_term.scrollback_row_cells(above),
            control_term.scrollback_row_cells(above)
        );
    }
    assert_eq!(client_term.snapshot(), control_term.snapshot());
}
