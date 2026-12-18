use super::*;

#[test]
fn overlay_over_fast_scrolling_primary_tree_leaves_zero_scrollback_corruption_and_lossless_restore() {
    use crate::diff::ScreenDiffEngine;
    use crate::snapshot::TerminalMirror;

    let dims = WindowSize {
        cols: 80,
        rows: 24,
        pixel_width: 0,
        pixel_height: 0,
    };
    let mut engine = ScreenDiffEngine::new(dims);
    let mut decoder = ClientScreenDecoder::new(dims);
    let mut client_term = TerminalMirror::new(dims);
    let mut control_term = TerminalMirror::new(dims);

    // Initial 30 lines of tree-like output filling viewport + initial scrollback.
    let mut init_pty = String::new();
    for i in 0..30 {
        init_pty.push_str(&format!("├── dir_{i:03}/file_{i:03}.rs\r\n"));
    }
    engine.feed_pty_output(init_pty.as_bytes());
    control_term.feed(init_pty.as_bytes());
    let f0 = engine.render_motion_frame().expect("initial frame");
    let a0 = decoder.decode(&f0);
    client_term.feed(&a0);
    assert_eq!(client_term.snapshot(), control_term.snapshot());

    // Open draggable StatsHud floating overlay on top of live primary terminal!
    let hud = FloatingOverlay {
        kind: OverlayKind::StatsHud,
        title: "OxSSH Stats".into(),
        lines: vec![
            "Proto: QuicOxSSH (oxssh/1)".into(),
            "Path1: UDP 18ms | drop=0".into(),
            "Feat:  diff=on pred=auto".into(),
        ],
        footer: Some("Drag | [x] or ~S".into()),
        compact_line: Some("QuicOxSSH UDP 18ms".into()),
        anchor: None,
        capture_mouse: true,
    };
    let open_ansi = decoder.show_overlay(hud.clone(), None);
    assert!(
        !String::from_utf8_lossy(&open_ansi).contains("\x1b[2J"),
        "opening overlay must NEVER emit screen clear CSI 2J"
    );
    client_term.feed(&open_ansi);
    let initial_rect = decoder.active_overlay_rect_screen().expect("active rect");
    assert!(
        client_term
            .snapshot()
            .row_text(initial_rect.row)
            .contains("OxSSH Stats")
    );

    // Stream 60 fast-scrolling tree lines across 12 frames while dragging HUD mid-stream!
    for batch in 0..12 {
        let mut chunk = String::new();
        for j in 0..5 {
            let idx = 30 + batch * 5 + j;
            chunk.push_str(&format!("│   ├── fast_tree_line_{idx:03}_payload\r\n"));
        }
        engine.feed_pty_output(chunk.as_bytes());
        control_term.feed(chunk.as_bytes());
        let frame = engine.render_motion_frame().expect("scroll frame");
        let ansi = decoder.decode(&frame);
        assert!(
            !String::from_utf8_lossy(&ansi).contains("\x1b[2J"),
            "scrolling behind overlay must NEVER emit CSI 2J"
        );
        client_term.feed(&ansi);

        // Overlay stays visually pinned at the exact same location while background scrolls!
        let cur_rect = decoder.active_overlay_rect_screen().expect("rect after scroll");
        assert_eq!(cur_rect.row, initial_rect.row);
        assert!(
            client_term
                .snapshot()
                .row_text(cur_rect.row)
                .contains("OxSSH Stats")
        );

        // Background outside the overlay updates live!
        let bottom_bg = client_term.snapshot().row_text(22);
        assert!(
            bottom_bg.contains("fast_tree_line_"),
            "background below overlay must keep rendering live: {bottom_bg:?}"
        );

        // Drag the HUD mid-scroll on batch 5!
        if batch == 5 {
            let drag_ansi = decoder.move_overlay_to(10, 4);
            assert!(!String::from_utf8_lossy(&drag_ansi).contains("\x1b[2J"));
            client_term.feed(&drag_ansi);
            let moved = decoder.active_overlay_rect_screen().expect("moved rect");
            assert_eq!((moved.col, moved.row), (10, 4));
            assert!(client_term.snapshot().row_text(4).contains("OxSSH Stats"));
            // Move back to original row for remaining loop assertion simplicity.
            let drag_back = decoder.move_overlay_to(initial_rect.col, initial_rect.row);
            client_term.feed(&drag_back);
        }
    }

    // Dismiss overlay and verify client terminal is 100% BIT-FOR-BIT IDENTICAL to control
    // (both visible grid + cursor + modes AND every single native scrollback history line)!
    let close_ansi = decoder.dismiss_overlay();
    assert!(!String::from_utf8_lossy(&close_ansi).contains("\x1b[2J"));
    client_term.feed(&close_ansi);

    assert_eq!(
        client_term.snapshot(),
        control_term.snapshot(),
        "visible grid, colors, cursor, and modes must be 100% identical after dismiss"
    );
    assert_eq!(
        client_term.history_size(),
        control_term.history_size(),
        "native scrollback line count must match control exactly"
    );
    for above in 1..=control_term.history_size() {
        let got = client_term
            .scrollback_row_cells(above)
            .expect("client scrollback");
        let exp = control_term
            .scrollback_row_cells(above)
            .expect("control scrollback");
        let got_text: String = got.iter().map(|c| c.ch).collect();
        let exp_text: String = exp.iter().map(|c| c.ch).collect();
        assert_eq!(
            got_text, exp_text,
            "native scrollback line -{above} corrupted by overlay!"
        );
    }
}

#[test]
fn overlay_over_live_alt_screen_renders_background_through_and_restores_losslessly() {
    use crate::diff::ScreenDiffEngine;
    use crate::snapshot::TerminalMirror;

    let dims = WindowSize {
        cols: 80,
        rows: 24,
        pixel_width: 0,
        pixel_height: 0,
    };
    let mut engine = ScreenDiffEngine::new(dims);
    let mut decoder = ClientScreenDecoder::new(dims);
    let mut client_term = TerminalMirror::new(dims);
    let mut control_term = TerminalMirror::new(dims);

    // Enter alt-screen (like btop) with SGR mouse tracking enabled.
    let pty1 = b"\x1b[?1049h\x1b[?1002h\x1b[?1006h\x1b[2J\x1b[1;1HCPU: 10%   \x1b[24;1HFOOTER_V1";
    engine.feed_pty_output(pty1);
    control_term.feed(pty1);
    client_term.feed(&decoder.decode(&engine.render_motion_frame().unwrap()));

    // Open centered HelpModal (`~?`).
    let modal = FloatingOverlay {
        kind: OverlayKind::HelpModal,
        title: "OxSSH Help".into(),
        lines: vec![
            "Protocol: QuicOxSSH".into(),
            "~. - disconnect".into(),
            "~S - stats HUD".into(),
        ],
        footer: Some("Press any key".into()),
        compact_line: None,
        anchor: None,
        capture_mouse: false,
    };
    client_term.feed(&decoder.show_overlay(modal, None));
    let rect = decoder.active_overlay_rect_screen().expect("modal rect");
    assert!(rect.row > 2 && rect.row + rect.height < 22);

    // Update both visible background (row 1 & row 24) AND cells hidden under the popup!
    let hidden_row = rect.row + 1;
    let pty2 = format!(
        "\x1b[1;1HCPU: 87%   \x1b[{};{}HHIDDEN_UPDATED\x1b[24;1HFOOTER_V2",
        hidden_row + 1,
        rect.col + 3
    );
    engine.feed_pty_output(pty2.as_bytes());
    control_term.feed(pty2.as_bytes());
    client_term.feed(&decoder.decode(&engine.render_motion_frame().unwrap()));

    // Background outside modal rendered live while modal stayed intact!
    assert!(client_term.snapshot().row_text(0).contains("CPU: 87%"));
    assert!(client_term.snapshot().row_text(23).contains("FOOTER_V2"));
    assert!(client_term.snapshot().row_text(rect.row).contains("OxSSH Help"));

    // Dismiss modal -> hidden update underneath appears cleanly and modes match 100%!
    client_term.feed(&decoder.dismiss_overlay());
    assert_eq!(client_term.snapshot(), control_term.snapshot());
    assert!(
        client_term
            .snapshot()
            .row_text(hidden_row)
            .contains("HIDDEN_UPDATED")
    );
    assert!(client_term.snapshot().modes.mouse_drag);
    assert!(client_term.snapshot().modes.sgr_mouse);
}

#[test]
fn overlay_on_partially_filled_primary_screen_scrolls_up_preserving_pre_ssh_and_visual_anchor() {
    use crate::diff::ScreenDiffEngine;
    use crate::snapshot::TerminalMirror;

    let dims = WindowSize {
        cols: 80,
        rows: 24,
        pixel_width: 0,
        pixel_height: 0,
    };
    let mut engine = ScreenDiffEngine::new(dims);
    let mut decoder = ClientScreenDecoder::new(dims);
    let mut client_term = TerminalMirror::new(dims);
    let mut control_term = TerminalMirror::new(dims);

    // Pre-SSH local terminal content on rows 0..10.
    let mut pre_ssh = String::new();
    for i in 0..10 {
        pre_ssh.push_str(&format!("LOCAL_PRE_SSH_{i:02}\r\n"));
    }
    client_term.feed(pre_ssh.as_bytes());
    control_term.feed(pre_ssh.as_bytes());

    // SSH connects and prints 10 lines (now cursor is at real row 20, pre-SSH still on 0..10).
    let mut ssh1 = String::new();
    for i in 0..10 {
        ssh1.push_str(&format!("SSH_INIT_{i:02}\r\n"));
    }
    engine.feed_pty_output(ssh1.as_bytes());
    control_term.feed(ssh1.as_bytes());
    client_term.feed(&decoder.decode(&engine.render_motion_frame().unwrap()));

    // Open StatsHud calibrated with real CPR cursor row = 20 (`screen_row_offset = 10`).
    let hud = FloatingOverlay {
        kind: OverlayKind::StatsHud,
        title: "OxSSH Stats".into(),
        lines: vec!["Proto: QuicOxSSH".into(), "Path1: UDP 12ms".into()],
        footer: Some("[x]".into()),
        compact_line: Some("UDP 12ms".into()),
        anchor: None,
        capture_mouse: true,
    };
    client_term.feed(&decoder.show_overlay(hud, Some(20)));
    // Pre-SSH lines above row 10 MUST be completely untouched!
    for i in 0..10 {
        assert!(
            client_term
                .snapshot()
                .row_text(i)
                .contains(&format!("LOCAL_PRE_SSH_{i:02}")),
            "pre-SSH row {i} must not be overwritten by overlay"
        );
    }

    // Now print 20 scrolling lines pushing pre-SSH lines + initial SSH lines into scrollback!
    for k in 0..20 {
        let line = format!("SSH_SCROLL_{k:02}\r\n");
        engine.feed_pty_output(line.as_bytes());
        control_term.feed(line.as_bytes());
        let ansi = decoder.decode(&engine.render_motion_frame().unwrap());
        assert!(!String::from_utf8_lossy(&ansi).contains("\x1b[2J"));
        client_term.feed(&ansi);
    }

    // Dismiss -> 100% identical to control (both visible screen and ALL scrollback lines
    // including LOCAL_PRE_SSH_00..09 and SSH_INIT_00..09)!
    client_term.feed(&decoder.dismiss_overlay());
    assert_eq!(client_term.snapshot(), control_term.snapshot());
    assert_eq!(client_term.history_size(), control_term.history_size());
    for above in 1..=control_term.history_size() {
        let got: String = client_term
            .scrollback_row_cells(above)
            .unwrap()
            .iter()
            .map(|c| c.ch)
            .collect();
        let exp: String = control_term
            .scrollback_row_cells(above)
            .unwrap()
            .iter()
            .map(|c| c.ch)
            .collect();
        assert_eq!(
            got, exp,
            "scrollback -{above} mismatch after partial-primary scroll"
        );
    }
}
