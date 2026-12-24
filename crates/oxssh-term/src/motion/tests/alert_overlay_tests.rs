use super::*;

fn sample_alert(msg: &str) -> FloatingOverlay {
    FloatingOverlay {
        kind: OverlayKind::AlertModal,
        title: "OxSSH Alert".into(),
        lines: vec![msg.into()],
        footer: Some(
            "Currently letting typing through to not interrupt you, stop for 1 second to let any key dismiss it, or press Escape for 200 ms"
                .into(),
        ),
        compact_line: Some(format!("OxSSH Alert: {msg}")),
        anchor: None,
        capture_mouse: false,
    }
}

#[test]
fn alert_modal_screen_diff_yes_never_forces_alt_screen_keeps_cursor_and_restores_losslessly() {
    let dims = size(80, 24);
    let mut engine = ScreenDiffEngine::new(dims);
    let mut decoder = ClientScreenDecoder::new(dims);
    let mut client_term = TerminalMirror::new(dims);
    let mut control_term = TerminalMirror::new(dims);

    // Fresh primary screen with only 2 SSH-owned rows: HelpModal would switch to AltScreenModal,
    // but AlertModal MUST stay InPlace (compact badge if tight) and NEVER emit ?1049h or 2J!
    let fresh_pty = b"line_0\r\ntester@node:~$ ";
    engine.feed_pty_output(fresh_pty);
    control_term.feed(fresh_pty);
    client_term.feed(&decoder.decode(&engine.render_motion_frame().unwrap()));

    let alert = sample_alert("Primary UDP path stalled; switching to warm TCP companion.");
    let open_fresh = decoder.show_overlay(alert.clone(), None);
    let open_fresh_str = String::from_utf8_lossy(&open_fresh);
    assert!(!open_fresh_str.contains("\x1b[?1049h"));
    assert!(!open_fresh_str.contains("\x1b[2J"));
    assert!(!decoder.overlay_uses_alt_screen_modal());
    client_term.feed(&open_fresh);
    assert!(client_term.snapshot().cursor.visible);
    assert!(!client_term.snapshot().modes.any_mouse());

    // Stream 30 lines while AlertModal is open (scrolling into scrollback & expanding viewport).
    for i in 0..30 {
        let line = format!("sd_scroll_row_{i:02}_content\r\n");
        engine.feed_pty_output(line.as_bytes());
        control_term.feed(line.as_bytes());
        let ansi = decoder.decode(&engine.render_motion_frame().unwrap());
        let s = String::from_utf8_lossy(&ansi);
        assert!(!s.contains("\x1b[2J"));
        assert!(!s.contains("\x1b[?1049h"));
        client_term.feed(&ansi);
        assert!(client_term.snapshot().cursor.visible);
    }

    // Update overlay footer (`PassThrough -> ReadyToDismiss`) and then dismiss losslessly.
    let mut ready = alert;
    ready.footer = Some("Press any key to dismiss".into());
    client_term.feed(&decoder.update_overlay(ready));
    assert!(client_term.snapshot().cursor.visible);

    let close_ansi = decoder.dismiss_overlay();
    assert!(!String::from_utf8_lossy(&close_ansi).contains("\x1b[2J"));
    client_term.feed(&close_ansi);

    assert_eq!(client_term.snapshot(), control_term.snapshot());
    assert_eq!(client_term.history_size(), control_term.history_size());
    for above in 1..=control_term.history_size() {
        assert_eq!(
            client_term.scrollback_row_cells(above),
            control_term.scrollback_row_cells(above),
            "screen_diff=yes scrollback line -{above} diverged"
        );
    }
}

#[test]
fn alert_modal_screen_diff_no_primary_raw_pty_scrolling_restores_cells_and_scrollback() {
    let dims = size(80, 24);
    let mut mirror = LocalViewportMirror::new(dims);
    let mut client_term = TerminalMirror::new(dims);
    let mut control_term = TerminalMirror::new(dims);

    // Pre-SSH local output on rows 0..8 before connecting (`screen_diff=no`).
    let mut pre_ssh = String::new();
    for i in 0..8 {
        let _ = write!(pre_ssh, "LOCAL_PRE_SSH_{i:02}\r\n");
    }
    client_term.feed(pre_ssh.as_bytes());
    control_term.feed(pre_ssh.as_bytes());

    // Remote shell prints 6 lines in raw passthrough mode (`screen_diff=no`).
    let mut ssh_init = String::new();
    for i in 0..6 {
        let _ = write!(ssh_init, "RAW_SSH_INIT_{i:02}\r\n");
    }
    ssh_init.push_str("user@host:~$ ");
    client_term.feed(ssh_init.as_bytes());
    control_term.feed(ssh_init.as_bytes());
    mirror.feed(ssh_init.as_bytes());
    assert_eq!(mirror.history_size(), 0, "viewport mirror keeps 0 scrollback");

    // Open AlertModal via `from_local_snapshot` with CPR row = 14 (8 pre-SSH + 6 SSH rows).
    let mut decoder = ClientScreenDecoder::from_local_snapshot(
        mirror.snapshot(),
        mirror.primary_relative_mode(),
        mirror.primary_local_max_line(),
    );
    let alert = sample_alert(
        "Multipath link degraded on primary UDP; traffic failed over cleanly to TCP companion.",
    );
    let open_ansi = decoder.show_overlay(alert, Some(14));
    let open_str = String::from_utf8_lossy(&open_ansi);
    assert!(!open_str.contains("\x1b[2J"));
    assert!(!open_str.contains("\x1b[?1049h"));
    assert!(!decoder.overlay_uses_alt_screen_modal());
    client_term.feed(&open_ansi);
    assert!(client_term.snapshot().cursor.visible);

    // Pre-SSH rows 0..8 must be completely untouched!
    for i in 0..8 {
        assert!(
            client_term
                .snapshot()
                .row_text(i)
                .contains(&format!("LOCAL_PRE_SSH_{i:02}")),
            "pre-SSH row {i} overwritten in screen_diff=no mode"
        );
    }

    // Raw PTY `SessionData` updates arrive behind the open AlertModal: typing echo + 24 scroll lines!
    let typed_echo = b"cargo test\r\n";
    control_term.feed(typed_echo);
    let echo_ansi = mirror.feed_with_overlay(typed_echo, &mut decoder);
    assert!(!String::from_utf8_lossy(&echo_ansi).contains("\x1b[2J"));
    client_term.feed(&echo_ansi);

    for i in 0..24 {
        let chunk = format!("raw_scroll_line_{i:02}_payload_text\r\n");
        control_term.feed(chunk.as_bytes());
        let ansi = mirror.feed_with_overlay(chunk.as_bytes(), &mut decoder);
        assert!(
            !String::from_utf8_lossy(&ansi).contains("\x1b[2J"),
            "raw PTY behind AlertModal must never emit CSI 2J"
        );
        client_term.feed(&ansi);
        let rect = decoder.active_overlay_rect_screen().expect("alert open");
        assert!(client_term.snapshot().row_text(rect.row).contains("OxSSH Alert"));
        assert!(client_term.snapshot().cursor.visible);
    }
    assert_eq!(mirror.history_size(), 0);

    // Dismiss AlertModal -> 100% lossless cell & scrollback restore!
    let close_ansi = decoder.dismiss_overlay();
    assert!(!String::from_utf8_lossy(&close_ansi).contains("\x1b[2J"));
    client_term.feed(&close_ansi);
    mirror.end_overlay_tracking();

    assert_eq!(client_term.snapshot(), control_term.snapshot());
    assert_eq!(client_term.history_size(), control_term.history_size());
    for above in 1..=control_term.history_size() {
        assert_eq!(
            client_term.scrollback_row_cells(above),
            control_term.scrollback_row_cells(above),
            "screen_diff=no scrollback line -{above} corrupted by AlertModal"
        );
    }
}

#[test]
fn alert_modal_screen_diff_no_alt_screen_tui_updates_drag_restore_and_exit() {
    let dims = size(80, 24);
    let mut mirror = LocalViewportMirror::new(dims);
    let mut client_term = TerminalMirror::new(dims);
    let mut control_term = TerminalMirror::new(dims);

    // Primary prompt followed by alt-screen TUI (`btop`) with SGR mouse drag mode.
    let init = b"host:~$ btop\r\n\x1b[?1049h\x1b[?1002h\x1b[?1006h\x1b[?25l\x1b[2J\x1b[1;1HCPU: 12%\x1b[24;1HSTATUS_V1";
    client_term.feed(init);
    control_term.feed(init);
    mirror.feed(init);
    assert!(mirror.terminal_modes().any_mouse());

    let mut decoder = mirror.to_screen_decoder();
    let alert = sample_alert("Connection migrated to backup path.");
    client_term.feed(&decoder.show_overlay(alert, None));
    let rect = decoder.active_overlay_rect_screen().expect("alt alert rect");
    assert!(client_term.snapshot().row_text(rect.row).contains("[x]"));
    assert!(!client_term.snapshot().cursor.visible);

    // Update both visible background and cells covered by the AlertModal via raw PTY bytes.
    let hidden_row = rect.row + 1;
    let pty_update = format!(
        "\x1b[1;1HCPU: 94%\x1b[{};{}HCOVERED_LIVE_DATA\x1b[24;1HSTATUS_V2",
        hidden_row + 1,
        rect.col + 2
    );
    control_term.feed(pty_update.as_bytes());
    client_term.feed(&mirror.feed_with_overlay(pty_update.as_bytes(), &mut decoder));
    assert!(client_term.snapshot().row_text(0).contains("CPU: 94%"));
    assert!(client_term.snapshot().row_text(23).contains("STATUS_V2"));
    assert!(client_term.snapshot().row_text(rect.row).contains("OxSSH Alert"));

    // Drag the alert modal to top-left (2, 1): covered cells underneath reveal live data immediately!
    client_term.feed(&decoder.move_overlay_to(2, 1));
    assert!(
        client_term
            .snapshot()
            .row_text(hidden_row)
            .contains("COVERED_LIVE_DATA")
    );

    // Dismiss on alt-screen -> 100% bit-exact match with control!
    client_term.feed(&decoder.dismiss_overlay());
    assert_eq!(client_term.snapshot(), control_term.snapshot());
    assert!(client_term.snapshot().modes.mouse_drag);
    assert!(client_term.snapshot().modes.sgr_mouse);

    // Re-open AlertModal on alt-screen, then remote exits alt-screen (`\x1b[?1049l`) while open!
    let mut decoder2 = mirror.to_screen_decoder();
    client_term.feed(&decoder2.show_overlay(sample_alert("Still alerting"), None));
    let exit_tui = b"\x1b[?1002l\x1b[?1006l\x1b[?25h\x1b[?1049lhost:~$ ";
    control_term.feed(exit_tui);
    client_term.feed(&mirror.feed_with_overlay(exit_tui, &mut decoder2));
    assert!(!client_term.snapshot().alt_screen);
    assert!(decoder2.has_active_overlay());
    client_term.feed(&decoder2.dismiss_overlay());
    assert_eq!(client_term.snapshot(), control_term.snapshot());
}
