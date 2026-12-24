use super::*;

#[test]
fn compose_preserves_background_and_repairs_split_wide_chars() {
    let mut base = ScreenSnapshot::blank(60, 20);
    // Paint recognizable background text everywhere including split wide char on left edge.
    for r in 0..20 {
        for c in 0..60 {
            if let Some(cell) = base.cell_mut(c, r) {
                cell.ch = 'A';
            }
        }
    }

    let overlay = FloatingOverlay {
        kind: OverlayKind::HelpModal,
        title: "OxSSH Help".into(),
        lines: vec![
            "Connection status:".into(),
            "  Protocol: QuicOxSSH (oxssh/1)".into(),
        ],
        footer: Some("Press any key to close".into()),
        compact_line: None,
        anchor: None,
        capture_mouse: true,
    };

    // Place a double-width CJK char straddling the left edge of the computed popup rect.
    let rect = overlay.compute_rect(60, 0, 20).expect("rect");
    assert!(rect.col >= 2);
    let split_row = rect.row + 1;
    *base.cell_mut(rect.col - 1, split_row).unwrap() = SnapshotCell {
        ch: '漢',
        style: CellStyle::default(),
        wide: true,
        wide_spacer: false,
    };
    *base.cell_mut(rect.col, split_row).unwrap() = SnapshotCell {
        ch: ' ',
        style: CellStyle::default(),
        wide: false,
        wide_spacer: true,
    };

    let (composed, actual_rect) =
        compose_snapshot_with_overlay(&base, &overlay, 0, 20).expect("compose");
    assert_eq!(actual_rect, rect);

    // Background outside rect (except the sanitized left half of the split wide char) is untouched.
    assert_eq!(composed.cell(0, 0).unwrap().ch, 'A');
    assert_eq!(composed.cell(59, 19).unwrap().ch, 'A');
    // Split wide char leading half was cleanly blanked so it never corrupts the border.
    let cleaned = composed.cell(rect.col - 1, split_row).unwrap();
    assert_eq!(cleaned.ch, ' ');
    assert!(!cleaned.wide);
    // Top-left border & close button rendered cleanly.
    assert_eq!(composed.cell(rect.col, rect.row).unwrap().ch, '╭');
    assert_eq!(
        composed.cell(rect.close_col_start, rect.row).unwrap().ch,
        '['
    );
    assert_eq!(
        composed
            .cell(rect.close_col_start + 1, rect.row)
            .unwrap()
            .ch,
        'x'
    );
    assert_eq!(
        composed
            .cell(rect.close_col_start + 2, rect.row)
            .unwrap()
            .ch,
        ']'
    );
    assert_eq!(
        rect.hit_test(rect.close_col_start + 1, rect.row),
        OverlayHit::CloseButton
    );
    assert_eq!(rect.hit_test(rect.col, rect.row), OverlayHit::TitleBar);
    assert_eq!(rect.hit_test(rect.col + 1, rect.row + 1), OverlayHit::Body);
    assert_eq!(rect.hit_test(0, 0), OverlayHit::Outside);
    // Mouse mode auto-enabled for overlay interaction; modal hides cursor.
    assert!(composed.modes.mouse_drag);
    assert!(composed.modes.sgr_mouse);
    assert!(!composed.cursor.visible);
}

#[test]
fn compact_single_line_badge_used_when_height_lt_3() {
    let overlay = FloatingOverlay {
        kind: OverlayKind::StatsHud,
        title: "OxSSH Stats".into(),
        lines: vec!["line1".into(), "line2".into()],
        footer: None,
        compact_line: Some("QuicOxSSH UDP 18ms drop:0".into()),
        anchor: None,
        capture_mouse: true,
    };
    let base = ScreenSnapshot::blank(80, 24);
    let (composed, rect) =
        compose_snapshot_with_overlay(&base, &overlay, 0, 1).expect("compact badge");
    assert!(rect.compact_single_line);
    assert_eq!(rect.height, 1);
    assert_eq!(rect.row, 0);
    assert_eq!(
        rect.hit_test(rect.close_col_start + 1, 0),
        OverlayHit::CloseButton
    );
    assert_eq!(composed.cell(rect.close_col_start + 1, 0).unwrap().ch, 'x');
    // StatsHud preserves cursor visibility so typing continues uninterrupted.
    assert!(composed.cursor.visible);
}

#[test]
fn non_capturing_overlay_hides_close_on_plain_shell_and_shows_on_mouse_app() {
    let overlay = FloatingOverlay {
        kind: OverlayKind::StatsHud,
        title: "OxSSH Stats".into(),
        lines: vec!["Proto: QuicOxSSH".into()],
        footer: Some("~S to close".into()),
        compact_line: Some("UDP 12ms".into()),
        anchor: None,
        capture_mouse: false,
    };
    let plain_base = ScreenSnapshot::blank(60, 20);
    let (plain_composed, plain_rect) =
        compose_snapshot_with_overlay(&plain_base, &overlay, 0, 20).expect("plain compose");
    assert!(!plain_composed.modes.any_mouse());
    assert_eq!(plain_rect.close_col_start, plain_rect.close_col_end);
    assert!(!plain_composed.row_text(plain_rect.row).contains("[x]"));

    let mut mouse_base = ScreenSnapshot::blank(60, 20);
    mouse_base.modes.mouse_click = true;
    mouse_base.modes.sgr_mouse = true;
    let (mouse_composed, mouse_rect) =
        compose_snapshot_with_overlay(&mouse_base, &overlay, 0, 20).expect("mouse compose");
    assert!(mouse_composed.modes.mouse_click);
    assert!(!mouse_composed.modes.mouse_drag);
    assert!(mouse_rect.close_col_start < mouse_rect.close_col_end);
    assert!(mouse_composed.row_text(mouse_rect.row).contains("[x]"));
}

#[test]
fn alert_modal_centered_amber_keeps_cursor_visible_and_wraps_without_truncation_on_80_col() {
    let long_msg = "Server notice from edge-node-01: scheduled kernel maintenance reboot begins in five minutes; please save all active terminal work immediately.";
    let passthrough_footer = "Currently letting typing through to not interrupt you, stop for 1 second to let any key dismiss it, or press Escape for 200 ms";
    let overlay = FloatingOverlay {
        kind: OverlayKind::AlertModal,
        title: "OxSSH Alert".into(),
        lines: vec![long_msg.into()],
        footer: Some(passthrough_footer.into()),
        compact_line: Some("OxSSH Alert: maintenance".into()),
        anchor: None,
        capture_mouse: false,
    };

    // Plain shell (`any_mouse() == false`, cursor visible).
    let mut base = ScreenSnapshot::blank(80, 24);
    base.cursor.visible = true;
    let (composed, rect) =
        compose_snapshot_with_overlay(&base, &overlay, 0, 24).expect("alert compose");

    // Centered horizontally & vertically, amber border/title palette, cursor stays visible.
    assert_eq!(rect.col, (80 - rect.width) / 2);
    assert_eq!(rect.row, (24 - rect.height) / 2);
    assert!(composed.cursor.visible);
    assert!(!composed.modes.any_mouse());
    assert_eq!(rect.close_col_start, rect.close_col_end);
    assert_eq!(
        composed.cell(rect.col, rect.row).unwrap().style.fg,
        TermColor::Rgb(245, 175, 65)
    );
    assert_eq!(
        composed.cell(rect.col + 3, rect.row).unwrap().style.fg,
        TermColor::Rgb(255, 210, 105)
    );

    // Collect every inner line inside the box and verify ZERO ellipsis truncation and full text.
    let mut rendered_text = String::new();
    for r in (rect.row + 1)..(rect.row + rect.height - 1) {
        let line = composed.row_text(r);
        assert!(
            !line.contains('…'),
            "alert text must wrap rather than truncate on 80-col terminal: {line:?}"
        );
        rendered_text.push_str(&line);
        rendered_text.push(' ');
    }
    for word in long_msg.split_whitespace() {
        assert!(
            rendered_text.contains(word),
            "wrapped alert body missing word {word:?}: {rendered_text:?}"
        );
    }
    for word in passthrough_footer.split_whitespace() {
        assert!(
            rendered_text.contains(word),
            "wrapped pass-through footer missing word {word:?}: {rendered_text:?}"
        );
    }

    // Hidden cursor stays hidden (cursor visibility is never forced on or off by AlertModal).
    let mut hidden_cursor_base = ScreenSnapshot::blank(80, 24);
    hidden_cursor_base.cursor.visible = false;
    hidden_cursor_base.modes.mouse_drag = true;
    hidden_cursor_base.modes.sgr_mouse = true;
    let ready_overlay = FloatingOverlay {
        footer: Some("Press any key or click [x] to dismiss (drag title to move)".into()),
        ..overlay
    };
    let (mouse_composed, mouse_rect) =
        compose_snapshot_with_overlay(&hidden_cursor_base, &ready_overlay, 0, 24)
            .expect("mouse alert compose");
    assert!(!mouse_composed.cursor.visible);
    assert!(mouse_rect.close_col_start < mouse_rect.close_col_end);
    assert!(mouse_composed.row_text(mouse_rect.row).contains("[x]"));
    assert!(
        mouse_composed
            .row_text(mouse_rect.row + mouse_rect.height - 1)
            .contains("Press any key or click [x] to dismiss (drag title to move)")
    );
}
