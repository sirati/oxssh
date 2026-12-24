use super::*;

#[test]
fn splitter_parses_sgr_x10_cpr_focus_and_preserves_lone_esc() {
    let mut sp = OverlayInputSplitter::new();

    // Lone Esc is NEVER buffered or delayed.
    assert_eq!(sp.feed(b"\x1b", false), vec![InputToken::Keys(vec![0x1b])]);

    // Split SGR mouse event across two chunks.
    assert!(sp.feed(b"\x1b[<0;12;", false).is_empty());
    let toks = sp.feed(b"5Mabc\x1b[I", false);
    assert_eq!(toks.len(), 3);
    assert_eq!(
        toks[0],
        InputToken::Mouse(ParsedMouseEvent {
            btn: 0,
            col: 11,
            row: 4,
            is_release: false,
            raw: b"\x1b[<0;12;5M".to_vec(),
        })
    );
    assert_eq!(toks[1], InputToken::Keys(b"abc".to_vec()));
    assert_eq!(toks[2], InputToken::FocusEvent(b"\x1b[I".to_vec()));

    // CPR reply when expected.
    let cpr = sp.feed(b"\x1b[18;9R", true);
    assert_eq!(
        cpr,
        vec![InputToken::CprReply {
            row: 17,
            col: 8,
            raw: b"\x1b[18;9R".to_vec(),
        }]
    );

    // X10 legacy mouse press at 1-based (10, 4) -> 0-based (9, 3).
    let x10 = sp.feed(&[0x1b, b'[', b'M', 32, 32 + 10, 32 + 4], false);
    assert_eq!(
        x10,
        vec![InputToken::Mouse(ParsedMouseEvent {
            btn: 0,
            col: 9,
            row: 3,
            is_release: false,
            raw: vec![0x1b, b'[', b'M', 32, 42, 36],
        })]
    );
}

#[test]
fn help_modal_dismisses_on_key_or_click_but_ignores_hover_and_focus() {
    let hover = vec![InputToken::Mouse(ParsedMouseEvent {
        btn: 35, // motion without button
        col: 10,
        row: 5,
        is_release: false,
        raw: b"\x1b[<35;11;6M".to_vec(),
    })];
    assert!(!should_dismiss_help_modal(&hover));
    assert!(!should_dismiss_help_modal(&[InputToken::FocusEvent(
        b"\x1b[I".to_vec()
    )]));

    let click = vec![InputToken::Mouse(ParsedMouseEvent {
        btn: 0,
        col: 10,
        row: 5,
        is_release: false,
        raw: b"\x1b[<0;11;6M".to_vec(),
    })];
    assert!(should_dismiss_help_modal(&click));
    assert!(should_dismiss_help_modal(&[InputToken::Keys(
        b" ".to_vec()
    )]));
}

#[test]
fn stats_hud_drag_close_and_click_through_routing() {
    let rect = OverlayRect {
        col: 40,
        row: 2,
        width: 30,
        height: 7,
        close_col_start: 65,
        close_col_end: 68,
        compact_single_line: false,
    };
    let mut drag = OverlayDragState::new();
    let bash_modes = TerminalModes::default();
    let btop_modes = TerminalModes {
        mouse_click: true,
        mouse_drag: true,
        sgr_mouse: true,
        ..TerminalModes::default()
    };

    // Click outside on plain bash releases temporary HUD mouse capture so native scrollback works.
    let outside_click = ParsedMouseEvent {
        btn: 0,
        col: 5,
        row: 10,
        is_release: false,
        raw: b"\x1b[<0;6;11M".to_vec(),
    };
    assert_eq!(
        drag.route_mouse(outside_click.clone(), rect, bash_modes),
        HudMouseAction::ReleaseCapture
    );

    // Clicking the HUD body or scrolling the wheel on plain bash also releases capture.
    let body_click = ParsedMouseEvent {
        btn: 0,
        col: 45,
        row: 4,
        is_release: false,
        raw: b"\x1b[<0;46;5M".to_vec(),
    };
    assert_eq!(
        drag.route_mouse(body_click, rect, bash_modes),
        HudMouseAction::ReleaseCapture
    );
    let wheel_up = ParsedMouseEvent {
        btn: 64,
        col: 45,
        row: 2,
        is_release: false,
        raw: b"\x1b[<64;46;3M".to_vec(),
    };
    assert_eq!(
        drag.route_mouse(wheel_up, rect, bash_modes),
        HudMouseAction::ReleaseCapture
    );

    // Same click outside on mouse-aware btop forwards verbatim!
    assert_eq!(
        drag.route_mouse(outside_click.clone(), rect, btop_modes),
        HudMouseAction::ForwardToRemote(outside_click.raw)
    );

    // Grab HUD title bar at (45, 2) -> offset (5, 0), drag to (25, 8) -> MoveTo(20, 8), release.
    let grab = ParsedMouseEvent {
        btn: 0,
        col: 45,
        row: 2,
        is_release: false,
        raw: b"\x1b[<0;46;3M".to_vec(),
    };
    assert_eq!(
        drag.route_mouse(grab, rect, btop_modes),
        HudMouseAction::Consume
    );
    assert!(drag.is_dragging());

    let move_ev = ParsedMouseEvent {
        btn: 32,
        col: 25,
        row: 8,
        is_release: false,
        raw: b"\x1b[<32;26;9M".to_vec(),
    };
    assert_eq!(
        drag.route_mouse(move_ev, rect, btop_modes),
        HudMouseAction::MoveTo { col: 20, row: 8 }
    );

    let release = ParsedMouseEvent {
        btn: 0,
        col: 25,
        row: 8,
        is_release: true,
        raw: b"\x1b[<0;26;9m".to_vec(),
    };
    assert_eq!(
        drag.route_mouse(release, rect, btop_modes),
        HudMouseAction::Consume
    );
    assert!(!drag.is_dragging());

    // Click `[x]` at (66, 2) -> Close! And matching release is suppressed.
    let close_click = ParsedMouseEvent {
        btn: 0,
        col: 66,
        row: 2,
        is_release: false,
        raw: b"\x1b[<0;67;3M".to_vec(),
    };
    assert_eq!(
        drag.route_mouse(close_click, rect, btop_modes),
        HudMouseAction::Close
    );
    let close_release = ParsedMouseEvent {
        btn: 0,
        col: 66,
        row: 2,
        is_release: true,
        raw: b"\x1b[<0;67;3m".to_vec(),
    };
    assert_eq!(
        drag.route_mouse(close_release, rect, btop_modes),
        HudMouseAction::Consume
    );
}

#[test]
fn audit4a_7_legacy_alert_clears_ghost_state_when_overlay_missing_on_timer_or_narrow_open() {
    let sz = |c, r| oxssh_core::WindowSize {
        cols: c,
        rows: r,
        pixel_width: 0,
        pixel_height: 0,
    };
    let cleanup = std::sync::Arc::new(OverlayCleanupFlags::new());
    let mut legacy = LegacyAlertState::new(sz(80, 24), std::sync::Arc::clone(&cleanup));
    let _ = legacy.on_stdout(b"user@host:~$ ", None);
    let t0 = std::time::Instant::now();
    let open_ansi = legacy.open_alert("Alert", "Disk near full", false, t0, None);
    assert!(!open_ansi.is_empty());
    assert!(legacy.has_active_overlay() && legacy.is_alert_active());
    assert!(legacy.next_deadline().is_some());

    // Simulate overlay dropped out from under decoder before idle timer fires UpdateOverlay:
    // poll_timers() MUST clear ghost alert state, deadlines, decoder, and revert screen flash!
    let _ = legacy.decoder.as_mut().unwrap().dismiss_overlay();
    assert!(!legacy.has_active_overlay() && legacy.is_alert_active());
    let (timer_ansi, _) = legacy.poll_timers(t0 + std::time::Duration::from_secs(2), None);
    assert!(
        timer_ansi.windows(b"\x1b[?5l".len()).any(|w| w == b"\x1b[?5l"),
        "dropped alert during idle UpdateOverlay must revert flash"
    );
    assert!(!legacy.is_alert_active());
    assert!(legacy.next_deadline().is_none());
    assert!(legacy.decoder.is_none());

    // Opening on a narrow < 12 col terminal also clears ghost alert state immediately.
    let mut narrow = LegacyAlertState::new(sz(10, 3), std::sync::Arc::new(OverlayCleanupFlags::new()));
    let _ = narrow.on_stdout(b"$ ", None);
    let _ = narrow.open_alert("Alert", "Too narrow", false, t0, None);
    assert!(!narrow.has_active_overlay() && !narrow.is_alert_active());
    assert!(narrow.next_deadline().is_none());
    assert!(narrow.decoder.is_none());

    // Dragging an active legacy alert via MoveTo keeps state consistent and updates anchor.
    let mut drag_alert = LegacyAlertState::new(sz(80, 24), std::sync::Arc::new(OverlayCleanupFlags::new()));
    let _ = drag_alert.on_stdout(b"\x1b[?1000h\x1b[?1006huser@host:~$ ", None);
    let _ = drag_alert.open_alert("Alert", "Draggable", false, t0, None);
    let rect = drag_alert
        .decoder
        .as_ref()
        .unwrap()
        .active_overlay_rect_screen()
        .unwrap();
    let press = format!("\x1b[<0;{};{}M", rect.col + 2, rect.row + 1);
    let _ = drag_alert.filter_input(press.as_bytes(), t0, None);
    let drag = format!("\x1b[<32;{};{}M", rect.col + 5, rect.row + 2);
    let _ = drag_alert.filter_input(drag.as_bytes(), t0, None);
    assert!(drag_alert.has_active_overlay() && drag_alert.is_alert_active());
}
