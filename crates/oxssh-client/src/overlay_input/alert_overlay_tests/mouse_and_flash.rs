use super::*;

#[test]
fn conditional_mouse_plain_shell_vs_mouse_app_drag_close_and_passthrough() {
    let mut alert = AlertOverlayState::new();
    let mut drag = OverlayDragState::new();
    let cleanup = OverlayCleanupFlags::new();
    let t0 = Instant::now();

    let plain_modes = TerminalModes::default();
    let mouse_modes = TerminalModes {
        mouse_click: true,
        mouse_drag: true,
        sgr_mouse: true,
        ..TerminalModes::default()
    };
    assert!(!AlertOverlayState::is_mouse_interactive(plain_modes));
    assert!(AlertOverlayState::is_mouse_interactive(mouse_modes));

    let rect = OverlayRect {
        col: 20,
        row: 8,
        width: 40,
        height: 6,
        close_col_start: 55,
        close_col_end: 58,
        compact_single_line: false,
    };

    // Open alert: capture_mouse is ALWAYS false (plain shell scrollback untouched).
    let opened = alert.open_or_update("Alert", "Mouse test", plain_modes, t0, &cleanup);
    assert!(!opened.overlay.capture_mouse);
    let click_close = ParsedMouseEvent {
        btn: 0,
        col: 56,
        row: 8,
        is_release: false,
        raw: b"\x1b[<0;57;9M".to_vec(),
    };
    // On non-mouse shell, route_mouse never closes or captures.
    assert_eq!(
        alert.route_mouse(click_close.clone(), rect, plain_modes, &mut drag),
        AlertMouseAction::ForwardToRemote(click_close.raw.clone())
    );
    assert!(alert.is_active());

    // On mouse-aware app: outside clicks & wheel pass straight through!
    let outside_wheel = ParsedMouseEvent {
        btn: 64,
        col: 2,
        row: 2,
        is_release: false,
        raw: b"\x1b[<64;3;3M".to_vec(),
    };
    assert_eq!(
        alert.route_mouse(outside_wheel.clone(), rect, mouse_modes, &mut drag),
        AlertMouseAction::ForwardToRemote(outside_wheel.raw)
    );

    // Body click inside alert is consumed (does not leak behind box).
    let body_click = ParsedMouseEvent {
        btn: 0,
        col: 30,
        row: 10,
        is_release: false,
        raw: b"\x1b[<0;31;11M".to_vec(),
    };
    assert_eq!(
        alert.route_mouse(body_click, rect, mouse_modes, &mut drag),
        AlertMouseAction::Consume
    );

    // Title-bar drag moves the box and updates stored anchor.
    let grab = ParsedMouseEvent {
        btn: 0,
        col: 25,
        row: 8,
        is_release: false,
        raw: b"\x1b[<0;26;9M".to_vec(),
    };
    assert_eq!(
        alert.route_mouse(grab, rect, mouse_modes, &mut drag),
        AlertMouseAction::Consume
    );
    let drag_move = ParsedMouseEvent {
        btn: 32,
        col: 15,
        row: 4,
        is_release: false,
        raw: b"\x1b[<32;16;5M".to_vec(),
    };
    assert_eq!(
        alert.route_mouse(drag_move, rect, mouse_modes, &mut drag),
        AlertMouseAction::MoveTo { col: 10, row: 4 }
    );
    assert_eq!(alert.build_overlay(mouse_modes).anchor, Some((10, 4)));
    let drag_release = ParsedMouseEvent {
        btn: 0,
        col: 15,
        row: 4,
        is_release: true,
        raw: b"\x1b[<0;16;5m".to_vec(),
    };
    assert_eq!(
        alert.route_mouse(drag_release, rect, mouse_modes, &mut drag),
        AlertMouseAction::Consume
    );

    // Clicking `[x]` closes the alert immediately!
    assert_eq!(
        alert.route_mouse(click_close, rect, mouse_modes, &mut drag),
        AlertMouseAction::Close
    );
    assert!(!alert.is_active());
}

#[test]
fn attention_bel_300ms_flash_10s_cooldown_stacking_and_emergency_teardown() {
    let mut alert = AlertOverlayState::new();
    let cleanup = OverlayCleanupFlags::new();
    let modes = TerminalModes::default();
    let t0 = Instant::now();

    // First alert: BEL + 300 ms reverse-video flash (`\x1b[?5h`).
    let e1 = alert.open_or_update("Alert", "First warning", modes, t0, &cleanup);
    assert_eq!(e1.attention_ansi, b"\x07\x1b[?5h");
    let (flash_gen_1, flash_ms) = e1.arm_flash_timer.expect("first alert flashes");
    assert_eq!(flash_ms, 300);
    assert!(alert.is_flash_active());

    // Arm an Esc timer, then stack a second alert 2 seconds later (within 10s cooldown).
    let esc_gen = match alert.on_key_bytes(b"\x1b") {
        AlertInputAction::ArmEscTimer { gen_id, .. } => gen_id,
        other => panic!("expected ArmEscTimer, got {other:?}"),
    };
    let e2 = alert.open_or_update(
        "Alert",
        "Second warning",
        modes,
        t0 + Duration::from_secs(2),
        &cleanup,
    );
    assert!(e2.was_already_open);
    assert_eq!(e2.attention_ansi, b"\x07", "cooldown suppresses second flash");
    assert_eq!(e2.arm_flash_timer, None);
    assert_eq!(e2.overlay.lines, vec!["First warning", "Second warning"]);
    assert_eq!(alert.phase(), AlertDismissPhase::PassThrough);
    assert_ne!(e2.arm_idle_timer.0, e1.arm_idle_timer.0);
    // In-flight Esc timer was cancelled by the stacked alert.
    assert_eq!(alert.on_esc_timer(esc_gen), AlertTimerAction::Ignore);

    // 300 ms flash timer reverts `\x1b[?5l` once and clears cleanup flag.
    assert_eq!(
        alert.on_flash_timer(flash_gen_1, &cleanup),
        Some(ANSI_SCREEN_INVERT_OFF)
    );
    assert!(!alert.is_flash_active());
    assert_eq!(alert.revert_flash_ansi(&cleanup), None);
    assert!(cleanup.take_teardown_ansi().is_empty());

    // Dismiss and open a new alert at t0 + 9s (still within 10s cooldown) -> BEL only, no flash!
    alert.dismiss();
    let e3 = alert.open_or_update(
        "Alert",
        "Within cooldown",
        modes,
        t0 + Duration::from_secs(9),
        &cleanup,
    );
    assert_eq!(e3.attention_ansi, b"\x07");
    assert_eq!(e3.arm_flash_timer, None);

    // At t0 + 10s (cooldown elapsed) -> BEL + flash again!
    let e4 = alert.open_or_update(
        "Alert",
        "After cooldown",
        modes,
        t0 + Duration::from_secs(10),
        &cleanup,
    );
    assert_eq!(e4.attention_ansi, b"\x07\x1b[?5h");
    let (flash_gen_2, _) = e4.arm_flash_timer.expect("flashes after 10s cooldown");

    // Calling `cleanup.clear()` (overlay close) MUST NOT drop `revert_screen_invert`!
    cleanup.clear();
    // Emergency `~.` teardown emits `\x1b[?5l` cleanly and clears the atomic flag.
    assert_eq!(cleanup.take_teardown_ansi(), b"\x1b[?5l");
    assert!(cleanup.take_teardown_ansi().is_empty());
    // Subsequent stale/late flash timer sees flag already reverted and emits nothing.
    assert_eq!(alert.on_flash_timer(flash_gen_2, &cleanup), None);

    // Explicit `revert_flash_ansi` for `~^Z` suspend / `~C` reverts immediately and invalidates timer.
    let e5 = alert.open_or_update(
        "Alert",
        "Suspend test",
        modes,
        t0 + Duration::from_secs(21),
        &cleanup,
    );
    let (flash_gen_3, _) = e5.arm_flash_timer.expect("flashes after next cooldown");
    assert_eq!(alert.revert_flash_ansi(&cleanup), Some(ANSI_SCREEN_INVERT_OFF));
    assert_eq!(alert.on_flash_timer(flash_gen_3, &cleanup), None);
    assert!(cleanup.take_teardown_ansi().is_empty());
}
