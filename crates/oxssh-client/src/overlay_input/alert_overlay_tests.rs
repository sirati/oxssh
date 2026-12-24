use super::*;

mod mouse_and_flash;

#[test]
fn passthrough_forwards_typing_split_csi_arrows_and_alt_keys_without_dismissing() {
    let mut alert = AlertOverlayState::new();
    let cleanup = OverlayCleanupFlags::new();
    let plain_modes = TerminalModes::default();
    let t0 = Instant::now();

    let opened =
        alert.open_or_update("OxSSH Alert", "Link jitter detected", plain_modes, t0, &cleanup);
    assert!(alert.is_active());
    assert_eq!(alert.phase(), AlertDismissPhase::PassThrough);
    assert!(!opened.was_already_open);
    assert_eq!(opened.overlay.kind, OverlayKind::AlertModal);
    assert!(!opened.overlay.capture_mouse);
    assert_eq!(
        opened.overlay.footer.as_deref(),
        Some(ALERT_PASSTHROUGH_FOOTER)
    );
    let (idle_gen_1, idle_delay) = opened.arm_idle_timer;
    assert_eq!(idle_delay, 1_000);

    // Normal typing forwards uninterrupted and bumps idle generation.
    let a1 = alert.on_key_bytes(b"ls -la");
    let idle_gen_2 = match a1 {
        AlertInputAction::ForwardToRemote {
            bytes,
            idle_gen_id,
            idle_delay_ms,
        } => {
            assert_eq!(bytes, b"ls -la");
            assert_eq!(idle_delay_ms, 1_000);
            assert_ne!(idle_gen_id, idle_gen_1);
            idle_gen_id
        }
        other => panic!("expected ForwardToRemote, got {other:?}"),
    };

    // Split CSI Up arrow: `0x1b` arrives first, then `[A` arrives within 200 ms.
    let esc_gen_1 = match alert.on_key_bytes(b"\x1b") {
        AlertInputAction::ArmEscTimer { gen_id, delay_ms } => {
            assert_eq!(delay_ms, 200);
            gen_id
        }
        other => panic!("expected ArmEscTimer, got {other:?}"),
    };
    // Idle timer firing while `pending_esc` is non-empty MUST be ignored.
    assert_eq!(
        alert.on_idle_timer(idle_gen_2, plain_modes),
        AlertTimerAction::Ignore
    );
    assert_eq!(alert.phase(), AlertDismissPhase::PassThrough);

    // Continuation `[A` arrives -> prepends `0x1b`, cancels Esc timer, forwards `\x1b[A` intact!
    let idle_gen_3 = match alert.on_key_bytes(b"[A") {
        AlertInputAction::ForwardToRemote {
            bytes,
            idle_gen_id,
            idle_delay_ms,
        } => {
            assert_eq!(bytes, b"\x1b[A");
            assert_eq!(idle_delay_ms, 1_000);
            assert_ne!(idle_gen_id, idle_gen_2);
            idle_gen_id
        }
        other => panic!("expected ForwardToRemote for split arrow, got {other:?}"),
    };
    // Cancelled Esc timer must now be ignored.
    assert_eq!(alert.on_esc_timer(esc_gen_1), AlertTimerAction::Ignore);
    assert!(alert.is_active());

    // Split Alt+f (`0x1b` then `f`) also forwards intact without dismissing.
    let esc_gen_2 = match alert.on_key_bytes(b"\x1b") {
        AlertInputAction::ArmEscTimer { gen_id, .. } => gen_id,
        other => panic!("expected ArmEscTimer, got {other:?}"),
    };
    assert!(matches!(
        alert.on_key_bytes(b"f"),
        AlertInputAction::ForwardToRemote { ref bytes, .. } if bytes == b"\x1bf"
    ));
    assert_eq!(alert.on_esc_timer(esc_gen_2), AlertTimerAction::Ignore);
    assert!(alert.is_active());
    assert_eq!(
        alert.on_idle_timer(idle_gen_3, plain_modes),
        AlertTimerAction::Ignore
    );
}

#[test]
fn idle_1000ms_transitions_to_ready_and_any_key_dismisses_consuming_keystroke() {
    let mut alert = AlertOverlayState::new();
    let cleanup = OverlayCleanupFlags::new();
    let plain_modes = TerminalModes::default();
    let mouse_modes = TerminalModes {
        mouse_drag: true,
        sgr_mouse: true,
        ..TerminalModes::default()
    };
    let t0 = Instant::now();

    let opened = alert.open_or_update("Alert", "Check network", plain_modes, t0, &cleanup);
    let (idle_gen, _) = opened.arm_idle_timer;

    // Stale idle generation is ignored.
    assert_eq!(
        alert.on_idle_timer(idle_gen.wrapping_add(99), plain_modes),
        AlertTimerAction::Ignore
    );

    // Matching idle generation transitions to ReadyToDismiss with plain footer.
    match alert.on_idle_timer(idle_gen, plain_modes) {
        AlertTimerAction::UpdateOverlay(ov) => {
            assert_eq!(ov.footer.as_deref(), Some(ALERT_READY_PLAIN_FOOTER));
            assert!(!ov.capture_mouse);
        }
        other => panic!("expected UpdateOverlay, got {other:?}"),
    }
    assert_eq!(alert.phase(), AlertDismissPhase::ReadyToDismiss);
    // Switching footer when mouse modes are active shows `[x]` and drag guidance.
    assert_eq!(alert.footer_text(mouse_modes), ALERT_READY_MOUSE_FOOTER);

    // Any keystroke in ReadyToDismiss consumes the key, dismisses, and resets escape line start.
    assert_eq!(
        alert.on_key_bytes(b" "),
        AlertInputAction::Dismiss {
            reset_escape_line_start: true
        }
    );
    assert!(!alert.is_active());
}

#[test]
fn standalone_and_held_esc_dismisses_after_200ms_discarding_pending_esc() {
    let mut alert = AlertOverlayState::new();
    let cleanup = OverlayCleanupFlags::new();
    let t0 = Instant::now();

    let _ = alert.open_or_update("Alert", "Notice", TerminalModes::default(), t0, &cleanup);

    // First `0x1b` arms 200 ms timer.
    let esc_gen = match alert.on_key_bytes(b"\x1b") {
        AlertInputAction::ArmEscTimer { gen_id, delay_ms } => {
            assert_eq!(delay_ms, 200);
            gen_id
        }
        other => panic!("expected ArmEscTimer, got {other:?}"),
    };
    // Repeated `0x1b` while Esc is held buffers without re-arming timer.
    assert_eq!(alert.on_key_bytes(b"\x1b\x1b"), AlertInputAction::Consumed);
    assert!(alert.is_active());

    // Stale timer ignored; matching 200 ms Esc timer dismisses and discards buffered `0x1b`.
    assert_eq!(
        alert.on_esc_timer(esc_gen.wrapping_add(1)),
        AlertTimerAction::Ignore
    );
    assert_eq!(alert.on_esc_timer(esc_gen), AlertTimerAction::Dismiss);
    assert!(!alert.is_active());
}

#[test]
fn rearm_after_loop_restart_clears_orphaned_esc_and_rearms_idle_timer() {
    let mut alert = AlertOverlayState::new();
    let cleanup = OverlayCleanupFlags::new();
    let modes = TerminalModes::default();
    let t0 = Instant::now();

    // Inactive alert needs no timer re-arm.
    assert_eq!(alert.rearm_after_loop_restart(), None);

    let opened = alert.open_or_update("Alert", "Reconnected", modes, t0, &cleanup);
    let (idle_gen_1, _) = opened.arm_idle_timer;

    // Simulate a lone `Esc` pressed just before reconnect/transport upgrade orphans timers.
    let esc_gen_1 = match alert.on_key_bytes(b"\x1b") {
        AlertInputAction::ArmEscTimer { gen_id, delay_ms } => {
            assert_eq!(delay_ms, ALERT_ESC_HOLD_DELAY_MS);
            gen_id
        }
        other => panic!("expected ArmEscTimer, got {other:?}"),
    };
    assert_eq!(alert.on_idle_timer(idle_gen_1, modes), AlertTimerAction::Ignore);

    // Loop restart clears orphaned `pending_esc`/`esc_timer_active` and returns a fresh idle timer.
    let (idle_gen_2, idle_delay) = alert
        .rearm_after_loop_restart()
        .expect("PassThrough alert must re-arm idle timer on restart");
    assert_eq!(idle_delay, ALERT_IDLE_DELAY_MS);
    assert_ne!(idle_gen_2, idle_gen_1);
    assert_eq!(alert.on_esc_timer(esc_gen_1), AlertTimerAction::Ignore);
    assert_eq!(alert.on_idle_timer(idle_gen_1, modes), AlertTimerAction::Ignore);

    // A fresh Esc press after restart arms a new 200 ms timer instead of returning Consumed.
    let esc_gen_2 = match alert.on_key_bytes(b"\x1b") {
        AlertInputAction::ArmEscTimer { gen_id, delay_ms } => {
            assert_eq!(delay_ms, ALERT_ESC_HOLD_DELAY_MS);
            assert_ne!(gen_id, esc_gen_1);
            gen_id
        }
        other => panic!("expected fresh ArmEscTimer after restart, got {other:?}"),
    };
    // Re-arm again (e.g. second reconnect) and let the new idle timer transition to ReadyToDismiss.
    let (idle_gen_3, _) = alert.rearm_after_loop_restart().expect("re-arm idle");
    assert_eq!(alert.on_esc_timer(esc_gen_2), AlertTimerAction::Ignore);
    assert!(matches!(
        alert.on_idle_timer(idle_gen_3, modes),
        AlertTimerAction::UpdateOverlay(_)
    ));
    assert_eq!(alert.phase(), AlertDismissPhase::ReadyToDismiss);

    // Once ReadyToDismiss, restart does not arm another idle timer.
    assert_eq!(alert.rearm_after_loop_restart(), None);
}
