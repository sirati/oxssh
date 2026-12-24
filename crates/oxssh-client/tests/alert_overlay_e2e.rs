//! End-to-end integration tests verifying `AlertModal` interactive lifecycle,
//! `LocalViewportMirror` (`screen_diff=no`) lossless background compositing,
//! split-escape passthrough, mouse-mode gating, and reverse-video flash teardown.

#![forbid(unsafe_code)]

use std::time::{Duration, Instant};

use oxssh_client::overlay_input::{
    ALERT_FLASH_COOLDOWN, ALERT_PASSTHROUGH_FOOTER, ALERT_READY_MOUSE_FOOTER,
    ALERT_READY_PLAIN_FOOTER, AlertDismissPhase, AlertInputAction, AlertMouseAction,
    AlertOverlayState, AlertTimerAction, InputToken, OverlayCleanupFlags, OverlayDragState,
    OverlayInputSplitter,
};
use oxssh_core::WindowSize;
use oxssh_term::{
    LocalViewportMirror, OverlayKind, ScreenDiffEngine, TerminalMirror, TerminalModes,
};

fn size(cols: u32, rows: u32) -> WindowSize {
    WindowSize {
        cols,
        rows,
        pixel_width: 0,
        pixel_height: 0,
    }
}

#[test]
fn alert_overlay_screen_diff_no_preserves_pre_ssh_output_handles_typing_and_restores_losslessly() {
    let dims = size(80, 24);
    let mut mirror = LocalViewportMirror::new(dims);
    let mut local_term = TerminalMirror::new(dims);
    let mut alert = AlertOverlayState::new();
    let cleanup = OverlayCleanupFlags::new();
    let mut splitter = OverlayInputSplitter::new();

    // Seed local terminal and mirror with normal shell output (screen_diff=no).
    let init = b"alice@host:~$ echo before\r\nbefore\r\nalice@host:~$ ";
    mirror.feed(init);
    local_term.feed(init);
    assert_eq!(mirror.history_size(), 0);
    let before_row0 = local_term.snapshot().row_text(0);

    // Prime temporary decoder and open AlertModal.
    let mut dec = mirror.to_screen_decoder();
    let modes = mirror.terminal_modes();
    assert!(!modes.any_mouse());
    let t0 = Instant::now();
    let eff = alert.open_or_update(
        "Forwarding reauthentication failed",
        "Remote rejected grant",
        modes,
        t0,
        &cleanup,
    );
    assert_eq!(eff.overlay.kind, OverlayKind::AlertModal);
    assert_eq!(eff.overlay.footer.as_deref(), Some(ALERT_PASSTHROUGH_FOOTER));
    assert_eq!(eff.attention_ansi, b"\x07\x1b[?5h");
    assert!(eff.arm_flash_timer.is_some());

    let show_ansi = dec.show_overlay(eff.overlay, Some(2));
    local_term.feed(&show_ansi);
    assert!(dec.has_active_overlay());
    assert_eq!(local_term.snapshot().row_text(0), before_row0);

    // Split CSI arrow + typing pass straight through without dismissing.
    let mut forwarded = Vec::new();
    for tok in splitter.feed(b"\x1b", false) {
        if let InputToken::Keys(k) = tok {
            assert!(matches!(
                alert.on_key_bytes(&k),
                AlertInputAction::ArmEscTimer { delay_ms: 200, .. }
            ));
        }
    }
    let mut latest_idle_gen = eff.arm_idle_timer.0;
    for tok in splitter.feed(b"[Ahi", false) {
        if let InputToken::Keys(k) = tok {
            match alert.on_key_bytes(&k) {
                AlertInputAction::ForwardToRemote {
                    bytes,
                    idle_gen_id,
                    ..
                } => {
                    forwarded.extend_from_slice(&bytes);
                    latest_idle_gen = idle_gen_id;
                }
                other => panic!("expected ForwardToRemote, got {other:?}"),
            }
        }
    }
    assert_eq!(forwarded, b"\x1b[Ahi");

    // Remote PTY output arriving while AlertModal is open re-composites behind the overlay.
    let live_ansi = mirror.feed_with_overlay(b"hi\r\nalice@host:~$ ", &mut dec);
    local_term.feed(&live_ansi);
    assert!(dec.has_active_overlay());

    // 300 ms flash timer reverts reverse video; second alert within 10s rings BEL without flash.
    let (flash_gen, _) = eff.arm_flash_timer.unwrap();
    assert_eq!(alert.on_flash_timer(flash_gen, &cleanup), Some(b"\x1b[?5l".as_slice()));
    let stacked = alert.open_or_update(
        "Forwarding reauthentication failed",
        "Second notice",
        modes,
        t0 + Duration::from_secs(2),
        &cleanup,
    );
    assert_eq!(stacked.attention_ansi, b"\x07");
    assert!(stacked.arm_flash_timer.is_none());
    local_term.feed(&dec.update_overlay(stacked.overlay));

    // After 1000 ms idle, footer updates to plain dismiss prompt and next key dismisses cleanly.
    let next_idle_gen = stacked.arm_idle_timer.0;
    assert_eq!(alert.on_idle_timer(latest_idle_gen, modes), AlertTimerAction::Ignore);
    match alert.on_idle_timer(next_idle_gen, modes) {
        AlertTimerAction::UpdateOverlay(ov) => {
            assert_eq!(ov.footer.as_deref(), Some(ALERT_READY_PLAIN_FOOTER));
            local_term.feed(&dec.update_overlay(ov));
        }
        other => panic!("expected UpdateOverlay, got {other:?}"),
    }
    assert_eq!(alert.phase(), AlertDismissPhase::ReadyToDismiss);
    assert_eq!(
        alert.on_key_bytes(b"x"),
        AlertInputAction::Dismiss {
            reset_escape_line_start: true
        }
    );
    local_term.feed(&dec.dismiss_overlay());
    mirror.end_overlay_tracking();

    // After dismissal, every visible cell matches the mirror cleanly with zero box chars left.
    let expected = mirror.snapshot();
    let actual = local_term.snapshot();
    for r in 0..expected.rows {
        assert_eq!(actual.row_text(r), expected.row_text(r), "row {r} mismatch");
    }
}

#[test]
fn alert_overlay_mouse_gating_cooldown_and_emergency_teardown() {
    let dims = size(80, 24);
    let mut engine = ScreenDiffEngine::new(dims);
    let mut dec = oxssh_term::ClientScreenDecoder::new(dims);
    let mut drag = OverlayDragState::new();
    let mut alert = AlertOverlayState::new();
    let cleanup = OverlayCleanupFlags::new();

    // Alt-screen TUI with SGR mouse reporting enabled.
    engine.feed_pty_output(b"\x1b[?1049h\x1b[?1002h\x1b[?1006hTUI HEADER\r\n");
    let frame = engine.render_motion_frame().unwrap().encode();
    let _ = dec.decode_bytes(&frame).unwrap();
    let mouse_modes = dec.snapshot().modes;
    assert!(mouse_modes.any_mouse());

    let t0 = Instant::now();
    let eff = alert.open_or_update("System Notice", "Reboot in 5m", mouse_modes, t0, &cleanup);
    let _ = dec.show_overlay(eff.overlay, None);
    let rect = dec.active_overlay_rect_screen().unwrap();

    // Emergency teardown emits \x1b[?5l while flash is still active.
    let teardown = cleanup.take_teardown_ansi();
    assert!(
        teardown.windows(b"\x1b[?5l".len()).any(|w| w == b"\x1b[?5l"),
        "emergency teardown must revert DECSCNM reverse video: {teardown:?}"
    );

    // Transition to ReadyToDismiss -> footer advertises [x] and drag when mouse mode is on.
    match alert.on_idle_timer(eff.arm_idle_timer.0, mouse_modes) {
        AlertTimerAction::UpdateOverlay(ov) => {
            assert_eq!(ov.footer.as_deref(), Some(ALERT_READY_MOUSE_FOOTER));
        }
        other => panic!("expected UpdateOverlay, got {other:?}"),
    }

    // Clicking [x] closes when remote mouse mode is active, whereas plain shell forwards raw bytes.
    let mut splitter = OverlayInputSplitter::new();
    let close_seq = format!("\x1b[<0;{};{}M", rect.close_col_start + 1, rect.row + 1);
    let close_ev = match splitter.feed(close_seq.as_bytes(), false).pop().unwrap() {
        InputToken::Mouse(ev) => ev,
        other => panic!("expected Mouse, got {other:?}"),
    };
    assert_eq!(
        alert.route_mouse(close_ev.clone(), rect, TerminalModes::default(), &mut drag),
        AlertMouseAction::ForwardToRemote(close_seq.into_bytes())
    );
    assert_eq!(
        alert.route_mouse(close_ev, rect, mouse_modes, &mut drag),
        AlertMouseAction::Close
    );
    assert!(!alert.is_active());

    // After 10s cooldown elapses, a new alert flashes again.
    let _ = alert.on_flash_timer(eff.arm_flash_timer.unwrap().0, &cleanup);
    let again = alert.open_or_update(
        "System Notice",
        "After cooldown",
        mouse_modes,
        t0 + ALERT_FLASH_COOLDOWN + Duration::from_millis(1),
        &cleanup,
    );
    assert_eq!(again.attention_ansi, b"\x07\x1b[?5h");
    assert!(again.arm_flash_timer.is_some());
}

#[test]
fn legacy_alert_state_renders_resizes_and_restores_without_polluting_predictor() {
    use std::sync::Arc;
    use oxssh_client::overlay_input::LegacyAlertState;
    use oxssh_term::{LocalEchoPredictor, PredictiveEchoMode};

    let cleanup = Arc::new(OverlayCleanupFlags::new());
    let mut alert = LegacyAlertState::new(size(80, 24), Arc::clone(&cleanup));
    let mut pred = LocalEchoPredictor::new(size(80, 24)).with_mode(PredictiveEchoMode::Always);
    let mut term = TerminalMirror::new(size(80, 24));

    term.feed(&alert.on_stdout(b"alice@host:~$ ", Some(&mut pred)));
    let t0 = Instant::now();
    let open = alert.open_alert(
        "Forwarding failed",
        "port 8080 bind refused",
        false,
        t0,
        Some(&mut pred),
    );
    assert!(open.starts_with(b"\x07\x1b[?5h") && alert.has_active_overlay());
    term.feed(&open);

    let typed = alert.filter_input(b"ls", t0 + Duration::from_millis(20), Some(&mut pred));
    assert_eq!(typed.remaining, b"ls");
    term.feed(&alert.on_stdout(b"ls\r\nok\r\nalice@host:~$ ", Some(&mut pred)));

    let conf = pred.confirmed().snapshot();
    for r in 0..conf.rows {
        let row = conf.row_text(r);
        assert!(!row.contains('┌') && !row.contains("Forwarding failed"));
    }

    assert!(!alert.on_resize(size(80, 30), Some(&mut pred)).is_empty());
    assert!(!alert.on_resize(size(80, 16), Some(&mut pred)).is_empty());

    let (flash_out, _) = alert.poll_timers(t0 + Duration::from_millis(350), Some(&mut pred));
    assert!(flash_out.windows(b"\x1b[?5l".len()).any(|w| w == b"\x1b[?5l"));
    let (idle_out, _) = alert.poll_timers(t0 + Duration::from_millis(1200), Some(&mut pred));
    assert!(!idle_out.is_empty());

    let dis = alert.filter_input(b"x", t0 + Duration::from_millis(1250), Some(&mut pred));
    assert!(dis.remaining.is_empty() && dis.reset_escape_line_start);
    assert!(!alert.has_active_overlay() && !alert.is_alert_active());
}
