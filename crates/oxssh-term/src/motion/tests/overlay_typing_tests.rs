use super::*;
use crate::predict::{LocalEchoPredictor, PredictiveEchoMode};

#[test]
fn update_overlay_preserves_local_readline_typing_and_releases_mouse_capture() {
    let dims = size(80, 24);
    let mut engine = ScreenDiffEngine::new(dims);
    let mut decoder = ClientScreenDecoder::new(dims);
    let mut client_term = TerminalMirror::new(dims);

    // Fill primary screen with shell history and a bottom prompt.
    let mut init = String::new();
    for i in 0..22 {
        let _ = writeln!(init, "line_{i:02}\r");
    }
    init.push_str("sirati@papa:~$ ");
    engine.feed_pty_output(init.as_bytes());
    client_term.feed(&decoder.decode(&engine.render_motion_frame().unwrap()));

    // Open StatsHud in initial capture mode (`capture_mouse: true`).
    let mut hud = FloatingOverlay {
        kind: OverlayKind::StatsHud,
        title: "OxSSH Stats".into(),
        lines: vec!["P1: UDP | 310ms".into()],
        footer: Some("Drag title | click outside: scroll | [x]/~S".into()),
        compact_line: Some("UDP 310ms".into()),
        anchor: None,
        capture_mouse: true,
    };
    client_term.feed(&decoder.show_overlay(hud.clone(), None));
    assert!(client_term.snapshot().modes.mouse_drag);
    assert!(client_term.snapshot().modes.sgr_mouse);
    assert!(decoder.overlay_enabled_mouse_drag());

    // Simulate LocalReadline typing `systemctl status` locally without server echo yet.
    let typed = b"systemctl status";
    decoder.note_local_output(typed);
    client_term.feed(typed);
    let prompt_row = client_term.snapshot().cursor.row;
    let prompt_col_after_typing = client_term.snapshot().cursor.col;
    assert!(
        client_term
            .snapshot()
            .row_text(prompt_row)
            .contains("sirati@papa:~$ systemctl status")
    );

    // Simulate 600 ms live stats refresh + releasing mouse capture (`capture_mouse: false`).
    hud.lines = vec!["P1: UDP | 325ms".into()];
    hud.footer = Some("~S to close (scrollback active)".into());
    hud.capture_mouse = false;
    let refresh_ansi = decoder.update_overlay(hud);
    client_term.feed(&refresh_ansi);

    // Typed text and cursor position MUST remain intact (never erased)!
    assert!(
        client_term
            .snapshot()
            .row_text(prompt_row)
            .contains("sirati@papa:~$ systemctl status"),
        "overlay refresh must never erase locally typed text: {:?}",
        client_term.snapshot().row_text(prompt_row)
    );
    assert_eq!(client_term.snapshot().cursor.row, prompt_row);
    assert_eq!(client_term.snapshot().cursor.col, prompt_col_after_typing);

    // Mouse capture is now OFF so macOS Terminal.app native scrollback works, and `[x]` is hidden!
    assert!(!client_term.snapshot().modes.any_mouse());
    assert!(!decoder.overlay_enabled_mouse_drag());
    assert!(!decoder.overlay_enabled_sgr_mouse());
    let rect = decoder.active_overlay_rect_screen().expect("active rect");
    assert!(!client_term.snapshot().row_text(rect.row).contains("[x]"));
}

#[test]
fn wrap_local_overlay_output_preserves_pending_predictive_echo() {
    let dims = size(80, 24);
    let mut pred = LocalEchoPredictor::new(dims)
        .with_mode(PredictiveEchoMode::Always)
        .with_underline_predictions(true);
    let mut term = TerminalMirror::new(dims);

    // Establish confirmed prompt and confirmed epoch (`a` echoed by server).
    let init = b"sirati@papa:~$ ";
    term.feed(&pred.on_server_output(init));
    let _ = pred.on_user_input(1, b"a", 320.0, 0.0);
    term.feed(&pred.on_server_output(b"a"));
    assert!(pred.is_epoch_confirmed());

    // Even if overlay temporarily enabled mouse tracking, predictor stays active!
    pred.set_overlay_mouse_only(true);
    let pred_bytes = pred.on_user_input(2, b"bcd", 320.0, 0.0);
    assert!(!pred_bytes.is_empty());
    term.feed(&pred_bytes);
    assert!(term.snapshot().row_text(0).contains("sirati@papa:~$ abcd"));
    assert_eq!(pred.pending_count(), 3);

    // Simulate a 600 ms overlay refresh painting at row 1 col 50 and returning cursor to confirmed.
    let overlay_ansi = b"\x1b[2;50H325ms\x1b[1;17H";
    let wrapped = pred.wrap_local_overlay_output(overlay_ansi);
    term.feed(&wrapped);

    // Pending predictions MUST stay visible and queued (NOT cleared)!
    assert_eq!(pred.pending_count(), 3);
    assert!(pred.is_epoch_confirmed());
    assert!(term.snapshot().row_text(0).contains("sirati@papa:~$ abcd"));
    assert!(term.snapshot().row_text(1).contains("325ms"));

    // Server later confirms `bcd` cleanly!
    let confirmed_out = pred.on_server_output(b"bcd");
    term.feed(&confirmed_out);
    assert_eq!(pred.pending_count(), 0);
    assert!(term.snapshot().row_text(0).contains("sirati@papa:~$ abcd"));
}
