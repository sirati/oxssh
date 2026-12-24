use super::*;
use crate::diff::ScreenDiffEngine;
use crate::motion::{ClientScreenDecoder, LocalViewportMirror};
use crate::overlay::{FloatingOverlay, OverlayKind};

fn sample_alert(msg: &str) -> FloatingOverlay {
    FloatingOverlay {
        kind: OverlayKind::AlertModal,
        title: "OxSSH Alert".into(),
        lines: vec![msg.into()],
        footer: Some("Press any key".into()),
        compact_line: Some(format!("OxSSH Alert: {msg}")),
        anchor: None,
        capture_mouse: false,
    }
}

fn snapshot_contains_overlay_glyphs(snap: &ScreenSnapshot) -> bool {
    (0..snap.rows).any(|r| {
        let txt = snap.row_text(r);
        txt.contains("OxSSH Alert")
            || txt.contains('┌')
            || txt.contains('┐')
            || txt.contains('└')
            || txt.contains('┘')
            || txt.contains('─')
            || txt.contains('│')
    })
}

#[test]
fn screen_diff_no_overlay_output_never_pollutes_predictor_confirmed_mirror() {
    let dims = size(80, 24);
    let mut mirror = LocalViewportMirror::new(dims);
    let mut pred = LocalEchoPredictor::new(dims).with_mode(PredictiveEchoMode::Always);
    let mut client_term = TerminalMirror::new(dims);

    // Populate several rows so AlertModal overlays real rows in-place.
    let mut init = String::new();
    for i in 0..14 {
        init.push_str(&format!("bg_line_{i:02}\r\n"));
    }
    init.push_str("host:~$ ");
    mirror.feed(init.as_bytes());
    client_term.feed(&pred.on_server_output_at(init.as_bytes(), 0));

    // Confirm prediction epoch.
    let _ = pred.on_user_input_at(1, b"a", 120.0, 0.0, 10);
    mirror.feed(b"a");
    client_term.feed(&pred.on_server_output_at(b"a", 130));
    assert!(pred.is_epoch_confirmed());

    // Open AlertModal via wrap_local_overlay_output.
    let mut decoder = mirror.to_screen_decoder();
    let open_ansi = decoder.show_overlay(sample_alert("Forward failed"), None);
    client_term.feed(&pred.wrap_local_overlay_output(&open_ansi));
    assert!(!snapshot_contains_overlay_glyphs(&pred.confirmed().snapshot()));

    // Type speculatively while AlertModal is open, then receive remote output that repaints rows.
    let pred_bytes = pred.on_user_input_at(2, b"bc", 120.0, 0.0, 140);
    client_term.feed(&pred_bytes);

    let remote_chunk = b"\x1b[s\x1b[1;1HBANNER_UPDATED\x1b[u";
    let composited = mirror.feed_with_overlay(remote_chunk, &mut decoder);
    let out = pred.on_server_output_with_overlay_at(remote_chunk, &composited, 160);
    client_term.feed(&out);

    assert!(
        !snapshot_contains_overlay_glyphs(&pred.confirmed().snapshot()),
        "pred.confirmed must never contain overlay box glyphs"
    );

    // Dismiss overlay, then force predictive echo rollback (`clear_predictions`) and verify
    // zero stale alert box glyphs ever reappear on the local terminal.
    let close_ansi = decoder.dismiss_overlay();
    client_term.feed(&pred.wrap_local_overlay_output(&close_ansi));
    let rollback = pred.clear_predictions();
    client_term.feed(&rollback);

    assert!(
        !snapshot_contains_overlay_glyphs(&client_term.snapshot()),
        "stale overlay glyphs reappeared after predictive rollback"
    );
}

#[test]
fn screen_diff_yes_overlay_output_never_pollutes_predictor_confirmed_mirror() {
    let dims = size(80, 24);
    let mut engine = ScreenDiffEngine::new(dims);
    let mut decoder = ClientScreenDecoder::new(dims);
    let mut pred = LocalEchoPredictor::new(dims).with_mode(PredictiveEchoMode::Always);
    let mut client_term = TerminalMirror::new(dims);

    let mut init = String::new();
    for i in 0..14 {
        init.push_str(&format!("sd_line_{i:02}\r\n"));
    }
    init.push_str("host:~$ ");
    engine.feed_pty_output(init.as_bytes());
    let init_rendered = decoder.decode(&engine.render_motion_frame().unwrap());
    client_term.feed(&pred.on_server_output_at(&init_rendered, 0));

    // Confirm epoch.
    let _ = pred.on_user_input_at(1, b"x", 120.0, 0.0, 10);
    engine.feed_pty_output(b"x");
    let echo_rendered = decoder.decode(&engine.render_motion_frame().unwrap());
    client_term.feed(&pred.on_server_output_at(&echo_rendered, 130));
    assert!(pred.is_epoch_confirmed());

    // Open AlertModal and predict typing while ScreenDiff frames arrive behind the overlay.
    let open_ansi = decoder.show_overlay(sample_alert("Link degraded"), None);
    client_term.feed(&pred.wrap_local_overlay_output(&open_ansi));
    let pred_bytes = pred.on_user_input_at(2, b"yz", 120.0, 0.0, 140);
    client_term.feed(&pred_bytes);

    engine.feed_pty_output(b"\r\nbackground_scroll_1\r\nbackground_scroll_2\r\nhost:~$ ");
    let composited = decoder.decode(&engine.render_motion_frame().unwrap());
    let out = pred.on_server_snapshot_with_overlay_at(decoder.snapshot(), &composited, 170);
    client_term.feed(&out);

    assert!(
        !snapshot_contains_overlay_glyphs(&pred.confirmed().snapshot()),
        "pred.confirmed must stay clean in screen_diff=yes mode"
    );

    let close_ansi = decoder.dismiss_overlay();
    client_term.feed(&pred.wrap_local_overlay_output(&close_ansi));
    let rollback = pred.clear_predictions();
    client_term.feed(&rollback);

    assert!(
        !snapshot_contains_overlay_glyphs(&client_term.snapshot()),
        "stale overlay glyphs reappeared after screen_diff=yes predictive rollback"
    );
}
