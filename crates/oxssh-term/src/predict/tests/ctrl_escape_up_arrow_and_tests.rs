use super::*;

#[test]
fn partial_in_flight_echoes_and_split_pty_backspace_reconcile_cleanly() {
    let dims = size(60, 8);
    let mut pred = LocalEchoPredictor::new(dims)
        .with_mode(PredictiveEchoMode::Always)
        .with_underline_predictions(true);
    let mut client = TerminalMirror::new(dims);

    client.feed(&pred.on_server_output(b"$ "));
    assert!(pred.on_user_input(1, b"h", 90.0, 0.0).is_empty());
    client.feed(&pred.on_server_output(b"h"));
    assert!(pred.is_epoch_confirmed());

    // Type "ello!" + backspace (so net predicted line is "$ hello").
    client.feed(&pred.on_user_input(2, b"ello!", 90.0, 0.0));
    client.feed(&pred.on_user_input(3, b"\x7f", 90.0, 0.0));
    assert_eq!(client.snapshot().row_text(0), "$ hello");
    assert_eq!(pred.pending_count(), 6);

    // Partial server echo 1: "el" arrives while "lo!" + BS are still in flight.
    client.feed(&pred.on_server_output(b"el"));
    assert_eq!(pred.pending_count(), 4);
    assert_eq!(client.snapshot().row_text(0), "$ hello");
    // 'e', 'l' confirmed (no underline); 'l', 'o' still speculative (underlined).
    assert!(!client.snapshot().cell(3, 0).unwrap().style.underline);
    assert!(!client.snapshot().cell(4, 0).unwrap().style.underline);
    assert!(client.snapshot().cell(5, 0).unwrap().style.underline);
    assert!(client.snapshot().cell(6, 0).unwrap().style.underline);

    // Partial server echo 2: "lo!" arrives; only Backspace remains in flight.
    client.feed(&pred.on_server_output(b"lo!"));
    assert_eq!(pred.pending_count(), 1);
    assert_eq!(client.snapshot().row_text(0), "$ hello");

    // Final server echo 3: "\x08 \x08" confirms Backspace.
    client.feed(&pred.on_server_output(b"\x08 \x08"));
    assert_eq!(pred.pending_count(), 0);
    assert!(pred.rendered_overlays().is_empty());
    assert!(pred.is_epoch_confirmed());
    assert_snapshots_equal(&pred.confirmed().snapshot(), &client.snapshot());
}

#[test]
fn syntax_highlighted_shell_echo_confirms_without_false_rollback() {
    let dims = size(60, 8);
    let mut pred = LocalEchoPredictor::new(dims)
        .with_mode(PredictiveEchoMode::Always)
        .with_underline_predictions(true);
    let mut client = TerminalMirror::new(dims);

    client.feed(&pred.on_server_output(b"> "));
    let _ = pred.on_user_input(1, b"g", 80.0, 0.0);
    client.feed(&pred.on_server_output(b"\x1b[32mg\x1b[0m"));
    assert!(pred.is_epoch_confirmed());

    client.feed(&pred.on_user_input(2, b"it", 80.0, 0.0));
    assert_eq!(client.snapshot().row_text(0), "> git");

    client.feed(&pred.on_server_output(b"\x1b[1;32mit\x1b[0m"));
    assert_eq!(pred.pending_count(), 0);
    assert!(pred.is_epoch_confirmed());
    assert_snapshots_equal(&pred.confirmed().snapshot(), &client.snapshot());
}

#[test]
fn ctrl_escape_up_arrow_and_bottom_row_scroll_lock_epoch() {
    let dims = size(6, 2);
    let mut pred = LocalEchoPredictor::new(dims).with_mode(PredictiveEchoMode::Always);
    let mut client = TerminalMirror::new(dims);

    client.feed(&pred.on_server_output(b"$ "));
    let _ = pred.on_user_input(1, b"a", 80.0, 0.0);
    client.feed(&pred.on_server_output(b"a"));
    assert!(pred.is_epoch_confirmed());

    // Ctrl-C (`0x03`) locks epoch immediately.
    let epoch_before = pred.epoch();
    assert!(pred.on_user_input(2, b"\x03", 80.0, 0.0).is_empty());
    assert!(!pred.is_epoch_confirmed());
    assert!(pred.epoch() > epoch_before);

    // Re-confirm, then test Up arrow (`\x1b[A`) locks epoch and does not leak '[' or 'A'.
    let _ = pred.on_user_input(3, b"b", 80.0, 0.0);
    client.feed(&pred.on_server_output(b"b"));
    assert!(pred.is_epoch_confirmed());
    assert!(pred.on_user_input(4, b"\x1b[A", 80.0, 0.0).is_empty());
    assert!(!pred.is_epoch_confirmed());
    assert!(pred.on_user_input(5, b"z", 80.0, 0.0).is_empty());

    // Move to bottom row col 5 (bottom-right corner of 6x2 grid): typing must NOT scroll!
    client.feed(&pred.on_server_output(b"\x1b[2;5H"));
    let _ = pred.on_user_input(6, b"x", 80.0, 0.0);
    client.feed(&pred.on_server_output(b"x"));
    assert!(pred.is_epoch_confirmed());
    assert_eq!(pred.confirmed().cursor().col, 5);
    assert_eq!(pred.confirmed().cursor().row, 1);
    assert!(
        pred.on_user_input(7, b"y", 80.0, 0.0).is_empty(),
        "bottom-right cell would scroll and must not be predicted"
    );
    assert!(!pred.is_epoch_confirmed());

    // Resize clears state cleanly.
    pred.on_resize(size(20, 5));
    assert_eq!(pred.pending_count(), 0);
    assert!(pred.rendered_overlays().is_empty());
    assert!(!pred.is_epoch_confirmed());
}
