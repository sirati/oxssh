use super::*;

#[test]
fn predictor_is_send_and_defaults_to_off() {
    fn assert_send<T: Send>() {}
    assert_send::<LocalEchoPredictor>();

    assert_eq!(PredictiveEchoMode::default(), PredictiveEchoMode::Off);
    let predictor = LocalEchoPredictor::new(size(80, 24));
    assert_eq!(predictor.mode(), PredictiveEchoMode::Off);
}

#[test]
fn mode_off_emits_zero_bytes_on_input() {
    let dims = size(80, 24);
    let mut pred = LocalEchoPredictor::new(dims);
    let _ = pred.on_server_output(b"$ ");
    assert!(pred.on_user_input(1, b"h", 200.0, 0.10).is_empty());
    let _ = pred.on_server_output(b"h");
    assert!(pred.on_user_input(2, b"ello", 200.0, 0.10).is_empty());
    assert_eq!(pred.pending_count(), 0);
}

#[test]
fn mode_auto_silent_when_fast_and_activates_on_latency_or_loss() {
    let dims = size(80, 24);
    let mut pred = LocalEchoPredictor::new(dims).with_mode(PredictiveEchoMode::Auto);
    let mut client = TerminalMirror::new(dims);

    // Prompt arrives -> confirm epoch with 'a'.
    client.feed(&pred.on_server_output(b"$ "));
    assert!(pred.on_user_input(1, b"a", 5.0, 0.0).is_empty());
    client.feed(&pred.on_server_output(b"a"));
    assert!(pred.is_epoch_confirmed());

    // Fast link (5ms RTT, 0% loss): must stay completely silent!
    assert!(
        pred.on_user_input(2, b"b", 5.0, 0.0).is_empty(),
        "Auto mode must stay silent at 5ms RTT / 0% loss"
    );
    client.feed(&pred.on_server_output(b"b"));
    assert!(pred.is_epoch_confirmed());

    // High latency (80ms RTT, 0% loss): must activate immediately!
    let overlay = pred.on_user_input(3, b"c", 80.0, 0.0);
    assert!(!overlay.is_empty(), "Auto mode must activate at 80ms RTT");
    client.feed(&overlay);
    assert_eq!(client.snapshot().cell(4, 0).unwrap().ch, 'c');
    client.feed(&pred.on_server_output(b"c"));
    assert_snapshots_equal(&pred.confirmed().snapshot(), &client.snapshot());

    // Low latency but high packet loss (5ms RTT, 3% loss): must activate immediately!
    let overlay_loss = pred.on_user_input(4, b"d", 5.0, 0.03);
    assert!(
        !overlay_loss.is_empty(),
        "Auto mode must activate at 3% packet loss"
    );
    client.feed(&overlay_loss);
    assert_eq!(client.snapshot().cell(5, 0).unwrap().ch, 'd');
    client.feed(&pred.on_server_output(b"d"));
    assert_snapshots_equal(&pred.confirmed().snapshot(), &client.snapshot());
}

#[test]
fn password_prompt_emits_zero_predicted_bytes() {
    let dims = size(80, 24);
    let mut pred = LocalEchoPredictor::new(dims).with_mode(PredictiveEchoMode::Always);
    let mut client = TerminalMirror::new(dims);

    // First establish a confirmed epoch on a normal shell prompt so we prove
    // the Password prompt reliably re-locks the epoch gate!
    client.feed(&pred.on_server_output(b"$ "));
    assert!(pred.on_user_input(1, b"s", 100.0, 0.0).is_empty());
    client.feed(&pred.on_server_output(b"s"));
    assert!(pred.is_epoch_confirmed());
    client.feed(&pred.on_user_input(2, b"udo ls\r", 100.0, 0.0));
    assert!(!pred.is_epoch_confirmed());

    // Server prints "Password: " -> unsolicited server output locks epoch gate.
    client.feed(&pred.on_server_output(b"udo ls\r\nPassword: "));
    assert!(!pred.is_epoch_confirmed());

    // User types password "s3cr3t\r" char-by-char -> ZERO bytes may ever be predicted!
    for (idx, &byte) in b"s3cr3t\r".iter().enumerate() {
        let emitted = pred.on_user_input(10 + idx as u64, &[byte], 150.0, 0.05);
        assert!(
            emitted.is_empty(),
            "password character {:?} leaked local echo: {:?}",
            byte as char,
            emitted
        );
    }
    assert!(pred.rendered_overlays().is_empty());

    // Also test masked `*` password prompt: server echoes `*` for each char -> ZERO leakage!
    client.feed(&pred.on_server_output(b"\r\nPIN: "));
    for (idx, &byte) in b"9482".iter().enumerate() {
        let emitted = pred.on_user_input(20 + idx as u64, &[byte], 150.0, 0.05);
        assert!(emitted.is_empty(), "masked password must never predict");
        client.feed(&pred.on_server_output(b"*"));
        assert!(!pred.is_epoch_confirmed());
    }
    assert_snapshots_equal(&pred.confirmed().snapshot(), &client.snapshot());
}

#[test]
fn confirmed_echo_flow_with_backspace_converges_with_zero_residue() {
    let dims = size(80, 24);
    let mut pred = LocalEchoPredictor::new(dims)
        .with_mode(PredictiveEchoMode::Auto)
        .with_underline_predictions(true);
    let mut client = TerminalMirror::new(dims);

    // Prompt arrives.
    client.feed(&pred.on_server_output(b"$ "));

    // First char 'h' probes epoch (not locally echoed yet).
    assert!(pred.on_user_input(1, b"h", 80.0, 0.0).is_empty());
    assert!(!pred.is_epoch_confirmed());

    // Server echoes 'h' -> epoch confirmed!
    client.feed(&pred.on_server_output(b"h"));
    assert!(pred.is_epoch_confirmed());
    assert_snapshots_equal(&pred.confirmed().snapshot(), &client.snapshot());

    // User types "ello" at high latency (>160ms triggers adaptive underline) -> immediate local echo!
    let echo_ello = pred.on_user_input(2, b"ello", 180.0, 0.0);
    assert!(!echo_ello.is_empty(), "must immediately echo 'ello'");
    client.feed(&echo_ello);
    assert_eq!(client.snapshot().row_text(0), "$ hello");
    assert!(client.snapshot().cell(3, 0).unwrap().style.underline);
    assert_eq!(client.cursor().col, 7);

    // User presses Backspace -> immediate local erase of 'o'!
    let echo_bs = pred.on_user_input(3, b"\x7f", 80.0, 0.0);
    assert!(
        !echo_bs.is_empty(),
        "backspace must update local terminal immediately"
    );
    client.feed(&echo_bs);
    assert_eq!(client.snapshot().row_text(0), "$ hell");
    assert_eq!(client.cursor().col, 6);

    // Server echoes "ell" -> confirmed cleanly with zero underline/char residue!
    let srv_out = pred.on_server_output(b"ell");
    client.feed(&srv_out);

    assert_eq!(pred.pending_count(), 0);
    assert!(pred.rendered_overlays().is_empty());
    assert!(pred.is_epoch_confirmed());
    assert_eq!(client.snapshot().row_text(0), "$ hell");
    assert!(!client.snapshot().cell(3, 0).unwrap().style.underline);
    assert_snapshots_equal(&pred.confirmed().snapshot(), &client.snapshot());
}

#[test]
fn divergence_rollback_on_tab_completion_converges_100_percent() {
    let dims = size(80, 24);
    let mut pred = LocalEchoPredictor::new(dims)
        .with_mode(PredictiveEchoMode::Always)
        .with_underline_predictions(true);
    let mut client = TerminalMirror::new(dims);

    // Confirm epoch with initial command prefix.
    client.feed(&pred.on_server_output(b"$ "));
    assert!(pred.on_user_input(1, b"l", 80.0, 0.0).is_empty());
    client.feed(&pred.on_server_output(b"l"));
    assert!(pred.is_epoch_confirmed());

    // User types "s" -> locally predicted with underline.
    let local = pred.on_user_input(2, b"s", 80.0, 0.0);
    assert!(!local.is_empty());
    client.feed(&local);
    assert_eq!(client.snapshot().row_text(0), "$ ls");
    assert!(client.snapshot().cell(3, 0).unwrap().style.underline);

    // Server responds with tab-completed "sblk" instead of just "s".
    let srv = pred.on_server_output(b"sblk");
    client.feed(&srv);

    assert_eq!(pred.pending_count(), 0);
    assert!(pred.rendered_overlays().is_empty());
    assert_eq!(client.snapshot().row_text(0), "$ lsblk");
    assert!(!client.snapshot().cell(3, 0).unwrap().style.underline);
    assert_snapshots_equal(&pred.confirmed().snapshot(), &client.snapshot());
}

#[test]
fn alt_screen_suppresses_all_prediction() {
    let dims = size(80, 24);
    let mut pred = LocalEchoPredictor::new(dims).with_mode(PredictiveEchoMode::Always);
    let mut client = TerminalMirror::new(dims);

    // Confirm epoch on primary screen first.
    client.feed(&pred.on_server_output(b"$ "));
    let _ = pred.on_user_input(1, b"v", 80.0, 0.0);
    client.feed(&pred.on_server_output(b"v"));
    assert!(pred.is_epoch_confirmed());

    // Enter alt-screen (vim / htop / less).
    client.feed(&pred.on_server_output(b"\x1b[?1049h"));
    assert!(pred.confirmed().is_alt_screen());
    assert!(!pred.is_epoch_confirmed());

    // Even if server prints matching chars inside alt screen, predictor emits ZERO bytes!
    assert!(pred.on_user_input(2, b"i", 100.0, 0.05).is_empty());
    client.feed(&pred.on_server_output(b"i"));
    assert!(pred.on_user_input(3, b"hello", 100.0, 0.05).is_empty());
    assert!(pred.rendered_overlays().is_empty());
}

#[test]
fn left_right_cursor_movement_utf8_and_wrap_prediction() {
    let dims = size(10, 4);
    let mut pred = LocalEchoPredictor::new(dims)
        .with_mode(PredictiveEchoMode::Always)
        .with_underline_predictions(false);
    let mut client = TerminalMirror::new(dims);

    // Confirm epoch with Greek/Cyrillic/Latin prompt.
    client.feed(&pred.on_server_output(b"> "));
    assert!(pred.on_user_input(1, "α".as_bytes(), 80.0, 0.0).is_empty());
    client.feed(&pred.on_server_output("α".as_bytes()));
    assert!(pred.is_epoch_confirmed());

    // Type "βγ" + Left arrow + insert "Д" + Right arrow -> "> αβДγ".
    let o1 = pred.on_user_input(2, "βγ".as_bytes(), 80.0, 0.0);
    client.feed(&o1);
    assert_eq!(client.snapshot().row_text(0), "> αβγ");
    assert_eq!(client.cursor().col, 5);

    let o2 = pred.on_user_input(3, b"\x1b[D", 80.0, 0.0);
    client.feed(&o2);
    assert_eq!(client.cursor().col, 4);

    let o3 = pred.on_user_input(4, "Д".as_bytes(), 80.0, 0.0);
    client.feed(&o3);
    assert_eq!(client.snapshot().row_text(0), "> αβДγ");
    assert_eq!(client.cursor().col, 5);

    let o4 = pred.on_user_input(5, b"\x1b[C", 80.0, 0.0);
    client.feed(&o4);
    assert_eq!(client.cursor().col, 6);

    // Continue typing across column 9 to wrap cleanly onto row 1!
    let o5 = pred.on_user_input(6, b"12345", 80.0, 0.0);
    client.feed(&o5);
    assert_eq!(client.snapshot().row_text(0), "> αβДγ1234");
    assert_eq!(client.snapshot().row_text(1), "5");
    assert_eq!(client.cursor().row, 1);
    assert_eq!(client.cursor().col, 1);

    // Server catches up with the final edited line.
    let srv = pred.on_server_output("βДγ12345".as_bytes());
    client.feed(&srv);
    assert_snapshots_equal(&pred.confirmed().snapshot(), &client.snapshot());
}

#[test]
fn preserves_active_server_sgr_template_across_prediction_restore() {
    let dims = size(40, 6);
    let mut pred = LocalEchoPredictor::new(dims)
        .with_mode(PredictiveEchoMode::Always)
        .with_underline_predictions(true);
    let mut client = TerminalMirror::new(dims);

    // Server leaves active SGR foreground green (`\x1b[32m`).
    client.feed(&pred.on_server_output(b"\x1b[32m$ "));
    let _ = pred.on_user_input(1, b"o", 80.0, 0.0);
    client.feed(&pred.on_server_output(b"o"));
    assert!(pred.is_epoch_confirmed());

    // Predict 'k' (overlay resets SGR at end of draw).
    let local = pred.on_user_input(2, b"k", 80.0, 0.0);
    client.feed(&local);

    // Server echoes plain 'k' expecting active SGR to STILL be green!
    let srv = pred.on_server_output(b"k");
    client.feed(&srv);

    assert_snapshots_equal(&pred.confirmed().snapshot(), &client.snapshot());
    assert_eq!(
        client.snapshot().cell(3, 0).unwrap().style.fg,
        crate::snapshot::TermColor::Named(2),
        "server active green SGR must be restored before forwarding server bytes"
    );
}
