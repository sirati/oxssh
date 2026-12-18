use super::*;

#[test]
fn srtt_hysteresis_prevents_mid_word_flicker() {
    let dims = size(80, 24);
    let mut pred = LocalEchoPredictor::new(dims)
        .with_mode(PredictiveEchoMode::Auto)
        .with_auto_rtt_threshold_ms(60.0);
    let mut client = TerminalMirror::new(dims);

    client.feed(&pred.on_server_output_at(b"$ ", 0));
    assert!(pred.on_user_input_at(1, b"a", 65.0, 0.0, 10).is_empty());
    client.feed(&pred.on_server_output_at(b"a", 50));
    assert!(pred.is_epoch_confirmed());

    // Above high threshold (60ms): activates.
    let o1 = pred.on_user_input_at(2, b"b", 65.0, 0.0, 60);
    assert!(!o1.is_empty());
    client.feed(&o1);

    // Drops below low=40ms while pending is non-empty -> stays active mid-word.
    let o2 = pred.on_user_input_at(3, b"c", 30.0, 0.0, 70);
    assert!(!o2.is_empty());
    client.feed(&o2);

    client.feed(&pred.on_server_output_at(b"bc", 90));
    assert_eq!(pred.pending_count(), 0);

    // Mid-band (50ms, between low=40ms and high=60ms): still latched on.
    let o3 = pred.on_user_input_at(4, b"d", 50.0, 0.0, 100);
    assert!(!o3.is_empty());
    client.feed(&o3);
    client.feed(&pred.on_server_output_at(b"d", 120));

    // At or below low=40ms with no pending predictions: turns off cleanly.
    assert!(pred.on_user_input_at(5, b"e", 35.0, 0.0, 130).is_empty());
}

#[test]
fn glitch_trigger_activates_on_ssh2_and_repairs_after_ten_spaced_confirmations() {
    let dims = size(80, 24);
    let mut pred = LocalEchoPredictor::new(dims).with_mode(PredictiveEchoMode::Auto);
    let mut client = TerminalMirror::new(dims);

    client.feed(&pred.on_server_output_at(b"$ ", 0));
    assert!(pred.on_user_input_at(1, b"x", 0.0, 0.0, 0).is_empty());
    client.feed(&pred.on_server_output_at(b"x", 300));
    assert!(pred.is_epoch_confirmed());
    assert_eq!(pred.activation.glitch_trigger(), 10);

    // 0ms SRTT stays active via glitch_trigger; fast confirm <150ms apart does not repair.
    let o1 = pred.on_user_input_at(2, b"y", 0.0, 0.0, 310);
    assert!(!o1.is_empty());
    client.feed(&o1);
    client.feed(&pred.on_server_output_at(b"y", 350));
    assert_eq!(pred.activation.glitch_trigger(), 10);

    // 10 quick confirmations (<250ms each) spaced >=150ms apart repair glitch_trigger to 0.
    let mut t = 500u64;
    for seq in 3..13u64 {
        let out = pred.on_user_input_at(seq, b"z", 0.0, 0.0, t);
        assert!(!out.is_empty());
        client.feed(&out);
        client.feed(&pred.on_server_output_at(b"z", t + 20));
        t += 200;
    }
    assert_eq!(pred.activation.glitch_trigger(), 0);
    assert!(pred.on_user_input_at(20, b"w", 0.0, 0.0, t).is_empty());
}

#[test]
fn adaptive_underline_hysteresis_and_five_second_glitch_flag() {
    let dims = size(80, 24);
    let mut pred = LocalEchoPredictor::new(dims)
        .with_mode(PredictiveEchoMode::Auto)
        .with_underline_predictions(true);
    let mut client = TerminalMirror::new(dims);

    client.feed(&pred.on_server_output_at(b"$ ", 0));
    let _ = pred.on_user_input_at(1, b"a", 80.0, 0.0, 10);
    client.feed(&pred.on_server_output_at(b"a", 50));

    // At 80ms SRTT (<= 160ms): active, no underline.
    client.feed(&pred.on_user_input_at(2, b"b", 80.0, 0.0, 60));
    assert!(!client.snapshot().cell(3, 0).unwrap().style.underline);

    // Pending >= 5000ms forces underline on even at 80ms SRTT.
    client.feed(&pred.on_user_input_at(3, b"c", 80.0, 0.0, 5_100));
    assert!(client.snapshot().cell(4, 0).unwrap().style.underline);
    client.feed(&pred.on_server_output_at(b"bc", 5_120));

    // Above 160ms: underline on; stays on at 120ms; turns off at <= 100ms.
    client.feed(&pred.on_user_input_at(4, b"d", 170.0, 0.0, 5_200));
    assert!(client.snapshot().cell(5, 0).unwrap().style.underline);
    client.feed(&pred.on_server_output_at(b"d", 5_250));

    client.feed(&pred.on_user_input_at(5, b"e", 120.0, 0.0, 5_300));
    assert!(client.snapshot().cell(6, 0).unwrap().style.underline);
    client.feed(&pred.on_server_output_at(b"e", 5_350));

    client.feed(&pred.on_user_input_at(6, b"f", 95.0, 0.0, 5_400));
    assert!(!client.snapshot().cell(7, 0).unwrap().style.underline);
}

#[test]
fn ss3_arrows_forward_delete_and_split_utf8_csi_chunks() {
    let dims = size(40, 6);
    let mut pred = LocalEchoPredictor::new(dims)
        .with_mode(PredictiveEchoMode::Always)
        .with_underline_predictions(false);
    let mut client = TerminalMirror::new(dims);

    client.feed(&pred.on_server_output(b"$ "));
    let _ = pred.on_user_input(1, b"a", 80.0, 0.0);
    client.feed(&pred.on_server_output(b"a"));

    // Split UTF-8 'é' (0xC3, 0xA9) across chunks.
    assert!(pred.on_user_input(2, &[0xC3], 80.0, 0.0).is_empty());
    client.feed(&pred.on_user_input(3, &[0xA9, b'z'], 80.0, 0.0));
    assert_eq!(client.snapshot().row_text(0), "$ aéz");

    // Split SS3 Left (`\x1bOD`) + split Forward Delete (`\x1b[3~`).
    assert!(pred.on_user_input(4, b"\x1bO", 80.0, 0.0).is_empty());
    client.feed(&pred.on_user_input(5, b"D", 80.0, 0.0));
    assert_eq!(client.cursor().col, 4);

    assert!(pred.on_user_input(6, b"\x1b[3", 80.0, 0.0).is_empty());
    client.feed(&pred.on_user_input(7, b"~", 80.0, 0.0));
    assert_eq!(client.snapshot().row_text(0), "$ aé");

    // SS3 Left then Right (`\x1bOC`).
    client.feed(&pred.on_user_input(8, b"\x1bOD", 80.0, 0.0));
    assert_eq!(client.cursor().col, 3);
    client.feed(&pred.on_user_input(9, b"\x1bOC", 80.0, 0.0));
    assert_eq!(client.cursor().col, 4);

    client.feed(&pred.on_server_output("é".as_bytes()));
    assert_snapshots_equal(&pred.confirmed().snapshot(), &client.snapshot());
}

#[test]
fn bulk_paste_and_bracketed_paste_suppress_prediction() {
    let dims = size(80, 10);
    let mut pred = LocalEchoPredictor::new(dims).with_mode(PredictiveEchoMode::Always);
    let mut client = TerminalMirror::new(dims);

    client.feed(&pred.on_server_output(b"$ "));
    let _ = pred.on_user_input(1, b"a", 80.0, 0.0);
    client.feed(&pred.on_server_output(b"a"));
    assert!(pred.is_epoch_confirmed());

    assert!(pred.on_user_input(2, &[b'x'; 120], 80.0, 0.0).is_empty());
    assert!(!pred.is_epoch_confirmed());

    let _ = pred.on_user_input(3, b"b", 80.0, 0.0);
    client.feed(&pred.on_server_output(b"b"));
    assert!(pred.is_epoch_confirmed());

    assert!(pred.on_user_input(4, b"\x1b[200~hello", 80.0, 0.0).is_empty());
    assert!(pred.on_user_input(5, b" world\x1b[201~", 80.0, 0.0).is_empty());
    assert!(!pred.is_epoch_confirmed());
    assert_eq!(pred.pending_count(), 0);
}

#[test]
fn unrelated_status_bar_row_updates_preserve_in_flight_predictions() {
    let dims = size(40, 6);
    let mut pred = LocalEchoPredictor::new(dims).with_mode(PredictiveEchoMode::Always);
    let mut client = TerminalMirror::new(dims);

    client.feed(&pred.on_server_output(b"$ "));
    let _ = pred.on_user_input(1, b"h", 80.0, 0.0);
    client.feed(&pred.on_server_output(b"h"));
    client.feed(&pred.on_user_input(2, b"ello", 80.0, 0.0));
    assert_eq!(pred.pending_count(), 4);

    // Status bar on row 5 updates while saving/restoring cursor on row 0.
    client.feed(&pred.on_server_output(b"\x1b7\x1b[6;1H12:34:56\x1b8"));
    assert_eq!(pred.pending_count(), 4);
    assert!(pred.is_epoch_confirmed());
    assert_eq!(client.snapshot().row_text(0), "$ hello");
    assert_eq!(client.snapshot().row_text(5), "12:34:56");

    client.feed(&pred.on_server_output(b"ello\x1b7\x1b[6;1H12:34:57\x1b8"));
    assert_eq!(pred.pending_count(), 0);
    assert!(pred.is_epoch_confirmed());
    assert_snapshots_equal(&pred.confirmed().snapshot(), &client.snapshot());
}

#[test]
fn correct_no_credit_blocks_epoch_confirmation_on_blanks_and_unchanged_cells() {
    let dims = size(40, 4);
    let mut pred = LocalEchoPredictor::new(dims).with_mode(PredictiveEchoMode::Always);
    let mut client = TerminalMirror::new(dims);

    client.feed(&pred.on_server_output(b"$ "));
    assert!(pred.on_user_input(1, b" ", 80.0, 0.0).is_empty());
    client.feed(&pred.on_server_output(b" "));
    assert!(!pred.is_epoch_confirmed());

    client.feed(&pred.on_server_output(b"x\x1b[D"));
    assert!(pred.on_user_input(2, b"x", 80.0, 0.0).is_empty());
    client.feed(&pred.on_server_output(b"x"));
    assert!(!pred.is_epoch_confirmed());

    assert!(pred.on_user_input(3, b"y", 80.0, 0.0).is_empty());
    client.feed(&pred.on_server_output(b"y"));
    assert!(pred.is_epoch_confirmed());
}

#[test]
fn width_two_cjk_insert_and_backspace_converge_cleanly() {
    let dims = size(40, 4);
    let mut pred = LocalEchoPredictor::new(dims)
        .with_mode(PredictiveEchoMode::Always)
        .with_underline_predictions(true);
    let mut client = TerminalMirror::new(dims);

    client.feed(&pred.on_server_output(b"$ "));
    let _ = pred.on_user_input(1, "日".as_bytes(), 80.0, 0.0);
    client.feed(&pred.on_server_output("日".as_bytes()));
    assert!(pred.is_epoch_confirmed());
    assert_eq!(client.cursor().col, 4);

    let o1 = pred.on_user_input(2, "本語".as_bytes(), 80.0, 0.0);
    assert!(o1.starts_with(SYNC_OUTPUT_BEGIN) && o1.ends_with(SYNC_OUTPUT_END));
    client.feed(&o1);
    assert_eq!(client.cursor().col, 8);
    assert!(client.snapshot().cell(4, 0).unwrap().wide);
    assert!(client.snapshot().cell(5, 0).unwrap().wide_spacer);

    client.feed(&pred.on_user_input(3, b"\x7f", 80.0, 0.0));
    assert_eq!(client.cursor().col, 6);
    assert_eq!(client.snapshot().cell(6, 0).unwrap().ch, ' ');

    client.feed(&pred.on_server_output("本".as_bytes()));
    assert_eq!(pred.pending_count(), 0);
    assert!(pred.rendered_overlays().is_empty());
    assert_snapshots_equal(&pred.confirmed().snapshot(), &client.snapshot());
}
