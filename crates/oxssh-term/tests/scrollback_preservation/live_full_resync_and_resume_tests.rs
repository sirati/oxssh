use super::*;

#[test]
fn explicit_remote_clear_is_respected_and_subsequent_output_stays_clean() {
    let dims = size(80, 20);
    let (mut local_tty, _) = seed_local_terminal_with_history(dims.cols, dims.rows);
    let mut server = ScreenDiffEngine::new(dims);
    let mut decoder = ClientScreenDecoder::new(dims);

    server.feed_pty_output(b"@node:~$ clear\r\n");
    local_tty.feed(
        &decoder
            .decode_bytes(&server.render_motion_frame().unwrap().encode())
            .unwrap(),
    );

    // Remote `clear` emits `\x1b[H\x1b[2J` (or `\x1b[2J\x1b[H`) followed by fresh prompt.
    server.feed_pty_output(b"\x1b[H\x1b[2J@node:~$ ");
    let out_clear = decoder
        .decode_bytes(&server.render_motion_frame().unwrap().encode())
        .unwrap();
    let out_clear_str = String::from_utf8_lossy(&out_clear);
    assert!(
        out_clear_str.contains("\x1b[2J") && out_clear_str.contains("\x1b[H"),
        "explicit remote `clear` must clear and home the local terminal, got {out_clear_str:?}"
    );
    local_tty.feed(&out_clear);
    assert_eq!(server.mirror().snapshot(), local_tty.snapshot());
    assert_eq!(local_tty.snapshot().row_text(0), "@node:~$");
    assert_eq!(local_tty.snapshot().cursor.row, 0);

    // Subsequent output after explicit clear continues in scroll-preserving mode (zero CUP/2J).
    server.feed_pty_output(b"echo ok\r\nok\r\n@node:~$ ");
    let out_after = decoder
        .decode_bytes(&server.render_motion_frame().unwrap().encode())
        .unwrap();
    assert_no_primary_clear_or_abs_cup(&out_after, "output after explicit clear");
    local_tty.feed(&out_after);
    assert_eq!(server.mirror().snapshot(), local_tty.snapshot());
}

#[test]
fn live_full_resync_and_resume_on_primary_screen_emit_zero_blank_gaps() {
    let dims = size(90, 24);
    let (mut local_tty, mut expected_lines) =
        seed_local_terminal_with_history(dims.cols, dims.rows);
    let mut server = ScreenDiffEngine::new(dims);
    let mut decoder = ClientScreenDecoder::new(dims);

    server.feed_pty_output(b"@node:~$ echo one\r\none\r\n@node:~$ ");
    expected_lines.extend([
        "@node:~$ echo one".to_owned(),
        "one".to_owned(),
        "@node:~$".to_owned(),
    ]);
    local_tty.feed(
        &decoder
            .decode_bytes(&server.render_motion_frame().unwrap().encode())
            .unwrap(),
    );
    assert_eq!(full_terminal_transcript(&local_tty), expected_lines);

    // 1. Live explicit `full_resync` on the SAME primary screen (e.g. `ScreenDiffControl(true, true)`
    //    or network reconnect): must emit ZERO `\x1b[2J`, ZERO `CUP`, ZERO blank lines!
    let live_resync = server.render_full_resync_motion_frame();
    let out_resync = decoder.decode_bytes(&live_resync.encode()).unwrap();
    assert_no_primary_clear_or_abs_cup(&out_resync, "live primary full_resync");
    local_tty.feed(&out_resync);
    assert_eq!(server.mirror().snapshot(), *decoder.snapshot());
    assert_eq!(full_terminal_transcript(&local_tty), expected_lines);

    // 2. Output arrives while disconnected, then a live `full_resync` catches up:
    server.feed_pty_output(b"echo two\r\ntwo\r\n@node:~$ ");
    expected_lines.pop();
    expected_lines.extend([
        "@node:~$ echo two".to_owned(),
        "two".to_owned(),
        "@node:~$".to_owned(),
    ]);
    let catchup_resync = server.render_full_resync_motion_frame();
    let out_catchup = decoder.decode_bytes(&catchup_resync.encode()).unwrap();
    assert_no_primary_clear_or_abs_cup(&out_catchup, "catch-up primary full_resync");
    local_tty.feed(&out_catchup);
    assert_eq!(server.mirror().snapshot(), *decoder.snapshot());
    assert_eq!(full_terminal_transcript(&local_tty), expected_lines);

    // 3. Fresh client `--persist` reattach (brand new `ClientScreenDecoder` on a local terminal
    //    that already has pre-SSH history): paints ONLY active lines, ZERO `\x1b[2J`, ZERO 30-line gap!
    let (mut fresh_local, mut fresh_expected) =
        seed_local_terminal_with_history(dims.cols, dims.rows);
    let mut fresh_decoder = ClientScreenDecoder::new(dims);
    let reattach_frame = server.render_full_resync_motion_frame();
    let out_reattach = fresh_decoder
        .decode_bytes(&reattach_frame.encode())
        .unwrap();
    assert_no_primary_clear_or_abs_cup(&out_reattach, "persist reattach full_resync");
    fresh_local.feed(&out_reattach);
    assert_eq!(server.mirror().snapshot(), *fresh_decoder.snapshot());
    fresh_expected.extend([
        "@node:~$ echo one".to_owned(),
        "one".to_owned(),
        "@node:~$ echo two".to_owned(),
        "two".to_owned(),
        "@node:~$".to_owned(),
    ]);
    assert_eq!(full_terminal_transcript(&fresh_local), fresh_expected);
}

#[test]
fn pure_ansi_render_diff_also_preserves_scrollback_and_negative_history() {
    let dims = size(80, 12);
    let (mut local_tty, mut expected_lines) =
        seed_local_terminal_with_history(dims.cols, dims.rows);
    let mut engine = ScreenDiffEngine::new(dims);

    engine.feed_pty_output(b"@node:~$ seq 1 30\r\n");
    expected_lines.push("@node:~$ seq 1 30".to_owned());
    let d1 = engine.render_diff().unwrap();
    assert_no_primary_clear_or_abs_cup(&d1, "render_diff cmd");
    local_tty.feed(&d1);

    let mut batch = String::new();
    for i in 1..=30 {
        let line = format!("row-{i:02}");
        let _ = write!(batch, "{line}\r\n");
        expected_lines.push(line);
    }
    batch.push_str("@node:~$ ");
    expected_lines.push("@node:~$".to_owned());
    engine.feed_pty_output(batch.as_bytes());
    let d2 = engine.render_diff().unwrap();
    assert_no_primary_clear_or_abs_cup(&d2, "render_diff seq 1..30");
    local_tty.feed(&d2);

    assert_eq!(full_terminal_transcript(&local_tty), expected_lines);
}
