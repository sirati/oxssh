//! Comprehensive regression tests verifying primary-screen scrollback preservation,
//! zero blank-line gaps, and pre-SSH terminal history safety under `--screen-diff yes`.

use std::fmt::Write as _;

use oxssh_core::WindowSize;
use oxssh_term::{
    ClientScreenDecoder, LocalEchoPredictor, PredictiveEchoMode, ScreenDiffEngine, TermColor,
    TerminalMirror,
};

fn size(cols: u32, rows: u32) -> WindowSize {
    WindowSize {
        cols,
        rows,
        pixel_width: 0,
        pixel_height: 0,
    }
}

/// Extract all non-trailing-blank lines in chronological order from a `TerminalMirror`:
/// every negative-line scrollback line followed by rows `0..=last_visible`.
fn full_terminal_transcript(term: &TerminalMirror) -> Vec<String> {
    let mut lines = term.scrollback_lines(usize::MAX);
    let snap = term.snapshot();
    let mut last_used = usize::from(snap.cursor.row);
    for r in (0..usize::from(snap.rows)).rev() {
        if !snap.row_text(r as u16).is_empty() {
            last_used = last_used.max(r);
            break;
        }
    }
    for r in 0..=last_used {
        lines.push(snap.row_text(r as u16));
    }
    lines
}

/// Seed a simulated local terminal with both negative-line scrollback history AND
/// visible pre-SSH output ending right below the user's `ssh ... tspapa` invocation.
fn seed_local_terminal_with_history(cols: u32, rows: u32) -> (TerminalMirror, Vec<String>) {
    let mut local = TerminalMirror::new(size(cols, rows));
    let mut expected = Vec::new();
    // Push 25 lines into negative scrollback + visible rows so scrollback is non-empty!
    for i in 1..=50 {
        let line = format!("local-history-line-{i:03}");
        local.feed(format!("{line}\r\n").as_bytes());
        expected.push(line);
    }
    let ssh_cmd = "@macbook-neo:~$ ssh --screen-diff yes --predict auto --shell-assist --wait-for-network --persist --predict-underline tspapa";
    local.feed(format!("{ssh_cmd}\r\n").as_bytes());
    let cols_usize = cols as usize;
    let mut start = 0;
    while start < ssh_cmd.len() {
        let end = (start + cols_usize).min(ssh_cmd.len());
        expected.push(ssh_cmd[start..end].to_owned());
        start = end;
    }
    assert!(
        local.history_size() > 0,
        "local terminal must have negative-line scrollback before ssh starts"
    );
    (local, expected)
}

/// Assert that `ansi` contains no destructive primary-screen clear (`ED 2`) or absolute
/// row cursor-positioning (`CUP`/`HVP`/`VPA`) sequences.
fn assert_no_primary_clear_or_abs_cup(ansi: &[u8], context: &str) {
    let text = String::from_utf8_lossy(ansi);
    assert!(
        !text.contains("\x1b[2J"),
        "{context}: must NOT emit CSI 2 J on primary screen, got {text:?}"
    );
    assert!(
        !text.contains("\x1b[H") && !text.contains("\x1b[1;1H") && !text.contains("\x1b[1H"),
        "{context}: must NOT emit CUP home on primary screen, got {text:?}"
    );
    // Scan CSI sequences to verify zero `H`, `f`, `d`, `r`, `M`, `L` commands appear.
    let bytes = ansi;
    let mut i = 0;
    while i + 1 < bytes.len() {
        if bytes[i] == 0x1b && bytes[i + 1] == b'[' {
            let start = i;
            i += 2;
            while i < bytes.len() && !(0x40..=0x7e).contains(&bytes[i]) {
                i += 1;
            }
            if i < bytes.len() {
                let fin = bytes[i];
                assert!(
                    !matches!(fin, b'H' | b'f' | b'd' | b'r' | b'M' | b'L'),
                    "{context}: forbidden primary-screen CSI {:?} in {text:?}",
                    String::from_utf8_lossy(&bytes[start..=i])
                );
            }
        }
        i += 1;
    }
}

#[test]
fn fresh_ssh_session_and_repeat_reconnect_zero_blank_gaps_and_full_history_preserved() {
    let dims = size(130, 32);
    let (mut local_tty, mut expected_lines) = seed_local_terminal_with_history(dims.cols, dims.rows);
    let pre_ssh_history = local_tty.scrollback_lines(usize::MAX);
    assert!(
        pre_ssh_history.len() >= 19,
        "expected >=19 negative-line scrollback entries before ssh"
    );

    // === Session 1: Exact user bug report scenario ===
    {
        let mut server = ScreenDiffEngine::new(dims);
        let mut decoder = ClientScreenDecoder::new(dims);
        let mut predictor = LocalEchoPredictor::new(dims)
            .with_mode(PredictiveEchoMode::Auto)
            .with_underline_predictions(true);

        // Server sends initial full_resync while remote PTY is still blank (just like
        // `SessionHolder::emit_full_resync_screen_diff` on initial `set_screen_diff(true, true)`).
        let init_resync = server.render_full_resync_motion_frame();
        let out0 = decoder.decode_bytes(&init_resync.encode()).unwrap();
        assert_no_primary_clear_or_abs_cup(&out0, "initial blank full_resync");
        let p0 = predictor.on_server_output(&out0);
        local_tty.feed(&p0);

        // Remote bash outputs its prompt.
        server.feed_pty_output(b"@\x1b[32;1mpapa-nixos-desktop2026\x1b[0m:\x1b[34;1m~\x1b[0m$ ");
        let f1 = server.render_motion_frame().expect("prompt frame");
        let out1 = decoder.decode_bytes(&f1.encode()).unwrap();
        assert_no_primary_clear_or_abs_cup(&out1, "initial prompt");
        local_tty.feed(&predictor.on_server_output(&out1));
        assert_eq!(server.mirror().snapshot(), *decoder.snapshot());

        // User types `whi` + Tab -> bash displays completion candidates and new prompt.
        server.feed_pty_output(b"whi\r\nwhich  while\r\n@\x1b[32;1mpapa-nixos-desktop2026\x1b[0m:\x1b[34;1m~\x1b[0m$ ");
        let f2 = server.render_motion_frame().expect("tab completion frame");
        let out2 = decoder.decode_bytes(&f2.encode()).unwrap();
        assert_no_primary_clear_or_abs_cup(&out2, "tab completion");
        local_tty.feed(&predictor.on_server_output(&out2));
        assert_eq!(server.mirror().snapshot(), *decoder.snapshot());

        // User types `exit` -> bash prints `logout`.
        server.feed_pty_output(b"exit\r\nlogout\r\n");
        let f3 = server.render_motion_frame().expect("logout frame");
        let out3 = decoder.decode_bytes(&f3.encode()).unwrap();
        assert_no_primary_clear_or_abs_cup(&out3, "logout");
        local_tty.feed(&predictor.on_server_output(&out3));
        assert_eq!(server.mirror().snapshot(), *decoder.snapshot());
    }

    expected_lines.extend([
        "@papa-nixos-desktop2026:~$ whi".to_owned(),
        "which  while".to_owned(),
        "@papa-nixos-desktop2026:~$ exit".to_owned(),
        "logout".to_owned(),
    ]);

    // Local shell prints its prompt immediately after `logout` and user runs `ssh` a SECOND time!
    let ssh_cmd2 = "@macbook-neo:~$ ssh --screen-diff yes --predict auto --shell-assist --wait-for-network --persist --predict-underline tspapa";
    local_tty.feed(format!("{ssh_cmd2}\r\n").as_bytes());
    expected_lines.push(ssh_cmd2.to_owned());

    // === Session 2: Second `ssh --screen-diff yes` run ===
    {
        let mut server = ScreenDiffEngine::new(dims);
        let mut decoder = ClientScreenDecoder::new(dims);

        let init_resync = server.render_full_resync_motion_frame();
        let out0 = decoder.decode_bytes(&init_resync.encode()).unwrap();
        assert_no_primary_clear_or_abs_cup(&out0, "second session init resync");
        local_tty.feed(&out0);

        server.feed_pty_output(b"@\x1b[32;1mpapa-nixos-desktop2026\x1b[0m:\x1b[34;1m~\x1b[0m$ ");
        let f1 = server.render_motion_frame().expect("second session prompt");
        let out1 = decoder.decode_bytes(&f1.encode()).unwrap();
        assert_no_primary_clear_or_abs_cup(&out1, "second session prompt");
        local_tty.feed(&out1);
        assert_eq!(server.mirror().snapshot(), *decoder.snapshot());
    }
    expected_lines.push("@papa-nixos-desktop2026:~$".to_owned());

    let actual_transcript = full_terminal_transcript(&local_tty);
    assert_eq!(
        actual_transcript, expected_lines,
        "transcript must stack cleanly with ZERO blank-line gaps and 100% preserved negative scrollback"
    );
    // Double-check every single pre-SSH negative-line scrollback line is still at the start!
    assert_eq!(
        &actual_transcript[..pre_ssh_history.len()],
        pre_ssh_history.as_slice()
    );
}

#[test]
fn seq_1_to_100_scrolls_every_line_into_local_scrollback_with_zero_gaps_or_loss() {
    let dims = size(80, 20);
    let (mut local_tty, mut expected_lines) = seed_local_terminal_with_history(dims.cols, dims.rows);
    let mut server = ScreenDiffEngine::new(dims);
    let mut decoder = ClientScreenDecoder::new(dims);

    // Initial prompt.
    server.feed_pty_output(b"@papa:~$ ");
    let out0 = decoder
        .decode_bytes(&server.render_motion_frame().unwrap().encode())
        .unwrap();
    assert_no_primary_clear_or_abs_cup(&out0, "prompt before seq");
    local_tty.feed(&out0);

    // Feed `seq 1 100` in mixed bursts (single lines, 10-line bursts, and a big 50-line burst
    // exceeding the 20-row viewport height in a single coalesced frame!).
    server.feed_pty_output(b"seq 1 100\r\n");
    expected_lines.push("@papa:~$ seq 1 100".to_owned());
    let out_cmd = decoder
        .decode_bytes(&server.render_motion_frame().unwrap().encode())
        .unwrap();
    assert_no_primary_clear_or_abs_cup(&out_cmd, "seq cmd echo");
    local_tty.feed(&out_cmd);

    let bursts = [(1..=5), (6..=15), (16..=45), (46..=95), (96..=100)];
    for range in bursts {
        let mut chunk = String::new();
        for n in range {
            let line = format!("seq-line-{n:03}");
            let _ = write!(chunk, "{line}\r\n");
            expected_lines.push(line);
        }
        server.feed_pty_output(chunk.as_bytes());
        let mf = server.render_motion_frame().expect("seq burst frame");
        assert!(
            mf.block_copies.is_empty(),
            "primary-screen natural scrolling must NOT emit viewport BlockCopyOps"
        );
        let out = decoder.decode_bytes(&mf.encode()).unwrap();
        assert_no_primary_clear_or_abs_cup(&out, "seq burst");
        local_tty.feed(&out);
        assert_eq!(server.mirror().snapshot(), *decoder.snapshot());
    }

    server.feed_pty_output(b"@papa:~$ ");
    expected_lines.push("@papa:~$".to_owned());
    let out_end = decoder
        .decode_bytes(&server.render_motion_frame().unwrap().encode())
        .unwrap();
    assert_no_primary_clear_or_abs_cup(&out_end, "post-seq prompt");
    local_tty.feed(&out_end);
    assert_eq!(server.mirror().snapshot(), *decoder.snapshot());

    let actual = full_terminal_transcript(&local_tty);
    assert_eq!(
        actual, expected_lines,
        "every single pre-SSH line + seq-line-001..=100 must exist in local scrollback + viewport with zero gaps"
    );
}

#[test]
fn inline_cr_progress_and_multiline_cuu_updates_preserve_pre_ssh_history() {
    let dims = size(100, 24);
    let (mut local_tty, mut expected_lines) = seed_local_terminal_with_history(dims.cols, dims.rows);
    let mut server = ScreenDiffEngine::new(dims);
    let mut decoder = ClientScreenDecoder::new(dims);

    // Single-line `\r` progress bar updates.
    server.feed_pty_output(b"@papa:~$ cargo build\r\n");
    expected_lines.push("@papa:~$ cargo build".to_owned());
    local_tty.feed(
        &decoder
            .decode_bytes(&server.render_motion_frame().unwrap().encode())
            .unwrap(),
    );

    for pct in [10, 35, 70, 100] {
        server.feed_pty_output(format!("\rCompiling oxssh [{pct:3}%]\x1b[K").as_bytes());
        let out = decoder
            .decode_bytes(&server.render_motion_frame().unwrap().encode())
            .unwrap();
        assert_no_primary_clear_or_abs_cup(&out, "inline CR progress");
        local_tty.feed(&out);
        assert_eq!(server.mirror().snapshot(), *decoder.snapshot());
    }
    expected_lines.push("Compiling oxssh [100%]".to_owned());

    // Multi-line inline progress block (like `nix` / `cargo`) using `CUU` (`\x1b[2A`) + `\x1b[K`.
    server.feed_pty_output(b"\r\n[1/2] fetching crate-a 0%\r\n[2/2] fetching crate-b 0%");
    let out_m1 = decoder
        .decode_bytes(&server.render_motion_frame().unwrap().encode())
        .unwrap();
    assert_no_primary_clear_or_abs_cup(&out_m1, "multiline inline init");
    local_tty.feed(&out_m1);

    server.feed_pty_output(
        b"\x1b[1A\r[1/2] fetching crate-a 100% done\x1b[K\r\n[2/2] fetching crate-b 100% done\x1b[K\r\n@papa:~$ ",
    );
    let out_m2 = decoder
        .decode_bytes(&server.render_motion_frame().unwrap().encode())
        .unwrap();
    assert_no_primary_clear_or_abs_cup(&out_m2, "multiline CUU update");
    local_tty.feed(&out_m2);
    assert_eq!(server.mirror().snapshot(), *decoder.snapshot());

    expected_lines.extend([
        "[1/2] fetching crate-a 100% done".to_owned(),
        "[2/2] fetching crate-b 100% done".to_owned(),
        "@papa:~$".to_owned(),
    ]);

    assert_eq!(full_terminal_transcript(&local_tty), expected_lines);
}

#[test]
fn alt_screen_btop_enter_diff_and_exit_preserves_primary_and_scrollback_100_percent() {
    let dims = size(100, 24);
    let (mut local_tty, mut expected_lines) = seed_local_terminal_with_history(dims.cols, dims.rows);
    let mut server = ScreenDiffEngine::new(dims);
    let mut decoder = ClientScreenDecoder::new(dims);

    // Primary shell output before launching btop.
    server.feed_pty_output(b"@\x1b[32;1mpapa\x1b[0m:~$ echo hello\r\nhello\r\n@\x1b[32;1mpapa\x1b[0m:~$ btop\r\n");
    expected_lines.extend([
        "@papa:~$ echo hello".to_owned(),
        "hello".to_owned(),
        "@papa:~$ btop".to_owned(),
    ]);
    let out1 = decoder
        .decode_bytes(&server.render_motion_frame().unwrap().encode())
        .unwrap();
    assert_no_primary_clear_or_abs_cup(&out1, "pre-btop primary");
    local_tty.feed(&out1);
    let scrollback_before_btop = local_tty.scrollback_lines(usize::MAX);

    // Enter alt-screen (`btop`) and run multiple frames with full 2D viewport motion diffing!
    server.feed_pty_output(
        b"\x1b[?1049h\x1b[?25l\x1b[1;1H\x1b[36m=== btop frame 1 ===\x1b[0m\x1b[10;5HCPU: 12%",
    );
    let out_alt1 = decoder
        .decode_bytes(&server.render_motion_frame().unwrap().encode())
        .unwrap();
    local_tty.feed(&out_alt1);
    assert!(local_tty.is_alt_screen());
    assert_eq!(server.mirror().snapshot(), local_tty.snapshot());

    server.feed_pty_output(b"\x1b[10;10H88%");
    let out_alt2 = decoder
        .decode_bytes(&server.render_motion_frame().unwrap().encode())
        .unwrap();
    local_tty.feed(&out_alt2);
    assert_eq!(server.mirror().snapshot(), local_tty.snapshot());

    // Leave alt-screen (`\x1b[?1049l`) and print next prompt on primary screen.
    server.feed_pty_output(b"\x1b[?25h\x1b[?1049l@\x1b[32;1mpapa\x1b[0m:~$ ");
    expected_lines.push("@papa:~$".to_owned());
    let out_back = decoder
        .decode_bytes(&server.render_motion_frame().unwrap().encode())
        .unwrap();
    assert_no_primary_clear_or_abs_cup(&out_back, "exit btop back to primary");
    local_tty.feed(&out_back);

    assert!(!local_tty.is_alt_screen());
    assert_eq!(server.mirror().snapshot(), *decoder.snapshot());
    assert_eq!(local_tty.scrollback_lines(usize::MAX), scrollback_before_btop);
    assert_eq!(full_terminal_transcript(&local_tty), expected_lines);
    let snap = local_tty.snapshot();
    assert_eq!(snap.cell(1, snap.cursor.row).unwrap().style.fg, TermColor::Named(2));
    assert!(snap.cell(1, snap.cursor.row).unwrap().style.bold);
}

#[test]
fn explicit_remote_clear_is_respected_and_subsequent_output_stays_clean() {
    let dims = size(80, 20);
    let (mut local_tty, _) = seed_local_terminal_with_history(dims.cols, dims.rows);
    let mut server = ScreenDiffEngine::new(dims);
    let mut decoder = ClientScreenDecoder::new(dims);

    server.feed_pty_output(b"@papa:~$ clear\r\n");
    local_tty.feed(
        &decoder
            .decode_bytes(&server.render_motion_frame().unwrap().encode())
            .unwrap(),
    );

    // Remote `clear` emits `\x1b[H\x1b[2J` (or `\x1b[2J\x1b[H`) followed by fresh prompt.
    server.feed_pty_output(b"\x1b[H\x1b[2J@papa:~$ ");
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
    assert_eq!(local_tty.snapshot().row_text(0), "@papa:~$");
    assert_eq!(local_tty.snapshot().cursor.row, 0);

    // Subsequent output after explicit clear continues in scroll-preserving mode (zero CUP/2J).
    server.feed_pty_output(b"echo ok\r\nok\r\n@papa:~$ ");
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
    let (mut local_tty, mut expected_lines) = seed_local_terminal_with_history(dims.cols, dims.rows);
    let mut server = ScreenDiffEngine::new(dims);
    let mut decoder = ClientScreenDecoder::new(dims);

    server.feed_pty_output(b"@papa:~$ echo one\r\none\r\n@papa:~$ ");
    expected_lines.extend([
        "@papa:~$ echo one".to_owned(),
        "one".to_owned(),
        "@papa:~$".to_owned(),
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
    server.feed_pty_output(b"echo two\r\ntwo\r\n@papa:~$ ");
    expected_lines.pop();
    expected_lines.extend([
        "@papa:~$ echo two".to_owned(),
        "two".to_owned(),
        "@papa:~$".to_owned(),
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
    let out_reattach = fresh_decoder.decode_bytes(&reattach_frame.encode()).unwrap();
    assert_no_primary_clear_or_abs_cup(&out_reattach, "persist reattach full_resync");
    fresh_local.feed(&out_reattach);
    assert_eq!(server.mirror().snapshot(), *fresh_decoder.snapshot());
    fresh_expected.extend([
        "@papa:~$ echo one".to_owned(),
        "one".to_owned(),
        "@papa:~$ echo two".to_owned(),
        "two".to_owned(),
        "@papa:~$".to_owned(),
    ]);
    assert_eq!(full_terminal_transcript(&fresh_local), fresh_expected);
}

#[test]
fn pure_ansi_render_diff_also_preserves_scrollback_and_negative_history() {
    let dims = size(80, 12);
    let (mut local_tty, mut expected_lines) = seed_local_terminal_with_history(dims.cols, dims.rows);
    let mut engine = ScreenDiffEngine::new(dims);

    engine.feed_pty_output(b"@papa:~$ seq 1 30\r\n");
    expected_lines.push("@papa:~$ seq 1 30".to_owned());
    let d1 = engine.render_diff().unwrap();
    assert_no_primary_clear_or_abs_cup(&d1, "render_diff cmd");
    local_tty.feed(&d1);

    let mut batch = String::new();
    for i in 1..=30 {
        let line = format!("row-{i:02}");
        let _ = write!(batch, "{line}\r\n");
        expected_lines.push(line);
    }
    batch.push_str("@papa:~$ ");
    expected_lines.push("@papa:~$".to_owned());
    engine.feed_pty_output(batch.as_bytes());
    let d2 = engine.render_diff().unwrap();
    assert_no_primary_clear_or_abs_cup(&d2, "render_diff seq 1..30");
    local_tty.feed(&d2);

    assert_eq!(full_terminal_transcript(&local_tty), expected_lines);
}
