use super::*;

#[test]
fn rightmost_column_and_bottom_right_corner_never_scroll_client() {
    let dims = size(10, 4);
    let mut engine = ScreenDiffEngine::new(dims);
    let mut client = TerminalMirror::new(dims);

    // Fill every single cell including (9, 3) bottom-right corner without scrolling!
    engine.feed_pty_output(
        b"\x1b[1;1H0123456789\x1b[2;1Habcdefghij\x1b[3;1HABCDEFGHIJ\x1b[4;1H!@#$%^&*()",
    );
    let diff = engine.render_diff().expect("full box diff");
    client.feed(&diff);
    assert_snapshots_equal(&engine.mirror().snapshot(), &client.snapshot());

    // Also test wide glyph at cols-2..cols-1 on the bottom row!
    engine.feed_pty_output("\x1b[4;9H漢".as_bytes());
    let diff2 = engine.render_diff().expect("bottom-right wide diff");
    client.feed(&diff2);
    assert_snapshots_equal(&engine.mirror().snapshot(), &client.snapshot());
}

#[test]
fn flood_500_full_screen_redraws_compresses_over_99_percent() {
    let dims = size(80, 24);
    let mut engine = ScreenDiffEngine::new(dims);
    let mut client = TerminalMirror::new(dims);

    // Feed 500 full-screen colored redraws (~1 MB raw ANSI).
    for frame in 0..500u32 {
        let mut raw = String::with_capacity(2400);
        raw.push_str("\x1b[H");
        for row in 0..24u32 {
            let color = 31 + ((frame + row) % 7);
            let _ = write!(
                raw,
                "\x1b[{color}mFrame {frame:04} Row {row:02}: {:0<54}\x1b[0m",
                frame * 31 + row
            );
            if row < 23 {
                raw.push_str("\r\n");
            }
        }
        engine.feed_pty_output(raw.as_bytes());
    }

    assert!(
        engine.raw_bytes_in() > 900_000,
        "expected ~1MB raw ANSI input, got {}",
        engine.raw_bytes_in()
    );

    let diff = engine.render_diff().expect("final collapsed frame");
    assert!(
        diff.len() < 5_000,
        "expected < 5 KB collapsed diff (99%+ reduction), got {} bytes",
        diff.len()
    );
    assert!(
        engine.compression_ratio() > 180.0,
        "expected >180x compression ratio, got {:.1}x",
        engine.compression_ratio()
    );

    client.feed(&diff);
    assert_snapshots_equal(&engine.mirror().snapshot(), &client.snapshot());
}

#[test]
fn full_resync_recovers_viewport_and_scrollback() {
    let dims = size(40, 6);
    let mut engine = ScreenDiffEngine::new(dims);

    for i in 1..=20 {
        engine.feed_pty_output(format!("history-line-{i:02}\r\n").as_bytes());
    }
    engine.feed_pty_output(b"\x1b[1;32muser@host\x1b[0m:~$ ");

    let resync = engine.render_full_resync(10);

    // Fresh client connects from scratch and consumes only the resync bytes.
    let mut reconnected = TerminalMirror::new(dims);
    reconnected.feed(&resync);

    assert_snapshots_equal(&engine.mirror().snapshot(), &reconnected.snapshot());
    assert_eq!(
        reconnected.scrollback_lines(10),
        engine.mirror().scrollback_lines(10),
        "reconnected client must recover scrollback history lines"
    );
}

#[test]
fn resize_triggers_clean_repaint_matching_new_dimensions() {
    let mut engine = ScreenDiffEngine::new(size(40, 10));
    let mut client = TerminalMirror::new(size(40, 10));

    engine.feed_pty_output(b"Hello before resize\r\nSecond line");
    let d1 = engine.render_diff().unwrap();
    client.feed(&d1);
    assert_snapshots_equal(&engine.mirror().snapshot(), &client.snapshot());

    let new_dims = size(25, 6);
    engine.resize(new_dims);
    client.resize(new_dims);
    engine.feed_pty_output(b"\x1b[1;1HAfter resize 25x6\x1b[K");
    let d2 = engine.render_diff().unwrap();
    client.feed(&d2);
    assert_snapshots_equal(&engine.mirror().snapshot(), &client.snapshot());
}

#[test]
fn synchronized_output_can_be_disabled() {
    let dims = size(20, 4);
    let mut engine = ScreenDiffEngine::new(dims).with_synchronized_output(false);
    let mut client = TerminalMirror::new(dims);

    engine.feed_pty_output(b"Hello World!");
    let diff = engine.render_diff().unwrap();
    assert!(!diff.starts_with(SYNC_OUTPUT_BEGIN));
    assert!(!diff.ends_with(SYNC_OUTPUT_END));

    client.feed(&diff);
    assert_snapshots_equal(&engine.mirror().snapshot(), &client.snapshot());
}
