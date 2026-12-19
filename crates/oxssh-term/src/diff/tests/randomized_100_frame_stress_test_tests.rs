use super::*;

#[test]
fn randomized_100_frame_stress_test_colors_wide_cjk_clears_and_alt_screen() {
    // Deterministic xorshift64 PRNG so failures are 100% reproducible.
    let mut seed: u64 = 0x005E_ED0F_0554_1234;
    let mut next_u64 = || -> u64 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };

    let dims = size(32, 10);
    let mut engine = ScreenDiffEngine::new(dims);
    let mut client = TerminalMirror::new(dims);

    let glyphs: &[char] = &[
        'a', 'Z', '0', ' ', '#', '@', '~', '中', '日', '韓', 'Ａ', 'λ', 'Ж',
    ];
    let shapes = ["\x1b[2 q", "\x1b[4 q", "\x1b[6 q"];

    for frame in 0..100u32 {
        let mut raw = String::new();

        // Occasionally toggle alt-screen or bracketed paste or clear screen.
        if frame % 17 == 5 {
            raw.push_str("\x1b[?1049h");
        } else if frame % 17 == 11 {
            raw.push_str("\x1b[?1049l");
        }
        if frame % 13 == 0 {
            raw.push_str("\x1b[?2004h");
        } else if frame % 13 == 7 {
            raw.push_str("\x1b[?2004l");
        }
        if frame % 19 == 0 {
            raw.push_str("\x1b[0m\x1b[2J\x1b[H");
        }
        if frame % 11 == 0 {
            let _ = write!(raw, "\x1b]2;frame-{frame}\x07");
        }

        // Apply 1..=25 random operations per frame.
        let ops = (next_u64() % 25) + 1;
        for _ in 0..ops {
            match next_u64() % 7 {
                0..=3 => {
                    let r = (next_u64() % 10) + 1;
                    let c = (next_u64() % 32) + 1;
                    let _ = write!(raw, "\x1b[{r};{c}H");
                    // Random SGR style.
                    raw.push_str("\x1b[0");
                    if next_u64() % 3 == 0 {
                        raw.push_str(";1");
                    }
                    if next_u64() % 4 == 0 {
                        raw.push_str(";2");
                    }
                    if next_u64() % 4 == 0 {
                        raw.push_str(";3");
                    }
                    match next_u64() % 5 {
                        0 => raw.push_str(";4"),
                        1 => raw.push_str(";4:2"),
                        2 => raw.push_str(";4:3"),
                        _ => {}
                    }
                    if next_u64() % 5 == 0 {
                        raw.push_str(";7");
                    }
                    if next_u64() % 6 == 0 {
                        raw.push_str(";8");
                    }
                    if next_u64() % 5 == 0 {
                        raw.push_str(";9");
                    }
                    match next_u64() % 4 {
                        0 => {}
                        1 => {
                            let n = (next_u64() % 16) as u8;
                            let code = if n < 8 { 30 + n } else { 90 + (n - 8) };
                            let _ = write!(raw, ";{code}");
                        }
                        2 => {
                            let idx = (next_u64() % 256) as u8;
                            let _ = write!(raw, ";38;5;{idx}");
                        }
                        _ => {
                            let rr = (next_u64() % 256) as u8;
                            let gg = (next_u64() % 256) as u8;
                            let bb = (next_u64() % 256) as u8;
                            let _ = write!(raw, ";38;2;{rr};{gg};{bb}");
                        }
                    }
                    match next_u64() % 4 {
                        0 => {}
                        1 => {
                            let n = (next_u64() % 16) as u8;
                            let code = if n < 8 { 40 + n } else { 100 + (n - 8) };
                            let _ = write!(raw, ";{code}");
                        }
                        2 => {
                            let idx = (next_u64() % 256) as u8;
                            let _ = write!(raw, ";48;5;{idx}");
                        }
                        _ => {
                            let rr = (next_u64() % 256) as u8;
                            let gg = (next_u64() % 256) as u8;
                            let bb = (next_u64() % 256) as u8;
                            let _ = write!(raw, ";48;2;{rr};{gg};{bb}");
                        }
                    }
                    raw.push('m');

                    let count = (next_u64() % 8) + 1;
                    for _ in 0..count {
                        let ch = glyphs[(next_u64() as usize) % glyphs.len()];
                        raw.push(ch);
                    }
                }
                4 => {
                    // Erase to EOL on a random row/col with default bg.
                    let r = (next_u64() % 10) + 1;
                    let c = (next_u64() % 32) + 1;
                    let _ = write!(raw, "\x1b[0m\x1b[{r};{c}H\x1b[K");
                }
                5 => {
                    // Toggle cursor visibility and shape.
                    if next_u64() % 2 == 0 {
                        raw.push_str("\x1b[?25h");
                    } else {
                        raw.push_str("\x1b[?25l");
                    }
                    raw.push_str(shapes[(next_u64() as usize) % shapes.len()]);
                }
                _ => {
                    // Scroll via CRLF.
                    raw.push_str("\x1b[0m\r\n");
                }
            }
        }

        engine.feed_pty_output(raw.as_bytes());
        if let Some(diff) = engine.render_diff() {
            client.feed(&diff);
        }
        assert_snapshots_equal(&engine.mirror().snapshot(), &client.snapshot());
    }
}

#[test]
fn mouse_scroll_focus_keypad_and_kitty_modes_roundtrip_via_motion_codec() {
    use crate::motion::ClientScreenDecoder;

    let dims = size(100, 30);
    let mut engine = ScreenDiffEngine::new(dims);
    let mut decoder = ClientScreenDecoder::new(dims);
    let mut local_tty = TerminalMirror::new(dims);

    // Simulate a real local terminal that ALREADY had 15 lines of pre-existing output
    // before `oxssh --screen-diff yes` started!
    for i in 0..15 {
        local_tty.feed(format!("pre-existing local line {i}\r\n").as_bytes());
    }

    // Frame 1: Colored prompt on server MUST preserve pre-existing local terminal lines
    // (zero `\x1b[2J`, zero `\x1b[H`, prompt lands immediately on row 15!).
    engine.feed_pty_output(b"@\x1b[32;1mnode\x1b[0m:\x1b[34;1m~\x1b[0m$ ");
    let mf1 = engine.render_motion_frame().unwrap();
    let out1 = decoder.decode_bytes(&mf1.encode()).unwrap();
    let out1_str = String::from_utf8_lossy(&out1);
    assert!(
        !out1_str.contains("\x1b[2J"),
        "must not emit ED 2 on primary connect: {out1_str:?}"
    );
    assert!(
        !out1_str.contains("\x1b[H"),
        "must not emit CUP home on primary connect: {out1_str:?}"
    );
    local_tty.feed(&out1);
    assert_snapshots_equal(&engine.mirror().snapshot(), decoder.snapshot());
    let snap1 = local_tty.snapshot();
    for i in 0..15u16 {
        assert_eq!(snap1.row_text(i), format!("pre-existing local line {i}"));
    }
    assert_eq!(snap1.row_text(15), "@node:~$");
    assert_eq!(snap1.cursor.row, 15);
    assert_eq!(snap1.cursor.col, 9);

    // Frame 2: TUI (btop/nvim/tmux) enters alt-screen + enables SGR mouse + hover motion
    // + focus events + app cursor + app keypad + alternate scroll off!
    engine.feed_pty_output(
        b"\x1b[?1049h\x1b[?1003h\x1b[?1006h\x1b[?1004h\x1b[?1h\x1b=\x1b[?1007l\x1b[1;1HTUI Ready",
    );
    let mf2 = engine.render_motion_frame().unwrap();
    let out2 = decoder.decode_bytes(&mf2.encode()).unwrap();
    local_tty.feed(&out2);
    let snap2 = local_tty.snapshot();
    assert_snapshots_equal(&engine.mirror().snapshot(), &snap2);
    assert!(snap2.alt_screen);
    assert!(snap2.modes.mouse_motion);
    assert!(snap2.modes.sgr_mouse);
    assert!(snap2.modes.focus_in_out);
    assert!(snap2.modes.app_cursor);
    assert!(snap2.modes.app_keypad);
    assert!(!snap2.modes.alternate_scroll);

    // Frame 3: Switch from any-motion (?1003) to click-only (?1000) + disable focus.
    engine.feed_pty_output(b"\x1b[?1003l\x1b[?1000h\x1b[?1004l");
    let mf3 = engine.render_motion_frame().unwrap();
    let out3 = decoder.decode_bytes(&mf3.encode()).unwrap();
    local_tty.feed(&out3);
    let snap3 = local_tty.snapshot();
    assert_snapshots_equal(&engine.mirror().snapshot(), &snap3);
    assert!(snap3.modes.mouse_click);
    assert!(!snap3.modes.mouse_motion);
    assert!(snap3.modes.sgr_mouse);
    assert!(!snap3.modes.focus_in_out);

    // Frame 4: TUI exits back to primary shell and disables mouse modes.
    engine.feed_pty_output(b"\x1b[?1000l\x1b[?1006l\x1b[?1l\x1b>\x1b[?1007h\x1b[?1049l");
    let mf4 = engine.render_motion_frame().unwrap();
    let out4 = decoder.decode_bytes(&mf4.encode()).unwrap();
    local_tty.feed(&out4);
    assert_snapshots_equal(&engine.mirror().snapshot(), decoder.snapshot());
    let snap4 = local_tty.snapshot();
    assert!(!snap4.alt_screen);
    assert!(!snap4.modes.any_mouse());
    assert!(!snap4.modes.sgr_mouse);
    assert!(snap4.modes.alternate_scroll);
    // All 15 pre-existing local lines AND original colored prompt on row 15 remain intact!
    for i in 0..15u16 {
        assert_eq!(snap4.row_text(i), format!("pre-existing local line {i}"));
    }
    assert_eq!(snap4.row_text(15), "@node:~$");
    assert_eq!(snap4.cursor.row, 15);
    assert_eq!(snap4.cursor.col, 9);
    assert_eq!(snap4.cell(1, 15).unwrap().style.fg, TermColor::Named(2));
    assert!(snap4.cell(1, 15).unwrap().style.bold);
    assert_eq!(snap4.cell(6, 15).unwrap().style.fg, TermColor::Named(4));
    assert!(snap4.cell(6, 15).unwrap().style.bold);
}

#[test]
fn client_screen_decoder_stays_synced_across_local_readline_output() {
    use crate::motion::ClientScreenDecoder;

    let dims = size(80, 12);
    let mut engine = ScreenDiffEngine::new(dims);
    let mut decoder = ClientScreenDecoder::new(dims);
    let mut local_tty = TerminalMirror::new(dims);

    engine.feed_pty_output(b"@\x1b[32;1mnode\x1b[0m:\x1b[34;1m~\x1b[0m$ ");
    let mf1 = engine.render_motion_frame().unwrap();
    local_tty.feed(&decoder.decode_bytes(&mf1.encode()).unwrap());
    assert_snapshots_equal(&engine.mirror().snapshot(), &local_tty.snapshot());

    // Simulate LocalReadline drawing locally (typing `ls` and hitting Enter -> `\r\n`)
    // WITHOUT mutating `decoder.shadow`, only notifying `note_local_output`.
    let local_draw = b"\x1b[10G\x1b[Kls\r\n";
    local_tty.feed(local_draw);
    decoder.note_local_output(local_draw);

    // Now server echoes `ls\r\nfile1  file2\r\n@node:~$ ` and sends incremental MotionDiffFrame.
    engine.feed_pty_output(b"ls\r\nfile1  file2\r\n@\x1b[32;1mnode\x1b[0m:\x1b[34;1m~\x1b[0m$ ");
    let mf2 = engine.render_motion_frame().unwrap();
    let out2 = decoder.decode_bytes(&mf2.encode()).unwrap();
    local_tty.feed(&out2);

    // Real local terminal must converge 100% bit-exact (colors + cursor + text)!
    assert_snapshots_equal(&engine.mirror().snapshot(), &local_tty.snapshot());
    assert_eq!(
        local_tty.snapshot().cell(1, 0).unwrap().style.fg,
        TermColor::Named(2)
    );
    assert_eq!(
        local_tty.snapshot().cell(1, 2).unwrap().style.fg,
        TermColor::Named(2)
    );
}
