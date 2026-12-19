use super::*;

/// 10. Prompt inspection and `LocalReadline` + `ClientScreenDecoder` + `LocalEchoPredictor`
///     regression for the `nixos-rebuild` -> `Done. ...` -> `@test-shell-fixture-001:~/example-repo/ ●10✚24…2⚑1$ `
///     prompt truncation bug (`ScreenDiffFrame` before `ShellAssistStatus`, stale shorter
///     `prompt_col`/`prompt_ansi` after `Enter`, and chunked prompt split after `:`).
#[test]
fn e2e_nixos_rebuild_prompt_capture_race_and_stale_geometry_regression() {
    use oxssh_shell::inspect_prompt;
    use oxssh_term::{
        ClientScreenDecoder, LocalEchoPredictor, PredictiveEchoMode, ScreenDiffEngine, TermColor,
    };

    const DONE_LINE: &[u8] = b"Done. The new configuration is /nix/store/00000000000000000000000000000000-nixos-system-test-shell-fixture-001-00.00.20000101.0000000\r\n";
    const SHORT_PS1: &[u8] = concat!(
        "\x1b]0;tester@test-shell-fixture-001: ~\x07",
        "@\x1b[32;1mtest-shell-fixture-001\x1b[0m:",
        "\x1b[34;1m~\x1b[0m$ ",
    )
    .as_bytes();
    const LONG_PS1: &[u8] = concat!(
        "\x1b]0;tester@test-shell-fixture-001: ~/example-repo\x07",
        "@\x1b[32;1mtest-shell-fixture-001\x1b[0m:",
        "\x1b[34;1m~\x1b[0m\x1b[34;1m/\x1b[0m\x1b[33;1mexample-repo/\x1b[0m\x1b[0m ",
        "\x1b[31m\u{25cf}10\x1b[0m",
        "\x1b[34m\u{271a}24\x1b[0m",
        "\x1b[36m\u{2026}2\x1b[0m",
        "\x1b[34;1m\u{2691}1\x1b[0m$ ",
    )
    .as_bytes();
    const EXPECTED_LONG: &str = "@test-shell-fixture-001:~/example-repo/ ●10✚24…2⚑1$";

    // 1. Verify `inspect_prompt` on the exact full prompt vs partial `@test-shell-fixture-001:`.
    let colon_split = LONG_PS1
        .windows(b"test-shell-fixture-001\x1b[0m:".len())
        .position(|w| w == b"test-shell-fixture-001\x1b[0m:")
        .expect("colon marker")
        + b"test-shell-fixture-001\x1b[0m:".len();

    let mut probe_mirror = TerminalMirror::new(win_size(120, 24));
    probe_mirror.feed(&LONG_PS1[..colon_split]);
    let partial_info = inspect_prompt(&probe_mirror.snapshot());
    assert!(
        !partial_info.safe_to_probe,
        "partial `@test-shell-fixture-001:` must NOT be treated as a ready prompt"
    );
    assert_eq!(partial_info.detected_shell_hint, ShellKind::Unknown);

    probe_mirror.feed(&LONG_PS1[colon_split..]);
    let full_info = inspect_prompt(&probe_mirror.snapshot());
    assert!(
        full_info.safe_to_probe,
        "full prompt `@test-shell-fixture-001:~/example-repo/ ●10✚24…2⚑1$ ` must be safe_to_probe"
    );
    assert_eq!(full_info.detected_shell_hint, ShellKind::Bash);
    assert_eq!(full_info.prompt_end_col, 52);

    // 2. End-to-end simulation across widths 80/100/120/127/128/160 with combined
    //    ScreenDiffEngine + ClientScreenDecoder + LocalEchoPredictor + LocalReadline!
    for &cols in &[80u32, 100, 120, 127, 128, 160] {
        let dims = win_size(cols, 24);
        let mut server = ScreenDiffEngine::new(dims);
        let mut decoder = ClientScreenDecoder::new(dims);
        let mut predictor = LocalEchoPredictor::new(dims).with_mode(PredictiveEchoMode::Auto);
        let mut local_tty = TerminalMirror::new(dims);
        let mut rl = LocalReadline::new(LocalReadlineConfig {
            enabled: true,
            term_cols: cols as u16,
            ..LocalReadlineConfig::default()
        });
        rl.set_server_confirmed(true);
        rl.set_screen_diff_active(true);

        let deliver_frame = |server: &mut ScreenDiffEngine,
                             decoder: &mut ClientScreenDecoder,
                             predictor: &mut LocalEchoPredictor,
                             local_tty: &mut TerminalMirror,
                             rl: &mut LocalReadline| {
            if let Some(mf) = server.render_motion_frame() {
                let rendered = decoder.decode_bytes(&mf.encode()).expect("decode frame");
                rl.sync_from_snapshot(decoder.snapshot());
                let re_overlay = if !rendered.is_empty() {
                    rl.render_overlay_after_remote_diff()
                } else {
                    Vec::new()
                };
                if !rendered.is_empty() {
                    let out = predictor.on_server_output(&rendered);
                    local_tty.feed(&out);
                }
                if !re_overlay.is_empty() {
                    let out = predictor.on_local_passthrough(&re_overlay);
                    decoder.note_local_output(&out);
                    local_tty.feed(&out);
                }
            }
        };

        // Start in `~` with shorter 27-col prompt `@test-shell-fixture-001:~$ `.
        server.feed_pty_output(SHORT_PS1);
        deliver_frame(
            &mut server,
            &mut decoder,
            &mut predictor,
            &mut local_tty,
            &mut rl,
        );
        assert!(rl.is_active());
        assert_eq!(rl.prompt_col(), Some(27));

        // User submits `cd ~/example-repo && sudo nixos-rebuild switch` + Enter.
        let typed = rl.handle_input(b"cd ~/example-repo && sudo nixos-rebuild switch");
        let out = predictor.on_local_passthrough(&typed.local_render);
        decoder.note_local_output(&out);
        local_tty.feed(&out);

        let enter = rl.handle_input(b"\r");
        let out = predictor.on_local_passthrough(&enter.local_render);
        decoder.note_local_output(&out);
        local_tty.feed(&out);
        // Enter MUST invalidate stale shorter prompt geometry and wait for next ready prompt!
        assert_eq!(rl.prompt_col(), None);
        assert!(
            !rl.is_active(),
            "must suspend after Enter until next ready prompt snapshot"
        );

        // Remote echoes command, suspends host shell while nixos-rebuild runs, prints `Done. ...`.
        server.feed_pty_output(b"cd ~/example-repo && sudo nixos-rebuild switch\r\n");
        server.feed_pty_output(DONE_LINE);
        deliver_frame(
            &mut server,
            &mut decoder,
            &mut predictor,
            &mut local_tty,
            &mut rl,
        );
        rl.apply_server_message(&AnsiExtMessage::ShellAssistStatus {
            active: false,
            shell: ShellKind::Unknown,
        });
        assert!(!rl.is_active());

        // Partial prompt `@test-shell-fixture-001:` arrives BEFORE the rest of the prompt AND
        // BEFORE `ShellAssistStatus { active: true }`.
        server.feed_pty_output(b"\x1b[?2004h");
        server.feed_pty_output(&LONG_PS1[..colon_split]);
        deliver_frame(
            &mut server,
            &mut decoder,
            &mut predictor,
            &mut local_tty,
            &mut rl,
        );
        assert_eq!(rl.prompt_col(), None);
        assert!(!rl.is_active());

        // Second half `~/example-repo/ ●10✚24…2⚑1$ ` arrives BEFORE `ShellAssistStatus { active: true }`!
        server.feed_pty_output(&LONG_PS1[colon_split..]);
        deliver_frame(
            &mut server,
            &mut decoder,
            &mut predictor,
            &mut local_tty,
            &mut rl,
        );
        // MUST capture the new 52-col prompt even though `host_shell_active` is still `false`!
        assert_eq!(rl.prompt_col(), Some(52));
        assert_eq!(
            local_tty
                .snapshot()
                .row_text(local_tty.snapshot().cursor.row),
            EXPECTED_LONG,
            "full prompt must be visible immediately at cols={cols}"
        );

        // Now `ShellAssistStatus { active: true }` arrives late!
        rl.apply_server_message(&AnsiExtMessage::ShellAssistStatus {
            active: true,
            shell: ShellKind::Bash,
        });
        assert!(rl.is_active());
        assert_eq!(rl.prompt_col(), Some(52));

        // User types `ls` -> MUST preserve ALL 53 prompt columns and colors (never erase after col 24/27)!
        let ls = rl.handle_input(b"ls");
        let out = predictor.on_local_passthrough(&ls.local_render);
        decoder.note_local_output(&out);
        local_tty.feed(&out);

        let snap = local_tty.snapshot();
        let prow = snap.cursor.row;
        assert_eq!(
            snap.row_text(prow),
            format!("{EXPECTED_LONG} ls"),
            "typing after late ShellAssistStatus must never truncate prompt at cols={cols}"
        );
        assert_eq!(snap.cell(24, prow).unwrap().ch, '~');
        assert_eq!(snap.cell(24, prow).unwrap().style.fg, TermColor::Named(4));
        assert_eq!(snap.cell(26, prow).unwrap().ch, 'e');
        assert_eq!(snap.cell(26, prow).unwrap().style.fg, TermColor::Named(3));
    }
}
