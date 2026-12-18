use super::*;

/// 8. Command inventory (`a`..`z` double-tab), top-10 command ranking, and
///    slow-PTY history command fallback (` history <N>` with sentinels).
#[test]
fn e2e_prober_command_inventory_and_slow_history_fallback() {
    let mut comp_table = BTreeMap::new();
    comp_table.insert(
        "c".to_owned(),
        vec!["cargo".into(), "cat".into(), "cd".into(), "cp".into()],
    );
    comp_table.insert("g".to_owned(), vec!["git".into(), "grep".into()]);

    let mut sim = SimulatedBashPty::new(
        vec![
            "cargo test".into(),
            "cargo clippy".into(),
            "git status".into(),
        ],
        comp_table,
    );

    let mut prober = PtyShellProber::new(ProbeConfig::default(), true);
    // Run a..z inventory probing.
    prober.enqueue_command_inventory();
    let mut now = 10u64;
    for _ in 0..30 {
        let pump = prober.pump_next_probe(&sim.mirror);
        if pump.is_empty() {
            break;
        }
        for act in pump {
            if let ProbeAction::WritePty(b) = act {
                sim.feed_input(&b);
            }
        }
        now += 2;
        for act in prober.on_pty_settled(&sim.mirror, now) {
            if let ProbeAction::WritePty(b) = act {
                sim.feed_input(&b);
            }
        }
    }
    assert!(prober.command_inventory().contains("cargo"));
    assert!(prober.command_inventory().contains("git"));
    assert!(prober.command_inventory().contains("grep"));

    let ranked_c = prober.rank_likely_commands("c");
    assert!(ranked_c.contains(&"cargo".to_owned()));
    assert!(ranked_c.len() <= 10);

    // Slow PTY with `allow_history_command_fallback = true` falls back to sentinel-wrapped history.
    let mut fb_mirror = TerminalMirror::new(win_size(100, 30));
    fb_mirror.feed(b"alice@box:~$ ");
    let mut fb_prober = PtyShellProber::new(
        ProbeConfig {
            allow_history_command_fallback: true,
            max_step_latency_ms: 10,
            ..ProbeConfig::default()
        },
        true,
    );
    let _ = fb_prober.begin_initial_probe(&fb_mirror, 100);
    fb_mirror.feed(b"\r\x1b[2Kalice@box:~$ old");
    let acts = fb_prober.on_pty_settled(&fb_mirror, 150); // 50ms > 10ms
    assert!(acts.contains(&ProbeAction::ProbeAbortedSlow { rtt_ms: 50 }));
    let fallback_cmd = acts
        .iter()
        .find_map(|a| match a {
            ProbeAction::WritePty(b) if b.starts_with(b" printf '__OXH_B_") => {
                Some(String::from_utf8_lossy(b).into_owned())
            }
            _ => None,
        })
        .expect("space-prefixed fallback history command emitted");
    assert!(fallback_cmd.contains("history 1000"));

    // Simulate shell outputting sentinel-delimited bash history.
    fb_mirror
        .feed(b"\r\n__OXH_B_1__\r\n  1  ls -la\r\n  2  git diff\r\n__OXH_E_1__\r\nalice@box:~$ ");
    let synced_acts = fb_prober.on_pty_settled(&fb_mirror, 180);
    assert!(synced_acts.iter().any(|a| matches!(
        a,
        ProbeAction::EmitMessage(AnsiExtMessage::HistorySync { entries, .. })
            if entries == &vec!["ls -la".to_owned(), "git diff".to_owned()]
    )));
}

/// 9. UTF-8 multibyte cursor editing, Ctrl-S forward search, Ctrl-D delete vs EOF,
///    Ctrl-C reset, Ctrl-L redraw, and Alt-D forward word kill.
#[test]
fn e2e_readline_utf8_and_extended_emacs_shortcuts() {
    let mut rl = LocalReadline::new(LocalReadlineConfig {
        enabled: true,
        ..LocalReadlineConfig::default()
    });
    rl.set_server_confirmed(true);
    rl.sync_history(
        vec!["echo alpha".into(), "echo beta".into(), "echo gamma".into()],
        false,
    );

    // UTF-8 safe editing.
    rl.handle_input("echo café🚀".as_bytes());
    assert_eq!(rl.line(), "echo café🚀");
    assert_eq!(rl.cursor(), 10);
    rl.handle_input(b"\x7F"); // Backspace deletes '🚀' cleanly without invalid UTF-8
    assert_eq!(rl.line(), "echo café");
    rl.handle_input(b"\x01\x1bf\x1bd"); // Ctrl-A, Alt-F (after "echo"), Alt-D kills " café"
    assert_eq!(rl.line(), "echo");

    // Ctrl-A + Ctrl-D deletes forward char 'e'; Ctrl-C resets line and forwards 0x03.
    rl.handle_input(b"\x01\x04");
    assert_eq!(rl.line(), "cho");
    let sigint = rl.handle_input(b"\x03");
    assert_eq!(sigint.wire_bytes, b"\x03");
    assert_eq!(rl.line(), "");

    // Ctrl-D on empty line forwards EOF (0x04) directly.
    let eof = rl.handle_input(b"\x04");
    assert_eq!(eof.wire_bytes, b"\x04");

    // Ctrl-L emits clear screen sequence.
    let clr = rl.handle_input(b"\x0C");
    assert!(clr.local_render.starts_with(b"\x1b[2J\x1b[H"));

    // Ctrl-R -> Ctrl-R -> Ctrl-S cycles backward then forward, Esc accepts into edit buffer.
    rl.handle_input(b"\x12echo\x12\x12\x13\x1b");
    assert_eq!(rl.line(), "echo beta");
}
