use super::*;

fn win_size(cols: u32, rows: u32) -> WindowSize {
    WindowSize {
        cols,
        rows,
        pixel_width: 0,
        pixel_height: 0,
    }
}

#[test]
fn filepath_heuristics_distinguish_subcommands_from_paths() {
    let git_subcommands: Vec<_> = [
        "add", "branch", "checkout", "commit", "diff", "fetch", "log", "merge", "pull", "push",
        "rebase", "status",
    ]
    .into_iter()
    .map(CompletionCandidate::new)
    .collect();
    assert!(!looks_like_filepath_list(&git_subcommands));

    let files: Vec<_> = ["src/", "Cargo.toml", "README.md", "tests/"]
        .into_iter()
        .map(CompletionCandidate::new)
        .collect();
    assert!(looks_like_filepath_list(&files));

    let relative_files: Vec<_> = ["./src/lib.rs", "./src/probe.rs"]
        .into_iter()
        .map(CompletionCandidate::new)
        .collect();
    assert!(looks_like_filepath_list(&relative_files));

    assert!(looks_like_filepath_token("./src/"));
    assert!(looks_like_filepath_token("../foo"));
    assert!(looks_like_filepath_token("~/docs"));
    assert!(looks_like_filepath_token("/etc/hosts"));
    assert!(!looks_like_filepath_token("commit"));
}

#[test]
fn prompt_inspection_blocks_password_alt_screen_and_repl() {
    let mut m = TerminalMirror::new(win_size(80, 24));
    m.feed(b"user@host:~$ ");
    let ok = inspect_prompt(&m.snapshot());
    assert!(ok.safe_to_probe);
    assert_eq!(ok.detected_shell_hint, ShellKind::Bash);

    let mut pw = TerminalMirror::new(win_size(80, 24));
    pw.feed(b"[sudo] password for alice: ");
    let pw_info = inspect_prompt(&pw.snapshot());
    assert!(!pw_info.safe_to_probe);
    assert!(pw_info.is_password_like);

    let mut alt = TerminalMirror::new(win_size(80, 24));
    alt.feed(b"\x1b[?1049huser@host:~$ ");
    assert!(!inspect_prompt(&alt.snapshot()).safe_to_probe);

    let mut py = TerminalMirror::new(win_size(80, 24));
    py.feed(b">>> ");
    assert!(!inspect_prompt(&py.snapshot()).safe_to_probe);
}

#[test]
fn disabled_prober_never_writes_to_pty() {
    let mut m = TerminalMirror::new(win_size(80, 24));
    m.feed(b"user@host:~$ ");
    let mut prober = PtyShellProber::new(ProbeConfig::default(), false);
    assert!(prober.begin_initial_probe(&m, 0).is_empty());
    prober.enqueue_prefetch(PrefetchHint::Subcommands {
        program: "git".into(),
        subcommand: None,
        prefix: "git ".into(),
        level: 1,
    });
    assert!(prober.pump_next_probe(&m).is_empty());
}

#[test]
fn reject_unsafe_probe_input_and_mismatched_inline_prefix() {
    let mut prober = PtyShellProber::new(ProbeConfig::default(), true);
    for prefix in ["bad\r", "bad\t", "bad\x03", "bad\x1b", "bad\u{009b}"] {
        prober.enqueue_prefetch(PrefetchHint::FilePath {
            prefix: prefix.into(),
            token: "file".into(),
        });
    }
    assert!(prober.completion_queue.is_empty());
    prober.record_history_entry(" private");
    assert!(prober.history().is_empty());

    let mut mirror = TerminalMirror::new(win_size(80, 24));
    mirror.feed(b"$ ");
    let before = mirror.snapshot();
    mirror.feed("git界".as_bytes());
    assert!(parse_tab_completion_output(&before, &mirror.snapshot(), "$ ", "git ").is_empty());
}

#[test]
fn fast_up_arrow_history_harvest_and_slow_abort() {
    // Fast PTY (< 20ms per step) harvests full history in chronological order.
    let mut mirror = TerminalMirror::new(win_size(80, 24));
    mirror.feed(b"user@host:~$ ");
    let mut prober = PtyShellProber::new(ProbeConfig::default(), true);

    let a0 = prober.begin_initial_probe(&mirror, 100);
    assert_eq!(a0, vec![ProbeAction::WritePty(b"\x1b[A".to_vec())]);

    // Simulate Bash walking back through 3 commands: newest -> oldest, then sticking on oldest.
    let steps = ["cargo test", "git status", "ls -la", "ls -la"];
    let mut t = 100u64;
    let mut synced = None;
    for recalled in steps {
        t += 4; // 4ms RTT (< 20ms)
        mirror.feed(format!("\r\x1b[2Kuser@host:~$ {recalled}").as_bytes());
        let acts = prober.on_pty_settled(&mirror, t);
        for act in acts {
            if let ProbeAction::EmitMessage(AnsiExtMessage::HistorySync { entries, .. }) = act {
                synced = Some(entries);
            }
        }
    }
    assert_eq!(
        synced,
        Some(vec![
            "ls -la".to_owned(),
            "git status".to_owned(),
            "cargo test".to_owned(),
        ])
    );

    // Slow PTY (> 40ms) aborts immediately and restores history pointer + clears line.
    let mut slow_mirror = TerminalMirror::new(win_size(80, 24));
    slow_mirror.feed(b"user@host:~$ ");
    let mut slow_prober = PtyShellProber::new(ProbeConfig::default(), true);
    assert!(
        !slow_prober
            .begin_initial_probe(&slow_mirror, 1000)
            .is_empty()
    );
    slow_mirror.feed(b"\r\x1b[2Kuser@host:~$ cargo test");
    let acts = slow_prober.on_pty_settled(&slow_mirror, 1060);
    assert!(acts.contains(&ProbeAction::WritePty(b"\x1b>\x15".to_vec())));
    assert!(acts.contains(&ProbeAction::ProbeAbortedSlow { rtt_ms: 60 }));
    assert!(!slow_prober.is_probing());

    // Fast PTY reply (2ms) followed by 35ms settle window must measure 2ms RTT, NOT 37ms!
    let mut rtt_mirror = TerminalMirror::new(win_size(80, 24));
    rtt_mirror.feed(b"user@host:~$ ");
    let mut rtt_prober = PtyShellProber::new(ProbeConfig::default(), true);
    assert!(!rtt_prober.begin_initial_probe(&rtt_mirror, 500).is_empty());
    rtt_prober.note_pty_output(502);
    rtt_mirror.feed(b"\r\x1b[2Kuser@host:~$ ls");
    let rtt_acts = rtt_prober.on_pty_settled(&rtt_mirror, 550);
    assert_eq!(rtt_prober.first_probe_rtt_ms(), Some(2));
    assert!(
        !rtt_acts
            .iter()
            .any(|a| matches!(a, ProbeAction::ProbeAbortedSlow { .. }))
    );
}

#[test]
fn user_input_yields_immediately() {
    let mut mirror = TerminalMirror::new(win_size(80, 24));
    mirror.feed(b"user@host:~$ ");
    let mut prober = PtyShellProber::new(ProbeConfig::default(), true);
    let _ = prober.begin_initial_probe(&mirror, 10);
    assert!(prober.is_probing());

    let yield_acts = prober.on_user_input();
    assert!(!prober.is_probing());
    assert!(yield_acts.contains(&ProbeAction::YieldedToUser));
    assert!(yield_acts.contains(&ProbeAction::WritePty(b"\x1b>\x15".to_vec())));
}
