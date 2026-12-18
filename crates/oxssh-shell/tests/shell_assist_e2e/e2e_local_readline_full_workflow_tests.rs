use super::*;

/// 6. `LocalReadline`: Up/Down history with draft preservation, `Ctrl-R` incremental
///    search + cycling + `Ctrl-G` cancel, `Tab` common-prefix + double-`Tab` menu,
///    `Ctrl-A`/`Ctrl-E`/`Ctrl-W`/`Ctrl-U`/`Ctrl-K`/`Ctrl-Y`/`Alt-.`/`Ctrl-_` editing,
///    and automatic suspension in alt-screen or password mode.
#[test]
fn e2e_local_readline_full_workflow_and_safety_suspension() {
    let mut rl = LocalReadline::new(LocalReadlineConfig {
        enabled: true,
        term_cols: 80,
        ..LocalReadlineConfig::default()
    });
    // Must stay suspended until server confirms shell assist is active!
    assert_eq!(
        rl.suspend_reason(),
        Some(ReadlineSuspendReason::ServerNotActive)
    );
    assert!(!rl.handle_input(b"x").handled);

    rl.set_server_confirmed(true);
    assert!(rl.is_active());

    // Apply server history and completion updates.
    rl.apply_server_message(&AnsiExtMessage::HistorySync {
        epoch: 1,
        total_available: 4,
        entries: vec![
            "docker build -t app .".into(),
            "git commit -m initial".into(),
            "cargo test --workspace".into(),
            "git checkout main".into(),
        ],
        incremental: false,
    });
    rl.apply_server_message(&AnsiExtMessage::CompletionCacheUpdate {
        prefix: "git ".into(),
        level: 1,
        is_filepath: false,
        candidates: vec![
            CompletionCandidate::new("checkout"),
            CompletionCandidate::new("cherry-pick"),
            CompletionCandidate::new("commit"),
        ],
        exhausted: false,
    });

    // Up/Down history with draft preservation.
    rl.handle_input(b"partial cmd");
    rl.handle_input(b"\x1b[A");
    assert_eq!(rl.line(), "git checkout main");
    rl.handle_input(b"\x1b[A");
    assert_eq!(rl.line(), "cargo test --workspace");
    rl.handle_input(b"\x1b[B");
    assert_eq!(rl.line(), "git checkout main");
    rl.handle_input(b"\x1b[B");
    assert_eq!(rl.line(), "partial cmd");

    // Ctrl-R incremental search + cycling + Ctrl-G cancel restores draft.
    let s1 = rl.handle_input(b"\x12git");
    assert!(
        String::from_utf8_lossy(&s1.local_render)
            .contains("(reverse-i-search)'git': git checkout main")
    );
    let s2 = rl.handle_input(b"\x12");
    assert!(String::from_utf8_lossy(&s2.local_render).contains("git commit -m initial"));
    rl.handle_input(b"\x07"); // Ctrl-G cancels
    assert_eq!(rl.line(), "partial cmd");

    // Editing shortcuts: Ctrl-U, Tab common-prefix, double-Tab menu.
    rl.handle_input(b"\x15git ch");
    rl.handle_input(b"\t");
    assert_eq!(rl.line(), "git che");
    let double_tab = rl.handle_input(b"\t");
    let menu_text = String::from_utf8_lossy(&double_tab.local_render);
    assert!(menu_text.contains("checkout"));
    assert!(menu_text.contains("cherry-pick"));

    // Ctrl-A, Ctrl-E, Ctrl-W, Ctrl-K, Ctrl-Y, Alt-., Ctrl-_.
    rl.handle_input(b"\x15alpha beta gamma");
    rl.handle_input(b"\x17"); // kill "gamma"
    assert_eq!(rl.line(), "alpha beta ");
    rl.handle_input(b"\x01"); // Ctrl-A
    assert_eq!(rl.cursor(), 0);
    rl.handle_input(b"\x19"); // Ctrl-Y yanks "gamma" at start
    assert_eq!(rl.line(), "gammaalpha beta ");
    rl.handle_input(b"\x1F"); // Ctrl-_ undoes yank
    assert_eq!(rl.line(), "alpha beta ");
    rl.handle_input(b"\x1bf\x0B"); // Alt-F past "alpha", Ctrl-K kills " beta "
    assert_eq!(rl.line(), "alpha");
    rl.handle_input(b"\x05 \x1b."); // Ctrl-E, space, Alt-. inserts "main" (last arg of newest history)
    assert_eq!(rl.line(), "alpha main");

    // Enter commits authoritative wire bytes.
    let commit = rl.handle_input(b"\r");
    assert_eq!(commit.wire_bytes, b"\x15alpha main\r");
    assert_eq!(rl.line(), "");

    // Automatic suspension via ScreenSnapshot: alt-screen and password prompt.
    let mut remote_term = TerminalMirror::new(win_size(80, 24));
    remote_term.feed(b"\x1b[?1049hvim buffer");
    rl.sync_from_snapshot(&remote_term.snapshot());
    assert_eq!(rl.suspend_reason(), Some(ReadlineSuspendReason::AltScreen));
    let raw_vim = rl.handle_input(b":wq\r");
    assert!(!raw_vim.handled);
    assert_eq!(raw_vim.wire_bytes, b":wq\r");

    remote_term.feed(b"\x1b[?1049l\r\x1b[2K[sudo] password for alice: ");
    rl.sync_from_snapshot(&remote_term.snapshot());
    assert_eq!(
        rl.suspend_reason(),
        Some(ReadlineSuspendReason::PasswordOrNoEcho)
    );
    let raw_pw = rl.handle_input(b"hunter2");
    assert!(!raw_pw.handled);
    assert_eq!(raw_pw.wire_bytes, b"hunter2");
    assert!(raw_pw.local_render.is_empty());

    // Normal shell prompt resumes local readline cleanly.
    remote_term.feed(b"\r\x1b[2Kalice@box:~$ ");
    rl.sync_from_snapshot(&remote_term.snapshot());
    assert!(rl.is_active());
    let resumed = rl.handle_input(b"ls");
    assert!(resumed.handled);
    assert_eq!(rl.line(), "ls");
}
