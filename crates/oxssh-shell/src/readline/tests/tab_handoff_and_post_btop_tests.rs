use super::*;

#[test]
fn empty_history_forwards_up_down_and_deferred_tab_auto_completes() {
    let mut rl = active_readline();
    // No history synced yet -> Up/Down MUST pass through to remote shell!
    let up = rl.handle_input(b"\x1b[A");
    assert!(!up.handled);
    assert_eq!(up.wire_bytes, b"\x1b[A");

    // Command inventory `""` completes first word, never leaks into 2nd word.
    rl.completion_cache_mut().insert(
        String::new(),
        1,
        false,
        vec![
            CompletionCandidate::new("systemctl"),
            CompletionCandidate::new("systemd-analyze"),
        ],
        false,
    );
    assert_eq!(rl.completion_cache().lookup("systemc").len(), 1);
    assert!(rl.completion_cache().lookup("ls systemc").is_empty());

    // Type `systemctl st` and press Tab before server prefetch returns -> deferred Tab!
    rl.handle_input(b"systemctl st");
    let tab = rl.handle_input(b"\t");
    assert!(tab.prefetch_hint.is_some());
    assert_eq!(rl.line(), "systemctl st");

    // Server reply arrives -> deferred Tab auto-completes immediately!
    let render = rl.apply_server_message_with_render(&AnsiExtMessage::CompletionCacheUpdate {
        prefix: "systemctl ".into(),
        level: 1,
        is_filepath: false,
        candidates: vec![CompletionCandidate::new("status")],
        exhausted: false,
    });
    assert!(!render.is_empty());
    assert_eq!(rl.line(), "systemctl status ");
}

#[test]
fn mouse_mode_suspends_readline_and_x10_mouse_passes_through_intact() {
    use oxssh_core::WindowSize;
    use oxssh_term::TerminalMirror;

    let mut rl = active_readline();
    // Even on primary screen, X10 mouse bytes (`\x1b[M` + 3 raw bytes) pass through intact!
    let x10 = b"\x1b[M !#";
    let res = rl.handle_input(x10);
    assert!(!res.handled);
    assert_eq!(res.wire_bytes, x10);

    // Enabling `?1003h` mouse tracking auto-suspends local readline cleanly.
    let mut m = TerminalMirror::new(WindowSize {
        cols: 80,
        rows: 24,
        pixel_width: 0,
        pixel_height: 0,
    });
    m.feed(b"user@host:~$ \x1b[?1003h\x1b[?1006h");
    rl.sync_from_snapshot(&m.snapshot());
    assert!(!rl.is_active());
}

#[test]
fn tab_cache_miss_falls_back_to_remote_shell_and_resumes_after_enter() {
    let mut rl = active_readline();
    rl.set_screen_diff_active(true);

    // User types `ssh h` and presses Tab before any completion cache exists.
    rl.handle_input(b"ssh h");
    let tab = rl.handle_input(b"\t");
    assert!(tab.prefetch_hint.is_some());
    assert!(rl.has_pending_tab());

    // Server answers with 0 matches -> MUST immediately hand off line + Tab to remote shell!
    let act = rl.apply_server_message_action(
        &AnsiExtMessage::CompletionCacheUpdate {
            prefix: "ssh ".into(),
            level: 1,
            is_filepath: false,
            candidates: Vec::new(),
            exhausted: true,
        },
        false,
    );
    assert!(!rl.has_pending_tab());
    assert_eq!(act.wire_bytes, b"\x15ssh h\t");
    assert!(!rl.is_active(), "must yield current line to remote shell");

    // Subsequent Tab and edits pass straight through to remote shell until Enter!
    let tab2 = rl.handle_input(b"\t");
    assert!(!tab2.handled);
    assert_eq!(tab2.wire_bytes, b"\t");

    let enter = rl.handle_input(b"\r");
    assert!(!enter.handled);
    assert_eq!(enter.wire_bytes, b"\r");
    assert!(
        rl.is_active(),
        "must re-activate on next prompt after Enter"
    );
}

#[test]
fn host_shell_status_suspends_on_nested_ssh_and_diff_overlay_keeps_typed_line() {
    use oxssh_core::WindowSize;
    use oxssh_term::TerminalMirror;

    let mut rl = active_readline();
    let mut tty = TerminalMirror::new(WindowSize {
        cols: 80,
        rows: 24,
        pixel_width: 0,
        pixel_height: 0,
    });
    tty.feed(b"\x1b[1;32muser@papa\x1b[m:$ ");
    rl.sync_from_snapshot(&tty.snapshot());

    // Type `ssh hetzner1` locally, then simulate a remote ScreenDiff repainting the prompt.
    let typed = rl.handle_input(b"ssh hetzner1");
    tty.feed(&typed.local_render);
    tty.feed(b"\x1b[1;1H\x1b[1;32muser@papa\x1b[m:$ \x1b[K");
    let re_overlay = rl.render_overlay_after_remote_diff();
    assert!(!re_overlay.is_empty());
    tty.feed(&re_overlay);
    assert!(
        tty.snapshot().row_text(0).contains("ssh hetzner1"),
        "typed command line must remain visible after remote ScreenDiff repaint"
    );

    // When user launches `ssh hetzner1`, server sends ShellAssistStatus { active: false }.
    rl.apply_server_message_action(
        &AnsiExtMessage::ShellAssistStatus {
            active: false,
            shell: crate::probe::ShellKind::Unknown,
        },
        false,
    );
    assert!(!rl.is_active());
    let raw = rl.handle_input(b"ls -la\t");
    assert!(!raw.handled);
    assert_eq!(raw.wire_bytes, b"ls -la\t");

    // When `ssh hetzner1` exits, server sends ShellAssistStatus { active: true }.
    rl.apply_server_message_action(
        &AnsiExtMessage::ShellAssistStatus {
            active: true,
            shell: crate::probe::ShellKind::Bash,
        },
        false,
    );
    assert!(rl.is_active());
}

#[test]
fn full_history_sync_preserves_session_commands_and_deduplicates_overlap() {
    let mut rl = active_readline();

    // User executes commands BEFORE delayed initial `HistorySync { incremental: false }` arrives.
    rl.handle_input(b"btop\r");
    rl.handle_input(b"systemctl status --user t3\r");
    assert_eq!(rl.history(), &["btop", "systemctl status --user t3"]);

    // Delayed `~/.bash_history` full sync arrives (does NOT yet include session commands).
    rl.apply_server_message(&AnsiExtMessage::HistorySync {
        epoch: 1,
        total_available: 2,
        entries: vec!["ls -la".into(), "git status".into()],
        incremental: false,
    });
    assert_eq!(
        rl.history(),
        &["ls -la", "git status", "btop", "systemctl status --user t3"]
    );

    // Up arrow MUST show `systemctl status --user t3`, then `btop`, then `git status`!
    rl.handle_input(b"\x1b[A");
    assert_eq!(rl.line(), "systemctl status --user t3");
    rl.handle_input(b"\x1b[A");
    assert_eq!(rl.line(), "btop");
    rl.handle_input(b"\x1b[A");
    assert_eq!(rl.line(), "git status");

    // If a later full sync already ends with `btop` (e.g. `history -a`), overlap is deduplicated.
    rl.apply_server_message(&AnsiExtMessage::HistorySync {
        epoch: 2,
        total_available: 3,
        entries: vec!["ls -la".into(), "git status".into(), "btop".into()],
        incremental: false,
    });
    assert_eq!(
        rl.history(),
        &["ls -la", "git status", "btop", "systemctl status --user t3"]
    );
}

#[test]
fn tab_handoff_and_post_btop_passthrough_commands_captured_for_up_arrow() {
    use oxssh_core::WindowSize;
    use oxssh_term::TerminalMirror;

    let dims = WindowSize {
        cols: 80,
        rows: 24,
        pixel_width: 0,
        pixel_height: 0,
    };
    let mut tty = TerminalMirror::new(dims);
    let mut rl = active_readline();
    rl.set_screen_diff_active(true);

    // Initial prompt on papa.
    tty.feed(b"@papa-nixos-desktop2026:~$ ");
    rl.sync_from_snapshot(&tty.snapshot());
    assert!(rl.is_active());

    // 1. Run `btop` -> enters alt-screen + mouse mode + host_shell_active=false.
    rl.handle_input(b"btop\r");
    tty.feed(b"btop\r\n\x1b[?1049h\x1b[?1003h\x1b[?25lBTOP UI");
    rl.sync_from_snapshot(&tty.snapshot());
    rl.set_host_shell_active(false);
    assert!(!rl.is_active());
    // Keys inside btop must NEVER be captured into history.
    assert_eq!(
        rl.observe_passthrough_input(b"q\r", Some(&tty.snapshot())),
        None
    );

    // 2. Exit btop -> primary screen restored, empty Enter, new prompt.
    tty.feed(b"\x1b[?25h\x1b[?1003l\x1b[?1049l@papa-nixos-desktop2026:~$ \r\n@papa-nixos-desktop2026:~$ ");
    rl.set_host_shell_active(true);
    rl.sync_from_snapshot(&tty.snapshot());
    assert!(rl.is_active());

    // 3. User types `systemctl status --user t` and presses Tab -> pending Tab falls back
    //    to remote Bash (`handed_off_to_remote = true`).
    rl.handle_input(b"systemctl status --user t");
    let _tab = rl.handle_input(b"\t");
    assert!(rl.has_pending_tab());
    let handoff = rl.fallback_pending_tab_to_remote(false);
    assert_eq!(handoff.wire_bytes, b"\x15systemctl status --user t\t");
    assert!(!rl.is_active());

    // Remote Bash echoes completion `systemctl status --user t3`.
    tty.feed(b"systemctl status --user t3");
    rl.sync_from_snapshot(&tty.snapshot());
    assert!(!rl.is_active());

    // User presses Enter -> passthrough observation resets handoff AND captures command!
    let captured = rl.observe_passthrough_input(b"\r", Some(&tty.snapshot()));
    assert_eq!(captured.as_deref(), Some("systemctl status --user t3"));

    // Command prints error and Bash renders fresh prompt.
    tty.feed(
            b"\r\nFailed to connect to user scope bus via local transport\r\n@papa-nixos-desktop2026:~$ ",
        );
    rl.sync_from_snapshot(&tty.snapshot());
    assert!(rl.is_active());

    // Even if a delayed full HistorySync arrives right now, session commands stay on top!
    rl.apply_server_message(&AnsiExtMessage::HistorySync {
        epoch: 1,
        total_available: 1,
        entries: vec!["uname -a".into()],
        incremental: false,
    });

    // Pressing Up arrow MUST show `systemctl status --user t3`!
    rl.handle_input(b"\x1b[A");
    assert_eq!(rl.line(), "systemctl status --user t3");
    rl.handle_input(b"\x1b[A");
    assert_eq!(rl.line(), "btop");
    rl.handle_input(b"\x1b[A");
    assert_eq!(rl.line(), "uname -a");
}
