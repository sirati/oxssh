use super::*;

#[test]
fn disabled_and_suspended_pass_bytes_through_unmodified() {
    let mut default_rl = LocalReadline::default();
    assert_eq!(
        default_rl.suspend_reason(),
        Some(ReadlineSuspendReason::Disabled)
    );
    let a = default_rl.handle_input(b"abc");
    assert!(!a.handled);
    assert_eq!(a.wire_bytes, b"abc");
    assert!(a.local_render.is_empty());

    let mut rl = active_readline();
    rl.set_alt_screen(true);
    assert_eq!(rl.suspend_reason(), Some(ReadlineSuspendReason::AltScreen));
    assert!(!rl.handle_input(b"j").handled);

    rl.set_alt_screen(false);
    rl.set_password_mode(true);
    assert_eq!(
        rl.suspend_reason(),
        Some(ReadlineSuspendReason::PasswordOrNoEcho)
    );
    let pw = rl.handle_input(b"s3cr3t");
    assert!(!pw.handled);
    assert_eq!(pw.wire_bytes, b"s3cr3t");
    assert!(pw.local_render.is_empty());
}

#[test]
fn remote_history_and_completions_are_single_line() {
    let mut rl = active_readline();
    let private = rl.handle_input(b" private ./file");
    assert!(private.prefetch_hint.is_none());
    rl.handle_input(b"\x03");
    let entries = vec![
        " private".into(),
        "x\ry".into(),
        "x\x1by".into(),
        "café".into(),
    ];
    rl.sync_history(entries.clone(), false);
    assert_eq!(rl.history(), ["café"]);
    rl.apply_server_message(&AnsiExtMessage::HistorySync {
        entries,
        epoch: 1,
        total_available: 4,
        incremental: true,
    });
    rl.sync_history(vec![], false);
    assert_eq!(rl.history(), ["café"]);
    rl.cache.insert(
        "git ".into(),
        1,
        false,
        vec![
            CompletionCandidate::new("bad\nline"),
            CompletionCandidate::new("bad\x1b[2J"),
            CompletionCandidate::new("status"),
        ],
        true,
    );
    assert_eq!(
        rl.cache.entries["git "].candidates,
        [CompletionCandidate::new("status")]
    );
}

#[test]
fn history_up_down_preserves_draft() {
    let mut rl = active_readline();
    rl.sync_history(
        vec!["ls -la".into(), "git status".into(), "cargo test".into()],
        false,
    );

    rl.handle_input(b"my draft");
    assert_eq!(rl.line(), "my draft");

    rl.handle_input(b"\x1b[A");
    assert_eq!(rl.line(), "cargo test");
    rl.handle_input(b"\x10"); // Ctrl-P
    assert_eq!(rl.line(), "git status");
    rl.handle_input(b"\x0E"); // Ctrl-N
    assert_eq!(rl.line(), "cargo test");
    rl.handle_input(b"\x1b[B"); // Down restores draft
    assert_eq!(rl.line(), "my draft");
}

#[test]
fn ctrl_r_incremental_search_cycle_cancel_and_accept() {
    let mut rl = active_readline();
    rl.sync_history(
        vec![
            "git clone foo".into(),
            "cargo build".into(),
            "git status".into(),
        ],
        false,
    );
    rl.handle_input(b"draft");

    // Start reverse search, type "git" -> matches newest "git status".
    let r1 = rl.handle_input(b"\x12git");
    let rendered = String::from_utf8_lossy(&r1.local_render);
    assert!(rendered.contains("(reverse-i-search)'git': git status"));

    // Press Ctrl-R again -> cycles to older "git clone foo".
    let r2 = rl.handle_input(b"\x12");
    let rendered2 = String::from_utf8_lossy(&r2.local_render);
    assert!(rendered2.contains("git clone foo"));

    // Ctrl-G cancels and restores original draft.
    rl.handle_input(b"\x07");
    assert!(rl.search_state().is_none());
    assert_eq!(rl.line(), "draft");

    // Search again and press Enter -> commits match directly on wire.
    rl.handle_input(b"\x12cargo");
    let run = rl.handle_input(b"\r");
    assert_eq!(run.wire_bytes, b"\x15cargo build\r");
    assert_eq!(rl.line(), "");
}

#[test]
fn tab_lcp_and_double_tab_menu() {
    let mut rl = active_readline();
    rl.completion_cache_mut().insert(
        "git ".into(),
        1,
        false,
        vec![
            CompletionCandidate::new("checkout"),
            CompletionCandidate::new("cherry-pick"),
        ],
        false,
    );

    rl.handle_input(b"git ch");
    // First Tab extends to longest common prefix "che".
    rl.handle_input(b"\t");
    assert_eq!(rl.line(), "git che");

    // Next Tab shows the formatted menu locally (since last_was_tab was set after LCP).
    let menu = rl.handle_input(b"\t");
    let out = String::from_utf8_lossy(&menu.local_render);
    assert!(out.contains("checkout"));
    assert!(out.contains("cherry-pick"));
}

#[test]
fn emacs_editing_kill_yank_transpose_alt_dot_and_undo() {
    let mut rl = active_readline();
    rl.sync_history(
        vec!["echo first_arg".into(), "cat /etc/hosts".into()],
        false,
    );

    rl.handle_input(b"hello world");
    rl.handle_input(b"\x01"); // Ctrl-A
    assert_eq!(rl.cursor(), 0);
    rl.handle_input(b"\x05"); // Ctrl-E
    assert_eq!(rl.cursor(), 11);

    // Ctrl-W kills "world", Ctrl-Y yanks it back.
    rl.handle_input(b"\x17");
    assert_eq!(rl.line(), "hello ");
    rl.handle_input(b"\x19");
    assert_eq!(rl.line(), "hello world");

    // Ctrl-A, Alt-F (end of "hello"), Ctrl-K kills " world".
    rl.handle_input(b"\x01\x1bf\x0B");
    assert_eq!(rl.line(), "hello");

    // Ctrl-_ undoes Ctrl-K (restoring line AND cursor at index 5).
    rl.handle_input(b"\x1F");
    assert_eq!(rl.line(), "hello world");
    assert_eq!(rl.cursor(), 5);

    // Ctrl-U kills from cursor (5) to BOL, leaving " world"; Ctrl-E + Ctrl-U clears the rest.
    rl.handle_input(b"\x15");
    assert_eq!(rl.line(), " world");
    rl.handle_input(b"\x05\x15");
    assert_eq!(rl.line(), "");

    // Alt-. inserts "/etc/hosts", second Alt-. cycles to "first_arg".
    rl.handle_input(b"vim \x1b.");
    assert_eq!(rl.line(), "vim /etc/hosts");
    rl.handle_input(b"\x1b.");
    assert_eq!(rl.line(), "vim first_arg");

    // Ctrl-T transposes last two chars ("rg" -> "gr").
    rl.handle_input(b"\x14");
    assert_eq!(rl.line(), "vim first_agr");

    // Alt-T transposes alphanumeric words ("first" <-> "agr" across '_').
    rl.handle_input(b"\x1bt");
    assert_eq!(rl.line(), "vim agr_first");

    // Alt-T on plain whitespace-separated words ("foo" <-> "bar").
    rl.handle_input(b"\x05\x15foo bar\x1bt");
    assert_eq!(rl.line(), "bar foo");
}

#[test]
fn colored_prompt_preserved_across_typing_search_clear_and_double_tab() {
    use oxssh_core::WindowSize;
    use oxssh_term::{TermColor, TerminalMirror};

    let dims = WindowSize {
        cols: 80,
        rows: 24,
        pixel_width: 0,
        pixel_height: 0,
    };
    let mut tty = TerminalMirror::new(dims);
    // Exact style of user's NixOS prompt.sh: green bold host + blue bold path + `$ `
    tty.feed(b"@\x1b[32;1mpapa\x1b[0m:\x1b[34;1m~/devel\x1b[0m$ ");

    let mut rl = active_readline();
    rl.set_term_cols(80);
    rl.sync_from_snapshot(&tty.snapshot());
    rl.sync_history(vec!["systemctl status".into(), "git status".into()], false);
    rl.completion_cache_mut().insert(
        "git ".into(),
        1,
        false,
        vec![
            CompletionCandidate::new("checkout"),
            CompletionCandidate::new("cherry-pick"),
        ],
        false,
    );

    // 1. Type characters -> colored prompt cells MUST remain intact (green+bold & blue+bold)!
    let a1 = rl.handle_input(b"git ch");
    tty.feed(&a1.local_render);
    let s1 = tty.snapshot();
    assert_eq!(s1.cell(1, 0).unwrap().ch, 'p');
    assert_eq!(s1.cell(1, 0).unwrap().style.fg, TermColor::Named(2));
    assert!(s1.cell(1, 0).unwrap().style.bold);
    assert_eq!(s1.cell(6, 0).unwrap().ch, '~');
    assert_eq!(s1.cell(6, 0).unwrap().style.fg, TermColor::Named(4));
    assert!(s1.cell(6, 0).unwrap().style.bold);
    assert!(s1.row_text(0).contains("@papa:~/devel$ git ch"));

    // 2. Ctrl-R search then Ctrl-G cancel -> prompt MUST be repainted WITH ALL COLORS!
    let a2 = rl.handle_input(b"\x12sys");
    tty.feed(&a2.local_render);
    let a3 = rl.handle_input(b"\x07");
    tty.feed(&a3.local_render);
    let s3 = tty.snapshot();
    assert_eq!(s3.cell(1, 0).unwrap().style.fg, TermColor::Named(2));
    assert!(s3.cell(1, 0).unwrap().style.bold);
    assert_eq!(s3.cell(6, 0).unwrap().style.fg, TermColor::Named(4));
    assert!(s3.cell(6, 0).unwrap().style.bold);
    assert!(s3.row_text(0).contains("@papa:~/devel$ git ch"));

    // 3. Double-Tab menu prints candidates and repaints full colored prompt below!
    let a4 = rl.handle_input(b"\t\t");
    tty.feed(&a4.local_render);
    let s4 = tty.snapshot();
    let prompt_row = s4.cursor.row;
    assert!(prompt_row >= 2);
    assert_eq!(s4.cell(1, prompt_row).unwrap().ch, 'p');
    assert_eq!(
        s4.cell(1, prompt_row).unwrap().style.fg,
        TermColor::Named(2)
    );
    assert!(s4.cell(1, prompt_row).unwrap().style.bold);
    assert_eq!(
        s4.cell(6, prompt_row).unwrap().style.fg,
        TermColor::Named(4)
    );
    assert!(s4.cell(6, prompt_row).unwrap().style.bold);

    // 4. Ctrl-L clear screen repaints colored prompt at row 0!
    let a5 = rl.handle_input(b"\x0C");
    tty.feed(&a5.local_render);
    let s5 = tty.snapshot();
    assert_eq!(s5.cell(1, 0).unwrap().style.fg, TermColor::Named(2));
    assert!(s5.cell(1, 0).unwrap().style.bold);
    assert_eq!(s5.cell(6, 0).unwrap().style.fg, TermColor::Named(4));
    assert!(s5.cell(6, 0).unwrap().style.bold);
}
