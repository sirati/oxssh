use super::*;

#[test]
fn passthrough_typeahead_reconciles_full_command_and_ignores_secrets_and_non_shell() {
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

    tty.feed(b"@node:~$ ");
    rl.sync_from_snapshot(&tty.snapshot());

    // Simulate high-RTT typeahead while suspended (`snapshot_prompt_ready == Some(false)`):
    // at Enter time only `systemctl status --user ` has echoed; `db` echoes with the next frame.
    tty.feed(b"systemctl status --user ");
    rl.sync_from_snapshot(&tty.snapshot());
    assert!(!rl.is_active());
    let tentative = rl.observe_passthrough_input(b"db\r", Some(&tty.snapshot()));
    assert_eq!(tentative.as_deref(), Some("systemctl status --user"));

    tty.feed(b"db\r\nerror line\r\n@node:~$ ");
    rl.sync_from_snapshot(&tty.snapshot());
    assert_eq!(rl.history(), &["systemctl status --user db"]);

    // Empty Enter must NOT duplicate `systemctl status --user db` or add empty entries.
    let empty_enter = rl.observe_passthrough_input(b"\r", Some(&tty.snapshot()));
    assert_eq!(empty_enter, None);
    tty.feed(b"\r\n@node:~$ ");
    rl.sync_from_snapshot(&tty.snapshot());
    assert_eq!(rl.history(), &["systemctl status --user db"]);

    // Leading-space secret command (both local Enter and passthrough Enter) MUST be ignored!
    rl.handle_input(b" export API_TOKEN=secret\r");
    assert_eq!(rl.history(), &["systemctl status --user db"]);

    tty.feed(b" export OTHER_SECRET=1");
    rl.sync_from_snapshot(&tty.snapshot());
    assert_eq!(
        rl.observe_passthrough_input(b"\r", Some(&tty.snapshot())),
        None
    );
    tty.feed(b"\r\n@node:~$ ");
    rl.sync_from_snapshot(&tty.snapshot());
    assert_eq!(rl.history(), &["systemctl status --user db"]);

    // Password prompt MUST be ignored!
    tty.feed(b"\r\n[sudo] password for tester: ");
    rl.sync_from_snapshot(&tty.snapshot());
    assert_eq!(
        rl.observe_passthrough_input(b"hunter2\r", Some(&tty.snapshot())),
        None
    );

    // Non-shell REPL (`>>> `) MUST be ignored!
    tty.feed(b"\r\n>>> print(1)");
    rl.sync_from_snapshot(&tty.snapshot());
    assert_eq!(
        rl.observe_passthrough_input(b"\r", Some(&tty.snapshot())),
        None
    );

    // Non-host shell (`host_shell_active == false`, e.g. nested `ssh server01`) MUST be ignored!
    tty.feed(b"\r\nuser@server01:~$ reboot");
    rl.set_host_shell_active(false);
    rl.sync_from_snapshot(&tty.snapshot());
    assert_eq!(
        rl.observe_passthrough_input(b"\r", Some(&tty.snapshot())),
        None
    );

    // Ctrl-C during Tab handoff resets handoff without recording the cancelled command.
    tty.feed(b"\r\n@node:~$ ");
    rl.set_host_shell_active(true);
    rl.sync_from_snapshot(&tty.snapshot());
    rl.handle_input(b"rm -rf /tmp/foo");
    let _ = rl.handle_input(b"\t");
    let _ = rl.apply_server_message_action(
        &AnsiExtMessage::CompletionCacheUpdate {
            prefix: "rm -rf ".into(),
            level: 2,
            is_filepath: false,
            candidates: Vec::new(),
            exhausted: true,
        },
        false,
    );
    assert!(!rl.is_active());
    tty.feed(b"rm -rf /tmp/foo");
    rl.sync_from_snapshot(&tty.snapshot());
    assert_eq!(
        rl.observe_passthrough_input(b"\x03", Some(&tty.snapshot())),
        None
    );
    tty.feed(b"^C\r\n@node:~$ ");
    rl.sync_from_snapshot(&tty.snapshot());
    assert!(rl.is_active());
    assert_eq!(rl.history(), &["systemctl status --user db"]);
}

#[test]
fn passthrough_captures_wrapped_multiline_command() {
    use oxssh_core::WindowSize;
    use oxssh_term::TerminalMirror;

    let dims = WindowSize {
        cols: 40,
        rows: 10,
        pixel_width: 0,
        pixel_height: 0,
    };
    let mut tty = TerminalMirror::new(dims);
    let mut rl = active_readline();

    tty.feed(b"@node:~$ ");
    rl.sync_from_snapshot(&tty.snapshot());

    // 45-char command wraps onto row 1 on a 40-column terminal (`@node:~$ ` is 9 cols).
    let long_cmd = "systemctl --user status very-long-service-name";
    tty.feed(long_cmd.as_bytes());
    rl.sync_from_snapshot(&tty.snapshot());
    assert_eq!(tty.snapshot().cursor.row, 1);

    let captured = rl.observe_passthrough_input(b"\r", Some(&tty.snapshot()));
    assert_eq!(captured.as_deref(), Some(long_cmd));
    assert_eq!(rl.history(), &[long_cmd]);

    // Prompt with git-status Unicode indicators and changed cwd still captures cleanly.
    let mut tty2 = TerminalMirror::new(WindowSize {
        cols: 120,
        rows: 10,
        pixel_width: 0,
        pixel_height: 0,
    });
    let mut rl2 = active_readline();
    tty2.feed(
        "@test-shell-fixture-001:~/example-repo/ ●10✚24…2⚑1$ systemctl status --user db".as_bytes(),
    );
    assert_eq!(
        rl2.record_remote_command_from_snapshot(&tty2.snapshot())
            .as_deref(),
        Some("systemctl status --user db")
    );
}
