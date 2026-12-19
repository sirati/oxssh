use super::*;
use crate::probe::ShellKind;

fn active_readline() -> LocalReadline {
    let mut rl = LocalReadline::new(LocalReadlineConfig {
        enabled: true,
        ..LocalReadlineConfig::default()
    });
    rl.set_server_confirmed(true);
    rl
}

mod colored_prompt_preserved_across_typing_tests;
mod history_paging_and_ctrl_r_fallback_tests;
mod passthrough_typeahead_reconciles_full_command_tests;
mod tab_handoff_and_post_btop_tests;

#[test]
fn nested_history_and_typeahead_follow_the_foreground_shell() {
    let mut rl = active_readline();
    let mut tty = oxssh_term::TerminalMirror::new(oxssh_core::WindowSize::default());
    tty.feed(b"@edge:~$ ");
    rl.sync_from_snapshot(&tty.snapshot());
    rl.sync_history(vec!["desktop-only".into()], false);
    let status = |active| AnsiExtMessage::ShellAssistStatus {
        active,
        shell: if active {
            ShellKind::Bash
        } else {
            ShellKind::Unknown
        },
    };
    rl.apply_server_message(&status(false));
    for prompt in [b"@inner-node:~$ ".as_slice(), b"[root@inner-node:~]# "] {
        tty.feed(b"\r\n");
        tty.feed(prompt);
        rl.sync_from_snapshot(&tty.snapshot());
        for key in [
            b"\x1b[A".as_slice(),
            b"\x1b[B",
            b"\x12",
            b"\x03",
            b"ex",
            b"it\r",
        ] {
            let action = rl.handle_input(key);
            assert!(!action.handled);
            assert_eq!(action.wire_bytes, key);
            assert!(action.local_render.is_empty());
            rl.observe_passthrough_input(key, Some(&tty.snapshot()));
        }
    }
    rl.apply_server_message(&status(true));
    tty.feed(b"\r\n@edge:~$ ");
    rl.sync_from_snapshot(&tty.snapshot());
    assert!(rl.is_active());
    rl.handle_input(b"\x1b[A");
    assert_eq!(rl.line(), "desktop-only");
}

#[test]
fn delayed_prompt_never_replaces_remote_prefix_with_ctrl_u_and_suffix() {
    for prefix in [b"ex".as_slice(), b"e", b"\rex"] {
        let mut rl = active_readline();
        let mut tty = oxssh_term::TerminalMirror::new(oxssh_core::WindowSize::default());
        tty.feed(b"@edge:~$ ");
        rl.sync_from_snapshot(&tty.snapshot());
        rl.handle_input(b"ssh laptop\r");
        rl.observe_passthrough_input(prefix, None);
        tty.feed(b"\r\n@inner-node:~$ ");
        rl.sync_from_snapshot(&tty.snapshot());
        assert!(!rl.is_active());
        let suffix = if prefix == b"e" {
            b"xit\r".as_slice()
        } else {
            b"it\r"
        };
        assert_eq!(rl.handle_input(suffix).wire_bytes, suffix);
    }
}

#[test]
fn pending_tab_precedes_typeahead_even_in_one_read() {
    for chunks in [vec![b"ssh ho\tst\r".as_slice()], vec![b"ssh ho\t", b"st\r"]] {
        let mut rl = active_readline();
        let mut wire = vec![];
        for chunk in chunks {
            wire.extend(rl.handle_input(chunk).wire_bytes);
        }
        assert_eq!(wire, b"\x15ssh ho\tst\r");
        assert!(!rl.has_pending_tab());
    }
}
